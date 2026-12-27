"""矿工（简单测试网）。

组 coinbase（收款 = miner_address/miner_type，金额 R(h)+mempool 费用，
0xC1 最后；签名用 datadir/miner_key.json 的 ML-DSA 密钥，收款与签名者
可不同）+ mempool 交易（费率序）→ header → nonce 搜索（Ethash light，
C 后端可用则用）→ 走链接受路径 + broadcast_block。

regtest（TEST-ONLY）：target 恒为 regtest_target，出块间隔由
regtest_block_interval_seconds 控制。testnet 挖矿 CPU 基本挖不到
（target 2**224），如实打印尝试计数，不偷偷降难度。

§15 币基矩阵：按链派生状态选签名算法——H_start 前 ML-DSA，
[H_start, H_end) 任一（本矿工用 ML-DSA），H_end 后只许 SLH-DSA
（须注入 miner_slh_pk/sk，否则组模板报错停挖，不偷偷用 ML 挖
注定无效的块）；H_end 后收款类型不得为 0x01（F63②）。
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import replace

from qam_node import config
from qam_node.consensus import ethash, ethash_c
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    compute_txid,
    compute_wtxid,
    serialize_tx_body,
    tx_size_bytes,
)
from qam_node.crypto import address as address_mod
from qam_node.crypto import keys
from qam_node.nodeapp.chain import ChainState
from qam_node.validation.block import (
    Block,
    block_reward_qunit,
    compute_tx_root,
    compute_wtxid_root,
)

log = logging.getLogger("qam_node.nodeapp.miner")

MAX_TEMPLATE_TXS = config.MAX_TRANSACTIONS_PER_BLOCK - 1
MAX_TEMPLATE_BYTES = 1_900_000


class Miner:
    def __init__(self, chain: ChainState, miner_pk: bytes, miner_sk: bytes,
                 *, miner_address: str | None = None, miner_type: int = 1,
                 regtest_interval: float = 2.0, on_mined=None,
                 miner_slh_pk: bytes | None = None,
                 miner_slh_sk: bytes | None = None):
        self.chain = chain
        self.miner_pk = miner_pk
        self.miner_sk = miner_sk
        self.miner_slh_pk = miner_slh_pk
        self.miner_slh_sk = miner_slh_sk
        self.miner_type = miner_type
        if miner_address:
            digest = address_mod.digest_to_bytes(miner_address)
            if digest is None:
                raise ValueError(f"invalid miner_address: {miner_address!r}")
            self.payout_digest = digest
        else:
            # 未给收款地址：付给矿工密钥自己的 0x01 地址。
            self.payout_digest = address_mod.address_digest(
                keys.ALG_ML_DSA_65, miner_pk)
            self.miner_type = 1
        self.regtest_interval = regtest_interval
        self.on_mined = on_mined  # callable(Block) 广播等
        self.attempts = 0
        # 最近一次挖矿异常（线程存活诊断）：_loop 捕获异常后记录
        # 并重试，绝不让矿工线程静默死亡——CI 上 A 高度恒 0 时
        # 无任何线索（线程异常只进 pytest 的 threadexception 捕获，
        # 断言信息里看不到）。
        self.last_error: str | None = None
        self.last_reject: str | None = None  # accept_block 拒绝原因（非异常）
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_block_time = 0.0

    # -- 模板 -------------------------------------------------------------
    def build_template(self, now: float | None = None) -> Block:
        chain = self.chain
        with chain.lock:
            height = chain.height + 1
            # mempool 按费率序选，跳过输入冲突，数量/尺寸上限内。
            selected: list[Transaction] = []
            fees = 0
            used_inputs: set[tuple[bytes, int]] = set()
            size = 0
            for tx, fee in chain.mempool_txs_by_fee_rate():
                if len(selected) >= MAX_TEMPLATE_TXS:
                    break
                tx_size = tx_size_bytes(tx)
                if size + tx_size > MAX_TEMPLATE_BYTES:
                    continue
                keys_in = {(i.prev_txid, i.prev_index) for i in tx.inputs}
                if keys_in & used_inputs:
                    continue
                if any(chain.utxo.lookup(t, i) is None for t, i in keys_in):
                    continue
                selected.append(tx)
                fees += fee
                used_inputs |= keys_in
                size += tx_size
            amount = block_reward_qunit(height) + fees
            wtxids = [bytes(32)] + [
                compute_wtxid(tx, chain.fingerprint) for tx in selected]
            wtxid_root = compute_wtxid_root(wtxids, chain.fingerprint)
            # F313 (v7.21) 高度承诺：coinbase 输入在矿工公钥后带
            # height uint64le，同一矿工连续空块 txid 随高度唯一。
            # 旧拆分输出规避（(amount-height)+height 两输出）已删除，
            # 收款恢复单输出。
            # §15 coinbase matrix from chain-derived state.
            _h_start, h_end = chain.section15_state().validation_heights()
            if height >= h_end:
                if self.miner_type == 0x01:
                    raise ValueError(
                        f"height {height} >= H_end {h_end}: coinbase "
                        "must not pay 0x01 (F63); set miner_type 4/7")
                if self.miner_slh_pk is None or self.miner_slh_sk is None:
                    raise ValueError(
                        f"height {height} >= H_end {h_end}: coinbase "
                        "must be SLH-DSA-signed but no miner SLH key "
                        "is configured; refusing to mine an invalid "
                        "ML-DSA coinbase")
                cb_pk, cb_sk = self.miner_slh_pk, self.miner_slh_sk
                cb_alg, cb_ctx = (keys.ALG_SLH_DSA_SHAKE_192S,
                                  keys.CTX_COINBASE_SLH)
            else:
                cb_pk, cb_sk = self.miner_pk, self.miner_sk
                cb_alg, cb_ctx = keys.ALG_ML_DSA_65, keys.CTX_COINBASE
            outs = (TxOutput(self.miner_type, amount,
                             self.payout_digest),
                    TxOutput(0xC1, 0, wtxid_root))
            inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00,
                          (cb_pk,), (), height)
            coinbase0 = Transaction(1, (inp,), outs)
            body = serialize_tx_body(coinbase0)
            msg = cb_ctx + b"\x00" + chain.fingerprint + body
            sig = keys.sign(cb_alg, cb_sk, msg, cb_ctx)
            coinbase = Transaction(
                1, (TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00,
                            (cb_pk,), (sig,), height),), outs)
            txs = (coinbase, *selected)
            txids = [compute_txid(serialize_tx_body(tx), chain.fingerprint)
                     for tx in txs]
            # 时间戳：max(now, MTP 中位数+1)。MTP 窗口 = 最近 11 块。
            stamps = sorted(b.header.timestamp for b in chain.blocks[-11:])
            median = stamps[len(stamps) // 2] if stamps else 0
            ts = max(int(now if now is not None else time.time()), median + 1)
            # F328: testnet, height >= 4409 and now - parent_ts >=
            # 3600 -> mine at TARGET_MAX; otherwise LWMA expected
            # (regtest unchanged). Eligibility uses `now` (template
            # ts >= now, so the header gap is never smaller).
            header = BlockHeader(
                height=height, prev_hash=chain.tip_hash, timestamp=ts,
                target=chain.mining_target(
                    now if now is not None else time.time()), nonce=0,
                merkle_root=compute_tx_root(txids, chain.fingerprint),
                extra_data=b"")
            return Block(header, txs)

    # -- nonce 搜索 ---------------------------------------------------------
    def search_nonce(self, block: Block, *, max_attempts: int | None = None,
                     deadline: float | None = None) -> Block | None:
        """搜 nonce 直到 PoW 满足 target；被停/超时/达上限返回 None。"""
        header = block.header
        hh = header_hash(header, self.chain.fingerprint)
        use_c = ethash_c.c_available()
        cache = n_cache = None
        if not use_c:
            cache, n_cache = ethash.get_cache(header.height)
        nonce = 0
        start_attempts = self.attempts
        while not self._stop.is_set():
            if use_c:
                ok, _mix, _res = ethash_c.verify_pow(
                    hh, nonce, header.target, block_number=header.height)
            else:
                ok, _mix, _res = ethash.verify_pow(
                    hh, nonce, header.target, cache=cache, n_cache=n_cache,
                    block_number=header.height)
            self.attempts += 1
            if ok:
                return Block(replace(header, nonce=nonce), block.transactions)
            nonce += 1
            if max_attempts is not None and \
                    self.attempts - start_attempts >= max_attempts:
                return None
            if deadline is not None and time.time() >= deadline:
                return None
            if nonce % 2000 == 0:
                log.info("mining h=%d attempts=%d (target=%s, backend=%s)",
                         header.height, self.attempts,
                         hex(header.target)[:18],
                         "c" if use_c else "python-light")
                # tip 变了（含同高度重组）就放弃旧模板。
                if self.chain.height + 1 != header.height or \
                        self.chain.tip_hash != header.prev_hash:
                    return None
        return None

    def mine_one(self, *, max_attempts: int | None = None,
                 deadline: float | None = None) -> Block | None:
        """挖一块并走接受路径；成功返回块，失败返回 None。"""
        template = self.build_template()
        mined = self.search_nonce(template, max_attempts=max_attempts,
                                  deadline=deadline)
        if mined is None:
            return None
        status, reason = self.chain.accept_block(
            mined, enforce_past_lag=True, source="self-mined")
        if status != "accepted":
            self.last_reject = f"{status}: {reason}"
            log.warning("self-mined block h=%d not accepted: %s %s",
                        mined.header.height, status, reason)
            return None
        self._last_block_time = time.time()
        log.info("⛏ mined block h=%d nonce=%d attempts_total=%d",
                 mined.header.height, mined.header.nonce, self.attempts)
        if self.on_mined is not None:
            try:
                self.on_mined(mined)
            except Exception as e:  # 广播失败不回滚已入链的块
                log.warning("broadcast of mined block failed: %s", e)
        return mined

    # -- 线程 -------------------------------------------------------------
    def start(self) -> None:
        if self.chain.network == "regtest":
            log.warning("⚠️ REGTEST mining (TEST-ONLY): target=%s interval=%ss",
                        hex(self.chain.regtest_target or 0),
                        self.regtest_interval)
        else:
            log.info("testnet mining: target starts at 2**224, CPU mining "
                     "is not expected to find blocks; attempts logged")
        log.info("ethash backend: %s", ethash_c.backend_name())
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="qam-miner")
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            if self.chain.network == "regtest":
                wait = self.regtest_interval - (time.time()
                                                - self._last_block_time)
                if wait > 0:
                    self._stop.wait(min(wait, 0.5))
                    continue
            try:
                mined = self.mine_one(deadline=time.time() + 30)
            except Exception as e:  # noqa: BLE001
                # 矿工线程绝不因单次异常静默死亡：记录 + 日志 +
                # 退避重试。瞬时故障（C 后端竞态、广播/校验异常）
                # 不应让节点永远停在高度 0 且无诊断信息。
                self.last_error = f"{type(e).__name__}: {e}"
                log.exception("miner loop error (retrying): %s", e)
                self._stop.wait(1.0)
                continue
            if mined is None and not self._stop.is_set():
                self._stop.wait(0.2)

    @property
    def thread_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
