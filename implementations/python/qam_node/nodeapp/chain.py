"""链存储 + 区块接受 + 分叉重组自动切换 + mempool（简单测试网节点）。

单一接受入口 :meth:`ChainState.accept_block`，gossip / 同步 / 自挖共用。

链选择（草案 §2.1 CHAINWORK F77/F102、F114/F137、§14.4 F34/F48）：
最大累计工作量胜，``work = floor(2**256/target)`` 任意精度整数，
创世计入、孤块不计；等重先见者胜（严格大于才切换）；无论深度一律
自动切换，深度 > 告警阈值（默认 120，可配）只打高级别告警不拦截。

侧链留存：父已知、非 tip 延伸的块先验头（H-HEIGHT / TARGET-CHECK /
MTP / (b) / Ethash PoW）+ 结构验证（签名/coinbase 形状/根等，
``spent_outputs=None`` 时余额与 coinbase 上限暂不查），进侧链索引
并落盘；分支变重时在克隆 UTXO 上全量试连（回滚旧段用
``utxo.apply.rollback_block`` + 回执，逐块全量验证新段），全过才
持久化新链尖并切换内存状态；任一块无效则整分支标记无效、留在旧
链、真实 UTXO/链尖逐字节不变（原子性）。

持久化（F114/F137）：``blocks.dat`` 存全部已接受块（主链 + 侧链，
长度前缀追加 + fsync；撕裂尾记录在回放时截断并告警——该记录从未
被 fsync 确认过）；``tip.json`` 存链尖选择（tip 哈希/高度/
chainwork/首次持有时刻/无效哈希集），临时文件 + fsync + 原子重命名
+ 目录 fsync。顺序：块先落盘、链尖后原子更新；崩溃恢复要么旧链尖
（新块在侧链，回放后按 chainwork 重新评估），要么新链尖，不混杂。
重启等重时持久化链尖胜、不横跳。

时间戳 (d1) 口径（F315 + F316 澄清，见草案 v7.22）：
- 延伸当前 tip 的新块：按来源查 (d1)（gossip/自挖/未索取同步查；
  明知落后于 hello 通告 tip 时明确索取的高度豁免，每高度一次）。
- 侧链块：收时查 MTP/(b)/PoW/target，不以 (d1) 拒收（否则长分区
  愈合时历史段必然超 900 秒、§14.4 自动重组永远触发不了）；但
  分支要取得切换资格，分支尖须满足其一：首次收到时时间戳滞后
  ≤900 秒（新鲜），或经 F315 IBD 豁免索取（节点明知落后于通告
  tip），或本地回放。经 fork 祖先索取（peer 层 getblocksbyhash）
  的历史段豁免 (d1) 拒收，但不自动取得切换资格——扣留的旧分支
  尖不新鲜就不能靠同步通道切换，须有新鲜延伸块才行。诚实边界：
  扣留分支 + 一个新鲜延伸块与长分区愈合在本地不可区分，§14.4
  已选择自动愈合，此为该选择的固有代价，F316 写明不粉饰。
- 孤块重试沿用来源口径（F315）；首次收到时刻不因重复到达刷新。

孤块缓存（F81/F110/F136 + F316 澄清）：入缓存前最低 PoW 检查 =
target ≤ 上限（共识 2**228；regtest 用 regtest_target，TEST-ONLY）
且 Ethash PoW 结果 < 自报 target。草案字面「头哈希满足自报
target」对 Ethash 块几乎全拒（testnet target 2**224 时头哈希
< target 概率 2**-32，诚实挖出的孤块也进不了缓存），F316 澄清
为真实 PoW 结果。TTL 600 秒自首次接收起算（重复到达不刷新 TTL、
不移 FIFO 位，去重键 = 头哈希）；全局 ≤1,000 块且 ≤2 GB、每对端
≤100 块；淘汰过期优先再 FIFO；不计权重、不传播、不处罚发送方；
父到达后全量重验（含侧链/重组路径）。

侧链保留：侧链索引上限 ``side_block_max``（默认 5,000 块，本地
资源策略非共识）；超限淘汰累计工作量最低的整条侧分支（无效分支
优先），被淘汰分支可经 peer 祖先索取重新取回；淘汰累计达阈值时
压缩重写 blocks.dat 防无界增长。主链永不淘汰。

§15 迁移状态（2026-12-12 演练接线）：公告/撤回/吊销状态是当前
最佳链的纯函数（validation.section15_state 派生，含重组随链重算、
F284⑤）；整块验证与 mempool 准入吃派生的 H_start/H_end（无有效
公告则无冻结、币基恒 ML-DSA）。发布公钥由配置注入，未配置则公告
永不生效（fail closed）。压缩高度参数只许 regtest（演练 TEST-ONLY，
共识默认值不变，见 validation.migration.Section15Params）。

未接（主网门事项，不假装）：idbind 身份信任状态机（F108/F129）、
l3-signal/decision 公告（OP_BIND/idbind 与 OP_ROTATE 轮换集已于 2026-12-12 接线，见 section15_state）
不在 nodeapp 现有范围。
"""

from __future__ import annotations

import inspect
import json
import logging
import os
import struct
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path

from qam_node import config
from qam_node.consensus.header import (
    TIMESTAMP_PAST_LAG_LIMIT_SECONDS,
    chainwork as block_work,
    header_hash,
    is_testnet_min_diff_block,
    testnet_min_diff_eligible,
    validate_header,
    verify_header_pow,
)
from qam_node.consensus.transaction import (
    PAYMENT_TYPES,
    Transaction,
    compute_txid,
    required_fee_qunit,
    serialize_tx_body,
    tx_size_bytes,
    verify_transaction,
)
from qam_node.difficulty.lwma import lwma_target
from qam_node.mempool.admission import admit
from qam_node.mempool.eviction import evict as evict_mempool
from qam_node.nodeapp.genesis import genesis_block
from qam_node.p2p.gossip import decode_block_payload, encode_block_payload
from qam_node.utxo.apply import (
    BlockApplyReceipt,
    apply_block_to_utxo,
    rollback_block,
    spent_outputs_view,
)
from qam_node.utxo.set import UtxoSet
from qam_node.consensus.rfreeze import RFreezeViolation, enforce_rfreeze
from qam_node.validation.block import Block, validate_block
from qam_node.validation.migration import CONSENSUS_PARAMS, Section15Params
from qam_node.validation.section15_state import (
    Section15State,
    derive_section15_state,
)

log = logging.getLogger("qam_node.nodeapp.chain")

ORPHAN_CACHE_MAX = config.ORPHAN_CACHE_MAX_BLOCKS  # 1,000 (F110)
ORPHAN_CACHE_MAX_BYTES = config.ORPHAN_CACHE_MAX_BYTES  # 2 GB (F110)
ORPHAN_PER_PEER_MAX = config.ORPHAN_PER_PEER_MAX_BLOCKS  # 100 (F110)
ORPHAN_TTL_SECONDS = config.ORPHAN_CACHE_TTL_SECONDS  # 600 (F110)
SIDE_BLOCK_MAX = 5_000
INVALID_HASH_MAX = 10_000
REORG_ALERT_DEPTH_DEFAULT = config.REORG_ALERT_DEPTH  # 120 (§14.4)
MEMPOOL_MAX_TXS = 10_000
MEMPOOL_MAX_BYTES = 50_000_000  # 50 MB cap (prevents 10k x 2 MB = 20 GB OOM)
MIN_FEE_RATE_QUNIT_PER_BYTE = 100
MAX_TX_SIZE_BYTES = 2_000_000
_MAX_RECORD_BYTES = 8_000_000  # blocks.dat 单记录 sanity 上限
_COMPACT_AFTER_EVICTIONS = 256

_HEADER_PARAMS = inspect.signature(validate_header).parameters
_BLOCK_PARAMS = inspect.signature(validate_block).parameters
HOOKS_LANDED = ("enforce_past_lag" in _HEADER_PARAMS
                and "regtest_target" in _HEADER_PARAMS
                and "regtest_target" in _BLOCK_PARAMS)


def _header_kwargs(enforce_past_lag: bool, regtest_target: int | None) -> dict:
    kw: dict = {}
    if "enforce_past_lag" in _HEADER_PARAMS:
        kw["enforce_past_lag"] = enforce_past_lag
    if "regtest_target" in _HEADER_PARAMS:
        kw["regtest_target"] = regtest_target
    return kw


def _block_kwargs(regtest_target: int | None,
                  state: Section15State | None = None) -> dict:
    kw: dict = {}
    if "regtest_target" in _BLOCK_PARAMS:
        kw["regtest_target"] = regtest_target
    if state is not None and "h_start" in _BLOCK_PARAMS:
        # §15 chain-derived heights (NO_MIGRATION_HEIGHT sentinel
        # when no announcement is effective: no freeze, ML coinbase).
        kw["h_start"], kw["h_end"] = state.validation_heights()
    if state is not None and "rotated_dead" in _BLOCK_PARAMS:
        kw["rotated_dead"] = state.rotated_dead() or None
    return kw


def should_switch(old_chainwork: int, new_chainwork: int) -> bool:
    """链选择纯判定（CHAINWORK）：严格大于才切换，等重先见者胜。"""
    return new_chainwork > old_chainwork


def reorg_needs_alert(depth: int, threshold: int) -> bool:
    """§14.4 告警判定：深度 > 阈值告警（120 不告警、121 告警，S8
    两档）；只告警不拦截。注：reorg.detector 的 needs_alert 用
    >= 120，与 §14.4 S8 口径差一档，此处按草案正文 > 执行。"""
    return depth > threshold


def lag_eligible(first_seen: float, timestamp: int,
                 exempt: bool) -> bool:
    """F316 分支切换资格：IBD/回放豁免，或首次收到时滞后 ≤900 秒。"""
    if exempt:
        return True
    return first_seen - timestamp <= TIMESTAMP_PAST_LAG_LIMIT_SECONDS


@dataclass
class _Record:
    block: Block
    hash: bytes
    cum_work: int
    first_seen: float
    # lag_exempt: (d1) 拒收豁免（IBD/fork 段索取/回放）；
    # reorg_exempt: 切换资格豁免（仅 F315 IBD/回放，fork 段索取不给）。
    lag_exempt: bool = False
    reorg_exempt: bool = False
    status: str = "side"  # main / side / invalid
    receipt: BlockApplyReceipt | None = None
    fully_validated: bool = False

    @property
    def height(self) -> int:
        return self.block.header.height

    @property
    def parent_hash(self) -> bytes:
        return self.block.header.prev_hash


@dataclass
class _Orphan:
    block: Block
    hash: bytes
    enforce_past_lag: bool
    reorg_exempt: bool
    peer_id: str
    first_seen: float
    size_bytes: int


class ChainState:
    """一条链的全部本地状态（含侧链索引）。线程安全（内部 RLock）。"""

    def __init__(self, datadir: Path, network: str,
                 regtest_target: int | None = None,
                 reorg_alert_depth: int = REORG_ALERT_DEPTH_DEFAULT,
                 side_block_max: int = SIDE_BLOCK_MAX,
                 orphan_max_blocks: int = ORPHAN_CACHE_MAX,
                 orphan_max_bytes: int = ORPHAN_CACHE_MAX_BYTES,
                 orphan_per_peer_max: int = ORPHAN_PER_PEER_MAX,
                 orphan_ttl_seconds: float = ORPHAN_TTL_SECONDS,
                 now_fn=time.time,
                 release_main_pk: bytes | None = None,
                 release_backup_pk: bytes | None = None,
                 section15_params: Section15Params = CONSENSUS_PARAMS):
        if reorg_alert_depth < 0:
            raise ValueError("reorg_alert_depth must be >= 0")
        if side_block_max < 1:
            raise ValueError("side_block_max must be >= 1")
        for name, pk in (("release_main_pk", release_main_pk),
                         ("release_backup_pk", release_backup_pk)):
            if pk is not None and len(pk) != 48:
                raise ValueError(
                    f"{name} must be a 48-byte SLH-DSA public key")
        if not section15_params.is_consensus and network != "regtest":
            raise ValueError(
                "compressed §15 height params are TEST-ONLY and "
                "require network='regtest' (consensus defaults "
                "126720/645120 offsets are unchanged elsewhere)")
        self.release_main_pk = release_main_pk
        self.release_backup_pk = release_backup_pk
        self.section15_params = section15_params
        self._s15_verify_cache: dict = {}
        self._s15_state_cache: dict[bytes, Section15State] = {}
        # F328: LWMA state-target / expected-target caches, keyed by
        # block hash / (height, parent hash). Both are pure functions of
        # the ancestry fixed by prev_hash, so entries stay valid across
        # reorgs and side/main status changes.
        self._state_target_cache: dict[bytes, int] = {}
        self._expected_target_cache: dict[tuple[int, bytes], int] = {}
        self.datadir = Path(datadir)
        self.network = network
        self.regtest_target = regtest_target if network == "regtest" else None
        self.reorg_alert_depth = reorg_alert_depth
        self.side_block_max = side_block_max
        self.orphan_max_blocks = orphan_max_blocks
        self.orphan_max_bytes = orphan_max_bytes
        self.orphan_per_peer_max = orphan_per_peer_max
        self.orphan_ttl_seconds = orphan_ttl_seconds
        self._now = now_fn
        self.fingerprint = (config.CHAIN_FINGERPRINT_TESTNET
                            if network == "testnet"
                            else config.CHAIN_FINGERPRINT_REGTEST)
        self.lock = threading.RLock()
        self.blocks: list[Block] = []  # 主链，高度索引
        self.by_hash: dict[bytes, Block] = {}  # 全部已接受块（含侧链）
        self._records: dict[bytes, _Record] = {}
        self._invalid_hashes: OrderedDict[bytes, None] = OrderedDict()
        self.utxo = UtxoSet()
        self.utxo_height: dict[tuple[bytes, int], int] = {}
        self.mempool: dict[bytes, tuple[Transaction, int]] = {}
        self._orphans: OrderedDict[bytes, _Orphan] = OrderedDict()
        self._retry_queue: deque[_Orphan] = deque()
        self._orphan_bytes = 0
        self._tip_first_seen: float | None = None
        self._opened = False
        self._evictions_since_compact = 0
        self.genesis = genesis_block(network, self.regtest_target)
        self.genesis_hash = header_hash(self.genesis.header, self.fingerprint)
        if not HOOKS_LANDED:
            log.warning(
                "timestamp/regtest validation hooks not landed yet; "
                "regtest blocks will be rejected by consensus "
                "TARGET-CHECK until they land")

    # -- 基本查询 ---------------------------------------------------------
    @property
    def height(self) -> int:
        return self.blocks[-1].header.height if self.blocks else -1

    @property
    def tip(self) -> Block | None:
        return self.blocks[-1] if self.blocks else None

    @property
    def tip_hash(self) -> bytes:
        if not self.blocks:
            return bytes(32)
        return header_hash(self.blocks[-1].header, self.fingerprint)

    @property
    def chainwork(self) -> int:
        rec = self._records.get(self.tip_hash)
        return rec.cum_work if rec else 0

    @property
    def side_block_count(self) -> int:
        return sum(1 for r in self._records.values() if r.status == "side")

    @property
    def orphan_count(self) -> int:
        return len(self._orphans)

    def block_at(self, height: int) -> Block | None:
        if 0 <= height < len(self.blocks):
            return self.blocks[height]
        return None

    def block_by_hash(self, block_hash: bytes) -> Block | None:
        """按哈希取已接受块（主链或侧链；无效块不外供）。"""
        rec = self._records.get(block_hash)
        if rec is None or rec.status == "invalid":
            return None
        return rec.block

    def knows_hash(self, block_hash: bytes) -> bool:
        return block_hash in self._records

    def cum_work_of(self, block_hash: bytes) -> int | None:
        rec = self._records.get(block_hash)
        return rec.cum_work if rec else None

    def txid_of(self, tx: Transaction) -> bytes:
        return compute_txid(serialize_tx_body(tx), self.fingerprint)

    # -- §15 迁移状态 ------------------------------------------------------
    def _state_for_recs(self, recs: list[_Record]) -> Section15State:
        """从一条祖先链（创世在前）派生 §15 状态，按链尖哈希缓存。"""
        if not recs:
            return Section15State()
        tip = recs[-1].hash
        cached = self._s15_state_cache.get(tip)
        if cached is not None:
            return cached
        state = derive_section15_state(
            [r.block for r in recs], [r.hash for r in recs],
            chain_fingerprint=self.fingerprint,
            main_pk=self.release_main_pk,
            backup_pk=self.release_backup_pk,
            params=self.section15_params,
            verify_cache=self._s15_verify_cache)
        if len(self._s15_state_cache) > 256:
            self._s15_state_cache.clear()
        self._s15_state_cache[tip] = state
        return state

    def _state_for_parent(self, parent: _Record) -> Section15State:
        return self._state_for_recs(self._ancestry(parent))

    def section15_state(self) -> Section15State:
        """当前主链的 §15 状态（公告胜出者/阶段/H_start/H_end）。"""
        with self.lock:
            if not self.blocks:
                return Section15State()
            return self._state_for_parent(self._records[self.tip_hash])

    def _ancestry(self, rec: _Record) -> list[_Record]:
        """从创世到 rec 的记录列表（沿 parent 链回溯）。"""
        out = []
        cur: _Record | None = rec
        while cur is not None:
            out.append(cur)
            if cur.height == 0:
                break
            cur = self._records.get(cur.parent_hash)
            if cur is None:
                break
        out.reverse()
        return out

    def _ancestor_at(self, rec: _Record, height: int) -> _Record | None:
        cur: _Record | None = rec
        while cur is not None and cur.height > height:
            cur = self._records.get(cur.parent_hash)
        return cur if cur is not None and cur.height == height else None

    # -- F328 测试网最低难度：状态 target 与 LWMA expected 分离 ----------
    def _state_target_of_record(self, rec: _Record) -> int:
        """LWMA 状态记账用的 target（F328 状态分离）。

        最低难度块（testnet 指纹、h >= 4409、间隔 >= 3600、块头
        target == TARGET_MAX）的状态 target = 它自己的 LWMA expected
        （递归计算 + 按块哈希缓存）；其余块（含主网/regtest、激活前、
        间隔不足、以及用 expected 挖出的块）状态 target = 块头
        target。chainwork 不走这里，恒按块头 target（见 block_work
        调用处），故最低难度块 chainwork = 2**256 // 2**228 = 2**28。
        """
        cached = self._state_target_cache.get(rec.hash)
        if cached is not None:
            return cached
        header = rec.block.header
        state = header.target
        if header.target == config.TESTNET_MIN_DIFF_TARGET:
            parent = self._records.get(rec.parent_hash)
            if parent is not None and is_testnet_min_diff_block(
                    header, parent.block.header.timestamp,
                    self.fingerprint):
                state = self.expected_target(rec.height, rec.parent_hash)
        self._f328_cache_put(self._state_target_cache, rec.hash, state)
        return state

    @staticmethod
    def _f328_cache_put(cache: dict, key, value) -> None:
        # Bounded FIFO eviction (oldest first): recent entries are the
        # ones LWMA windows/recursion actually re-read, so evicting the
        # oldest 10% at 100k entries cannot cascade into recomputation
        # of the whole ancestry.
        if len(cache) >= 100_000 and key not in cache:
            for old_key in list(cache)[:10_000]:
                del cache[old_key]
        cache[key] = value

    def expected_target(self, height: int,
                        parent_hash: bytes | None = None) -> int:
        """高度 height 块的 LWMA 期望 target。parent_hash 给定时按该
        分支祖先算 LWMA（侧链验证用）；否则按主链。regtest 恒定。

        F328 状态分离：窗口 60 块 target 与 prev 锚一律用状态 target
        （最低难度块记其 LWMA expected，见 _state_target_of_record），
        不用块头 TARGET_MAX 污染 LWMA；解题间隔 s_i 照旧由时间戳差
        给出、钳制 [1, 180] 在 lwma_target 内不变。结果按
        (height, parent_hash) 缓存，递归只向更低高度走，必终止。
        """
        if self.network == "regtest":
            assert self.regtest_target is not None
            return self.regtest_target
        if height <= config.INITIAL_WINDOW_END_HEIGHT:
            return config.TARGET_INITIAL
        with self.lock:
            if parent_hash is None:
                parent_block = self.blocks[height - 1]
                parent_hash = header_hash(
                    parent_block.header, self.fingerprint)
            cache_key = (height, parent_hash)
            cached = self._expected_target_cache.get(cache_key)
            if cached is not None:
                return cached
            parent = self._records[parent_hash]
            recs: list[_Record] = []
            cur: _Record | None = parent
            while cur is not None and len(recs) < 61:
                recs.append(cur)
                cur = self._records.get(cur.parent_hash)
            recs.reverse()  # 最旧在前，共 61 个（h-61..h-1）
            stamps = [r.block.header.timestamp for r in recs]
            solve_times = [stamps[i + 1] - stamps[i] for i in range(60)]
            # 窗口 60 块（h-60..h-1）状态 target（F322 mean-target
            # 基数 + F328 状态分离）；prev 锚 = 父块状态 target。
            targets = [self._state_target_of_record(r)
                       for r in recs[-60:]]
            result = lwma_target(
                solve_times, self._state_target_of_record(parent),
                targets)
            self._f328_cache_put(
                self._expected_target_cache, cache_key, result)
            return result

    def min_diff_status(self, now: float | None = None) -> dict:
        """F328 下一块最低难度资格的真实状态（矿工/getwork/面板共用）。

        返回 dict：eligible（现在挖下一块可用 TARGET_MAX）、
        seconds_until（距资格还差几秒；已资格为 0；网络/高度永不
        资格时为 None）、next_height、expected_target（LWMA）、
        mining_target（现在挖矿应写的块头 target）。资格口径与共识
        一致：testnet 指纹、next_height >= 4409、now - 父块 ts >=
        3600；模板时间戳 >= now，故模板间隔只会更大、不会假资格。
        """
        with self.lock:
            height = self.height + 1
            parent_ts = (self.blocks[-1].header.timestamp
                         if self.blocks else None)
            now_i = int(self._now() if now is None else now)
            expected = self.expected_target(height) if self.blocks \
                else config.TARGET_INITIAL
            applicable = (
                self.fingerprint == config.CHAIN_FINGERPRINT_TESTNET
                and height
                >= config.TESTNET_MIN_DIFF_ACTIVATION_HEIGHT
                and parent_ts is not None)
            eligible = bool(applicable and testnet_min_diff_eligible(
                height, now_i, parent_ts, self.fingerprint))
            if eligible:
                seconds_until: int | None = 0
            elif applicable:
                seconds_until = max(
                    0, parent_ts
                    + config.TESTNET_MIN_DIFF_GAP_SECONDS - now_i)
            else:
                seconds_until = None
            return {
                "eligible": eligible,
                "seconds_until": seconds_until,
                "next_height": height,
                "parent_timestamp": parent_ts,
                "expected_target": expected,
                "mining_target": (config.TESTNET_MIN_DIFF_TARGET
                                  if eligible else expected),
            }

    def mining_target(self, now: float | None = None) -> int:
        """现在挖下一块应写的块头 target（F328 资格时 TARGET_MAX，
        否则 LWMA expected；regtest 恒 regtest_target）。"""
        if self.network == "regtest":
            assert self.regtest_target is not None
            return self.regtest_target
        return self.min_diff_status(now)["mining_target"]

    def ancestor_timestamps(
            self, parent_hash: bytes | None = None) -> tuple[int, ...]:
        """父块之前的祖先时间戳，新到旧（validate_header 入参形状）。"""
        if parent_hash is not None:
            out = []
            cur = self._records.get(
                self._records[parent_hash].parent_hash)
            while cur is not None and len(out) < 10:
                out.append(cur.block.header.timestamp)
                cur = self._records.get(cur.parent_hash)
            return tuple(out)
        return tuple(b.header.timestamp
                     for b in reversed(self.blocks[:-1][-10:]))

    # -- 存储 -------------------------------------------------------------
    @property
    def blocks_path(self) -> Path:
        return self.datadir / "blocks.dat"

    @property
    def tip_path(self) -> Path:
        return self.datadir / "tip.json"

    def open(self) -> None:
        """建 datadir、核对 network 标记、回放或写入创世。"""
        with self.lock:
            self.datadir.mkdir(parents=True, exist_ok=True)
            marker = self.datadir / "network.json"
            if marker.exists():
                recorded = json.loads(marker.read_text()).get("network")
                if recorded != self.network:
                    raise RuntimeError(
                        f"datadir {self.datadir} belongs to network "
                        f"{recorded!r}, refusing to start as "
                        f"{self.network!r} (use a different --datadir)")
            else:
                marker.write_text(json.dumps(
                    {"network": self.network,
                     "fingerprint_hex": self.fingerprint.hex(),
                     "note": "simple testnet node data; not mainnet"},
                    indent=2) + "\n")
            self._opened = True
            if self.blocks_path.exists() and self.blocks_path.stat().st_size:
                self._replay()
            else:
                status, reason = self.accept_block(
                    self.genesis, enforce_past_lag=False, source="genesis")
                if status != "accepted":
                    raise RuntimeError(f"genesis not accepted: {reason}")
                log.warning(
                    "created LOCAL simple-testnet genesis %s... "
                    "(not an official announcement; chain must be reset "
                    "when the public testnet genesis is announced)",
                    self.genesis_hash.hex()[:16])
            log.info("chain open: network=%s height=%d tip=%s... "
                     "chainwork=%d side_blocks=%d",
                     self.network, self.height, self.tip_hash.hex()[:16],
                     self.chainwork, self.side_block_count)

    def _fsync_dir(self) -> None:
        if os.name == "nt":
            # Windows has no directory fd: os.open(dir) raises
            # PermissionError (Errno 13) and FlushFileBuffers does not
            # apply to directories. The file itself was fsynced before
            # the atomic rename; NTFS journals the metadata update.
            return
        fd = os.open(self.datadir, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _persist_block(self, block: Block) -> int:
        """追加写一块并 fsync，返回写前文件大小（失败回滚用）。"""
        payload = encode_block_payload(block)
        size_before = (self.blocks_path.stat().st_size
                       if self.blocks_path.exists() else 0)
        with open(self.blocks_path, "ab") as f:
            f.write(struct.pack("<I", len(payload)) + payload)
            f.flush()
            os.fsync(f.fileno())
        return size_before

    def _truncate_blocks(self, size: int) -> None:
        with open(self.blocks_path, "r+b") as f:
            f.truncate(size)
            f.flush()
            os.fsync(f.fileno())

    def _persist_tip(self) -> None:
        """链尖选择原子持久化（F114/F137）：临时文件 + fsync +
        原子重命名 + 目录 fsync。"""
        if not self._opened or not self.blocks:
            return
        data = {
            "version": 1,
            "tip_hash": self.tip_hash.hex(),
            "tip_height": self.height,
            "chainwork": str(self.chainwork),
            "tip_first_seen": self._tip_first_seen,
            "invalid_hashes": [h.hex() for h in self._invalid_hashes],
        }
        tmp = self.datadir / "tip.json.tmp"
        with open(tmp, "w") as f:
            f.write(json.dumps(data, indent=2) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.tip_path)
        self._fsync_dir()

    def _load_tip_file(self) -> dict | None:
        if not self.tip_path.exists():
            return None
        try:
            data = json.loads(self.tip_path.read_text())
            bytes.fromhex(data["tip_hash"])
            return data
        except (ValueError, KeyError, TypeError) as e:
            raise RuntimeError(
                f"tip.json corrupt ({e}); refusing to guess chain tip "
                "(atomic-write invariant broken, manual inspection "
                "required)") from None

    def _read_block_records(self) -> list[Block]:
        """读 blocks.dat 全部记录；撕裂尾记录截断并告警（从未被
        fsync 确认），中段损坏抛错。"""
        raw = self.blocks_path.read_bytes()
        blocks: list[Block] = []
        off = 0
        good_end = 0
        torn = False
        while off < len(raw):
            if off + 4 > len(raw):
                torn = True
                break
            (n,) = struct.unpack_from("<I", raw, off)
            if n > _MAX_RECORD_BYTES or off + 4 + n > len(raw):
                torn = True
                break
            payload = raw[off + 4:off + 4 + n]
            try:
                block = decode_block_payload(payload, self.fingerprint)
            except ValueError as e:
                if off + 4 + n == len(raw):
                    torn = True  # 尾记录损坏按撕裂处理
                    log.warning("blocks.dat tail record undecodable "
                                "(%s); truncating", e)
                    break
                raise RuntimeError(
                    f"blocks.dat corrupt mid-file at offset {off}: {e}"
                ) from None
            blocks.append(block)
            off += 4 + n
            good_end = off
        if torn:
            log.warning(
                "blocks.dat torn tail: truncating %d trailing bytes "
                "(crash mid-append; that block was never fsync-"
                "acknowledged)", len(raw) - good_end)
            self._truncate_blocks(good_end)
        return blocks

    def _replay(self) -> None:
        stored = self._read_block_records()
        if not stored:
            raise RuntimeError("blocks.dat has no complete records")
        tip_data = self._load_tip_file()
        now = self._now()
        # 第一遍：建索引（父链 + 累计工作量），不验证。
        file_order: list[bytes] = []
        for block in sorted(stored, key=lambda b: b.header.height):
            bh = header_hash(block.header, self.fingerprint)
            if bh in self._records:
                continue
            if block.header.height == 0:
                cum = block_work(block.header.target)
            else:
                parent = self._records.get(block.header.prev_hash)
                if parent is None:
                    log.warning(
                        "replay: dropping block h=%d %s... (parent not "
                        "in store; pruned ancestor or torn segment)",
                        block.header.height, bh.hex()[:16])
                    continue
                cum = parent.cum_work + block_work(block.header.target)
            rec = _Record(block, bh, cum, first_seen=now,
                          lag_exempt=True, reorg_exempt=True)
            self._records[bh] = rec
            self.by_hash[bh] = block
            file_order.append(bh)
        genesis_rec = self._records.get(self.genesis_hash)
        if genesis_rec is None:
            raise RuntimeError(
                "blocks.dat replay: local genesis not found in store")
        if tip_data is not None:
            for hx in tip_data.get("invalid_hashes", []):
                try:
                    self._invalid_hashes[bytes.fromhex(hx)] = None
                except ValueError:
                    continue
            self._tip_first_seen = tip_data.get("tip_first_seen")
        # 定主链：持久化链尖优先（F114 等重不横跳）；无 tip 文件
        # （旧格式 datadir）取文件序最后一块为链尖。
        tip_rec = None
        if tip_data is not None:
            tip_rec = self._records.get(bytes.fromhex(tip_data["tip_hash"]))
            if tip_rec is None:
                raise RuntimeError(
                    "tip.json tip not in blocks.dat; store inconsistent")
        if tip_rec is None:
            # file_order 是按高度排序的插入序；旧格式只有主链，
            # 最高块即链尖。取 cum_work 最大者（等重取最后插入）。
            tip_rec = max((self._records[h] for h in file_order),
                          key=lambda r: r.cum_work)
        main_recs = self._ancestry(tip_rec)
        if not main_recs or main_recs[0].hash != self.genesis_hash or \
                len(main_recs) != tip_rec.height + 1:
            raise RuntimeError("blocks.dat replay: main ancestry broken")
        main_hashes = {r.hash for r in main_recs}
        # 验证：主链全量（头 + 整块带 UTXO 视图 + apply），侧链
        # 头 + 结构；无效侧块标记 invalid 不挡启动。
        for rec in main_recs:
            self._replay_main_block(rec)
        for rec in list(self._records.values()):
            if rec.hash in main_hashes:
                continue
            if rec.hash in self._invalid_hashes or \
                    self._records.get(rec.parent_hash) is not None and \
                    self._records[rec.parent_hash].status == "invalid":
                rec.status = "invalid"
                self._mark_invalid_hash(rec.hash)
                continue
            reason = self._validate_side_candidate(rec.block, rec)
            if reason is not None:
                log.warning("replay: side block h=%d %s... invalid: %s",
                            rec.height, rec.hash.hex()[:16], reason)
                rec.status = "invalid"
                self._mark_invalid_hash(rec.hash)
            else:
                rec.status = "side"
        self.blocks = [r.block for r in main_recs]
        for rec in main_recs:
            rec.status = "main"
        self._recompute_utxo_height()
        if self._tip_first_seen is None:
            self._tip_first_seen = now
        log.info("replayed %d blocks (%d main, %d side) from %s",
                 len(self._records), len(main_recs),
                 self.side_block_count, self.blocks_path)
        # 崩溃窗口恢复：块已落盘但链尖未更新时，侧链可能更重；
        # 回放豁免 (d1)（F315），按 chainwork 重新评估。等重不切
        # （持久化链尖胜，F114）。
        self._evaluate_best_side(source="replay")
        self._prune_side()
        self._persist_tip()

    def _replay_main_block(self, rec: _Record) -> None:
        block = rec.block
        if rec.height == 0:
            bres = validate_block(
                block, None, self.expected_target(0), self.fingerprint,
                **_block_kwargs(self.regtest_target, Section15State()))
            if not bres.valid or bres.orphan:
                raise RuntimeError(f"genesis replay invalid: {bres.reason}")
            if encode_block_payload(block) != \
                    encode_block_payload(self.genesis):
                raise RuntimeError(
                    "genesis in store does not match local genesis")
        else:
            parent = self._records[rec.parent_hash]
            expected = self.expected_target(rec.height, rec.parent_hash)
            hres = validate_header(
                block.header, parent.block.header, expected,
                self.ancestor_timestamps(rec.parent_hash),
                now=self._now(), chain_fingerprint=self.fingerprint,
                **_header_kwargs(False, self.regtest_target))
            if not hres.valid:
                raise RuntimeError(
                    f"blocks.dat replay header invalid at h={rec.height}: "
                    f"{hres.reason}")
            bres = validate_block(
                block, parent.block.header, expected, self.fingerprint,
                spent_outputs=spent_outputs_view(self.utxo),
                **_block_kwargs(self.regtest_target,
                                self._state_for_parent(parent)))
            if not bres.valid or bres.orphan:
                raise RuntimeError(
                    f"blocks.dat replay block invalid at h={rec.height}: "
                    f"{bres.reason}")
        rec.receipt = apply_block_to_utxo(
            block, self.utxo, chain_fingerprint=self.fingerprint)
        rec.fully_validated = True

    def _compact_store(self) -> None:
        """重写 blocks.dat 只保留索引内记录（淘汰后防无界增长）。
        临时文件 + fsync + 原子重命名；链尖文件不动。"""
        tmp = self.datadir / "blocks.dat.tmp"
        recs = sorted(self._records.values(),
                      key=lambda r: (r.height, r.first_seen))
        with open(tmp, "wb") as f:
            for rec in recs:
                payload = encode_block_payload(rec.block)
                f.write(struct.pack("<I", len(payload)) + payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.blocks_path)
        self._fsync_dir()
        self._evictions_since_compact = 0
        log.info("blocks.dat compacted: %d records retained", len(recs))

    # -- 验证辅助 ---------------------------------------------------------
    def _validate_header_for(self, block: Block, parent: _Record,
                             enforce_past_lag: bool) -> str | None:
        expected = self.expected_target(block.header.height, parent.hash)
        hres = validate_header(
            block.header, parent.block.header, expected,
            self.ancestor_timestamps(parent.hash),
            now=self._now(), chain_fingerprint=self.fingerprint,
            **_header_kwargs(enforce_past_lag, self.regtest_target))
        return None if hres.valid else hres.reason

    def _validate_side_candidate(self, block: Block,
                                 rec: _Record | None = None) -> str | None:
        """侧链块收时验证：头（MTP/(b)/PoW/target，不查 (d1)，
        F316）+ 结构整块（余额/coinbase 上限待试连全量查）。
        返回 None 通过，否则原因。"""
        parent = self._records.get(block.header.prev_hash)
        if parent is None:
            return "parent unknown"
        reason = self._validate_header_for(block, parent, False)
        if reason is not None:
            return f"header invalid: {reason}"
        expected = self.expected_target(block.header.height, parent.hash)
        bres = validate_block(
            block, parent.block.header, expected, self.fingerprint,
            spent_outputs=None,
            **_block_kwargs(self.regtest_target,
                            self._state_for_parent(parent)))
        if not bres.valid or bres.orphan:
            return f"block invalid: {bres.reason}"
        return None

    @staticmethod
    def _is_time_only_rejection(reason: str) -> bool:
        """(d1)/(b) 时间性拒绝：不标记确定无效（换来源/等时钟
        校准后同一块可再评估）。"""
        return "LAG(d1)" in reason or "FTL(b)" in reason

    def _mark_invalid_hash(self, block_hash: bytes) -> None:
        self._invalid_hashes[block_hash] = None
        self._invalid_hashes.move_to_end(block_hash)
        while len(self._invalid_hashes) > INVALID_HASH_MAX:
            self._invalid_hashes.popitem(last=False)

    def _mark_branch_invalid(self, root: _Record) -> None:
        """标记 root 及其全部后代无效，后代不再反复试连。"""
        stack = [root]
        children: dict[bytes, list[_Record]] = {}
        for rec in self._records.values():
            children.setdefault(rec.parent_hash, []).append(rec)
        while stack:
            rec = stack.pop()
            if rec.status != "main":
                rec.status = "invalid"
            self._mark_invalid_hash(rec.hash)
            stack.extend(children.get(rec.hash, []))

    # -- 区块接受（单一入口） ---------------------------------------------
    def accept_block(self, block: Block, *, enforce_past_lag: bool,
                     source: str = "?",
                     peer_id: str | None = None,
                     reorg_exempt: bool | None = None) -> tuple[str, str]:
        """返回 (status, reason)：accepted（进主链，含重组切换）/
        side（进侧链未切换）/ duplicate / orphan / rejected。

        ``reorg_exempt``：分支切换资格的 (d1) 豁免（F316）。默认
        = not enforce_past_lag（F315 IBD 索取）；fork 祖先段索取
        传 enforce_past_lag=False, reorg_exempt=False（段豁免拒收
        但分支尖不新鲜不取得切换资格）。"""
        if reorg_exempt is None:
            reorg_exempt = not enforce_past_lag
        with self.lock:
            result = self._accept(
                block, enforce_past_lag=enforce_past_lag,
                reorg_exempt=reorg_exempt, source=source,
                peer_id=peer_id or source, persist=True,
                first_seen=self._now())
            self._drain_orphan_retries()
            return result

    def _accept(self, block: Block, *, enforce_past_lag: bool,
                reorg_exempt: bool, source: str, peer_id: str,
                persist: bool, first_seen: float) -> tuple[str, str]:
        h = block.header.height
        try:
            bh = header_hash(block.header, self.fingerprint)
        except ValueError as e:
            return "rejected", f"malformed header: {e}"
        existing = self._records.get(bh)
        if existing is not None:
            if existing.status == "invalid":
                return "rejected", "known invalid block"
            upgraded = False
            if not enforce_past_lag and not existing.lag_exempt:
                existing.lag_exempt = True
                upgraded = True
            if reorg_exempt and not existing.reorg_exempt:
                existing.reorg_exempt = True
                upgraded = True
            if upgraded and existing.status == "side":
                # 经豁免来源重到：重新评估切换（首次收到时刻不变）。
                if self._evaluate_candidate(existing, source):
                    return "accepted", "reorg after exemption upgrade"
            return "duplicate", "already have this block"
        if bh in self._invalid_hashes:
            return "rejected", "known invalid block"
        orphan = self._orphans.get(bh)
        if orphan is not None:
            # 重复到达不刷新 TTL/FIFO（F136）；豁免来源只升级口径。
            if not enforce_past_lag:
                orphan.enforce_past_lag = False
            if reorg_exempt:
                orphan.reorg_exempt = True
            return "duplicate", "already in orphan cache"
        if h == 0:
            return self._accept_genesis(block, bh, source, persist,
                                        first_seen)
        if not self.blocks:
            return self._stash_orphan(
                block, bh, "no genesis yet", enforce_past_lag,
                reorg_exempt, peer_id, first_seen)
        parent = self._records.get(block.header.prev_hash)
        if parent is None:
            if block.header.prev_hash in self._invalid_hashes:
                self._mark_invalid_hash(bh)
                return "rejected", "parent is known invalid"
            return self._stash_orphan(
                block, bh, "parent unknown", enforce_past_lag,
                reorg_exempt, peer_id, first_seen)
        if parent.status == "invalid":
            self._mark_invalid_hash(bh)
            return "rejected", "parent is known invalid"
        if h != parent.height + 1:
            self._mark_invalid_hash(bh)
            return "rejected", (f"H-HEIGHT: h={h} != parent.h+1="
                                f"{parent.height + 1} (deterministically "
                                "invalid, F81)")
        if parent.hash == self.tip_hash:
            return self._accept_tip_extension(
                block, bh, parent, enforce_past_lag, reorg_exempt,
                source, persist, first_seen)
        return self._accept_side(
            block, bh, parent, enforce_past_lag, reorg_exempt,
            source, persist, first_seen)

    def _accept_genesis(self, block: Block, bh: bytes, source: str,
                        persist: bool, first_seen: float) -> tuple[str, str]:
        if self.blocks:
            return "duplicate", "genesis already in chain"
        bres = validate_block(
            block, None, self.expected_target(0), self.fingerprint,
            **_block_kwargs(self.regtest_target, Section15State()))
        if not bres.valid or bres.orphan:
            return "rejected", f"genesis invalid: {bres.reason}"
        if encode_block_payload(block) != encode_block_payload(self.genesis):
            return "rejected", ("genesis block does not match local "
                                "simple-testnet genesis (redundant "
                                "identity check, F314)")
        size_before = self._persist_block(block) if persist else None
        try:
            receipt = apply_block_to_utxo(
                block, self.utxo, chain_fingerprint=self.fingerprint)
        except Exception as e:
            if size_before is not None:
                self._truncate_blocks(size_before)
            return "rejected", f"UTXO apply failed: {e}"
        rec = _Record(block, bh, block_work(block.header.target),
                      first_seen, lag_exempt=True, reorg_exempt=True,
                      status="main", receipt=receipt,
                      fully_validated=True)
        self._records[bh] = rec
        self.by_hash[bh] = block
        self.blocks.append(block)
        self._tip_first_seen = first_seen
        if persist:
            self._persist_tip()
        log.info("accepted genesis hash=%s... source=%s",
                 bh.hex()[:16], source)
        self._queue_orphan_children(bh)
        return "accepted", ""

    def _accept_tip_extension(self, block: Block, bh: bytes,
                              parent: _Record, enforce_past_lag: bool,
                              reorg_exempt: bool, source: str,
                              persist: bool,
                              first_seen: float) -> tuple[str, str]:
        reason = self._validate_header_for(block, parent, enforce_past_lag)
        if reason is not None:
            if not self._is_time_only_rejection(reason):
                self._mark_invalid_hash(bh)
            log.info("block h=%d from %s rejected (header): %s",
                     block.header.height, source, reason)
            return "rejected", f"header invalid: {reason}"
        expected = self.expected_target(block.header.height, parent.hash)
        bres = validate_block(
            block, parent.block.header, expected, self.fingerprint,
            spent_outputs=spent_outputs_view(self.utxo),
            **_block_kwargs(self.regtest_target,
                            self._state_for_parent(parent)))
        if not bres.valid or bres.orphan:
            self._mark_invalid_hash(bh)
            log.info("block h=%d from %s rejected (block): %s",
                     block.header.height, source, bres.reason)
            return "rejected", f"block invalid: {bres.reason}"
        size_before = self._persist_block(block) if persist else None
        try:
            receipt = apply_block_to_utxo(
                block, self.utxo, chain_fingerprint=self.fingerprint)
        except Exception as e:
            if size_before is not None:
                self._truncate_blocks(size_before)
            return "rejected", f"UTXO apply failed: {e}"
        rec = _Record(block, bh,
                      parent.cum_work + block_work(block.header.target),
                      first_seen, lag_exempt=not enforce_past_lag,
                      reorg_exempt=reorg_exempt, status="main",
                      receipt=receipt, fully_validated=True)
        self._records[bh] = rec
        self.by_hash[bh] = block
        self.blocks.append(block)
        self._tip_first_seen = first_seen
        for key in receipt.created_keys:
            self.utxo_height[key] = block.header.height
        for tx in block.transactions[1:]:
            for inp in tx.inputs:
                self.utxo_height.pop((inp.prev_txid, inp.prev_index), None)
        self._prune_mempool_for_block(block)
        if persist:
            self._persist_tip()
        log.info("accepted block h=%d hash=%s... txs=%d source=%s",
                 block.header.height, bh.hex()[:16],
                 len(block.transactions), source)
        self._queue_orphan_children(bh)
        return "accepted", ""

    def _accept_side(self, block: Block, bh: bytes, parent: _Record,
                     enforce_past_lag: bool, reorg_exempt: bool,
                     source: str, persist: bool,
                     first_seen: float) -> tuple[str, str]:
        reason = self._validate_side_candidate(block)
        if reason is not None:
            if not self._is_time_only_rejection(reason):
                self._mark_invalid_hash(bh)
            log.info("side block h=%d from %s rejected: %s",
                     block.header.height, source, reason)
            return "rejected", reason
        if not self._make_side_room(parent):
            return "rejected", ("side-chain index full "
                                f"({self.side_block_max}); block not "
                                "retained (local resource policy)")
        if persist:
            self._persist_block(block)
        rec = _Record(block, bh,
                      parent.cum_work + block_work(block.header.target),
                      first_seen, lag_exempt=not enforce_past_lag,
                      reorg_exempt=reorg_exempt, status="side")
        self._records[bh] = rec
        self.by_hash[bh] = block
        log.info("side block h=%d hash=%s... cum_work=%d main_work=%d "
                 "source=%s", block.header.height, bh.hex()[:16],
                 rec.cum_work, self.chainwork, source)
        self._queue_orphan_children(bh)
        if self._evaluate_candidate(rec, source, persist=persist):
            return "accepted", "reorg: side branch became main chain"
        if rec.status == "invalid":
            return "rejected", "side branch invalid on full validation"
        return "side", "retained in side-chain index"

    # -- 重组 -------------------------------------------------------------
    def _evaluate_candidate(self, candidate: _Record, source: str,
                            persist: bool = True) -> bool:
        """候选分支严格更重且有切换资格则试连切换。返回是否切换。"""
        if candidate.status != "side" or not self.blocks:
            return False
        if not should_switch(self.chainwork, candidate.cum_work):
            return False
        if not lag_eligible(candidate.first_seen,
                            candidate.block.header.timestamp,
                            candidate.reorg_exempt):
            log.warning(
                "heavier side branch tip h=%d %s... not eligible to "
                "switch: first-seen lag %ds > %ds and no IBD exemption "
                "(F316 withheld-branch gate); retained in side index, "
                "a fresh extension can make it eligible",
                candidate.height, candidate.hash.hex()[:16],
                int(candidate.first_seen
                    - candidate.block.header.timestamp),
                TIMESTAMP_PAST_LAG_LIMIT_SECONDS)
            return False
        return self._try_reorg(candidate, source, persist=persist)

    def _evaluate_best_side(self, source: str) -> bool:
        """评估最重侧分支（回放/豁免升级后）；试连失败标记无效后
        继续评估下一条仍更重的分支。"""
        switched = False
        while True:
            candidates = [r for r in self._records.values()
                          if r.status == "side"
                          and should_switch(self.chainwork, r.cum_work)
                          and lag_eligible(
                              r.first_seen, r.block.header.timestamp,
                              r.reorg_exempt)]
            if not candidates:
                return switched
            best = max(candidates, key=lambda r: r.cum_work)
            if self._try_reorg(best, source):
                switched = True
            # 失败时 best 已标记 invalid，循环评估下一条。

    def _try_reorg(self, candidate: _Record, source: str,
                   persist: bool = True) -> bool:
        old_tip = self._records[self.tip_hash]
        # 分叉点：候选祖先中仍在主链上的最高者。
        candidate_ancestry = self._ancestry(candidate)
        fork = None
        for rec in candidate_ancestry:
            if rec.status == "main":
                fork = rec
        if fork is None:
            log.error("reorg candidate %s... has no main-chain fork "
                      "point; refusing", candidate.hash.hex()[:16])
            return False
        disconnect = [self._records[header_hash(
            b.header, self.fingerprint)]
            for b in self.blocks[fork.height + 1:]]
        connect = [r for r in candidate_ancestry
                   if r.height > fork.height]
        depth = old_tip.height - fork.height
        # 试连：在克隆 UTXO 上回滚旧段、逐块全量验证+连接新段。
        # 任一步失败真实状态逐字节不变，整分支标记无效。
        trial_utxo = UtxoSet()
        for utxo in self.utxo.snapshot().values():
            trial_utxo.create(utxo)
        new_receipts: dict[bytes, BlockApplyReceipt] = {}
        try:
            for rec in reversed(disconnect):
                if rec.receipt is None:
                    raise ValueError(
                        f"missing apply receipt for main block "
                        f"h={rec.height}; cannot roll back safely")
                rollback_block(rec.block, trial_utxo, receipt=rec.receipt)
            for rec in connect:
                parent = self._records[rec.parent_hash]
                reason = self._validate_header_for(rec.block, parent,
                                                   False)
                if reason is not None:
                    raise _InvalidBranch(rec, f"header invalid: {reason}")
                expected = self.expected_target(rec.height, parent.hash)
                bres = validate_block(
                    rec.block, parent.block.header, expected,
                    self.fingerprint,
                    spent_outputs=spent_outputs_view(trial_utxo),
                    **_block_kwargs(self.regtest_target,
                                    self._state_for_parent(parent)))
                if not bres.valid or bres.orphan:
                    raise _InvalidBranch(
                        rec, f"block invalid: {bres.reason}")
                new_receipts[rec.hash] = apply_block_to_utxo(
                    rec.block, trial_utxo,
                    chain_fingerprint=self.fingerprint)
        except _InvalidBranch as e:
            log.warning(
                "side branch tip h=%d %s... invalid at h=%d (%s); "
                "whole branch marked invalid, staying on old chain "
                "tip h=%d %s... (state untouched)",
                candidate.height, candidate.hash.hex()[:16],
                e.record.height, e.reason, old_tip.height,
                old_tip.hash.hex()[:16])
            self._mark_branch_invalid(e.record)
            if persist:
                self._persist_tip()
            return False
        except Exception as e:  # 回滚/apply 内部不一致：不切换
            log.error("reorg trial failed internally (%s); staying on "
                      "old chain, state untouched", e)
            return False
        # 试连全过：先原子持久化新链尖（F137），再切换内存状态。
        disconnected_txs = [tx for rec in disconnect
                            for tx in rec.block.transactions[1:]]
        for rec in disconnect:
            rec.status = "side"
        for rec in connect:
            rec.status = "main"
            rec.receipt = new_receipts[rec.hash]
            rec.fully_validated = True
        self.blocks = [r.block for r in candidate_ancestry]
        self.utxo = trial_utxo
        self._tip_first_seen = candidate.first_seen
        self._recompute_utxo_height()
        if persist:
            self._persist_tip()
        returned = self._reconcile_mempool(disconnected_txs)
        if reorg_needs_alert(depth, self.reorg_alert_depth) and \
                old_tip.height > 0:
            log.error(
                "🚨 REORG ALERT depth=%d > threshold=%d fork_height=%d "
                "old_tip=%s new_tip=%s old_height=%d new_height=%d "
                "(§14.4: alert only, switch already applied by "
                "max-chainwork rule)", depth, self.reorg_alert_depth,
                fork.height, old_tip.hash.hex(), candidate.hash.hex(),
                old_tip.height, candidate.height)
        log.warning(
            "reorg: fork_height=%d depth=%d old_tip h=%d %s... -> "
            "new_tip h=%d %s... chainwork %d -> %d source=%s "
            "mempool_returned=%d", fork.height, depth, old_tip.height,
            old_tip.hash.hex()[:16], candidate.height,
            candidate.hash.hex()[:16], old_tip.cum_work,
            candidate.cum_work, source, returned)
        self._prune_side()
        return True

    def _recompute_utxo_height(self) -> None:
        self.utxo_height = {}
        live = self.utxo.snapshot()
        for block in self.blocks:
            for tx in block.transactions:
                txid = self.txid_of(tx)
                for idx, out in enumerate(tx.outputs):
                    if out.type_byte in PAYMENT_TYPES and \
                            (txid, idx) in live:
                        self.utxo_height[(txid, idx)] = \
                            block.header.height

    # -- 侧链保留/淘汰 ------------------------------------------------------
    def _side_roots(self) -> list[_Record]:
        roots = []
        for rec in self._records.values():
            if rec.status in ("side", "invalid"):
                parent = self._records.get(rec.parent_hash)
                if parent is not None and parent.status == "main":
                    roots.append(rec)
        return roots

    def _subtree(self, root: _Record) -> list[_Record]:
        children: dict[bytes, list[_Record]] = {}
        for rec in self._records.values():
            children.setdefault(rec.parent_hash, []).append(rec)
        out, stack = [], [root]
        while stack:
            rec = stack.pop()
            out.append(rec)
            stack.extend(children.get(rec.hash, []))
        return out

    def _evict_branch(self, root: _Record) -> int:
        subtree = [r for r in self._subtree(root) if r.status != "main"]
        for rec in subtree:
            self._records.pop(rec.hash, None)
            self.by_hash.pop(rec.hash, None)
        self._evictions_since_compact += len(subtree)
        log.info("side branch evicted: root h=%d %s... blocks=%d "
                 "(retention policy)", root.height,
                 root.hash.hex()[:16], len(subtree))
        return len(subtree)

    def _make_side_room(self, parent: _Record) -> bool:
        """插入新侧块前腾位：淘汰无效分支优先，其次累计工作量
        最低的侧分支；不淘汰新块所属分支。无可淘汰且已满返回
        False（新块不留存、不落盘）。"""
        while self.side_block_count >= self.side_block_max:
            # 新块所属分支根（沿 parent 上溯到主链子节点）。
            own_root = parent
            while own_root.status != "main":
                nxt = self._records.get(own_root.parent_hash)
                if nxt is None or nxt.status == "main":
                    break
                own_root = nxt
            roots = [r for r in self._side_roots()
                     if r.hash != own_root.hash]
            if not roots:
                return False

            def score(root: _Record) -> tuple:
                subtree = self._subtree(root)
                invalid = all(r.status == "invalid" for r in subtree)
                best_work = max(r.cum_work for r in subtree)
                return (0 if invalid else 1, best_work, root.first_seen)

            self._evict_branch(min(roots, key=score))
        return True

    def _prune_side(self) -> None:
        while self.side_block_count > self.side_block_max:
            roots = self._side_roots()
            if not roots:
                break
            def score(root: _Record) -> tuple:
                subtree = self._subtree(root)
                invalid = all(r.status == "invalid" for r in subtree)
                return (0 if invalid else 1,
                        max(r.cum_work for r in subtree),
                        root.first_seen)
            self._evict_branch(min(roots, key=score))
        if self._opened and \
                self._evictions_since_compact >= _COMPACT_AFTER_EVICTIONS:
            self._compact_store()

    # -- 孤块缓存 -----------------------------------------------------------
    def _orphan_min_pow_ok(self, block: Block, bh: bytes) -> str | None:
        """入缓存最低 PoW（F110/F136/F316）：target ≤ 上限且
        Ethash PoW 结果 < 自报 target。"""
        target = block.header.target
        cap = (self.regtest_target if self.regtest_target is not None
               else config.TARGET_MAX)
        if target < 1 or target > cap:
            return (f"orphan rejected: target {target} out of "
                    f"[1, {cap}]")
        if not verify_header_pow(block.header, self.fingerprint):
            return ("orphan rejected: Ethash PoW result does not meet "
                    "self-reported target (F316 minimum-PoW check)")
        return None

    def _expire_orphans(self, now: float) -> None:
        expired = [h for h, o in self._orphans.items()
                   if now - o.first_seen > self.orphan_ttl_seconds]
        for h in expired:
            orphan = self._orphans.pop(h)
            self._orphan_bytes -= orphan.size_bytes
        if expired:
            log.info("orphan cache: expired %d blocks (TTL %gs)",
                     len(expired), self.orphan_ttl_seconds)

    def _stash_orphan(self, block: Block, bh: bytes, why: str,
                      enforce_past_lag: bool, reorg_exempt: bool,
                      peer_id: str, first_seen: float) -> tuple[str, str]:
        reason = self._orphan_min_pow_ok(block, bh)
        if reason is not None:
            log.info("orphan h=%d from %s dropped: %s",
                     block.header.height, peer_id, reason)
            return "rejected", reason
        self._expire_orphans(first_seen)
        size = len(encode_block_payload(block))
        # 每对端上限：超限淘汰该对端最旧孤块（FIFO），不处罚。
        peer_orphans = [h for h, o in self._orphans.items()
                        if o.peer_id == peer_id]
        while len(peer_orphans) >= self.orphan_per_peer_max and \
                peer_orphans:
            old = self._orphans.pop(peer_orphans.pop(0))
            self._orphan_bytes -= old.size_bytes
        # 全局上限：过期已清，再 FIFO 淘汰最旧。
        while self._orphans and (
                len(self._orphans) >= self.orphan_max_blocks or
                self._orphan_bytes + size > self.orphan_max_bytes):
            _h, old = self._orphans.popitem(last=False)
            self._orphan_bytes -= old.size_bytes
        if len(self._orphans) >= self.orphan_max_blocks or \
                self._orphan_bytes + size > self.orphan_max_bytes:
            return "rejected", f"orphan cache full ({why})"
        self._orphans[bh] = _Orphan(
            block, bh, enforce_past_lag, reorg_exempt, peer_id,
            first_seen, size)
        self._orphan_bytes += size
        log.info("orphan block h=%d stashed (%s); cache=%d bytes=%d",
                 block.header.height, why, len(self._orphans),
                 self._orphan_bytes)
        return "orphan", why

    def _queue_orphan_children(self, parent_hash: bytes) -> None:
        children = [h for h, o in self._orphans.items()
                    if o.block.header.prev_hash == parent_hash]
        for h in children:
            orphan = self._orphans.pop(h)
            self._orphan_bytes -= orphan.size_bytes
            self._retry_queue.append(orphan)

    def _drain_orphan_retries(self) -> None:
        """迭代重试孤块（深分支不递归爆栈）；重试沿用来源 (d1)
        口径与首次收到时刻（F315/F316）。"""
        while self._retry_queue:
            orphan = self._retry_queue.popleft()
            # 父块可能仍未知（被淘汰/无效）：重新走接受路径裁决。
            self._accept(
                orphan.block, enforce_past_lag=orphan.enforce_past_lag,
                reorg_exempt=orphan.reorg_exempt, source="orphan-retry",
                peer_id=orphan.peer_id, persist=True,
                first_seen=orphan.first_seen)

    # -- mempool ----------------------------------------------------------
    def _prune_mempool_for_block(self, block: Block) -> None:
        included = {self.txid_of(tx) for tx in block.transactions}
        for txid in list(self.mempool):
            tx, _fee = self.mempool[txid]
            if txid in included or any(
                    self.utxo.lookup(i.prev_txid, i.prev_index) is None
                    for i in tx.inputs):
                del self.mempool[txid]

    def _try_add_mempool(self, tx: Transaction) -> tuple[bool, str, bytes]:
        """验签 + 准入 + 入池（调用方持锁）。"""
        txid = self.txid_of(tx)
        if txid in self.mempool:
            return False, "already in mempool", txid
        size = tx_size_bytes(tx)
        if size > MAX_TX_SIZE_BYTES:
            return False, f"transaction too large: {size} B > {MAX_TX_SIZE_BYTES} B", txid
        if len(self.mempool) >= MEMPOOL_MAX_TXS:
            return False, "mempool full", txid
        # R-FREEZE at the next height, from the §15 state of the
        # current main chain (no effective announcement => no freeze).
        s15 = self.section15_state()
        _h_start, h_end = s15.validation_heights()
        try:
            enforce_rfreeze(tx, self.height + 1, h_end)
        except RFreezeViolation as e:
            return False, f"invalid transaction: {e}", txid
        dead = s15.rotated_dead()
        if dead:
            from qam_node.validation.section15_state import (
                rotated_violation)
            spent = []
            for inp in tx.inputs:
                entry = self.utxo.lookup(inp.prev_txid, inp.prev_index)
                if entry is not None:
                    spent.append(entry.owner_digest)
            reason = rotated_violation(
                tx, self.height + 1, dead, spent)
            if reason:
                return False, f"invalid transaction: {reason}", txid
        view = spent_outputs_view(self.utxo)
        vres = verify_transaction(
            tx, self.fingerprint, spent_outputs=view,
            height=self.height + 1)
        if not vres.valid:
            return False, f"invalid transaction: {vres.reason}", txid
        if vres.fee_qunit < required_fee_qunit(tx):
            return False, (f"fee {vres.fee_qunit} < required "
                           f"{required_fee_qunit(tx)}"), txid
        ares = admit(
            tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE_QUNIT_PER_BYTE,
            max_tx_size_bytes=MAX_TX_SIZE_BYTES, utxo_set=self.utxo,
            pool_txs=[t for t, _ in self.mempool.values()])
        if not ares.admitted:
            return False, f"mempool admission rejected: {ares.reason}", txid
        self.mempool[txid] = (tx, vres.fee_qunit)
        # Enforce total mempool byte cap via fee-rate eviction (P0-8).
        total_bytes = sum(tx_size_bytes(t) for t, _ in self.mempool.values())
        if total_bytes > MEMPOOL_MAX_BYTES:
            fee_map = {t_id: f for t_id, (_, f) in self.mempool.items()}
            pool_list = [t for t, _ in self.mempool.values()]
            evicted = evict_mempool(
                pool_list, max_pool_bytes=MEMPOOL_MAX_BYTES,
                fee_rate_of=lambda t: fee_map.get(self.txid_of(t), 0)
                // max(1, tx_size_bytes(t)))
            for ev in evicted:
                self.mempool.pop(self.txid_of(ev), None)
            if txid not in self.mempool:
                return False, "mempool byte limit reached (fee rate too low)", txid
        return True, "", txid

    def add_transaction(self, tx: Transaction) -> tuple[bool, str, bytes]:
        """验签 + 准入 + 入池。返回 (ok, reason, txid)。"""
        with self.lock:
            ok, reason, txid = self._try_add_mempool(tx)
            if ok:
                tx_fee = self.mempool[txid][1]
                log.info("tx %s... admitted to mempool (fee=%d, "
                         "size=%d, pool=%d)", txid.hex()[:16], tx_fee,
                         tx_size_bytes(tx), len(self.mempool))
            return ok, reason, txid

    def _reconcile_mempool(self, disconnected_txs: list[Transaction]) -> int:
        """重组后 mempool 协调：先剔除与新链冲突/已入新链的池内
        交易，再把被重组掉的非 coinbase 交易（对新链 UTXO 仍有效
        且不冲突者）放回池。coinbase 永不回池（调用方已排除）。
        返回回池笔数。"""
        new_chain_txids = {self.txid_of(tx) for b in self.blocks
                           for tx in b.transactions}
        kept_inputs: set[tuple[bytes, int]] = set()
        for txid in list(self.mempool):
            tx, _fee = self.mempool[txid]
            inputs = {(i.prev_txid, i.prev_index) for i in tx.inputs}
            if txid in new_chain_txids or inputs & kept_inputs or any(
                    self.utxo.lookup(t, i) is None for t, i in inputs):
                del self.mempool[txid]
            else:
                kept_inputs |= inputs
        returned = 0
        for tx in disconnected_txs:
            txid = self.txid_of(tx)
            if txid in new_chain_txids or txid in self.mempool:
                continue
            ok, reason, _ = self._try_add_mempool(tx)
            if ok:
                returned += 1
                log.info("reorg: tx %s... returned to mempool",
                         txid.hex()[:16])
            else:
                log.info("reorg: disconnected tx %s... not returned "
                         "(%s)", txid.hex()[:16], reason)
        return returned

    def mempool_txs_by_fee_rate(self) -> list[tuple[Transaction, int]]:
        return sorted(self.mempool.values(),
                      key=lambda tf: tf[1] / max(1, tx_size_bytes(tf[0])),
                      reverse=True)

    # -- 余额 -------------------------------------------------------------
    def unspent_for(self, digest: bytes, type_byte: int) -> list[dict]:
        with self.lock:
            out = []
            for (txid, index), utxo in sorted(self.utxo.snapshot().items()):
                if utxo.owner_digest == digest and utxo.type_byte == type_byte:
                    out.append({
                        "txid": txid.hex(), "index": index,
                        "amount_qunit": utxo.amount_qunit,
                        "height": self.utxo_height.get((txid, index), -1),
                    })
            return out


class _InvalidBranch(Exception):
    def __init__(self, record: _Record, reason: str):
        super().__init__(reason)
        self.record = record
        self.reason = reason
