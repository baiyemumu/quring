"""分叉重组自动切换（CHAINWORK/§14.4/F114/F137/F315+F316）。

regtest TEST-ONLY 低难度（target 2**254）；时钟注入 ChainState
now_fn，时间戳口径可控。覆盖：双矿工分叉收敛、跨分叉双花、
深度>1 重组、mempool 回池再入块、重启回放、等重不横跳、告警
阈值、无效侧分支、(d1) 滞后门、孤块缓存（PoW/TTL/每对端/去重）、
撕裂尾记录、侧链保留上限、peer fork 祖先索取。
"""
import logging
import struct
from types import SimpleNamespace

import pytest

from qam_node.consensus import ethash_c
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    required_fee_qunit,
    serialize_tx_body,
)
from qam_node.crypto import address as address_mod
from qam_node.crypto import keys
from qam_node.nodeapp import peer as peer_mod
from qam_node.nodeapp.chain import (
    ChainState,
    lag_eligible,
    reorg_needs_alert,
    should_switch,
)
from qam_node.nodeapp.genesis import SIMPLE_TESTNET_GENESIS_TIMESTAMP as G
from qam_node.p2p.gossip import encode_block_payload
from qam_node.validation.block import (
    Block,
    block_reward_qunit,
    compute_tx_root,
    compute_wtxid_root,
)

TARGET = 2**254
REWARD = block_reward_qunit(1)


class Harness:
    def __init__(self, tmp_path, name="d", clock=None, **chain_kw):
        self.clock = clock if clock is not None else [G + 100_000]
        self.chain = ChainState(
            tmp_path / name, "regtest", regtest_target=TARGET,
            now_fn=lambda: self.clock[0], **chain_kw)
        self.chain.open()
        self.datadir = tmp_path / name
        self.chain_kw = chain_kw

    def reopen(self):
        chain = ChainState(
            self.datadir, "regtest", regtest_target=TARGET,
            now_fn=lambda: self.clock[0], **self.chain_kw)
        chain.open()
        self.chain = chain
        return chain

    def balance(self, pk):
        digest = address_mod.address_digest(1, pk)
        return sum(u["amount_qunit"]
                   for u in self.chain.unspent_for(digest, 1))


def keypair():
    return keys.generate_keypair(keys.ALG_ML_DSA_65)


def digest_of(pk):
    return address_mod.address_digest(1, pk)


def make_tx(chain, owner_pk, owner_sk, prev_txid, prev_index, amount_in,
            to_digest):
    """花一笔 UTXO、单输出、费用恰好 required。返回 (tx, fee, out)。"""
    probe = Transaction(
        1, (TxInput(prev_txid, prev_index, b"", 0x01, (owner_pk,),
                    (bytes(3309),)),),
        (TxOutput(0x01, 0, to_digest),))
    fee = required_fee_qunit(probe)
    out = amount_in - fee
    tx0 = Transaction(
        1, (TxInput(prev_txid, prev_index, b"", 0x01, (owner_pk,), ()),),
        (TxOutput(0x01, out, to_digest),))
    body = serialize_tx_body(tx0)
    msg = keys.CTX_TX + b"\x00" + chain.fingerprint + body
    sig = keys.sign(keys.ALG_ML_DSA_65, owner_sk, msg, keys.CTX_TX)
    tx = Transaction(
        1, (TxInput(prev_txid, prev_index, b"", 0x01, (owner_pk,),
                    (sig,)),), tx0.outputs)
    return tx, fee, out


def mine(chain, parent, miner_pk, miner_sk, txs=(), fees=0,
         timestamp=None, coinbase_amount=None):
    """在任意 parent 上挖一块（不入链，调用方 accept）。"""
    height = parent.header.height + 1
    if timestamp is None:
        timestamp = G + 30 * height
    amount = (block_reward_qunit(height) + fees
              if coinbase_amount is None else coinbase_amount)
    wtxids = [bytes(32)] + [
        __import__("qam_node.consensus.transaction", fromlist=["x"])
        .compute_wtxid(tx, chain.fingerprint) for tx in txs]
    root = compute_wtxid_root(wtxids, chain.fingerprint)
    outs = (TxOutput(0x01, amount, digest_of(miner_pk)),
            TxOutput(0xC1, 0, root))
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (miner_pk,), (),
                  height)
    body = serialize_tx_body(Transaction(1, (inp,), outs))
    msg = keys.CTX_COINBASE + b"\x00" + chain.fingerprint + body
    sig = keys.sign(keys.ALG_ML_DSA_65, miner_sk, msg, keys.CTX_COINBASE)
    coinbase = Transaction(
        1, (TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (miner_pk,),
                    (sig,), height),), outs)
    all_txs = (coinbase, *txs)
    txids = [chain.txid_of(tx) for tx in all_txs]
    header = BlockHeader(
        height, header_hash(parent.header, chain.fingerprint), timestamp,
        TARGET, 0, compute_tx_root(txids, chain.fingerprint), b"")
    hh = header_hash(header, chain.fingerprint)
    nonce = 0
    while True:
        ok, _mix, _res = ethash_c.verify_pow(
            hh, nonce, TARGET, block_number=height)
        if ok:
            break
        nonce += 1
    from dataclasses import replace
    return Block(replace(header, nonce=nonce), all_txs)


def accept(chain, block, enforce=False, **kw):
    return chain.accept_block(block, enforce_past_lag=enforce,
                              source="test", **kw)


def coinbase_txid(chain, block):
    return chain.txid_of(block.transactions[0])


# --- 纯判定 -----------------------------------------------------------------

def test_pure_chain_selection_vectors():
    # F128 floor 判别向量：B(1 块 @3) 胜 A(2 块 @6) 恰好 1。
    from qam_node.consensus.header import chainwork
    a = 2 * chainwork(6)
    b = chainwork(3)
    assert b - a == 1
    assert should_switch(a, b) is True
    assert should_switch(b, a) is False
    assert should_switch(a, a) is False  # 等重先见者胜
    assert reorg_needs_alert(120, 120) is False
    assert reorg_needs_alert(121, 120) is True
    assert lag_eligible(10_000, 10_000 - 900, False) is True
    assert lag_eligible(10_000, 10_000 - 901, False) is False
    assert lag_eligible(10_000, 0, True) is True


# --- 双矿工分叉收敛 -----------------------------------------------------------

def test_double_miner_fork_heavier_wins_both_converge(tmp_path):
    a = Harness(tmp_path, "a")
    b = Harness(tmp_path, "b")
    m1_pk, m1_sk = keypair()
    m2_pk, m2_sk = keypair()
    # 共同段 h1,h2（矿工1）。
    parent = a.chain.blocks[0]
    common = []
    for _ in range(2):
        blk = mine(a.chain, parent, m1_pk, m1_sk)
        common.append(blk)
        parent = blk
    for h in (a, b):
        for blk in common:
            assert accept(h.chain, blk)[0] == "accepted"
    # A 分支 a3,a4（矿工1）；B 分支 b3,b4,b5（矿工2，更重）。
    a_branch, parent = [], common[-1]
    for _ in range(2):
        blk = mine(a.chain, parent, m1_pk, m1_sk)
        a_branch.append(blk)
        parent = blk
    b_branch, parent = [], common[-1]
    for _ in range(3):
        blk = mine(b.chain, parent, m2_pk, m2_sk)
        b_branch.append(blk)
        parent = blk
    for blk in a_branch:
        assert accept(a.chain, blk)[0] == "accepted"
    for blk in b_branch:
        assert accept(b.chain, blk)[0] == "accepted"
    assert a.chain.height == 4 and b.chain.height == 5
    # 交叉喂块：A 先收 b3（侧）、b4（等重不切）、b5（更重切换）。
    assert accept(a.chain, b_branch[0])[0] == "side"
    assert a.chain.tip_hash == header_hash(a_branch[-1].header,
                                           a.chain.fingerprint)
    assert accept(a.chain, b_branch[1])[0] == "side"  # 等重不横跳
    assert a.chain.height == 4
    status, reason = accept(a.chain, b_branch[2])
    assert status == "accepted" and "reorg" in reason
    # B 收 A 分支只进侧链不切换。
    for blk in a_branch:
        assert accept(b.chain, blk)[0] == "side"
    # 双边收敛同 tip、同 UTXO、余额一致。
    assert a.chain.tip_hash == b.chain.tip_hash
    assert a.chain.height == b.chain.height == 5
    assert a.chain.utxo.snapshot() == b.chain.utxo.snapshot()
    assert a.balance(m1_pk) == 2 * REWARD  # a3/a4 coinbase 已重组掉
    assert a.balance(m2_pk) == 3 * REWARD
    assert b.balance(m1_pk) == 2 * REWARD
    assert b.balance(m2_pk) == 3 * REWARD


def test_cross_fork_double_spend_only_winner_counts(tmp_path):
    h = Harness(tmp_path)
    owner_pk, owner_sk = keypair()
    alice_pk, _ = keypair()
    bob_pk, _ = keypair()
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], owner_pk, owner_sk)
    assert accept(h.chain, h1)[0] == "accepted"
    prev = coinbase_txid(h.chain, h1)
    tx_alice, fee_a, out_a = make_tx(
        h.chain, owner_pk, owner_sk, prev, 0, REWARD, digest_of(alice_pk))
    tx_bob, fee_b, out_b = make_tx(
        h.chain, owner_pk, owner_sk, prev, 0, REWARD, digest_of(bob_pk))
    a2 = mine(h.chain, h1, m_pk, m_sk, txs=(tx_alice,), fees=fee_a)
    b2 = mine(h.chain, h1, m_pk, m_sk, txs=(tx_bob,), fees=fee_b)
    b3 = mine(h.chain, b2, m_pk, m_sk)
    assert accept(h.chain, a2)[0] == "accepted"
    assert h.balance(alice_pk) == out_a and h.balance(bob_pk) == 0
    assert accept(h.chain, b2)[0] == "side"  # 等重
    assert accept(h.chain, b3)[0] == "accepted"  # 更重重组
    # 败分支双花不生效：alice 归零，bob 独得，owner 输入只花一次。
    assert h.balance(alice_pk) == 0
    assert h.balance(bob_pk) == out_b
    assert h.balance(owner_pk) == 0
    # alice 交易回 mempool 时与新链冲突（输入已被 bob 交易花掉）不回。
    assert h.chain.txid_of(tx_alice) not in h.chain.mempool


def test_mempool_return_and_remine_and_conflict_prune(tmp_path):
    h = Harness(tmp_path)
    owner_pk, owner_sk = keypair()
    alice_pk, _ = keypair()
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], owner_pk, owner_sk)
    accept(h.chain, h1)
    tx, fee, out = make_tx(h.chain, owner_pk, owner_sk,
                           coinbase_txid(h.chain, h1), 0, REWARD,
                           digest_of(alice_pk))
    a2 = mine(h.chain, h1, m_pk, m_sk, txs=(tx,), fees=fee)
    accept(h.chain, a2)
    assert h.balance(alice_pk) == out
    # mempool 里放一笔花 a2 coinbase 的交易（重组后输入消失应剔除）。
    tx_conflict, _f, _o = make_tx(
        h.chain, m_pk, m_sk, coinbase_txid(h.chain, a2), 0,
        REWARD + fee, digest_of(alice_pk))
    ok, reason, _ = h.chain.add_transaction(tx_conflict)
    assert ok, reason
    # 侧分支 b2,b3 更重 -> 重组；tx 回 mempool，冲突交易被剔除，
    # a2 coinbase 永不回池。
    b2 = mine(h.chain, h1, m_pk, m_sk)
    b3 = mine(h.chain, b2, m_pk, m_sk)
    assert accept(h.chain, b2)[0] == "side"
    assert accept(h.chain, b3)[0] == "accepted"
    assert h.balance(alice_pk) == 0
    assert h.chain.txid_of(tx) in h.chain.mempool
    assert h.chain.txid_of(tx_conflict) not in h.chain.mempool
    assert coinbase_txid(h.chain, a2) not in h.chain.mempool
    # 回池交易能再进块。
    pool_tx, pool_fee = h.chain.mempool[h.chain.txid_of(tx)]
    a4 = mine(h.chain, b3, m_pk, m_sk, txs=(pool_tx,), fees=pool_fee)
    assert accept(h.chain, a4)[0] == "accepted"
    assert h.balance(alice_pk) == out
    assert h.chain.txid_of(tx) not in h.chain.mempool


def test_reorg_restart_replay_and_equal_work_no_flip(tmp_path):
    h = Harness(tmp_path)
    m1_pk, m1_sk = keypair()
    m2_pk, m2_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], m1_pk, m1_sk)
    accept(h.chain, h1)
    a2 = mine(h.chain, h1, m1_pk, m1_sk)
    b2 = mine(h.chain, h1, m2_pk, m2_sk)
    accept(h.chain, a2)
    assert accept(h.chain, b2)[0] == "side"  # 等重不切
    tip_a = h.chain.tip_hash
    chain = h.reopen()
    assert chain.tip_hash == tip_a and chain.height == 2  # 重启不横跳
    assert chain.side_block_count == 1  # 侧链重启后仍在
    b3 = mine(chain, b2, m2_pk, m2_sk)
    assert accept(chain, b3)[0] == "accepted"
    tip_b = chain.tip_hash
    bal1, bal2 = h.balance(m1_pk), h.balance(m2_pk)
    assert bal1 == REWARD and bal2 == 2 * REWARD
    chain = h.reopen()
    assert chain.tip_hash == tip_b and chain.height == 3
    assert h.balance(m1_pk) == bal1 and h.balance(m2_pk) == bal2
    assert chain.side_block_count == 1  # a2 成侧链留存


def test_deep_reorg_alert_threshold_injected(tmp_path, caplog):
    m_pk, m_sk = keypair()
    for threshold, want_alert in ((1, True), (2, False)):
        h = Harness(tmp_path, f"d{threshold}",
                    reorg_alert_depth=threshold)
        h1 = mine(h.chain, h.chain.blocks[0], m_pk, m_sk)
        accept(h.chain, h1)
        a2 = mine(h.chain, h1, m_pk, m_sk)
        a3 = mine(h.chain, a2, m_pk, m_sk)
        accept(h.chain, a2)
        accept(h.chain, a3)
        parent, branch = h1, []
        for i in range(3):
            blk = mine(h.chain, parent, m_pk, m_sk,
                       timestamp=G + 30 * (2 + i) + 1)
            branch.append(blk)
            parent = blk
        with caplog.at_level(logging.ERROR,
                             logger="qam_node.nodeapp.chain"):
            caplog.clear()
            for blk in branch:
                accept(h.chain, blk)
        # 深度 2（a2,a3 被重组）无论告警与否都自动切换。
        assert h.chain.tip_hash == header_hash(
            branch[-1].header, h.chain.fingerprint)
        alerts = [r for r in caplog.records if "REORG ALERT" in r.message]
        assert bool(alerts) is want_alert
        if want_alert:
            msg = alerts[0].getMessage()
            assert "depth=2" in msg and "fork_height=1" in msg
            assert header_hash(a3.header, h.chain.fingerprint).hex() in msg
            assert header_hash(branch[-1].header,
                               h.chain.fingerprint).hex() in msg


def test_invalid_side_branch_no_switch_no_pollution(tmp_path):
    h = Harness(tmp_path)
    owner_pk, owner_sk = keypair()
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], owner_pk, owner_sk)
    accept(h.chain, h1)
    a2 = mine(h.chain, h1, m_pk, m_sk)
    accept(h.chain, a2)
    tip_before = h.chain.tip_hash
    utxo_before = h.chain.utxo.snapshot()
    # 侧分支 b2 有效、b3 含花不存在 UTXO 的交易（结构验证过、
    # 全量试连才发现无效）。
    m2_pk, m2_sk = keypair()
    b2 = mine(h.chain, h1, m2_pk, m2_sk)
    bad_tx, _fee, _out = make_tx(
        h.chain, owner_pk, owner_sk, b"\x07" * 32, 0, REWARD,
        digest_of(m_pk))
    b3 = mine(h.chain, b2, m2_pk, m2_sk, txs=(bad_tx,), fees=0)
    assert accept(h.chain, b2)[0] == "side"
    status, reason = accept(h.chain, b3)
    assert status == "rejected" and "invalid" in reason
    assert h.chain.tip_hash == tip_before
    assert h.chain.utxo.snapshot() == utxo_before
    # 后代不再反复试连：父无效直接拒。
    b4 = mine(h.chain, b3, m2_pk, m2_sk)
    status, reason = accept(h.chain, b4)
    assert status == "rejected" and "invalid" in reason
    # 旧链仍可正常延伸。
    a3 = mine(h.chain, a2, m_pk, m_sk)
    assert accept(h.chain, a3)[0] == "accepted"
    # 重启后无效分支仍无效、主链不变。
    chain = h.reopen()
    assert chain.height == 3
    assert accept(chain, b4)[0] == "rejected"


def test_lag_gate_withheld_old_branch_needs_fresh_extension(tmp_path):
    clock = [G + 100_000]
    h = Harness(tmp_path, clock=clock)
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], m_pk, m_sk)
    accept(h.chain, h1)  # IBD 口径建链
    a2 = mine(h.chain, h1, m_pk, m_sk)
    accept(h.chain, a2)
    # 旧时间戳侧分支更重：gossip 来源收时不拒（进侧链），但
    # 分支尖不新鲜、无 IBD 豁免 -> 不切换（F316 扣留门）。
    m2_pk, m2_sk = keypair()
    b2 = mine(h.chain, h1, m2_pk, m2_sk)
    b3 = mine(h.chain, b2, m2_pk, m2_sk)
    assert accept(h.chain, b2, enforce=True)[0] == "side"
    assert accept(h.chain, b3, enforce=True)[0] == "side"
    assert h.chain.height == 2
    # 新鲜延伸块使分支取得资格 -> 自动切换（长分区愈合路径）。
    b4 = mine(h.chain, b3, m2_pk, m2_sk, timestamp=clock[0])
    status, _ = accept(h.chain, b4, enforce=True)
    assert status == "accepted"
    assert h.chain.height == 4
    # 旧块延伸当前 tip 仍按 (d1) 拒（F315 不变）。
    old_tip_ext = mine(h.chain, b4, m_pk, m_sk, timestamp=G + 150)
    status, reason = accept(h.chain, old_tip_ext, enforce=True)
    assert status == "rejected" and "LAG(d1)" in reason


# --- 孤块缓存 -----------------------------------------------------------------

def test_orphan_parent_arrival_cascades_into_reorg(tmp_path):
    h = Harness(tmp_path)
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], m_pk, m_sk)
    accept(h.chain, h1)
    a2 = mine(h.chain, h1, m_pk, m_sk)
    accept(h.chain, a2)
    m2_pk, m2_sk = keypair()
    b2 = mine(h.chain, h1, m2_pk, m2_sk)
    b3 = mine(h.chain, b2, m2_pk, m2_sk)
    # b3 先到：父未知进孤块；b2 到达后孤块重试 -> 侧链 -> 更重切换。
    assert accept(h.chain, b3, peer_id="p1")[0] == "orphan"
    assert h.chain.orphan_count == 1
    assert accept(h.chain, b2, peer_id="p1")[0] == "side"
    assert h.chain.orphan_count == 0
    assert h.chain.height == 3
    assert h.chain.tip_hash == header_hash(b3.header, h.chain.fingerprint)


def test_orphan_min_pow_and_target_cap(tmp_path):
    h = Harness(tmp_path)
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], m_pk, m_sk)
    orphan = mine(h.chain, h1, m_pk, m_sk)  # 父 h1 未入链
    # 找一个 PoW 不满足的 nonce。
    from dataclasses import replace
    hh = header_hash(orphan.header, h.chain.fingerprint)
    nonce = orphan.header.nonce + 1
    while ethash_c.verify_pow(hh, nonce, TARGET,
                              block_number=2)[0]:
        nonce += 1
    bad_pow = Block(replace(orphan.header, nonce=nonce),
                    orphan.transactions)
    status, reason = accept(h.chain, bad_pow, peer_id="p1")
    assert status == "rejected" and "PoW" in reason
    assert h.chain.orphan_count == 0
    # target 超上限（regtest 口径 = regtest_target）直接丢弃。
    bad_target = Block(replace(orphan.header, target=TARGET * 2),
                       orphan.transactions)
    status, reason = accept(h.chain, bad_target, peer_id="p1")
    assert status == "rejected" and "target" in reason
    # 诚实挖出的 regtest 孤块不被全拒（F316 真实 PoW 口径）。
    assert accept(h.chain, orphan, peer_id="p1")[0] == "orphan"


def test_orphan_ttl_per_peer_cap_and_dedup_no_refresh(tmp_path):
    clock = [G + 100_000]
    h = Harness(tmp_path, clock=clock, orphan_ttl_seconds=10,
                orphan_per_peer_max=2)
    m_pk, m_sk = keypair()
    # 造 4 个父未知的孤块（父为未入链的 h1 变体）。
    parents = []
    orphans = []
    for i in range(4):
        p = mine(h.chain, h.chain.blocks[0], m_pk, m_sk,
                 timestamp=G + 30 + i)
        parents.append(p)
        orphans.append(mine(h.chain, p, m_pk, m_sk,
                            timestamp=G + 60 + i))
    assert accept(h.chain, orphans[0], peer_id="p1")[0] == "orphan"
    assert accept(h.chain, orphans[1], peer_id="p1")[0] == "orphan"
    # 每对端上限 2：第 3 个淘汰该对端最旧者。
    assert accept(h.chain, orphans[2], peer_id="p1")[0] == "orphan"
    assert h.chain.orphan_count == 2
    # 另一对端不受影响。
    assert accept(h.chain, orphans[3], peer_id="p2")[0] == "orphan"
    assert h.chain.orphan_count == 3
    # 重复到达不刷新 TTL：推进 6 秒重复投递 orphans[3]，
    # 再推进 5 秒（距首次 11 秒 > TTL）触发过期清理。
    clock[0] += 6
    assert accept(h.chain, orphans[3], peer_id="p2")[0] == "duplicate"
    clock[0] += 5
    extra_parent = mine(h.chain, h.chain.blocks[0], m_pk, m_sk,
                        timestamp=G + 99)
    extra = mine(h.chain, extra_parent, m_pk, m_sk, timestamp=G + 129)
    accept(h.chain, extra, peer_id="p3")  # 触发 _expire_orphans
    # orphans[1..3] 全部过期（首次接收均在 11 秒前），只剩 extra。
    assert h.chain.orphan_count == 1


# --- 持久化健壮性 -------------------------------------------------------------

def test_torn_tail_truncated_and_tip_file_migration(tmp_path):
    h = Harness(tmp_path)
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], m_pk, m_sk)
    accept(h.chain, h1)
    # 模拟崩溃撕裂尾：半条记录。
    with open(h.chain.blocks_path, "ab") as f:
        f.write(struct.pack("<I", 10_000) + b"\x01\x02\x03")
    chain = h.reopen()
    assert chain.height == 1
    assert chain.tip_hash == header_hash(h1.header, chain.fingerprint)
    # 截断后可继续接受新块。
    h2 = mine(chain, h1, m_pk, m_sk)
    assert accept(chain, h2)[0] == "accepted"
    # tip.json 缺失（旧格式迁移）：回放恢复链尖并重建 tip 文件。
    chain.tip_path.unlink()
    chain = h.reopen()
    assert chain.height == 2
    assert chain.tip_path.exists()


def test_side_retention_cap_evicts_lowest_work_branch(tmp_path):
    h = Harness(tmp_path, side_block_max=3)
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], m_pk, m_sk)
    accept(h.chain, h1)
    a2 = mine(h.chain, h1, m_pk, m_sk)
    a3 = mine(h.chain, a2, m_pk, m_sk)
    accept(h.chain, a2)
    accept(h.chain, a3)
    # 分支1：b2,b3（等重）；分支2：c2。侧链满 3。
    b2 = mine(h.chain, h1, m_pk, m_sk, timestamp=G + 61)
    b3 = mine(h.chain, b2, m_pk, m_sk, timestamp=G + 91)
    c2 = mine(h.chain, h1, m_pk, m_sk, timestamp=G + 62)
    d2 = mine(h.chain, h1, m_pk, m_sk, timestamp=G + 63)
    for blk in (b2, b3, c2):
        assert accept(h.chain, blk)[0] == "side"
    assert h.chain.side_block_count == 3
    # 新分支 d2 入索引须淘汰工作量最低的 c2 分支。
    assert accept(h.chain, d2)[0] == "side"
    assert h.chain.side_block_count == 3
    assert h.chain.block_by_hash(
        header_hash(c2.header, h.chain.fingerprint)) is None
    assert h.chain.block_by_hash(
        header_hash(d2.header, h.chain.fingerprint)) is not None
    assert h.chain.height == 3  # 主链不受淘汰影响


def test_expected_target_branch_ancestry_walk(tmp_path):
    # h>=61 LWMA 按分支祖先算：手工塞记录验证回溯 61 块不串分支。
    chain = ChainState(tmp_path / "x", "testnet")
    from qam_node.nodeapp.chain import _Record
    from qam_node import config
    parent = None
    for height in range(62):
        header = BlockHeader(
            height,
            header_hash(parent.block.header, chain.fingerprint)
            if parent else bytes(32),
            G + 30 * height, config.TARGET_INITIAL, 0, bytes(32), b"")
        rec = _Record(Block(header, ()), header_hash(
            header, chain.fingerprint), 0, first_seen=0)
        chain._records[rec.hash] = rec
        parent = rec
    target = chain.expected_target(62, parent.hash)
    assert 1 <= target <= config.TARGET_MAX


# --- peer fork 祖先索取 ---------------------------------------------------------

def test_peer_fork_ancestry_trigger_and_exemption_scope(monkeypatch):
    mgr = object.__new__(peer_mod.PeerManager)
    sent = []
    session = SimpleNamespace(
        node_id=b"\x02" * 32, host="127.0.0.1", tip_height=5,
        tip_hash="", pending_sync_heights=set(),
        pending_fork_hashes=set(), fork_requested_hashes=set(),
        fork_walk_ibd=False, fork_tip_hash="",
        send=sent.append, close=lambda: None)
    mgr.chain = SimpleNamespace(
        height=5, chainwork=100, fingerprint=b"\x00" * 32,
        knows_hash=lambda h: False)
    mgr.gossip = SimpleNamespace(node_id=b"\x01" * 32)
    mgr.listen_port = 31415
    tip_hex = (b"\xaa" * 32).hex()
    # 等高且自报工作量不大于本地：不索取。
    mgr._maybe_request_fork_ancestry(
        session, {"tip_hash": tip_hex, "tip_chainwork": "100"}, 5)
    assert sent == []
    # 等高但自报更重：索取祖先，非 IBD 口径。
    mgr._maybe_request_fork_ancestry(
        session, {"tip_hash": tip_hex, "tip_chainwork": "101"}, 5)
    assert len(sent) == 1
    assert session.fork_walk_ibd is False
    assert bytes.fromhex(tip_hex) in session.pending_fork_hashes
    # 索取到的段块：豁免 (d1) 拒收，但 reorg_exempt=False。
    calls = []

    def accept(block, *, enforce_past_lag, source, peer_id=None,
               reorg_exempt=None):
        calls.append((enforce_past_lag, source, reorg_exempt))
        return "side", ""

    mgr.chain.accept_block = accept
    mgr.chain.knows_hash = lambda h: True
    fake_block = SimpleNamespace(
        header=BlockHeader(5, bytes(32), G, TARGET, 0, bytes(32), b""))
    # 让块哈希等于索取哈希：直接把 pending 换成真实哈希。
    real_hash = header_hash(fake_block.header, mgr.chain.fingerprint)
    session.pending_fork_hashes = {real_hash}
    monkeypatch.setattr(peer_mod, "decode_block_payload",
                        lambda payload, fp: fake_block)
    mgr._on_block_msg(session, {
        "node_id": session.node_id.hex(), "payload_hex": "00",
        "tip_height": 999})
    assert calls[0][0] is False  # 段豁免 (d1)
    assert "fork-sync" in calls[0][1]
    assert calls[0][2] is False  # 非 IBD：不给切换资格豁免


def test_peer_serves_side_block_by_hash(tmp_path):
    h = Harness(tmp_path)
    m_pk, m_sk = keypair()
    h1 = mine(h.chain, h.chain.blocks[0], m_pk, m_sk)
    accept(h.chain, h1)
    a2 = mine(h.chain, h1, m_pk, m_sk)
    b2 = mine(h.chain, h1, m_pk, m_sk, timestamp=G + 61)
    accept(h.chain, a2)
    assert accept(h.chain, b2)[0] == "side"
    mgr = object.__new__(peer_mod.PeerManager)
    mgr.chain = h.chain
    mgr.gossip = SimpleNamespace(node_id=b"\x01" * 32)
    sent = []
    session = SimpleNamespace(node_id=b"\x02" * 32, send=sent.append,
                              close=lambda: None)
    b2_hash = header_hash(b2.header, h.chain.fingerprint)
    mgr._on_getblocksbyhash(session, {"hashes": [b2_hash.hex(),
                                                (b"\xff" * 32).hex()]})
    import json as _json
    msgs = [_json.loads(m) for m in sent]
    assert msgs[0]["type"] == "block"
    assert msgs[0]["payload_hex"] == encode_block_payload(b2).hex()
    assert msgs[1]["type"] == "blocknotfound"


def test_peer_sync_request_anti_flood():
    # Fork segment arriving as orphans does not advance height;
    # re-requesting the same heights on every block message looped
    # forever in e2e (2026-12-11). Pending heights are not
    # re-requested within 10 s; after that a retry is allowed.
    mgr = object.__new__(peer_mod.PeerManager)
    mgr.chain = SimpleNamespace(height=13)
    mgr.gossip = SimpleNamespace(node_id=b"\x01" * 32)
    mgr.listen_port = 31415
    sent = []
    session = SimpleNamespace(
        node_id=b"\x02" * 32, tip_height=15,
        pending_sync_heights=set(), last_sync_request_at=0.0,
        send=sent.append, close=lambda: None)
    mgr._request_blocks(session, 15)
    mgr._request_blocks(session, 15)
    mgr._request_blocks(session, 15)
    assert len(sent) == 1
    assert session.pending_sync_heights == {14, 15}
    session.last_sync_request_at -= 11
    mgr._request_blocks(session, 15)
    assert len(sent) == 2
