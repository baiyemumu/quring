"""mempool 逐出与费率测试（Stage 3 lane 2）。

逐出：费率升序、同费率 txid 升序（本地策略，非共识）、原地更新池、
边界字节数。费率：min_fee_rate 纯算术；rotation_fee_premium（T4）
保持占位（无实测数据，草案 :2697）。
"""
import pytest

from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    tx_size_bytes,
)
from qam_node.mempool.eviction import evict
from qam_node.mempool.fees import min_fee_rate, rotation_fee_premium


def make_tx(txid_byte: int) -> Transaction:
    return Transaction(
        1,
        (TxInput(bytes([txid_byte]) * 32, 0, pubkeys=(b"\x11" * 32,)),),
        (TxOutput(0x01, 100_000, b"\x22" * 32),),
        txid=bytes([txid_byte]) * 32,
    )


def _sizes(txs):
    return {tx.txid: tx_size_bytes(tx) for tx in txs}


def test_evict_lowest_rate_first():
    txs = [make_tx(b) for b in (0x10, 0x20, 0x30)]
    rates = {txs[0].txid: 300, txs[1].txid: 100, txs[2].txid: 200}
    total = sum(tx_size_bytes(t) for t in txs)
    # 上限只容两笔：逐出费率最低的 txs[1]。
    limit = total - tx_size_bytes(txs[1])
    pool = list(txs)
    evicted = evict(pool, max_pool_bytes=limit,
                    fee_rate_of=lambda tx: rates[tx.txid])
    assert evicted == [txs[1]]
    assert pool == [txs[0], txs[2]]
    assert sum(tx_size_bytes(t) for t in pool) <= limit


def test_evict_tie_broken_by_txid_ascending():
    txs = [make_tx(b) for b in (0x30, 0x10, 0x20)]
    # 三笔同费率：逐出 txid 最小的那笔（0x10..）。
    total = sum(tx_size_bytes(t) for t in txs)
    limit = total - tx_size_bytes(txs[0])
    pool = list(txs)
    evicted = evict(pool, max_pool_bytes=limit,
                    fee_rate_of=lambda tx: 100)
    assert [t.txid for t in evicted] == [bytes([0x10]) * 32]
    assert txs[1] not in pool


def test_evict_until_within_limit_evicts_several():
    txs = [make_tx(b) for b in (0x10, 0x20, 0x30)]
    rates = {txs[0].txid: 100, txs[1].txid: 200, txs[2].txid: 300}
    # 上限只容一笔：逐出 100 与 200，留 300。
    limit = tx_size_bytes(txs[2])
    pool = list(txs)
    evicted = evict(pool, max_pool_bytes=limit,
                    fee_rate_of=lambda tx: rates[tx.txid])
    assert evicted == [txs[0], txs[1]]
    assert pool == [txs[2]]


def test_no_eviction_when_within_limit():
    txs = [make_tx(b) for b in (0x10, 0x20)]
    pool = list(txs)
    total = sum(tx_size_bytes(t) for t in txs)
    assert evict(pool, max_pool_bytes=total) == []
    assert evict(pool, max_pool_bytes=total + 1) == []
    assert pool == txs


def test_evict_single_tx_larger_than_limit():
    tx = make_tx(0x10)
    pool = [tx]
    assert evict(pool, max_pool_bytes=tx_size_bytes(tx) - 1) == [tx]
    assert pool == []


def test_evict_default_rate_uses_minimum_fee_rate():
    # 未注入 fee_rate_of 时回退到共识最低费率（100 + 100000/size）：
    # 尺寸小的交易回退费率更高、后逐出。本用例只断言回退路径可用且
    # 不抛错、结果确定（不把回退值说成实际费率）。
    txs = [make_tx(b) for b in (0x10, 0x20)]
    pool = list(txs)
    total = sum(tx_size_bytes(t) for t in txs)
    evicted = evict(pool, max_pool_bytes=total - 1)
    assert len(evicted) == 1
    assert len(pool) == 1


def test_evict_negative_limit_rejected():
    with pytest.raises(ValueError, match=">= 0"):
        evict([make_tx(0x10)], max_pool_bytes=-1)


# --- fees ---

def test_min_fee_rate_floor_division():
    assert min_fee_rate(100_000, 1_000) == 100
    assert min_fee_rate(100_001, 1_000) == 100  # 向下取整
    assert min_fee_rate(99, 1_000) == 0
    assert min_fee_rate(0, 1_000) == 0


def test_min_fee_rate_invalid_inputs():
    with pytest.raises(ValueError, match="> 0"):
        min_fee_rate(100_000, 0)
    with pytest.raises(ValueError, match=">= 0"):
        min_fee_rate(-1, 1_000)


def test_rotation_fee_premium_still_placeholder():
    # T4：无实测数据，保持占位，不得返回编造数值（草案 :2697）。
    with pytest.raises(NotImplementedError, match="T4"):
        rotation_fee_premium([100, 200, 300])
