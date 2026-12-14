"""mempool 准入测试（Stage 3 lane 2）。

覆盖 admission.admit：费用（费率 ≥ 下限）、尺寸（≤ 上限）、双花检查
（UTXO 集 / 池内，先确认者胜 F220）、未注入数据的检查标注未做、
币基拒收。注意：本函数不做签名验证（见 consensus.transaction）。
"""
import pytest

from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    tx_size_bytes,
)
from qam_node.mempool.admission import admit
from qam_node.utxo.set import Utxo, UtxoSet

MIN_FEE_RATE = 100
MAX_TX_SIZE = 100_000


def make_tx(txid_byte: int, prev_byte: int, *, prev_index: int = 0,
            pay_amount: int = 100_000) -> Transaction:
    """1 输入 1 支付输出的交易（pubkey 用 32 B 占位——admit 不验签）。"""
    return Transaction(
        1,
        (TxInput(bytes([prev_byte]) * 32, prev_index,
                 pubkeys=(b"\x11" * 32,)),),
        (TxOutput(0x01, pay_amount, b"\x22" * 32),),
        txid=bytes([txid_byte]) * 32,
    )


def test_admitted_with_input_amounts():
    tx = make_tx(0xA1, 0xB1)
    # fee = 1_000_000 - 100_000 = 900_000；size 由序列化定。
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE,
                input_amounts=(1_000_000,))
    assert res.admitted is True
    assert res.fee_checked is True
    assert res.double_spend_checked is False  # 未注入 utxo/pool
    assert "double-spend check skipped" in res.reason
    assert res.fee_rate_qunit_per_byte == 900_000 // tx_size_bytes(tx)


def test_fee_rate_below_minimum_rejected():
    tx = make_tx(0xA1, 0xB1)
    # fee = 100_100 - 100_000 = 100 qunit；size 约 120 B → 费率 0。
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE,
                input_amounts=(100_100,))
    assert res.admitted is False
    assert "fee rate" in res.reason


def test_negative_fee_rejected():
    tx = make_tx(0xA1, 0xB1)
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE,
                input_amounts=(50_000,))  # 输出 100_000 > 输入 50_000
    assert res.admitted is False
    assert "fee negative" in res.reason


def test_oversize_rejected():
    tx = make_tx(0xA1, 0xB1)
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=10,  # 小于实际尺寸
                input_amounts=(1_000_000,))
    assert res.admitted is False
    assert "size" in res.reason


def test_fee_check_skipped_without_amounts_or_utxo():
    tx = make_tx(0xA1, 0xB1)
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE)
    assert res.admitted is True  # 尺寸过、双花未注入——见 reason 标注
    assert res.fee_checked is False
    assert "fee check skipped" in res.reason


def test_utxo_lookup_funds_fee_and_existence():
    s = UtxoSet()
    s.create(Utxo(bytes([0xB1]) * 32, 0, 1_000_000, 0x01, bytes(32)))
    tx = make_tx(0xA1, 0xB1)
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE, utxo_set=s)
    assert res.admitted is True
    assert res.fee_checked is True
    assert res.double_spend_checked is True  # UTXO 侧已查


def test_input_missing_from_utxo_rejected():
    s = UtxoSet()  # 空集：输入不存在
    tx = make_tx(0xA1, 0xB1)
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE, utxo_set=s)
    assert res.admitted is False
    assert "not in UTXO set" in res.reason


def test_pool_double_spend_first_confirmed_wins():
    pooled = make_tx(0xA2, 0xB1)  # 已入池，花了 (0xB1.., 0)
    tx = make_tx(0xA1, 0xB1)      # 后来者，花同一输入
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE,
                input_amounts=(1_000_000,), pool_txs=[pooled])
    assert res.admitted is False
    assert "double-spend" in res.reason
    assert "first-confirmed-wins" in res.reason


def test_pool_different_inputs_admitted():
    pooled = make_tx(0xA2, 0xB2)
    tx = make_tx(0xA1, 0xB1)
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE,
                input_amounts=(1_000_000,), pool_txs=[pooled])
    assert res.admitted is True
    assert res.double_spend_checked is True


def test_coinbase_not_admitted():
    coinbase = Transaction(
        1,
        (TxInput(bytes(32), 0xFFFFFFFF, pubkeys=(b"",)),),
        (TxOutput(0x01, 100_000, b"\x22" * 32),),
        txid=bytes([0xC0]) * 32,
    )
    res = admit(coinbase, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE,
                input_amounts=(1_000_000,))
    assert res.admitted is False
    assert "coinbase" in res.reason


def test_input_amounts_length_mismatch_rejected():
    tx = make_tx(0xA1, 0xB1)
    res = admit(tx, min_fee_rate_qunit_per_byte=MIN_FEE_RATE,
                max_tx_size_bytes=MAX_TX_SIZE,
                input_amounts=(1_000_000, 2_000_000))
    assert res.admitted is False
    assert "input_amounts length" in res.reason
