"""钱包金额解析、选币/费用、交易构造签名验证（进程内，不需节点）。

type1 与 type4 各构造一笔真签名交易，用 consensus.transaction.
verify_transaction + spent_outputs 视图验证通过。
"""
import pytest

from qam_node.consensus.transaction import (
    required_fee_qunit,
    serialize_tx_body,
    verify_transaction,
)
from qam_node.crypto import keys as keys_mod
from qam_node.wallet.errors import WalletError
from qam_node.wallet.keyfile import WalletPublic, derive_wallet_keys
from qam_node.wallet.txbuild import (
    Utxo,
    build_and_sign,
    fee_estimator,
    format_qam,
    parse_amount_qam,
    parse_recipient,
    select_coins,
)

TEST_SEED = bytes([0x5A]) * 32
# 测试用 fingerprint（取测试网常量做样本；钱包代码本身从 getinfo 取）。
FP = keys_mod.CHAIN_FINGERPRINT_TESTNET


# --------------------------------------------------------------- 金额解析

@pytest.mark.parametrize("text,qunit", [
    ("1", 100_000_000),
    ("1.5", 150_000_000),
    ("0", 0),
    ("0.00000001", 1),
    ("0.1", 10_000_000),
    (".5", 50_000_000),
    ("123456.12345678", 12_345_612_345_678),
    ("007", 700_000_000),
])
def test_parse_amount_valid(text, qunit):
    assert parse_amount_qam(text) == qunit


@pytest.mark.parametrize("text", [
    "", "abc", "-1", "+1", "1e3", "1,000", "1.000000001", "1.",
    " 1", "1 ", "1.5.2", "0x10", "NaN", "inf", ".", "1_000",
])
def test_parse_amount_invalid(text):
    with pytest.raises(WalletError):
        parse_amount_qam(text)


def test_format_qam():
    assert format_qam(150_000_000) == "1.5"
    assert format_qam(100_000_000) == "1"
    assert format_qam(1) == "0.00000001"
    assert format_qam(0) == "0"
    assert format_qam(parse_amount_qam("12.3400")) == "12.34"


# --------------------------------------------------------------- 选币/费用

def _fee(n_in, n_out):
    """假费用函数：1000 + 100/输入 + 10/输出，便于手算。"""
    return 1000 + 100 * n_in + 10 * n_out


def _utxo(n, amount):
    return Utxo(bytes([n]) * 32, 0, amount, height=1)


def test_select_coins_largest_first_with_change():
    utxos = [_utxo(1, 500), _utxo(2, 5000), _utxo(3, 3000)]
    sel = select_coins(utxos, 4000, _fee)
    # 最大的一枚 5000 就够：fee(1,2)=1120，找零=5000-4000-1120<0 不行，
    # 实际 fee(1,1)=1110，5000>=5110? 不够 -> 再加 3000。
    assert [u.amount_qunit for u in sel.selected] == [5000, 3000]
    assert sel.fee_qunit == _fee(2, 2) == 1220
    assert sel.change_qunit == 8000 - 4000 - 1220 == 2780
    assert sel.total_qunit == 8000


def test_select_coins_exact_no_change():
    # 总额恰好 = 金额 + 无找零费用 -> 不加找零输出，恰好付 required fee。
    sel = select_coins([_utxo(1, 4000 + _fee(1, 1))], 4000, _fee)
    assert sel.change_qunit == 0
    assert sel.fee_qunit == _fee(1, 1)


def test_select_coins_change_zero_folds_into_fee():
    # 总额恰好 = 金额 + 带找零费用 -> 找零算出来为 0，不加找零输出，
    # 差额全当费用（比无找零 required fee 多一个输出的 10）。
    sel = select_coins([_utxo(1, 4000 + _fee(1, 2))], 4000, _fee)
    assert sel.change_qunit == 0
    assert sel.fee_qunit == _fee(1, 2)


def test_select_coins_small_remainder_folds_into_fee():
    # 总额在无找零/带找零费用之间 -> 不加找零，差额当费用。
    sel = select_coins([_utxo(1, 4000 + _fee(1, 1) + 5)], 4000, _fee)
    assert sel.change_qunit == 0
    assert sel.fee_qunit == _fee(1, 1) + 5


def test_select_coins_insufficient():
    with pytest.raises(WalletError, match="余额不足"):
        select_coins([_utxo(1, 100), _utxo(2, 200)], 4000, _fee)
    with pytest.raises(WalletError, match="余额不足"):
        select_coins([], 4000, _fee)


def test_fee_estimator_matches_real_tx_shape():
    """占位交易算的费用必须与真签名交易 required fee 一致（金额定宽）。"""
    wallet_keys = derive_wallet_keys(TEST_SEED, 1)
    public = WalletPublic(1, wallet_keys.address, wallet_keys.digest,
                          wallet_keys.ml_pk)
    fee_for = fee_estimator(public)
    # type1、1 输入 2 输出：手工核对尺寸。
    # body=4+4+(32+4+1+4+1952)+4+2*41=2087；witness=4+4+3309=3317。
    assert fee_for(1, 2) == 100_000 + (2087 + 3317) * 100
    assert fee_for(1, 1) == 100_000 + (2087 - 41 + 3317) * 100


# --------------------------------------------------------------- 收款校验

def test_parse_recipient():
    wallet_keys = derive_wallet_keys(TEST_SEED, 1)
    assert parse_recipient(wallet_keys.address, 1) == wallet_keys.digest
    assert parse_recipient(wallet_keys.address, 4) == wallet_keys.digest
    with pytest.raises(WalletError, match="收款地址非法"):
        parse_recipient("qm11notarealaddress", 1)
    with pytest.raises(WalletError, match="收款地址非法"):
        parse_recipient("", 1)
    with pytest.raises(WalletError, match="收款类型不对"):
        parse_recipient(wallet_keys.address, 3)


# --------------------------------------------------------------- 构造+验签

def _build_and_verify(wallet_type):
    wallet_keys = derive_wallet_keys(TEST_SEED, wallet_type)
    public = WalletPublic(wallet_type, wallet_keys.address,
                          wallet_keys.digest, wallet_keys.ml_pk,
                          wallet_keys.slh_pk)
    recipient = derive_wallet_keys(bytes([0x11]) * 32, 1)
    amount = parse_amount_qam("1.5")
    funding = parse_amount_qam("10")
    prev_txid = bytes([0xAB]) * 32
    utxos = [Utxo(prev_txid, 0, funding, height=1)]
    selection = select_coins(utxos, amount, fee_estimator(public))
    assert selection.change_qunit > 0

    body_before = None
    built = build_and_sign(wallet_keys, selection, recipient.digest, 1,
                           amount, FP)
    tx = built.tx
    # body 不含 witness：签名不改变 body（与空签名组装的 body 相同）。
    from qam_node.consensus.transaction import Transaction, TxInput
    unsigned = Transaction(1, tuple(
        TxInput(i.prev_txid, i.prev_index, b"", i.addr_type, i.pubkeys, ())
        for i in tx.inputs), tx.outputs)
    assert serialize_tx_body(unsigned) == serialize_tx_body(tx)
    body_before = serialize_tx_body(tx)
    assert body_before  # 非空

    # 输出：收款 + 找零（回自己同类型同 digest），账平且恰好 required fee。
    assert len(tx.outputs) == 2
    assert tx.outputs[0].type_byte == 1
    assert tx.outputs[0].amount_qunit == amount
    assert tx.outputs[0].payload == recipient.digest
    assert tx.outputs[1].type_byte == wallet_type
    assert tx.outputs[1].amount_qunit == selection.change_qunit
    assert tx.outputs[1].payload == wallet_keys.digest
    assert built.fee_qunit == required_fee_qunit(tx)
    assert funding == amount + built.change_qunit + built.fee_qunit

    spent = {(prev_txid, 0): (funding, wallet_type, wallet_keys.digest)}
    result = verify_transaction(tx, FP, spent_outputs=spent)
    assert result.valid, result.reason
    assert result.fee_checked
    assert result.fee_qunit == built.fee_qunit
    return built


def test_build_and_sign_type1_verifies():
    _build_and_verify(1)


def test_build_and_sign_type4_verifies():
    _build_and_verify(4)


def test_build_and_sign_multi_input_type1():
    wallet_keys = derive_wallet_keys(TEST_SEED, 1)
    public = WalletPublic(1, wallet_keys.address, wallet_keys.digest,
                          wallet_keys.ml_pk)
    recipient = derive_wallet_keys(bytes([0x22]) * 32, 4)
    amount = parse_amount_qam("3")
    utxos = [Utxo(bytes([1]) * 32, 0, parse_amount_qam("2"), 1),
             Utxo(bytes([2]) * 32, 1, parse_amount_qam("2"), 1)]
    selection = select_coins(utxos, amount, fee_estimator(public))
    assert len(selection.selected) == 2
    built = build_and_sign(wallet_keys, selection, recipient.digest, 4,
                           amount, FP)
    spent = {(u.txid, u.index): (u.amount_qunit, 1, wallet_keys.digest)
             for u in selection.selected}
    result = verify_transaction(built.tx, FP, spent_outputs=spent)
    assert result.valid, result.reason
    assert built.fee_qunit == required_fee_qunit(built.tx)
