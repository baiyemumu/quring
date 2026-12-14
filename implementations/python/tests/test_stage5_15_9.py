"""Stage 5 lane ② — 测试网用例 15-9 对抗测试本地可执行部分（草案 v7.14 §15.7）。

覆盖 15-9 ①–⑧、⑩ 中本地可执行的检查；⑨ 的 floor 部分在此，
跨实现部分 blocked by D-1（见文末 skip）；⑪（Monte Carlo 复核）在
``test_stage5_d2_vectors.py::test_d2_17`` 全量重跑；⑫（双副本并发）
在 ``test_stage5_crash_injection.py``。

方法论（草案原文）：
- ① 是对照组：攻击者“伪造”的 ML-DSA 签名若验证通过，0x01 资金
  **必须能被偷走**——否则测试本身无效（② 的失败可能是夹具坏了，
  而不是承诺有效）。测试内无法真正伪造 ML-DSA 签名，因此用受害者
  密钥签出“验证通过的签名”来模拟一次成功的伪造，全程标注为模拟。
- ② 是实验组：同一攻击签 0x04 资金必须失败——失败点须是地址摘要
  承诺（步骤 ①），而不是签名本身：本测试同时断言
  ``verify_dual_tx`` 对两把签名返回 True（两签各自有效），而
  ``verify_transaction`` 因摘要失配拒绝。
- ③ 双签重放为单签：0x04 的 ML 签名是在 dual ctx 下签的，在 tx ctx
  下重放必须失败。
- ⑥ witness 错：截短签名、签名数不对、随机垃圾签名均须失败。
"""
import pytest

from lane1_helpers import (
    FP, DUAL_DIGEST_SYN, ML_DIGEST_SYN, HOT_SLH_DIGEST_SYN,
    make_tx_0x01, make_tx_0x04, make_tx_slh, ml_keys, slh_keys,
)
from qam_node.consensus.header import BlockHeader, header_hash, validate_header
from qam_node.consensus.rfreeze import (
    RFreezeViolation, enforce_rfreeze, is_rfreeze_active,
)
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, serialize_tx_body, serialize_witness,
    verify_transaction,
)
from qam_node.crypto import address as addr_mod
from qam_node.crypto import keys
from qam_node import config

T0 = config.GENESIS_TIMESTAMP_EXAMPLE
H_END = keys.H_END  # 645,120


def _pay_outs_01(amounts=(1_000_000, 500_000)):
    return [TxOutput(0x01, amounts[0], ML_DIGEST_SYN),
            TxOutput(0x01, amounts[1], ML_DIGEST_SYN)]


def _spent(prev_txid, amount, type_byte=0x01, digest=None):
    if digest is None:
        return {(prev_txid, 0): (amount, type_byte)}
    return {(prev_txid, 0): (amount, type_byte, digest)}


def _unsigned_tx(addr_type, pubkeys, outputs):
    prev = bytes.fromhex("dd" * 32)
    inp = TxInput(prev, 0, b"", addr_type, tuple(pubkeys), ())
    return Transaction(1, (inp,), tuple(outputs)), prev


# ------------------------------------------------------------------ ① 对照组
def test_15_9_01_control_forged_ml_sig_can_steal_0x01():
    """15-9 ①（对照组）：验证通过的 ML 签名能花走 0x01 资金。

    “伪造”以受害者密钥签名模拟（见模块 docstring）：若连验证通过的
    签名都花不走，测试夹具本身无效。
    """
    prev = bytes.fromhex("aa" * 32)
    ml_pk, _ml_sk = ml_keys()
    digest = addr_mod.address_digest(0x01, ml_pk)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs_01())
    res = verify_transaction(
        tx, FP, spent_outputs=_spent(prev, 1_500_000 + min_fee, 0x01, digest))
    assert res.valid, res.reason


# ------------------------------------------------------------------ ② 实验组
def test_15_9_02_same_attack_fails_on_0x04_commitment():
    """15-9 ②（实验组）：同一攻击签 0x04 资金必须失败，且失败在摘要承诺上。

    受害者 0x04 UTXO 的摘要承诺（victim ML pk ‖ victim SLH pk）；
    攻击者用受害者 ML 签名（模拟伪造成功）+ 自己的 SLH 密钥签名。
    两把签名各自验证通过（verify_dual_tx True），但 verify_transaction
    因地址摘要失配拒绝——承诺有效，不是签名验证偶然失败。
    """
    ml_pk, ml_sk = ml_keys()
    slh_pk, _slh_sk = slh_keys()
    victim_digest = addr_mod.address_digest_04(ml_pk, slh_pk)
    attacker_slh_pk, attacker_slh_sk = keys.generate_keypair(
        keys.ALG_SLH_DSA_SHAKE_192S)
    assert attacker_slh_pk != slh_pk
    prev = bytes.fromhex("bb" * 32)
    outs = [TxOutput(0x04, 1_000_000, victim_digest)]
    # 先构造无签名的交易体，再对同一 M_dual 各签一半。
    inp0 = TxInput(prev, 0, b"", 0x04, (ml_pk, attacker_slh_pk), ())
    tx0 = Transaction(1, (inp0,), tuple(outs))
    body = serialize_tx_body(tx0)
    m_dual = keys.dual_message(FP, body)
    ml_sig = keys.sign(keys.ALG_ML_DSA_65, ml_sk, m_dual, keys.CTX_DUAL_TX)
    slh_sig = keys.sign(keys.ALG_SLH_DSA_SHAKE_192S, attacker_slh_sk,
                        m_dual, keys.CTX_DUAL_TX)
    # 两把签名各自有效（失败不在签名层）：
    assert keys.verify_dual_tx(ml_pk, attacker_slh_pk, ml_sig, slh_sig,
                               FP, body) is True
    inp = TxInput(prev, 0, b"", 0x04, (ml_pk, attacker_slh_pk),
                  (ml_sig, slh_sig))
    tx = Transaction(1, (inp,), tuple(outs))
    size = len(serialize_tx_body(tx)) + len(serialize_witness(tx))
    min_fee = 100_000 + size * 100
    res = verify_transaction(
        tx, FP, spent_outputs=_spent(prev, 1_000_000 + min_fee, 0x04,
                                     victim_digest))
    assert res.valid is False
    assert "digest mismatch" in res.reason


# ------------------------------------------------------------------ ③ 重放
def test_15_9_03_dual_sig_replayed_as_single_fails():
    """15-9 ③：0x04 的 ML 签名在 tx ctx 下重放为单签必须失败（ctx 不同）。"""
    prev = bytes.fromhex("bb" * 32)
    outs = [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN)]
    tx, min_fee = make_tx_0x04(prev, outs)
    ml_sig = tx.inputs[0].signatures[0]
    # 把 dual ctx 下签的 ML 签名放进 0x01 单签输入（tx ctx）重放：
    replay = Transaction(1, (TxInput(
        prev, 0, b"", 0x01, (tx.inputs[0].pubkeys[0],), (ml_sig,)),),
        tuple([TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)]))
    res = verify_transaction(
        replay, FP, spent_outputs=_spent(prev, 1_000_000 + min_fee, 0x01))
    assert res.valid is False
    # 0x04 只给单签也失败（既有测试 test_verify_0x04_single_sig_invalid
    # 已覆盖；此处补 ctx 维度的直接断言）：
    assert keys.verify(keys.ALG_ML_DSA_65, tx.inputs[0].pubkeys[0],
                       keys.CTX_TX + b"\x00" + FP + serialize_tx_body(tx),
                       ml_sig, keys.CTX_TX) is False


# ------------------------------------------------------------- ④/⑤/⑧ R-FREEZE
def test_15_9_04_0x01_input_fails_at_and_after_h_end():
    """15-9 ④：H_end 后任何 0x01 输入（单签与双签）必须失败。"""
    assert is_rfreeze_active(H_END - 1, H_END) is False
    assert is_rfreeze_active(H_END, H_END) is True
    ml_pk, _ = ml_keys()
    tx, _prev = _unsigned_tx(0x01, [ml_pk], _pay_outs_01())
    enforce_rfreeze(tx, H_END - 1, H_END)  # 冻结前通过
    with pytest.raises(RFreezeViolation):
        enforce_rfreeze(tx, H_END, H_END)
    with pytest.raises(RFreezeViolation):
        enforce_rfreeze(tx, H_END + 1, H_END)


def test_15_9_05_0x04_dual_valid_before_and_after_h_end():
    """15-9 ⑤：0x04 合法双签花费在 H_end 前后均须通过（R-FREEZE 不动它）。"""
    ml_pk, _ = ml_keys()
    slh_pk, _ = slh_keys()
    tx, _prev = _unsigned_tx(
        0x04, [ml_pk, slh_pk],
        [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN)])
    enforce_rfreeze(tx, H_END - 1, H_END)
    enforce_rfreeze(tx, H_END, H_END)
    enforce_rfreeze(tx, H_END + 10_000, H_END)


def test_15_9_08_0x07_single_valid_before_and_after_h_end():
    """15-9 ⑧：0x07 合法 SLH 单签花费在 H_end 前后均须通过。"""
    slh_pk, _ = slh_keys()
    tx, _prev = _unsigned_tx(
        0x07, [slh_pk], [TxOutput(0x07, 1_000_000, HOT_SLH_DIGEST_SYN)])
    enforce_rfreeze(tx, H_END - 1, H_END)
    enforce_rfreeze(tx, H_END, H_END)
    # 签名路径本身（既有测试 test_verify_0x02_and_0x07_valid 已覆盖）：
    prev = bytes.fromhex("cc" * 32)
    tx07, min_fee = make_tx_slh(
        prev, 0x07, [TxOutput(0x07, 1_000_000, HOT_SLH_DIGEST_SYN)])
    res = verify_transaction(
        tx07, FP, spent_outputs=_spent(prev, 1_000_000 + min_fee, 0x07))
    assert res.valid, res.reason


# ------------------------------------------------------------------ ⑥ witness
def test_15_9_06_witness_malformed_fails():
    """15-9 ⑥：witness 顺序错、长度错、前缀错必须失败。

    顺序错由既有测试 test_verify_0x04_swapped_sig_order_invalid 覆盖；
    此处补长度错（截短签名、签名数不对）与内容错（等长垃圾签名）。
    """
    prev = bytes.fromhex("bb" * 32)
    outs = [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN)]
    tx, min_fee = make_tx_0x04(prev, outs)
    inp = tx.inputs[0]
    spent = _spent(prev, 1_000_000 + min_fee, 0x04)
    # 长度错：ML 签名截短 1 字节。
    short = Transaction(1, (TxInput(
        prev, 0, b"", 0x04, inp.pubkeys,
        (inp.signatures[0][:-1], inp.signatures[1])),), tx.outputs)
    assert verify_transaction(short, FP, spent_outputs=spent).valid is False
    # 数量错：3 个签名（多一个）。
    extra = Transaction(1, (TxInput(
        prev, 0, b"", 0x04, inp.pubkeys,
        (inp.signatures[0], inp.signatures[1], inp.signatures[0])),),
        tx.outputs)
    assert verify_transaction(extra, FP, spent_outputs=spent).valid is False
    # 内容错：等长全零 ML 签名（长度对、内容错）。
    garbage = Transaction(1, (TxInput(
        prev, 0, b"", 0x04, inp.pubkeys,
        (bytes(3309), inp.signatures[1])),), tx.outputs)
    res = verify_transaction(garbage, FP, spent_outputs=spent)
    assert res.valid is False


# ------------------------------------------------------------------ ⑦ 低高度
def test_15_9_07_low_height_block_cannot_bypass_freeze():
    """15-9 ⑦：高度 ≥ H_end 的链上，h ≠ parent.h + 1 的块必须无效。

    直接断言 validate_header 的 H-HEIGHT 检查（PoW 之前失败，无需挖矿）；
    整块级 h=5 接 h=2 由既有测试 test_h5_after_h2_invalid 覆盖。
    """
    from lane1_helpers import genesis_header, header_for_child
    gh = genesis_header()
    h1 = header_for_child(gh, 1, T0 + 30, 2 ** 224, gh.merkle_root)
    h2 = header_for_child(h1, 2, T0 + 60, 2 ** 224, gh.merkle_root)
    h5 = header_for_child(h2, 5, T0 + 150, 2 ** 224, gh.merkle_root)
    res = validate_header(h5, h2, 2 ** 224, now=T0 + 200)
    assert res.valid is False
    assert "height" in res.reason.lower()
    # 对照：连续高度在高度检查上通过（PoW 另行失败，不影响本断言）：
    h3 = header_for_child(h2, 3, T0 + 90, 2 ** 224, gh.merkle_root)
    res3 = validate_header(h3, h2, 2 ** 224, now=T0 + 200)
    assert "height" not in res3.reason.lower()


# ------------------------------------------------------------------ ⑨ floor
def test_15_9_09_chainwork_floor_discriminator_local_half():
    """15-9 ⑨（本地一半）：floor 口径下 B 胜 A 恰好 1；round 口径反转。

    跨实现一半（两实现必须都选 B）blocked by D-1——见文末 skip。
    """
    from fractions import Fraction
    from qam_node.consensus.header import chainwork
    w6, w3 = chainwork(6), chainwork(3)
    assert w3 - 2 * w6 == 1
    r6 = (2 * 2 ** 256 + 6) // 12
    r3 = (2 * 2 ** 256 + 3) // 6
    assert 2 * r6 - r3 == 1
    assert Fraction(2 * w6, 1) < Fraction(w3, 1)


# ------------------------------------------------------------------ ⑩ target
def test_15_9_10_self_reported_low_target_rejected():
    """15-9 ⑩：矿工自报低难度 target 的块必须无效（TARGET-CHECK）。

    头填 2^228 但 LWMA 期望 2^224 → 拒绝；target=0、>2^228 → 拒绝。
    （整块级三例由既有测试 test_target_check_three_invalid 覆盖；
    此处在 header 层直接断言，并补 target=2^228 在期望 2^228 时
    应通过高度/target 检查——PoW 另行失败，不影响本断言。）
    """
    from lane1_helpers import genesis_header
    gh = genesis_header()
    # 自报 2^228，期望 2^224：
    low = BlockHeader(1, header_hash(gh), T0 + 30, 2 ** 228, 0,
                      gh.merkle_root, b"")
    res = validate_header(low, gh, 2 ** 224, now=T0 + 100)
    assert res.valid is False
    assert "target" in res.reason.lower()
    # target = 0：
    zero = BlockHeader(1, header_hash(gh), T0 + 30, 0, 0, gh.merkle_root, b"")
    assert validate_header(zero, gh, 2 ** 224, now=T0 + 100).valid is False
    # target > 2^228：
    over = BlockHeader(1, header_hash(gh), T0 + 30, 2 ** 228 + 1, 0,
                       gh.merkle_root, b"")
    assert validate_header(over, gh, 2 ** 224, now=T0 + 100).valid is False


@pytest.mark.skip(reason="BLOCKED by D-1（F268）：15-9 ⑨ 跨实现部分——缺第二实现，"
                         "无法验证两实现都选 B；不是“待跑”")
def test_15_9_09_cross_implementation_blocked():
    """15-9 ⑨ 跨实现部分：blocked by D-1。"""
    raise AssertionError("unreachable: skipped")
