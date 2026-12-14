"""0x08 逻辑注册表测试（Stage 3 lane 2）。

三态：未注册逻辑拒收；已注册但无 L2 激活高度拒收（fail closed）；
已注册且已激活才接受；另覆盖未到激活高度、摘要与 key_material 规则。
"""
import hashlib

import pytest

from qam_node.validation.registry import (
    LOGIC_DUAL,
    LOGIC_ML_DSA,
    LOGIC_RESERVED,
    LOGIC_SLH_DSA,
    address_digest_08,
    check_logic,
    key_material_for,
)

ACTIVATION = {LOGIC_ML_DSA: 1_000, LOGIC_SLH_DSA: 2_000, LOGIC_DUAL: 3_000}


def test_unknown_logic_rejected():
    res = check_logic(0x0004, 10_000, activation_heights=ACTIVATION)
    assert res.valid is False
    assert "unknown logic_id 0x0004" in res.reason
    res = check_logic(0xFFFF, 10_000, activation_heights=ACTIVATION)
    assert res.valid is False


def test_reserved_logic_rejected():
    res = check_logic(LOGIC_RESERVED, 10_000, activation_heights=ACTIVATION)
    assert res.valid is False
    assert "reserved" in res.reason


def test_registered_but_no_activation_height_fail_closed():
    # 不注入激活高度、条目自带也无 → fail closed，不得默认高度。
    for logic in (LOGIC_ML_DSA, LOGIC_SLH_DSA, LOGIC_DUAL):
        res = check_logic(logic, 10_000)
        assert res.valid is False
        assert "no L2 activation height" in res.reason
    # 注入映射里缺某一项，同样 fail closed。
    res = check_logic(LOGIC_DUAL, 10_000,
                      activation_heights={LOGIC_ML_DSA: 1_000})
    assert res.valid is False
    assert "no L2 activation height" in res.reason


def test_not_yet_activated_rejected():
    res = check_logic(LOGIC_ML_DSA, 999, activation_heights=ACTIVATION)
    assert res.valid is False
    assert "activates at height 1000" in res.reason


def test_registered_and_activated_accepted():
    for logic, height in ACTIVATION.items():
        res = check_logic(logic, height, activation_heights=ACTIVATION)
        assert res.valid is True, res.reason
        assert res.entry is not None and res.entry.logic_id == logic
        assert res.activation_height == height
    # 高于激活高度同样接受。
    res = check_logic(LOGIC_DUAL, 999_999, activation_heights=ACTIVATION)
    assert res.valid is True


def test_address_digest_08_vectors():
    ml_pk = bytes([0x11]) * 1_952
    slh_pk = bytes([0x22]) * 48
    # 0x0001：SHA3-256(0x08 ‖ 0x0001le ‖ ml_pk)。
    want = hashlib.sha3_256(b"\x08" + b"\x01\x00" + ml_pk).digest()
    assert address_digest_08(LOGIC_ML_DSA, ml_pk) == want
    # 0x0003：ML 在前、SLH 在后；顺序反了摘要必不同。
    dual = key_material_for(LOGIC_DUAL, ml_pk=ml_pk, slh_pk=slh_pk)
    assert len(dual) == 2_000
    assert address_digest_08(LOGIC_DUAL, dual) == hashlib.sha3_256(
        b"\x08" + b"\x03\x00" + ml_pk + slh_pk).digest()
    assert address_digest_08(LOGIC_DUAL, slh_pk + ml_pk) != \
        address_digest_08(LOGIC_DUAL, dual)


def test_key_material_wrong_length_or_missing_rejected():
    with pytest.raises(ValueError, match="1952"):
        key_material_for(LOGIC_ML_DSA, ml_pk=bytes(48))
    with pytest.raises(ValueError, match="requires ml"):
        key_material_for(LOGIC_ML_DSA)
    with pytest.raises(ValueError, match="unknown logic_id"):
        key_material_for(0x0004, ml_pk=bytes(1_952))
    with pytest.raises(ValueError, match="unknown logic_id"):
        address_digest_08(0x0009, bytes(48))
    with pytest.raises(ValueError, match="must be 48"):
        address_digest_08(LOGIC_SLH_DSA, bytes(47))
