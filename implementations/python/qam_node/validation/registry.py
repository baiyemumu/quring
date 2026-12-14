"""0x08 版本化地址验证逻辑注册表（F233 Stage 3 lane 2）——已实现。

对应草案：v7.13 §2.2 第 4 条（0x08 版本化地址，F223/F225）、§15
（注册表治理，F224：新逻辑 = 共识变更，走 §15 公告机器）。

注册表（参考客户端内置表，append-only；条目一旦激活含义永不改变，
logic_id 永不重用、永不重定义）：
- 0x0000：保留、无效；
- 0x0001：ML-DSA-65 单签（等价 0x01；key_material = ML-DSA 公钥 1,952 B）；
- 0x0002：SLH-DSA-SHAKE-192s 单签（等价 0x07 验证逻辑；0x02 冷与
  0x07 热在验证逻辑上是同一逻辑；key_material = SLH-DSA 公钥 48 B）；
- 0x0003：ML-DSA-65 + SLH-DSA-SHAKE-192s 双签（等价 0x04；
  key_material = ML-DSA 公钥在前、SLH-DSA 公钥在后，共 2,000 B）；
- 0x0004 及以后：保留，须 L2 公告分配（F224 流程）；未分配前未知。

地址摘要：``SHA3-256(0x08 ‖ logic_id uint16le ‖ key_material)``
（F223；原像尺寸 1,955 / 51 / 2,003 B，算术已验）。

**激活（F225）**：0x08 逻辑的激活高度由 L2 公告定（H_start）；激活
高度未到的逻辑地址，交易无效。**无 L2 激活高度时 fail closed**：
:func:`check_logic` 在拿不到激活高度时拒收并写清原因，不默认任何
高度。激活高度由调用方注入（``activation_heights`` 映射，来自已验证
的 L2 公告）；本模块不内置高度、不读链——链上只认地址摘要与见证，
注册表是客户端软件的一部分，不上链。

三态（测试覆盖）：未注册逻辑 → 拒收；已注册但无激活高度 / 未到激活
高度 → 拒收；已注册且已激活 → 接受。
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from qam_node.crypto import keys

# logic_id（草案 §2.2 第 4 条，F223）。
LOGIC_RESERVED = 0x0000
LOGIC_ML_DSA = 0x0001
LOGIC_SLH_DSA = 0x0002
LOGIC_DUAL = 0x0003

ADDR_TYPE_VERSIONED = 0x08

# 各逻辑的 key_material 长度（F223：原像 = 1 B 类型 + 2 B logic_id +
# key_material；1,955 / 51 / 2,003 B）。
KEY_MATERIAL_LEN = {
    LOGIC_ML_DSA: 1_952,
    LOGIC_SLH_DSA: 48,
    LOGIC_DUAL: 2_000,
}

# 各逻辑的签名 ctx：0x08 复用等价旧类型的验证逻辑（F223“等价 0x01 /
# 等价 0x07 / 等价 0x04”），因此 ctx 也继承旧类型；草案未给 0x08
# 分配独立的签名 ctx，本模块不编造。
LOGIC_CTX = {
    LOGIC_ML_DSA: keys.CTX_TX,  # "QAM/v6/tx"
    LOGIC_SLH_DSA: keys.CTX_HOT_SLH_TX,  # "QAM/v7/hot-slh-tx"
    LOGIC_DUAL: keys.CTX_DUAL_TX,  # "QAM/v7/dual-tx"
}


@dataclass(frozen=True)
class LogicEntry:
    """注册表条目：logic_id + 规范引用 + 密钥拼接顺序 + 签名 ctx。

    ``key_material_order`` 是 key_material 内公钥的固定拼接顺序
    （由注册表写死，不得由钱包自选）：0x0001 为 ``("ml",)``，0x0002
    为 ``("slh",)``，0x0003 为 ``("ml", "slh")``。
    ``activation_height`` 为 None 表示本客户端未载入该逻辑的 L2 激活
    高度——:func:`check_logic` 此时 fail closed（须调用方注入）。
    """

    logic_id: int
    name: str
    key_material_len: int
    key_material_order: tuple[str, ...]
    ctx: bytes
    spec: str  # 规范引用（FIPS 章节号）
    activation_height: int | None = None


REGISTRY: dict[int, LogicEntry] = {
    LOGIC_ML_DSA: LogicEntry(
        LOGIC_ML_DSA, "ML-DSA-65 single", 1_952, ("ml",),
        keys.CTX_TX, "FIPS 204 ML-DSA-65"),
    LOGIC_SLH_DSA: LogicEntry(
        LOGIC_SLH_DSA, "SLH-DSA-SHAKE-192s single", 48, ("slh",),
        keys.CTX_HOT_SLH_TX, "FIPS 205 SLH-DSA-SHAKE-192s"),
    LOGIC_DUAL: LogicEntry(
        LOGIC_DUAL, "ML-DSA-65 + SLH-DSA-SHAKE-192s dual", 2_000,
        ("ml", "slh"), keys.CTX_DUAL_TX,
        "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA-SHAKE-192s"),
}


@dataclass(frozen=True)
class RegistryCheckResult:
    """注册表检查结果：``valid`` 为 False 时 ``reason`` 写清拒收原因
    （未注册 / 无激活高度 / 未到激活高度）。"""

    valid: bool
    reason: str = ""
    entry: LogicEntry | None = None
    activation_height: int | None = None


def check_logic(logic_id: int, height: int, *,
                activation_heights: dict[int, int] | None = None
                ) -> RegistryCheckResult:
    """检查 0x08 逻辑在高度 ``height`` 是否可用。

    顺序：未注册（0x0000 保留、0x0004+ 未分配）→ 拒收；已注册但无
    L2 激活高度（条目与注入映射里都没有）→ 拒收（fail closed）；
    ``height < 激活高度`` → 拒收；已注册且 ``height >= 激活高度`` →
    接受。``activation_heights`` 由调用方从已验证的 L2 公告注入，
    优先于条目自带的 ``activation_height``。
    """
    entry = REGISTRY.get(logic_id)
    if entry is None:
        if logic_id == LOGIC_RESERVED:
            reason = "logic_id 0x0000 is reserved and invalid (F223)"
        else:
            reason = (
                f"unknown logic_id 0x{logic_id:04X}: not in the registry "
                "(0x0004+ require L2 allocation, F223/F224)"
            )
        return RegistryCheckResult(False, reason)
    activation = None
    if activation_heights is not None:
        activation = activation_heights.get(logic_id)
    if activation is None:
        activation = entry.activation_height
    if activation is None:
        return RegistryCheckResult(
            False,
            f"logic 0x{logic_id:04X} ({entry.name}) has no L2 activation "
            "height (fail closed: activation is set by L2 announcement, "
            "F225)",
            entry)
    if height < activation:
        return RegistryCheckResult(
            False,
            f"logic 0x{logic_id:04X} ({entry.name}) activates at height "
            f"{activation}, current height {height} (F225)",
            entry, activation)
    return RegistryCheckResult(True, "", entry, activation)


def key_material_for(logic_id: int, *, ml_pk: bytes | None = None,
                     slh_pk: bytes | None = None) -> bytes:
    """按注册表固定顺序拼接 key_material（顺序由注册表写死）。

    0x0001 须 ml_pk（1,952 B）；0x0002 须 slh_pk（48 B）；0x0003 须
    两者（ML 在前、SLH 在后）。缺钥或长度错抛 ``ValueError``；未知
    logic_id 抛 ``ValueError``。
    """
    entry = REGISTRY.get(logic_id)
    if entry is None:
        raise ValueError(f"unknown logic_id 0x{logic_id:04X}")
    parts: list[bytes] = []
    for kind in entry.key_material_order:
        pk = ml_pk if kind == "ml" else slh_pk
        want = keys.PK_LEN[keys.ALG_ML_DSA_65 if kind == "ml"
                           else keys.ALG_SLH_DSA_SHAKE_192S]
        if pk is None:
            raise ValueError(
                f"logic 0x{logic_id:04X} requires {kind} public key")
        if len(pk) != want:
            raise ValueError(
                f"{kind} public key must be {want} B, got {len(pk)}")
        parts.append(pk)
    material = b"".join(parts)
    assert len(material) == entry.key_material_len
    return material


def address_digest_08(logic_id: int, key_material: bytes) -> bytes:
    """0x08 地址摘要 = SHA3-256(0x08 ‖ logic_id uint16le ‖ key_material)
    （F223）。未知 logic_id 或 key_material 长度与注册表不符时抛
    ``ValueError``。"""
    entry = REGISTRY.get(logic_id)
    if entry is None:
        raise ValueError(f"unknown logic_id 0x{logic_id:04X}")
    if len(key_material) != entry.key_material_len:
        raise ValueError(
            f"logic 0x{logic_id:04X} key_material must be "
            f"{entry.key_material_len} B, got {len(key_material)}")
    return hashlib.sha3_256(
        bytes([ADDR_TYPE_VERSIONED]) + struct.pack("<H", logic_id)
        + key_material).digest()
