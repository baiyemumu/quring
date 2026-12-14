"""数据输出内嵌签名验签（F233 Stage 3 lane 2）——已实现。

对应草案：v7.13 §2.1（output sum type：0xB2/0xB3/0xB5 载荷布局）、
§2.2 第 2 条（ctx 表）、§15.6（链上公告/撤回/吊销的签名检查）、
F192（载荷内签名，节点只凭链上数据验签）、F284（OP_REVOKE 0xB5）。

被签消息（逐字节，ctx 一律用字面字符串，不拼错长度）：
- 撤回 0xB2：``M_withdraw = "QAM/v7/keymgmt" (14 B) ‖ 0x00 ‖ fp (32 B)
  ‖ kind 0x03 ‖ seq uint64le ‖ ann_id (32 B) ‖ timestamp uint64le``
  = 96 B（F256）；签名为 ctx ``QAM/v7/keymgmt`` 下的 SLH-DSA。
- 公告 0xB3：交易层 ``M_release_ann = "QAM/v7/announce" ‖ 0x00 ‖ fp
  ‖ canonical_announcement (214 B)``；TLS 层 ``M_tls_ann =
  "QAM/v7/tls-ann" ‖ 0x00 ‖ fp ‖ tls_announcement (182 B)``。
  **注意**：``"QAM/v7/announce"`` 字面长度是 **15 B**（草案 F237 行
  标注的“14 B”是笔误——Stage 1 已发现同款 ``QAM/v7/announce``
  长度标注错；代码以字面串为准，本模块以 ``assert`` 锁死长度）。
  签名 ctx 与被签消息的 ctx 前缀是同一个字面串。
- 吊销 0xB5：``M_revoke = "QAM/v7/keymgmt" (14 B) ‖ 0x00 ‖ fp (32 B)
  ‖ kind 0x01 ‖ seq uint64le ‖ payload (40 B = 被吊销公钥指纹 32 B
  ‖ revoke_seq uint64le) ‖ timestamp uint64le`` = 104 B（F258）；
  签名同为 ctx ``QAM/v7/keymgmt`` 下的 SLH-DSA。

载荷布局（不含 1 字节类型字节与 4 字节长度前缀，即
``TxOutput.payload`` 的内容）：
- 0xB2：``M_withdraw (96) ‖ sig_count (1) ‖ sig_1 (16,224)
  ‖ [sig_2 (16,224)] ‖ [应急信封 (16,360)，仅单签时]``；
  双签 32,545 B，单签应急 32,681 B。
- 0xB3：``layer (1) ‖ sig_count (1) ‖ 公告 (214/182) ‖ sig_1
  ‖ [sig_2] ‖ [应急信封，仅单签时]``；交易层双签 32,664 B /
  单签 32,800 B，TLS 层双签 32,632 B / 单签 32,768 B。
- 0xB5：``M_revoke (104) ‖ sig_count (1) ‖ sig_1 ‖ [sig_2]``；
  单签 16,329 B，双签 32,553 B（无应急信封——单签吊销本身生效，
  F284 条件 ②）。

签名顺序固定：双签时 sig_1 = 主密钥、sig_2 = 备用密钥；单签时
sig_1 = acting main（备用密钥）+ 应急信封（F195：
``revoke_ref ‖ M_revoke ‖ revocation_sig``，16,360 B）。

**缺公告公钥时明确报错**：验证函数需要的公钥（主/备/签发者）为
``None`` 时抛 ``ValueError``，绝不假装通过。公钥来自创世公告渠道
公布的发布公钥，由调用方注入——本模块不猜测、不内置测试密钥。
篡改签名 / 结构错误 / flags 与 revoke_ref 不一致时返回
``valid=False``（不是抛错）；只有“无法验证”（缺钥）才抛错。
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from qam_node.crypto import keys

# ctx 字面串（草案 §2.2 第 2 条）。QAM/v7/announce 实长 15 B，见模块
# docstring；assert 锁死，防止把草案的笔误“14 B”写进代码。
CTX_KEYMGMT = b"QAM/v7/keymgmt"  # 14 B
CTX_ANNOUNCE = b"QAM/v7/announce"  # 15 B
CTX_TLS_ANN = b"QAM/v7/tls-ann"  # 14 B
assert len(CTX_KEYMGMT) == 14
assert len(CTX_ANNOUNCE) == 15
assert len(CTX_TLS_ANN) == 14

SIG_LEN_SLH = keys.SIG_LEN[keys.ALG_SLH_DSA_SHAKE_192S]  # 16,224

# 载荷精确长度（草案 §2.1，不含类型字节与长度前缀）。
WITHDRAW_PAYLOAD_DUAL = 32_545
WITHDRAW_PAYLOAD_SINGLE = 32_681
ANNOUNCE_PAYLOAD_TX_DUAL = 32_664
ANNOUNCE_PAYLOAD_TLS_DUAL = 32_632
ANNOUNCE_PAYLOAD_TX_SINGLE = 32_800
ANNOUNCE_PAYLOAD_TLS_SINGLE = 32_768
REVOKE_PAYLOAD_SINGLE = 16_329
REVOKE_PAYLOAD_DUAL = 32_553

M_WITHDRAW_LEN = 96
M_REVOKE_LEN = 104
ANNOUNCEMENT_TX_LEN = 214
ANNOUNCEMENT_TLS_LEN = 182
ENVELOPE_LEN = 16_360  # revoke_ref 32 + M_revoke 104 + revocation_sig 16224

# canonical_announcement / tls_announcement 的 flags 与 revoke_ref 偏移
# （两表尾部布局相同：flags 在 149，revoke_ref 在 150..182/182..214）。
ANN_FLAGS_OFFSET = 149
ANN_REVOKE_REF_OFFSET_TX = 182
ANN_REVOKE_REF_OFFSET_TLS = 150

LAYER_TX = 0x01
LAYER_TLS = 0x02

KIND_REVOKE = 0x01
KIND_WITHDRAW = 0x03

# 域标签（F212）：revoke_ref = SHA3-256("QAM/v7/revoke-ref" ‖ 0x00 ‖
# fp ‖ M_revoke)，M_revoke 不含签名。
DOMAIN_REVOKE_REF = b"QAM/v7/revoke-ref"


@dataclass(frozen=True)
class AnnounceVerifyResult:
    """数据输出验签结果。``valid=False`` 表示签名/结构无效；
    ``single_sig_emergency`` 为 True 时表示走了单签应急路径（须附
    有效应急信封）。缺公钥时函数抛 ``ValueError``，不返回本结果。"""

    valid: bool
    reason: str = ""
    kind: str = ""  # "withdraw" / "announce" / "revoke"
    sig_count: int = 0
    single_sig_emergency: bool = False


# ---------------------------------------------------------------------------
# 被签消息构造

def build_m_withdraw(chain_fingerprint: bytes, seq: int, ann_id: bytes,
                     timestamp: int) -> bytes:
    """M_withdraw（96 B，F256）。"""
    if len(chain_fingerprint) != 32 or len(ann_id) != 32:
        raise ValueError("chain_fingerprint and ann_id must be 32 bytes")
    return (
        CTX_KEYMGMT + b"\x00" + chain_fingerprint + bytes([KIND_WITHDRAW])
        + struct.pack("<Q", seq) + ann_id + struct.pack("<Q", timestamp)
    )


def build_m_revoke(chain_fingerprint: bytes, seq: int,
                   revoked_fingerprint: bytes, revoke_seq: int,
                   timestamp: int) -> bytes:
    """M_revoke（104 B，F258）。"""
    if len(chain_fingerprint) != 32 or len(revoked_fingerprint) != 32:
        raise ValueError(
            "chain_fingerprint and revoked_fingerprint must be 32 bytes")
    payload = revoked_fingerprint + struct.pack("<Q", revoke_seq)
    return (
        CTX_KEYMGMT + b"\x00" + chain_fingerprint + bytes([KIND_REVOKE])
        + struct.pack("<Q", seq) + payload + struct.pack("<Q", timestamp)
    )


def build_m_release_ann(chain_fingerprint: bytes,
                        canonical_announcement: bytes) -> bytes:
    """M_release_ann = "QAM/v7/announce" ‖ 0x00 ‖ fp ‖ 公告（214 B）。"""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    if len(canonical_announcement) != ANNOUNCEMENT_TX_LEN:
        raise ValueError(
            f"canonical_announcement must be {ANNOUNCEMENT_TX_LEN} B")
    return CTX_ANNOUNCE + b"\x00" + chain_fingerprint + canonical_announcement


def build_m_tls_ann(chain_fingerprint: bytes,
                    tls_announcement: bytes) -> bytes:
    """M_tls_ann = "QAM/v7/tls-ann" ‖ 0x00 ‖ fp ‖ 公告（182 B）。"""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    if len(tls_announcement) != ANNOUNCEMENT_TLS_LEN:
        raise ValueError(
            f"tls_announcement must be {ANNOUNCEMENT_TLS_LEN} B")
    return CTX_TLS_ANN + b"\x00" + chain_fingerprint + tls_announcement


def build_canonical_announcement(*, version: int = 2, level: int = 1,
                                 seq: int = 1, h_l2: int = 0,
                                 anchor_hash: bytes = bytes(32),
                                 h_start: int = 0, h_end: int = 0,
                                 pkg_hash: bytes = bytes(32),
                                 evidence_hash: bytes = bytes(32),
                                 notice_blocks: int = 86_400,
                                 upgrade_blocks: int = 40_320,
                                 flags: int = 0,
                                 l3_signal_hash: bytes = bytes(32),
                                 revoke_ref: bytes = bytes(32)) -> bytes:
    """canonical_announcement（214 B，§15.4 L2 公告细则 v2 布局）。

    字段顺序：version uint32le ‖ level uint8 ‖ seq uint64le ‖ H_L2
    uint64le ‖ anchor_hash 32 B ‖ H_start uint64le ‖ H_end uint64le ‖
    pkg_hash 32 B ‖ evidence_hash 32 B ‖ notice_blocks uint64le ‖
    upgrade_blocks uint64le ‖ flags uint8 ‖ l3_signal_hash 32 B ‖
    revoke_ref 32 B。仅供测试/构造向量用；链上解析不依赖本函数。
    """
    for name, value in (("anchor_hash", anchor_hash),
                        ("pkg_hash", pkg_hash),
                        ("evidence_hash", evidence_hash),
                        ("l3_signal_hash", l3_signal_hash),
                        ("revoke_ref", revoke_ref)):
        if len(value) != 32:
            raise ValueError(f"{name} must be 32 bytes")
    return (
        struct.pack("<I", version) + bytes([level]) + struct.pack("<Q", seq)
        + struct.pack("<Q", h_l2) + anchor_hash + struct.pack("<Q", h_start)
        + struct.pack("<Q", h_end) + pkg_hash + evidence_hash
        + struct.pack("<Q", notice_blocks) + struct.pack("<Q", upgrade_blocks)
        + bytes([flags]) + l3_signal_hash + revoke_ref
    )


def build_tls_announcement(*, version: int = 1, level: int = 1,
                           seq: int = 1, h_l2_tls: int = 0,
                           anchor_hash_tls: bytes = bytes(32),
                           h_start_tls: int = 0, h_end_tls: int = 0,
                           pkg_hash: bytes = bytes(32),
                           evidence_hash: bytes = bytes(32),
                           notice_blocks: int = 86_400,
                           upgrade_blocks: int = 40_320,
                           flags: int = 0,
                           revoke_ref: bytes = bytes(32)) -> bytes:
    """tls_announcement（182 B，§15.6 TLS 公告布局），字段顺序与交易层
    同形（无 l3_signal_hash 段）。"""
    for name, value in (("anchor_hash_tls", anchor_hash_tls),
                        ("pkg_hash", pkg_hash),
                        ("evidence_hash", evidence_hash),
                        ("revoke_ref", revoke_ref)):
        if len(value) != 32:
            raise ValueError(f"{name} must be 32 bytes")
    return (
        struct.pack("<I", version) + bytes([level]) + struct.pack("<Q", seq)
        + struct.pack("<Q", h_l2_tls) + anchor_hash_tls
        + struct.pack("<Q", h_start_tls) + struct.pack("<Q", h_end_tls)
        + pkg_hash + evidence_hash + struct.pack("<Q", notice_blocks)
        + struct.pack("<Q", upgrade_blocks) + bytes([flags]) + revoke_ref
    )


def compute_revoke_ref(chain_fingerprint: bytes, m_revoke: bytes) -> bytes:
    """revoke_ref = SHA3-256("QAM/v7/revoke-ref" ‖ 0x00 ‖ fp ‖ M_revoke)
   （F212；M_revoke 不含签名）。"""
    return hashlib.sha3_256(
        DOMAIN_REVOKE_REF + b"\x00" + chain_fingerprint + m_revoke).digest()


# ---------------------------------------------------------------------------
# 内部工具

def _verify_slh(public_key: bytes, message: bytes, signature: bytes,
                ctx: bytes) -> bool:
    """一次 SLH-DSA 验签；长度结构错返回 False（不抛错——调用方已把
    “缺钥”与“坏签”分开：缺钥抛错，坏签返回 False）。"""
    try:
        return bool(keys.verify(
            keys.ALG_SLH_DSA_SHAKE_192S, public_key, message, signature, ctx))
    except ValueError:
        return False


def _check_m_prefix(message: bytes, chain_fingerprint: bytes, kind: int,
                    ctx: bytes, expect_len: int) -> str | None:
    """M 的 ctx/分隔符/指纹/kind 前缀检查；返回错误原因或 None。"""
    if len(message) != expect_len:
        return f"message length {len(message)} != {expect_len}"
    if message[:len(ctx)] != ctx:
        return "message ctx prefix mismatch"
    if message[len(ctx)] != 0x00:
        return "message separator must be 0x00"
    if message[len(ctx) + 1:len(ctx) + 33] != chain_fingerprint:
        return "message chain_fingerprint mismatch"
    if message[len(ctx) + 33] != kind:
        return f"message kind must be 0x{kind:02X}"
    return None


def _parse_sigs(payload: bytes, sigs_offset: int, sig_count: int,
                single_len: int, dual_len: int,
                *, check_sig_count_byte: bool = True,
                sig_count_offset: int | None = None,
                envelope_expected: bool = True
                ) -> tuple[tuple[bytes, ...], bytes | None, str | None]:
    """切分 ``... ‖ sig_count ‖ sig_1 ‖ [sig_2] ‖ [envelope]`` 结构。

    ``sigs_offset`` 是 sig_1 的起始偏移；``sig_count`` 字节默认位于
    ``sigs_offset - 1``（0xB2/0xB5 的 ``M ‖ sig_count ‖ sig`` 布局），
    0xB3 的 sig_count 在载荷偏移 1 处（announcement 之前），此时传
    ``check_sig_count_byte=False``。``envelope_expected`` 为 True 时
    单签载荷的 sig_1 之后须跟 16,360 B 应急信封（0xB2/0xB3）；为
    False 时单签无信封（0xB5——单签吊销本身生效，F284）。返回
    ``(sigs, envelope_or_None, error_or_None)``。
    """
    if len(payload) not in (single_len, dual_len):
        return (), None, (
            f"payload length {len(payload)} not in "
            f"({single_len}, {dual_len})")
    if check_sig_count_byte:
        off = sig_count_offset if sig_count_offset is not None \
            else sigs_offset - 1
        if payload[off] != sig_count:
            return (), None, (
                f"sig_count byte {payload[off]} inconsistent with payload "
                f"length {len(payload)}")
    off = sigs_offset
    sig_1 = payload[off:off + SIG_LEN_SLH]
    off += SIG_LEN_SLH
    if sig_count == 1:
        if not envelope_expected:
            if off != len(payload):
                return (), None, "payload has trailing bytes after sig_1"
            return (sig_1,), None, None
        envelope = payload[off:]
        if len(envelope) != ENVELOPE_LEN:
            return (), None, (
                f"single-sig envelope length {len(envelope)} != "
                f"{ENVELOPE_LEN}")
        return (sig_1,), envelope, None
    sig_2 = payload[off:off + SIG_LEN_SLH]
    off += SIG_LEN_SLH
    if off != len(payload):
        return (), None, "payload has trailing bytes after sig_2"
    return (sig_1, sig_2), None, None


def _verify_envelope(envelope: bytes, chain_fingerprint: bytes,
                     backup_pk: bytes) -> tuple[bool, str]:
    """验证单签应急信封（F195/F258）：revoke_ref 须等于信封内 M_revoke
    的域标签哈希；M_revoke 须是有效的 kind 0x01 吊销消息；revocation_sig
    须是备用密钥在 ctx ``QAM/v7/keymgmt`` 下对 M_revoke 的有效签名；
    吊销须针对主密钥——最后一点本函数无法判定（不知道主密钥指纹），
    调用方须另行核对 M_revoke 的 payload 指纹等于主密钥指纹。"""
    if len(envelope) != ENVELOPE_LEN:
        return False, f"envelope length {len(envelope)} != {ENVELOPE_LEN}"
    revoke_ref, m_revoke = envelope[:32], envelope[32:32 + M_REVOKE_LEN]
    revocation_sig = envelope[32 + M_REVOKE_LEN:]
    if compute_revoke_ref(chain_fingerprint, m_revoke) != revoke_ref:
        return False, "envelope revoke_ref does not match M_revoke"
    err = _check_m_prefix(m_revoke, chain_fingerprint, KIND_REVOKE,
                          CTX_KEYMGMT, M_REVOKE_LEN)
    if err is not None:
        return False, f"envelope M_revoke invalid: {err}"
    if not _verify_slh(backup_pk, m_revoke, revocation_sig, CTX_KEYMGMT):
        return False, "envelope revocation_sig invalid"
    return True, ""


def _require_key(public_key: bytes | None, role: str) -> bytes:
    """缺钥即抛错（fail closed），绝不假装通过。"""
    if public_key is None:
        raise ValueError(
            f"missing {role} public key: cannot verify data-output "
            "signature without the announced public key (fail closed)")
    return public_key


# ---------------------------------------------------------------------------
# 0xB2 撤回

def verify_withdraw(payload: bytes, *, chain_fingerprint: bytes,
                    main_pk: bytes | None,
                    backup_pk: bytes | None) -> AnnounceVerifyResult:
    """验证 OP_WITHDRAW（0xB2）载荷的内嵌签名。

    双签（sig_count=2）：sig_1 = 主密钥、sig_2 = 备用密钥，须双双验证
    通过；任一公钥缺失抛 ``ValueError``。单签应急（sig_count=1）：
    sig_1 = acting main（备用密钥）+ 有效应急信封；``backup_pk`` 缺失
    抛 ``ValueError``（``main_pk`` 不需要）。
    """
    kind = "withdraw"
    if len(payload) not in (WITHDRAW_PAYLOAD_DUAL, WITHDRAW_PAYLOAD_SINGLE):
        return AnnounceVerifyResult(
            False,
            f"OP_WITHDRAW payload length {len(payload)} not in "
            f"({WITHDRAW_PAYLOAD_DUAL}, {WITHDRAW_PAYLOAD_SINGLE})", kind)
    sig_count = payload[M_WITHDRAW_LEN]
    if sig_count not in (1, 2):
        return AnnounceVerifyResult(
            False, f"OP_WITHDRAW sig_count must be 1 or 2, got {sig_count}",
            kind)
    m_withdraw = payload[:M_WITHDRAW_LEN]
    err = _check_m_prefix(m_withdraw, chain_fingerprint, KIND_WITHDRAW,
                          CTX_KEYMGMT, M_WITHDRAW_LEN)
    if err is not None:
        return AnnounceVerifyResult(
            False, f"OP_WITHDRAW M_withdraw invalid: {err}", kind)
    sigs, envelope, perr = _parse_sigs(
        payload, M_WITHDRAW_LEN + 1, sig_count,
        WITHDRAW_PAYLOAD_SINGLE, WITHDRAW_PAYLOAD_DUAL)
    if perr is not None:
        return AnnounceVerifyResult(False, perr, kind, sig_count)
    if sig_count == 2:
        main = _require_key(main_pk, "main")
        backup = _require_key(backup_pk, "backup")
        if not _verify_slh(main, m_withdraw, sigs[0], CTX_KEYMGMT):
            return AnnounceVerifyResult(
                False, "OP_WITHDRAW sig_1 (main) invalid", kind, 2)
        if not _verify_slh(backup, m_withdraw, sigs[1], CTX_KEYMGMT):
            return AnnounceVerifyResult(
                False, "OP_WITHDRAW sig_2 (backup) invalid", kind, 2)
        return AnnounceVerifyResult(True, "", kind, 2)
    backup = _require_key(backup_pk, "backup (acting main)")
    if not _verify_slh(backup, m_withdraw, sigs[0], CTX_KEYMGMT):
        return AnnounceVerifyResult(
            False, "OP_WITHDRAW sig_1 (acting main) invalid", kind, 1,
            True)
    assert envelope is not None
    ok, env_err = _verify_envelope(envelope, chain_fingerprint, backup)
    if not ok:
        return AnnounceVerifyResult(
            False, f"OP_WITHDRAW emergency envelope invalid: {env_err}",
            kind, 1, True)
    return AnnounceVerifyResult(True, "", kind, 1, True)


# ---------------------------------------------------------------------------
# 0xB3 公告

def _announce_tail_offsets(layer: int) -> tuple[int, int]:
    """(announcement 长度, revoke_ref 在 announcement 内的偏移)。"""
    if layer == LAYER_TX:
        return ANNOUNCEMENT_TX_LEN, ANN_REVOKE_REF_OFFSET_TX
    return ANNOUNCEMENT_TLS_LEN, ANN_REVOKE_REF_OFFSET_TLS


def verify_announce(payload: bytes, *, chain_fingerprint: bytes,
                    main_pk: bytes | None,
                    backup_pk: bytes | None) -> AnnounceVerifyResult:
    """验证 OP_ANNOUNCE（0xB3）载荷的内嵌签名。

    layer 0x01 = 交易层（公告 214 B，M_release_ann，ctx
    ``QAM/v7/announce``）；0x02 = TLS 层（公告 182 B，M_tls_ann，ctx
    ``QAM/v7/tls-ann``）。双签/单签应急的钥匙规则与
    :func:`verify_withdraw` 相同；另加 flags/revoke_ref 一致性：
    双签时 flags bit 0 须为 0 且 revoke_ref 全零；单签时 flags bit 0
    须为 1 且公告内 revoke_ref 须等于应急信封的 revoke_ref。
    """
    kind = "announce"
    if len(payload) < 2:
        return AnnounceVerifyResult(
            False, "OP_ANNOUNCE payload shorter than layer+sig_count", kind)
    layer, sig_count = payload[0], payload[1]
    if layer not in (LAYER_TX, LAYER_TLS):
        return AnnounceVerifyResult(
            False, f"OP_ANNOUNCE layer must be 0x01/0x02, got 0x{layer:02X}",
            kind)
    if sig_count not in (1, 2):
        return AnnounceVerifyResult(
            False, f"OP_ANNOUNCE sig_count must be 1 or 2, got {sig_count}",
            kind, sig_count)
    ann_len, revoke_off = _announce_tail_offsets(layer)
    if layer == LAYER_TX:
        want = (ANNOUNCE_PAYLOAD_TX_DUAL if sig_count == 2
                else ANNOUNCE_PAYLOAD_TX_SINGLE)
        ctx = CTX_ANNOUNCE
    else:
        want = (ANNOUNCE_PAYLOAD_TLS_DUAL if sig_count == 2
                else ANNOUNCE_PAYLOAD_TLS_SINGLE)
        ctx = CTX_TLS_ANN
    if len(payload) != want:
        return AnnounceVerifyResult(
            False,
            f"OP_ANNOUNCE payload length {len(payload)} != {want} "
            f"(layer 0x{layer:02X}, sig_count {sig_count})",
            kind, sig_count)
    announcement = payload[2:2 + ann_len]
    msg = ctx + b"\x00" + chain_fingerprint + announcement
    single_len = (ANNOUNCE_PAYLOAD_TX_SINGLE if layer == LAYER_TX
                  else ANNOUNCE_PAYLOAD_TLS_SINGLE)
    dual_len = (ANNOUNCE_PAYLOAD_TX_DUAL if layer == LAYER_TX
                else ANNOUNCE_PAYLOAD_TLS_DUAL)
    sigs, envelope, perr = _parse_sigs(
        payload, 2 + ann_len, sig_count, single_len, dual_len,
        check_sig_count_byte=False)
    if perr is not None:
        return AnnounceVerifyResult(False, perr, kind, sig_count)
    flags = announcement[ANN_FLAGS_OFFSET]
    revoke_ref = announcement[revoke_off:revoke_off + 32]
    if sig_count == 2:
        if flags & 0x01:
            return AnnounceVerifyResult(
                False,
                "OP_ANNOUNCE dual-signed but flags bit 0 "
                "(SINGLE_SIG_EMERGENCY) is set", kind, 2)
        if revoke_ref != bytes(32):
            return AnnounceVerifyResult(
                False,
                "OP_ANNOUNCE dual-signed but revoke_ref is not 32 zero "
                "bytes", kind, 2)
        main = _require_key(main_pk, "main")
        backup = _require_key(backup_pk, "backup")
        if not _verify_slh(main, msg, sigs[0], ctx):
            return AnnounceVerifyResult(
                False, "OP_ANNOUNCE sig_1 (main) invalid", kind, 2)
        if not _verify_slh(backup, msg, sigs[1], ctx):
            return AnnounceVerifyResult(
                False, "OP_ANNOUNCE sig_2 (backup) invalid", kind, 2)
        return AnnounceVerifyResult(True, "", kind, 2)
    if not flags & 0x01:
        return AnnounceVerifyResult(
            False,
            "OP_ANNOUNCE single-signed but flags bit 0 "
            "(SINGLE_SIG_EMERGENCY) is clear", kind, 1, True)
    backup = _require_key(backup_pk, "backup (acting main)")
    if not _verify_slh(backup, msg, sigs[0], ctx):
        return AnnounceVerifyResult(
            False, "OP_ANNOUNCE sig_1 (acting main) invalid", kind, 1, True)
    assert envelope is not None
    if revoke_ref != envelope[:32]:
        return AnnounceVerifyResult(
            False,
            "OP_ANNOUNCE revoke_ref != emergency envelope revoke_ref",
            kind, 1, True)
    ok, env_err = _verify_envelope(envelope, chain_fingerprint, backup)
    if not ok:
        return AnnounceVerifyResult(
            False, f"OP_ANNOUNCE emergency envelope invalid: {env_err}",
            kind, 1, True)
    return AnnounceVerifyResult(True, "", kind, 1, True)


# ---------------------------------------------------------------------------
# 0xB5 吊销

def verify_revoke(payload: bytes, *, chain_fingerprint: bytes,
                  issuer_pk: bytes | None,
                  cosigner_pk: bytes | None = None) -> AnnounceVerifyResult:
    """验证 OP_REVOKE（0xB5）载荷的内嵌签名（F284）。

    sig_count=1：sig_1 须是吊销签发者（备用密钥；主密钥自吊销时为自
    吊销者本人）的有效签名，单签吊销本身生效。sig_count=2：sig_1、
    sig_2 须分别是主、备发布密钥的有效签名（双签是加强，不是生效
    要件——但载荷声称双签时两份签名都须有效，否则载荷无效）。
    ``issuer_pk`` 缺失抛 ``ValueError``；双签时 ``cosigner_pk`` 缺失
    亦抛 ``ValueError``。吊销签发者权限（备用可吊销主、主不得吊销备、
    自吊销）须调用方按 M_revoke 的 payload 指纹另行核对——本函数只验
    签名本身，不判定权限。
    """
    kind = "revoke"
    if len(payload) not in (REVOKE_PAYLOAD_SINGLE, REVOKE_PAYLOAD_DUAL):
        return AnnounceVerifyResult(
            False,
            f"OP_REVOKE payload length {len(payload)} not in "
            f"({REVOKE_PAYLOAD_SINGLE}, {REVOKE_PAYLOAD_DUAL})", kind)
    sig_count = payload[M_REVOKE_LEN]
    if sig_count not in (1, 2):
        return AnnounceVerifyResult(
            False, f"OP_REVOKE sig_count must be 1 or 2, got {sig_count}",
            kind)
    m_revoke = payload[:M_REVOKE_LEN]
    err = _check_m_prefix(m_revoke, chain_fingerprint, KIND_REVOKE,
                          CTX_KEYMGMT, M_REVOKE_LEN)
    if err is not None:
        return AnnounceVerifyResult(
            False, f"OP_REVOKE M_revoke invalid: {err}", kind)
    sigs, _, perr = _parse_sigs(
        payload, M_REVOKE_LEN + 1, sig_count,
        REVOKE_PAYLOAD_SINGLE, REVOKE_PAYLOAD_DUAL,
        envelope_expected=False)
    if perr is not None:
        return AnnounceVerifyResult(False, perr, kind, sig_count)
    issuer = _require_key(issuer_pk, "issuer")
    if not _verify_slh(issuer, m_revoke, sigs[0], CTX_KEYMGMT):
        return AnnounceVerifyResult(
            False, "OP_REVOKE sig_1 (issuer) invalid", kind, sig_count)
    if sig_count == 2:
        cosigner = _require_key(cosigner_pk, "cosigner")
        if not _verify_slh(cosigner, m_revoke, sigs[1], CTX_KEYMGMT):
            return AnnounceVerifyResult(
                False, "OP_REVOKE sig_2 (cosigner) invalid", kind, 2)
    return AnnounceVerifyResult(True, "", kind, sig_count)
