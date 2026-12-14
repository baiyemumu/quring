"""应用层重放规则（F233 ② P2P / 重放部分）——Stage 3 lane 1 已实现。

对应草案：v7.13 §2.2 第 6 条（v6 重写版）。

规则摘要：
- 接收方按发送方维护 ``highest_seq`` + 长度 10,000 的 ``seen`` 窗口；
- 首次接触某发送方：接受任意 seq，但须签名有效且时间戳在 ±10 分钟内
  （10 分钟内重放的 gossip 内容是幂等的，按 txid / 块哈希去重）；
- 之后只接受 ``seq > highest_seq`` 或窗口内未见过的乱序 seq；
- 跳号超过 10,000 必须走重同步（带签名的 sync-request / sync-response），
  不得直接接受；
- ``last_seq`` 按（发送方，链）持久化，跨会话、跨重启有效；
- 0-RTT/PSK 关闭只消除 TLS 会话重放，不消除应用消息在新 TLS 会话里的
  重放——应用层重放防护与会话无关。

M_p2p = "QAM/v6/p2p" ‖ 0x00 ‖ chain_fingerprint ‖ msg_type ‖
sender_node_id ‖ seq ‖ timestamp ‖ payload（§2.2 第 2 条）。

窗口边界（实现约定，草案两处表述在恰好 ``highest_seq - 10,000`` 处
重叠——正文一处写窗口含该点、一处写该点要求重同步；本实现取
fail-closed 的一侧）：
- 向前：``seq - highest_seq > 10,000`` → 拒绝（须重同步）；
- 向后：``seq <= highest_seq - 10,000`` → 拒绝（须重同步）；
- 因此可接受的乱序区间是 ``highest_seq - 9,999 <= seq <= highest_seq``
  （含 ``highest_seq`` 本身在内共 10,000 个序号位，与
  ``P2P_SEEN_WINDOW_SIZE = 10,000`` 一致）。

``seen`` 淘汰规则（有界，写清）：``seen`` 只保留
``[highest_seq - 9,999, highest_seq]`` 区间内的 seq。每次
``highest_seq`` 前进时，删除所有 ``<= highest_seq - 10,000`` 的旧
条目；乱序接受时只加入区间内的 seq（区间外的 seq 不可能被接受，
故永不加入）。``seen`` 大小因此恒 ``<= 10,000``。

持久化说明：本类只管内存状态机。草案要求 ``last_seq`` 按
（发送方，链）持久化、跨会话跨重启有效——持久化由调用方负责：
调用方须在 ``highest_seq`` 变化后把 ``(sender_node_id,
chain_fingerprint, highest_seq)`` 写盘，并在重建
:class:`ReplayWindow` 后调用 :meth:`ReplayWindow.restore` 恢复。
未恢复的状态等同于首次接触（接受任意 seq），调用方不得把“未恢
复”误读为“对方 seq 合法”。

sync-request 线格式（实现定义——草案只规定 sync-request 含本方
``highest_seq`` + 时间戳并带签名，未定义线序列化；本格式只用于
本实现内部的双节点实测与测试，不得当成草案格式对外宣称）：::

    "QAMSRQ" (6 B) ‖ version 0x01 (1 B) ‖ chain_fingerprint (32 B)
    ‖ sender_node_id (32 B) ‖ highest_seq uint64le (8 B)
    ‖ timestamp uint64le (8 B) ‖ sig_len uint32le (4 B) ‖ signature

被签消息 M 按草案 §2.2 第 2 条的 M_p2p 形状：
``"QAM/v6/p2p" ‖ 0x00 ‖ chain_fingerprint ‖ msg_type ‖ sender_node_id
‖ seq ‖ timestamp ‖ payload``，其中 msg_type 取
``SYNC_REQUEST_MSG_TYPE = 0xF0``（实现指派值——草案未枚举
msg_type 取值，见 :mod:`qam_node.p2p.gossip` 的同款说明），
seq 取本方 ``highest_seq``（从未接触过对方时取 0），payload 为空。
签名算法为 ML-DSA-65，ctx ``QAM/v6/p2p``（F234：ML-DSA-65
0x0905 为唯一 live 轨道，SLH 轨道不通）。
"""

from __future__ import annotations

import hashlib
import struct
import time

from qam_node import config

# sync-request 线格式常量（实现定义，见模块 docstring）。
SYNC_REQUEST_MAGIC = b"QAMSRQ"
SYNC_REQUEST_VERSION = 0x01
SYNC_REQUEST_MSG_TYPE = 0xF0  # 实现指派：草案未枚举 msg_type 取值
SYNC_REQUEST_HEADER_LEN = 6 + 1 + 32 + 32 + 8 + 8 + 4  # 91 B

# 供自测引用的冻结常量重导出（值见 qam_node.config，来源见其 docstring）。
SEEN_WINDOW_SIZE: int = config.P2P_SEEN_WINDOW_SIZE
TIMESTAMP_TOLERANCE_SECONDS: int = config.P2P_REPLAY_TIMESTAMP_TOLERANCE_SECONDS


class ReplayWindow:
    """某发送方的重放防护状态（highest_seq + seen 窗口）。

    状态机（草案 §2.2 第 6 条 + 本模块 docstring 的边界约定）：
    首次接触接受任意 seq（时间戳仍须在 ±600 秒内）；之后只接受
    ``seq > highest_seq``（跳号 ≤ 10,000）或窗口内未见过的乱序 seq；
    其余一律返回 False，调用方须走重同步（:meth:`request_resync`）。
    """

    def __init__(self, sender_node_id: bytes) -> None:
        self.sender_node_id = sender_node_id
        self.highest_seq: int | None = None  # None = 尚未接触该发送方
        self._seen: set[int] = set()

    # -- introspection (tests / persistence) ------------------------------

    @property
    def seen(self) -> frozenset[int]:
        """当前 seen 窗口内容（只读快照；恒 <= 10,000 条）。"""
        return frozenset(self._seen)

    def restore(self, highest_seq: int, seen: set[int] | frozenset[int] = frozenset()) -> None:
        """从持久化状态恢复（调用方在重建窗口后调用）。

        ``highest_seq`` 须 >= 0；``seen`` 中超出
        ``[highest_seq - 9,999, highest_seq]`` 的条目会被丢弃（与
        :meth:`accept` 的淘汰规则一致）。恢复后窗口等同于从未重启过。
        """
        if highest_seq < 0:
            raise ValueError("highest_seq must be >= 0")
        self.highest_seq = highest_seq
        lo = highest_seq - (SEEN_WINDOW_SIZE - 1)
        self._seen = {s for s in seen if lo <= s <= highest_seq}

    # -- core ---------------------------------------------------------------

    def _prune(self) -> None:
        """淘汰规则：只保留 [highest_seq - 9,999, highest_seq] 内的 seq。"""
        if self.highest_seq is None:
            return
        lo = self.highest_seq - (SEEN_WINDOW_SIZE - 1)
        self._seen = {s for s in self._seen if s >= lo}

    def accept(self, seq: int, timestamp: int, now: int) -> bool:
        """判定一条消息是否接受。

        ``timestamp`` 须与本地时间 ``now`` 偏差在 ±10 分钟内
        （``config.P2P_REPLAY_TIMESTAMP_TOLERANCE_SECONDS`` = 600）；
        ``seq`` 须满足：首次接触接受任意 seq，之后只接受
        ``seq > highest_seq`` 或 seen 窗口内未见过的乱序 seq；
        跳号超过 10,000（``config.P2P_SEEN_WINDOW_SIZE``）返回 False，
        调用方须走重同步。被拒绝的消息不改变任何状态（时间戳越界、
        重放、跳号过大均不更新 ``highest_seq`` / ``seen``）。
        """
        # 时间戳检查先行：越界直接拒绝，不改状态。
        if abs(timestamp - now) > TIMESTAMP_TOLERANCE_SECONDS:
            return False
        if seq < 0:
            return False
        if self.highest_seq is None:
            # 首次接触：接受任意 seq（时间戳已验过）。
            self.highest_seq = seq
            self._seen = {seq}
            return True
        highest = self.highest_seq
        if seq > highest:
            # 向前跳号：超过 10,000 须重同步，不得直接接受。
            if seq - highest > SEEN_WINDOW_SIZE:
                return False
            self.highest_seq = seq
            self._seen.add(seq)
            self._prune()
            return True
        # seq <= highest：窗口内未见过的乱序接受；已见过是重放；
        # 窗口外（<= highest - 10,000）须重同步。
        if seq <= highest - SEEN_WINDOW_SIZE:
            return False
        if seq in self._seen:
            return False
        self._seen.add(seq)
        return True

    def apply_resync(self, seq: int, timestamp: int, now: int) -> bool:
        """验收一条 sync-response：置 ``highest_seq = 响应 seq`` 并清
        空 ``seen`` 窗口（草案 §2.2 第 6 条“重同步”段）。

        响应本身受时间戳 ±10 分钟约束；越界返回 False 且不改状态。
        ``seq`` 须 >= 0，否则返回 False。
        """
        if abs(timestamp - now) > TIMESTAMP_TOLERANCE_SECONDS:
            return False
        if seq < 0:
            return False
        self.highest_seq = seq
        self._seen = {seq}
        return True

    # -- sync-request --------------------------------------------------------

    def request_resync(
        self,
        *,
        secret_key: bytes | None = None,
        node_id: bytes | None = None,
        now: int | None = None,
        chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
    ) -> bytes:
        """构造带签名的 sync-request（含本方 ``highest_seq`` + 时间戳）。

        签名经 :mod:`qam_node.crypto`（ML-DSA-65，ctx ``QAM/v6/p2p``）
        完成；调用方须传入本方节点身份密钥 ``secret_key``（3,309 B
        签名长度由 ``crypto.keys`` 校验）与本方 ``node_id``（32 B，
        即签名的 sender_node_id——sync-request 的发送方是本方）。
        ``highest_seq`` 为 ``None``（从未接触过对方）时取 0。
        ``now`` 为空时取当前 Unix 秒。

        未传 ``secret_key`` / ``node_id`` 时抛 ``ValueError``——
        草案要求 sync-request 带签名，无签名的 sync-request 是无效
        的，本实现不构造也不发送（fail closed，不许假签）。
        线格式与被签消息见模块 docstring。
        """
        from qam_node.crypto import keys as _keys

        if secret_key is None or node_id is None:
            raise ValueError(
                "request_resync requires secret_key= and node_id=: "
                "a sync-request must be signed (draft §2.2 item 6); "
                "refusing to build an unsigned sync-request")
        if len(node_id) != 32:
            raise ValueError("node_id must be 32 bytes")
        if len(chain_fingerprint) != 32:
            raise ValueError("chain_fingerprint must be 32 bytes")
        timestamp = int(time.time()) if now is None else int(now)
        highest = self.highest_seq if self.highest_seq is not None else 0
        msg = build_sync_request_message(
            chain_fingerprint, node_id, highest, timestamp)
        signature = _keys.sign(
            _keys.ALG_ML_DSA_65, secret_key, msg, config.P2P_CTX_MLDSA)
        return serialize_sync_request(
            chain_fingerprint, node_id, highest, timestamp, signature)


def build_sync_request_message(
    chain_fingerprint: bytes,
    sender_node_id: bytes,
    highest_seq: int,
    timestamp: int,
) -> bytes:
    """sync-request 的被签消息 M（草案 §2.2 第 2 条 M_p2p 形状）。

    ``"QAM/v6/p2p" ‖ 0x00 ‖ chain_fingerprint ‖ msg_type(0xF0)
    ‖ sender_node_id ‖ seq(uint64le, = highest_seq)
    ‖ timestamp(uint64le) ‖ payload(空)``。
    """
    return (
        config.P2P_CTX_MLDSA
        + b"\x00"
        + chain_fingerprint
        + bytes([SYNC_REQUEST_MSG_TYPE])
        + sender_node_id
        + struct.pack("<Q", highest_seq)
        + struct.pack("<Q", timestamp)
        + b""
    )


def serialize_sync_request(
    chain_fingerprint: bytes,
    sender_node_id: bytes,
    highest_seq: int,
    timestamp: int,
    signature: bytes,
) -> bytes:
    """sync-request 线序列化（实现定义，见模块 docstring）。"""
    return (
        SYNC_REQUEST_MAGIC
        + bytes([SYNC_REQUEST_VERSION])
        + chain_fingerprint
        + sender_node_id
        + struct.pack("<Q", highest_seq)
        + struct.pack("<Q", timestamp)
        + struct.pack("<I", len(signature))
        + signature
    )


def parse_sync_request(data: bytes) -> dict:
    """解析 sync-request 线格式；结构错误抛 ``ValueError``。

    返回字段：``chain_fingerprint`` / ``sender_node_id`` /
    ``highest_seq`` / ``timestamp`` / ``signature`` / ``message``
    （重算的被签消息 M，可直接验签）。
    """
    if len(data) < SYNC_REQUEST_HEADER_LEN:
        raise ValueError(
            f"sync-request too short: {len(data)} B < "
            f"{SYNC_REQUEST_HEADER_LEN} B")
    if data[:6] != SYNC_REQUEST_MAGIC:
        raise ValueError("sync-request bad magic")
    if data[6] != SYNC_REQUEST_VERSION:
        raise ValueError(
            f"sync-request unsupported version: {data[6]}")
    off = 7
    chain_fingerprint = data[off:off + 32]
    off += 32
    sender_node_id = data[off:off + 32]
    off += 32
    (highest_seq,) = struct.unpack_from("<Q", data, off)
    off += 8
    (timestamp,) = struct.unpack_from("<Q", data, off)
    off += 8
    (sig_len,) = struct.unpack_from("<I", data, off)
    off += 4
    if len(data) != off + sig_len:
        raise ValueError(
            f"sync-request length mismatch: sig_len={sig_len}, "
            f"total={len(data)} B")
    signature = data[off:off + sig_len]
    return {
        "chain_fingerprint": chain_fingerprint,
        "sender_node_id": sender_node_id,
        "highest_seq": highest_seq,
        "timestamp": timestamp,
        "signature": signature,
        "message": build_sync_request_message(
            chain_fingerprint, sender_node_id, highest_seq, timestamp),
    }


def verify_sync_request(
    data: bytes,
    public_key: bytes,
    *,
    now: int | None = None,
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
) -> tuple[bool, dict | None]:
    """验签一条 sync-request。

    返回 ``(ok, fields)``：``ok`` 为 True 时 ``fields`` 是
    :func:`parse_sync_request` 的结果；否则 ``fields`` 为 None。
    检查顺序：结构 → 链指纹 → 签名长度（3,309 B，ML-DSA-65）→
    时间戳 ±600 秒 → ML-DSA-65 验签（ctx ``QAM/v6/p2p``）。
    任一步失败返回 ``(False, None)``，不抛异常（长度错误的公钥/
    签名是结构拒绝，同样返回 False——调用方不得把“验签失败”与
    “结构错误”混为一谈时，应用 :func:`parse_sync_request` 自行区分）。
    """
    from qam_node.crypto import keys as _keys

    try:
        fields = parse_sync_request(data)
    except ValueError:
        return False, None
    if fields["chain_fingerprint"] != chain_fingerprint:
        return False, None
    if len(fields["signature"]) != config.ML_DSA_65_SIGNATURE_BYTES:
        return False, None
    ts = fields["timestamp"]
    local_now = int(time.time()) if now is None else int(now)
    if abs(ts - local_now) > TIMESTAMP_TOLERANCE_SECONDS:
        return False, None
    try:
        ok = _keys.verify(
            _keys.ALG_ML_DSA_65, public_key, fields["message"],
            fields["signature"], config.P2P_CTX_MLDSA)
    except ValueError:
        return False, None
    return (bool(ok), fields if ok else None)


def sync_request_ticket(data: bytes) -> str:
    """sync-request 内容摘要（调试/日志用）：SHA3-256(线字节) 前 16 hex。"""
    return hashlib.sha3_256(data).hexdigest()[:16]
