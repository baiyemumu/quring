"""NODEID wire、验证与单槽去重（F233 ② P2P / NODEID 部分）。

对应草案：v7.24 §2.2 第 7 条、§5.2、§7 门槛 2。

规则摘要（用户 2026-12-07 拍板，v7.24 语义不变）：
- **不给 NODEID 加 seq 字段**；NODEID 的防重放靠 transcript_hash 绑定
  （跨会话）+ 本条逐字节去重（同会话内最近一条），不引入 seq / 时间戳字段；
- P2P 消息的 seq 规则（第 6 条）**不扩展到 NODEID**；
- 去重键是 ``(session, peer)``，每键**只有一个槽**，存最近一条
  **已接受** NODEID 的 ``SHA-384(wire)`` 摘要（与逐字节比对等价）；
- 处理顺序：**先查槽**——逐字节相同命中槽位直接丢弃，不验签、
  不改状态；未命中才跑完整检查（magic / version / 链指纹 /
  node_id == TLS 认证身份 / transcript_hash == 本会话 / ML-DSA
  签名），**全部通过才记录/覆盖槽位**，任一检查失败不占槽；
- 接受新 NODEID 无条件覆盖槽位（无 seq、无新旧比较；旧件在新件
  接受后再投不再被去重拦下，只受完整检查约束——草案明示的诚实边界）；
- 记录随会话结束丢弃（:meth:`NodeIdSessionDedup.drop_session`），
  不跨会话、不持久化、不跨重启。

并发与锁顺序（硬性约定）：
- :class:`NodeIdSessionDedup` 内部有一把锁，全部公开方法同步；
  查槽 → verify 回调 → 记录必须经
  :meth:`NodeIdSessionDedup.accept_if_valid` 在**同一临界区**完成，
  只给单个方法加锁保证不了这个原子性（两个并发同 wire 会双双
  未命中、双双验签、双双接受）；
- dedup 锁是**叶子锁**：持有期间不得获取任何其它锁，verify 回调
  不得回调 PeerManager / GossipNode / dedup 自身（回调只做纯验证，
  如 :func:`verify_nodeid_wire`）；调用方不得在持有自己的锁
  （如 ``PeerManager._lock``）时调用 dedup 方法，登记 peer 等
  后续动作在 accept 返回、dedup 锁释放之后做。

历史注记：旧的全局单槽 ``NodeIdDedup``（无 session/peer 键、
未全查即记录）已删除——它会让未验证 payload 占槽并跨会话串扰，
与 v7.24 语义不符，不得再引入。无 session context 的 NODEID
一律 fail-closed 丢弃（见 :mod:`qam_node.p2p.gossip`）。
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Callable

from qam_node.crypto import keys as _keys

# NODEID wire v1 (draft §2.2 item 7; same layout as the MVP handshake
# prototype handshake (not included)): 119-byte header + ML-DSA-65 sig.
NODEID_MAGIC = b"QNID"
NODEID_VERSION = 1
NODEID_HEADER_LEN = 119  # 4 magic + 1 ver + 32 fp + 32 node_id + 48 thash + 2 sig_len
NODEID_CTX = b"QAM/v6/nodeid"


def build_nodeid_wire(chain_fingerprint: bytes, node_id: bytes,
                      transcript_hash: bytes,
                      secret_key: bytes) -> bytes:
    """Build+sign this node's NODEID for one TLS session.

    M_nodeid = ``"QAM/v6/nodeid" || 0x00 || chain_fingerprint ||
    node_id || transcript_hash`` signed under ctx ``QAM/v6/nodeid``
    (draft §2.2 items 2+7). No seq / timestamp field, ever.
    """
    if len(chain_fingerprint) != 32 or len(node_id) != 32:
        raise ValueError("fingerprint and node_id must be 32 bytes")
    if len(transcript_hash) != 48:
        raise ValueError("transcript_hash must be 48 bytes (SHA-384)")
    m = NODEID_CTX + b"\x00" + chain_fingerprint + node_id + transcript_hash
    sig = _keys.sign(_keys.ALG_ML_DSA_65, secret_key, m, NODEID_CTX)
    header = (NODEID_MAGIC + bytes([NODEID_VERSION]) + chain_fingerprint
              + node_id + transcript_hash
              + len(sig).to_bytes(2, "big"))
    assert len(header) == NODEID_HEADER_LEN
    return header + sig


def verify_nodeid_wire(wire: bytes, *, chain_fingerprint: bytes,
                       peer_node_id: bytes, peer_public_key: bytes,
                       transcript_hash: bytes) -> str | None:
    """All draft §2.2 item 7 checks; None = accept, else reason.

    Checks, in order: structure/magic/version, chain fingerprint,
    node_id == TLS-authenticated peer node_id (itself
    SHA3-256(0x03 || peer RPK), enforced by the transport), transcript
    binding to *this* session, ML-DSA signature under ctx
    ``QAM/v6/nodeid`` with the peer RPK. Pure function (no state, no
    locks): pass it as the verify callback to
    :meth:`NodeIdSessionDedup.accept_if_valid` so check-slot →
    verify → record is one critical section.
    """
    if len(wire) < NODEID_HEADER_LEN:
        return f"NODEID too short: {len(wire)} B"
    if wire[:4] != NODEID_MAGIC:
        return "NODEID bad magic"
    if wire[4] != NODEID_VERSION:
        return f"NODEID bad version {wire[4]}"
    sig_len = int.from_bytes(wire[117:119], "big")
    if len(wire) != NODEID_HEADER_LEN + sig_len:
        return "NODEID length mismatch"
    if wire[5:37] != chain_fingerprint:
        return "NODEID chain fingerprint mismatch"
    if wire[37:69] != peer_node_id:
        return "NODEID node_id != TLS-authenticated peer node_id"
    if wire[69:117] != transcript_hash:
        return "NODEID transcript_hash != this session transcript hash"
    m = (NODEID_CTX + b"\x00" + chain_fingerprint + peer_node_id
         + transcript_hash)
    try:
        ok = _keys.verify(_keys.ALG_ML_DSA_65, peer_public_key, m,
                          wire[NODEID_HEADER_LEN:], NODEID_CTX)
    except ValueError:
        ok = False
    if not ok:
        return "NODEID ML-DSA signature invalid (ctx QAM/v6/nodeid)"
    return None


@dataclass(frozen=True)
class NodeIdSessionContext:
    """Explicit session context a NODEID envelope is bound to.

    The transport / session layer that authenticated the peer builds
    this; the gossip handler refuses NODEID envelopes without one
    (fail closed, no dedup slot occupied). Fields:

    - ``session``: the session object itself — half of the dedup key
      ``(session, peer)``; identity semantics (a fresh object per TLS
      session, dropped via ``drop_nodeid_session`` at session end);
    - ``peer_node_id``: TLS-authenticated peer node_id (32 B);
    - ``peer_public_key``: TLS-authenticated peer ML-DSA-65 RPK
      (1,952 B; must satisfy ``peer_node_id ==
      SHA3-256(0x03 || peer_public_key)``, checked by the handler);
    - ``transcript_hash``: this session's SHA-384 transcript hash
      (48 B) the NODEID signature binds to.

    Construction deliberately does not validate lengths: the handler
    validates and discards (fail closed) instead of raising into the
    transport, so a malformed context can never occupy a slot.
    """

    session: object
    peer_node_id: bytes
    peer_public_key: bytes
    transcript_hash: bytes


class NodeIdOutcome(str, Enum):
    """Outcome of :meth:`NodeIdSessionDedup.accept_if_valid`."""

    ACCEPTED = "accepted"    # full checks passed; slot recorded/overwritten
    DUPLICATE = "duplicate"  # byte-identical to slot; dropped, not verified
    REJECTED = "rejected"    # a check failed; slot untouched


@dataclass(frozen=True)
class NodeIdAcceptResult:
    """Result of the atomic check-verify-record.

    ``reason`` is set only for ``REJECTED`` (the verify callback's
    rejection string)."""

    outcome: NodeIdOutcome
    reason: str | None = None

    @property
    def accepted(self) -> bool:
        return self.outcome is NodeIdOutcome.ACCEPTED

    @property
    def duplicate(self) -> bool:
        return self.outcome is NodeIdOutcome.DUPLICATE

    @property
    def rejected(self) -> bool:
        return self.outcome is NodeIdOutcome.REJECTED


class NodeIdSessionDedup:
    """Single-slot NODEID dedup keyed by ``(session, peer)``.

    Draft §2.2 item 7: per (TLS session, peer) exactly one slot holding
    the digest ``SHA-384(wire)`` of the most recently *accepted*
    NODEID. A byte-identical re-delivery hits the slot and is dropped
    without re-verifying; any other accepted NODEID overwrites the
    slot unconditionally (no seq, no new/old comparison). Records die
    with the session: :meth:`drop_session` on disconnect, never
    persisted.

    Thread-safe: every public method takes the internal lock, and
    :meth:`accept_if_valid` performs check-slot → verify → record in
    one critical section, so concurrent deliveries of the same wire
    yield exactly one ``accepted`` and ``duplicate`` for the rest
    (verify runs once). The internal lock is a **leaf lock** (see
    module docstring): the verify callback must be pure validation
    and must not call back into the dedup, the PeerManager, or the
    GossipNode, and callers must not hold their own locks while
    calling in.

    ``session`` objects are dict keys: use objects with identity
    hash/equality (the default), one per TLS session.
    """

    def __init__(self) -> None:
        self._slots: dict[tuple[object, bytes], bytes] = {}
        self._lock = threading.Lock()

    def accept_if_valid(
            self, session: object, peer_node_id: bytes, wire: bytes,
            verify: Callable[[], str | None]) -> NodeIdAcceptResult:
        """Atomically check the slot, verify, and record on success.

        In one critical section: if ``wire`` is byte-identical to the
        ``(session, peer_node_id)`` slot, return ``duplicate`` without
        calling ``verify``; else call ``verify()`` (None = all checks
        passed, a string = rejection reason) and only on success
        record/overwrite the slot and return ``accepted``; on
        rejection return ``rejected`` with the reason and leave the
        slot untouched. An exception from ``verify`` propagates with
        the slot untouched.

        ``verify`` runs under the dedup leaf lock: it must be pure
        (e.g. :func:`verify_nodeid_wire` over pre-bound locals) and
        must not call back into this dedup, the PeerManager, or the
        GossipNode.
        """
        peer = bytes(peer_node_id)
        digest = hashlib.sha384(bytes(wire)).digest()
        with self._lock:
            if self._slots.get((session, peer)) == digest:
                return NodeIdAcceptResult(NodeIdOutcome.DUPLICATE)
            reason = verify()
            if reason is not None:
                return NodeIdAcceptResult(NodeIdOutcome.REJECTED, reason)
            self._slots[(session, peer)] = digest
            return NodeIdAcceptResult(NodeIdOutcome.ACCEPTED)

    def is_duplicate(self, session: object, peer_node_id: bytes,
                     wire: bytes) -> bool:
        """True iff ``wire`` is byte-identical to the slot's NODEID.

        Check-only: does not record (a NODEID that then fails
        verification must not pollute the slot). Prefer
        :meth:`accept_if_valid` for the receive path — a separate
        check-then-record sequence is not atomic under concurrency.
        """
        digest = hashlib.sha384(bytes(wire)).digest()
        with self._lock:
            return self._slots.get((session, bytes(peer_node_id))) == digest

    def record_accepted(self, session: object, peer_node_id: bytes,
                        wire: bytes) -> None:
        """Overwrite the (session, peer) slot with this accepted NODEID,
        regardless of content age (no seq comparison).

        Low-level: the caller must already have run the full checks.
        Prefer :meth:`accept_if_valid`, which makes check-verify-record
        atomic; this exists for tests and pre-verified paths.
        """
        digest = hashlib.sha384(bytes(wire)).digest()
        with self._lock:
            self._slots[(session, bytes(peer_node_id))] = digest

    def drop_session(self, session: object) -> None:
        """Discard every slot for ``session`` (session end). Safe to
        call concurrently with checks/records: iteration and deletion
        happen under the lock, so no ``RuntimeError`` from a dict
        changing size mid-iteration."""
        with self._lock:
            for key in [k for k in self._slots if k[0] is session]:
                del self._slots[key]

    def __len__(self) -> int:
        with self._lock:
            return len(self._slots)
