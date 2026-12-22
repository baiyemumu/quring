"""§15 chain-state derivation (2026-12-12 migration drill wiring).

Scans a block list (the node's current best chain, or a side-branch
ancestry) for OP_ANNOUNCE (0xB3) / OP_WITHDRAW (0xB2) / OP_REVOKE
(0xB5) data outputs and derives the §15 migration state as a pure
function of that chain (draft §15.4 "公告状态上链", F167/F198/F200/
F240/F284): reorgs need no cache invalidation — re-derive from the
new best chain and the state follows the chain.

Rules applied, in chain order:
- An announcement is a candidate iff ``migration.inject_announce``
  (tx layer) / ``inject_announce_tls`` (TLS layer) accepts it:
  on-chain dual signatures (or single-sig emergency + envelope),
  pure-function heights, seq in [1, 3], freshness
  ``H_L2 <= h_inc <= H_L2 + freshness_window``, and
  ``anchor_hash == block_hash(H_L2)`` on THIS chain.  A bad
  announcement output does NOT invalidate its block (draft §15.4
  (d): it simply never takes effect); it is recorded in
  ``rejected`` with the reason.
- Single-sig emergency additionally requires the envelope's
  M_revoke to revoke the MAIN release key (announce.py leaves that
  check to the caller; here it is enforced).
- A replacement (higher seq than the current winner) is a candidate
  only if ``migration.replacement_valid`` passes against the winner
  at its inclusion point (on-chain before winner H_start, its own
  H_cut <= winner H_start, F240).  Same-seq conflicts resolve by
  ``resolve_conflict`` (dual beats single, then smallest ann_id).
- A withdrawal takes effect iff its signatures verify (dual, or
  single-sig emergency revoking main), it names a known candidate
  ann_id, and ``h_w <= H_cut`` of the withdrawn announcement.
  Withdrawing the winner re-derives the winner from the remaining
  candidates (the replaced announcement auto-restores, F200).
- OP_REVOKE records are verified (signature + permission matrix);
  effective revocations are reported (revoked fingerprint, minimum
  revoke_seq per F261).  Dual-signed revocations are accepted in
  either sig order: draft §2.1 OP_REVOKE layout says sig_1 = issuer
  (backup) while the F284 validity list says sig_1/sig_2 = main/
  backup — a draft contradiction flagged for v7.23 (F317); accepting
  either order never accepts an unsigned revocation.

No effective announcement => no H_start/H_end exist yet: the phase
is ``pre-announcement`` at every height, coinbase stays ML-DSA-only
and R-FREEZE never activates.  (The 126,720 / 645,120 constants in
crypto.keys are the H_L2 = 0 example offsets, not absolute
consensus heights — see v7.23 F317.)

Release public keys are injected by the caller (genesis-announcement
channel in production; drill keys in regtest).  Without both keys no
announcement can take effect (fail closed, recorded in ``rejected``).
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from qam_node.validation import announce as _ann
from qam_node.validation import migration as _mig

TAG_BIND = 0xB1
TAG_WITHDRAW = 0xB2
TAG_ROTATE = 0xB4
TAG_ANNOUNCE = 0xB3
TAG_REVOKE = 0xB5

# Sentinel "no migration scheduled" height for validation callers
# that need an int: far beyond any reachable height.
NO_MIGRATION_HEIGHT = (1 << 63) - 1


@dataclass(frozen=True)
class RejectedItem:
    height: int
    kind: str          # "announce" / "withdraw" / "revoke"
    reason: str


@dataclass(frozen=True)
class Revocation:
    height: int
    revoked_fingerprint: bytes
    issuer_fingerprint: bytes
    revoke_seq: int
    seq: int


@dataclass(frozen=True)
class Binding:
    """One OP_BIND identity binding (draft §15.6)."""
    node_id: bytes
    node_id_v2: bytes
    height: int


@dataclass(frozen=True)
class Rotation:
    """One OP_ROTATE completion record (draft §15.2 F219/F220)."""
    old_digest: bytes
    new_digest: bytes | None
    declare_height: int | None
    complete_height: int      # finalize/atomic inclusion height
    death_height: int         # complete_height + 5 (6 confirmations)


@dataclass
class Section15State:
    """Derived §15 state for one chain (tx layer winner drives
    R-FREEZE / coinbase matrix; TLS layer tracked separately)."""

    winner: _mig.AnnounceRecord | None = None
    tls_winner: _mig.AnnounceRecord | None = None
    candidates: list[_mig.AnnounceRecord] = field(default_factory=list)
    tls_candidates: list[_mig.AnnounceRecord] = field(default_factory=list)
    withdrawn_ann_ids: set[bytes] = field(default_factory=set)
    revocations: list[Revocation] = field(default_factory=list)
    rejected: list[RejectedItem] = field(default_factory=list)
    tip_height: int = -1
    # OP_BIND / idbind (2026-12-12 wiring)
    bindings: dict[bytes, Binding] = field(default_factory=dict)
    first_announce_h_l2: int | None = None   # H_L2^idbind (F241)
    first_announce_level: int | None = None
    # OP_ROTATE rotated set (2026-12-12 wiring)
    rotations: list[Rotation] = field(default_factory=list)
    _declares: dict[bytes, tuple[bytes, bytes, int]] = field(
        default_factory=dict)  # txid -> (old, new, height)
    # keymgmt seq monotonicity per signer fingerprint (F150)
    keymgmt_max_seq: dict[bytes, int] = field(default_factory=dict)

    @property
    def h_start(self) -> int | None:
        return self.winner.h_start if self.winner else None

    @property
    def h_end(self) -> int | None:
        return self.winner.h_end if self.winner else None

    @property
    def h_cut(self) -> int | None:
        return self.winner.h_cut if self.winner else None

    def phase(self, height: int) -> str:
        """pre-announcement / announced / transition / frozen."""
        if self.winner is None:
            return "pre-announcement"
        if height < self.winner.h_start:
            return "announced"
        if height < self.winner.h_end:
            return "transition"
        return "frozen"

    def validation_heights(self) -> tuple[int, int]:
        """(h_start, h_end) ints for block/coinbase validation;
        NO_MIGRATION_HEIGHT when no announcement is effective."""
        if self.winner is None:
            return NO_MIGRATION_HEIGHT, NO_MIGRATION_HEIGHT
        return self.winner.h_start, self.winner.h_end

    def revoked_fingerprints(self) -> dict[bytes, int]:
        """revoked fp -> effective (minimum) revoke_seq, F261."""
        out: dict[bytes, int] = {}
        for r in self.revocations:
            cur = out.get(r.revoked_fingerprint)
            if cur is None or r.revoke_seq < cur:
                out[r.revoked_fingerprint] = r.revoke_seq
        return out

    @property
    def l3_first(self) -> bool:
        """L3 evidence/announcement before any L2 announcement:
        idbind conditional trust root fails, all mappings degrade
        to UNTRUSTED-L3 (draft F103/F126)."""
        return self.first_announce_level == 2

    def binding_trust(self, node_id: bytes) -> str:
        """TRUSTED / PROVISIONAL / UNTRUSTED-L3 / UNBOUND /
        PRE-ANNOUNCEMENT for one node_id at the current tip.

        Trusted iff a binding exists at height < H_L2^idbind
        (first announcement's H_L2, F241; the (H_L2, anchor_hash)
        pair is frozen by the announcement anchor check), it is
        the first binding for that node_id (first-bind wins), and
        it has 6 confirmations (tip >= height + 5, F93).  Before
        any announcement, bindings are recorded but not yet
        trustable (H_L2 unknown)."""
        binding = self.bindings.get(node_id)
        if binding is None:
            return "UNBOUND"
        if self.l3_first:
            return "UNTRUSTED-L3"
        if self.first_announce_h_l2 is None:
            return "PRE-ANNOUNCEMENT"
        if binding.height >= self.first_announce_h_l2:
            return "UNTRUSTED-LATE-BIND"
        if self.tip_height < binding.height + 5:
            return "PROVISIONAL"
        return "TRUSTED"

    def rotated_dead(self) -> dict[bytes, int]:
        """old_digest -> death height (first completed rotation;
        6 confirmations after finalize/atomic, F220).  Spending
        from or paying to a dead digest at height >= death height
        is invalid (input and output side)."""
        out: dict[bytes, int] = {}
        for r in self.rotations:
            cur = out.get(r.old_digest)
            if cur is None or r.death_height < cur:
                out[r.old_digest] = r.death_height
        return out

    def summary(self) -> dict:
        w = self.winner
        return {
            "phase_at_tip": self.phase(max(self.tip_height, 0)),
            "ann_id": w.ann_id.hex() if w else None,
            "level": w.level if w else None,
            "seq": w.seq if w else None,
            "single_sig_emergency": w.single_sig_emergency if w else None,
            "h_l2": w.h_l2 if w else None,
            "h_inc": w.h_inc if w else None,
            "h_start": self.h_start,
            "h_end": self.h_end,
            "h_cut": self.h_cut,
            "withdrawn_ann_ids": sorted(
                a.hex() for a in self.withdrawn_ann_ids),
            "revoked_fingerprints": {
                fp.hex(): seq
                for fp, seq in self.revoked_fingerprints().items()},
            "rejected": [
                {"height": r.height, "kind": r.kind, "reason": r.reason}
                for r in self.rejected],
            "bindings": {
                nid.hex(): {"node_id_v2": b.node_id_v2.hex(),
                            "height": b.height,
                            "trust": self.binding_trust(nid)}
                for nid, b in sorted(self.bindings.items())},
            "h_l2_idbind": self.first_announce_h_l2,
            "l3_first": self.l3_first,
            "rotated_dead": {
                d.hex(): h for d, h in sorted(self.rotated_dead().items())},
            "keymgmt_max_seq": {
                fp.hex(): seq
                for fp, seq in sorted(self.keymgmt_max_seq.items())},
        }


def _envelope_revoked_fingerprint(payload: bytes, kind: str) -> bytes | None:
    """Revoked-key fingerprint inside a single-sig emergency
    envelope, or None if the payload is not single-sig shaped.
    Envelope is the last 16,360 B: revoke_ref(32) || M_revoke(104)
    || sig; M_revoke payload fp is at M offset 56..88."""
    if len(payload) < _ann.ENVELOPE_LEN:
        return None
    env = payload[-_ann.ENVELOPE_LEN:]
    m_revoke = env[32:32 + _ann.M_REVOKE_LEN]
    return m_revoke[56:88]


def _parse_m_withdraw(payload: bytes) -> tuple[int, bytes] | None:
    """(seq, ann_id) from an OP_WITHDRAW payload, or None."""
    if len(payload) < _ann.M_WITHDRAW_LEN:
        return None
    m = payload[:_ann.M_WITHDRAW_LEN]
    (seq,) = struct.unpack_from("<Q", m, 48)
    return seq, m[56:88]


def _parse_m_revoke(payload: bytes) -> tuple[int, bytes, int] | None:
    """(seq, revoked_fp, revoke_seq) from an OP_REVOKE payload."""
    if len(payload) < _ann.M_REVOKE_LEN:
        return None
    m = payload[:_ann.M_REVOKE_LEN]
    (seq,) = struct.unpack_from("<Q", m, 48)
    revoked_fp = m[56:88]
    (revoke_seq,) = struct.unpack_from("<Q", m, 88)
    return seq, revoked_fp, revoke_seq


def derive_section15_state(blocks, block_hashes, *,
                           chain_fingerprint: bytes,
                           main_pk: bytes | None,
                           backup_pk: bytes | None,
                           params: _mig.Section15Params =
                           _mig.CONSENSUS_PARAMS,
                           verify_cache: dict | None = None
                           ) -> Section15State:
    """Derive §15 state from ``blocks`` (genesis-first; each block
    has ``.header.height`` and ``.transactions`` with ``.outputs``
    carrying ``.type_byte`` / ``.payload``) and their hashes.

    ``verify_cache`` (optional, caller-owned) memoises signature
    verification by payload hash so replay/reorg re-derivation does
    not re-verify SLH-DSA signatures for the same payload.
    """
    state = Section15State()
    if blocks:
        state.tip_height = blocks[-1].header.height
    hash_at = {b.header.height: h for b, h in zip(blocks, block_hashes)}
    main_fp = (_mig.public_key_fingerprint(main_pk)
               if main_pk is not None else None)
    backup_fp = (_mig.public_key_fingerprint(backup_pk)
                 if backup_pk is not None else None)

    def cached(key: bytes, fn):
        if verify_cache is None:
            return fn()
        ck = hashlib.sha3_256(key).digest()
        if ck not in verify_cache:
            verify_cache[ck] = fn()
        return verify_cache[ck]

    def winner_of(cands: list[_mig.AnnounceRecord]):
        live = [c for c in cands
                if c.ann_id not in state.withdrawn_ann_ids]
        return _mig.resolve_conflict(live)

    for block in blocks:
        height = block.header.height
        for tx in block.transactions:
            for out in tx.outputs:
                if out.type_byte == TAG_BIND:
                    _handle_bind(state, out.payload, height,
                                 chain_fingerprint, cached)
                elif out.type_byte == TAG_ROTATE:
                    _handle_rotate(state, out.payload, height, tx,
                                   chain_fingerprint)
                if out.type_byte == TAG_ANNOUNCE:
                    _handle_announce(
                        state, out.payload, height, hash_at,
                        chain_fingerprint, main_pk, backup_pk, main_fp,
                        params, cached, winner_of)
                elif out.type_byte == TAG_WITHDRAW:
                    _handle_withdraw(
                        state, out.payload, height, chain_fingerprint,
                        main_pk, backup_pk, main_fp, backup_fp, cached)
                elif out.type_byte == TAG_REVOKE:
                    _handle_revoke(
                        state, out.payload, height, chain_fingerprint,
                        main_pk, backup_pk, main_fp, backup_fp, cached)
    state.winner = winner_of(state.candidates)
    state.tls_winner = winner_of(state.tls_candidates)
    return state


def _handle_announce(state, payload, height, hash_at, fp, main_pk,
                     backup_pk, main_fp, params, cached, winner_of):
    layer = payload[0] if payload else None
    if layer not in (_ann.LAYER_TX, _ann.LAYER_TLS):
        state.rejected.append(RejectedItem(
            height, "announce", f"unknown layer {layer!r}"))
        return
    # Anchor: hash at H_L2 on this chain; unknown height => the
    # announcement cannot be anchored here (never effective).
    try:
        if layer == _ann.LAYER_TX:
            parsed = _mig.parse_canonical_announcement(
                payload[2:2 + _ann.ANNOUNCEMENT_TX_LEN])
            h_l2 = parsed["h_l2"]
        else:
            parsed = _mig.parse_tls_announcement(
                payload[2:2 + _ann.ANNOUNCEMENT_TLS_LEN])
            h_l2 = parsed["h_l2_tls"]
    except (ValueError, IndexError) as e:
        state.rejected.append(RejectedItem(
            height, "announce", f"unparseable announcement: {e}"))
        return
    anchor = hash_at.get(h_l2)
    if anchor is None:
        state.rejected.append(RejectedItem(
            height, "announce",
            f"H_L2 {h_l2} not on this chain (tip "
            f"{state.tip_height}); anchor cannot be verified"))
        return
    if main_pk is None or backup_pk is None:
        state.rejected.append(RejectedItem(
            height, "announce",
            "release public keys not configured; announcement "
            "cannot take effect (fail closed)"))
        return

    def _inject():
        if layer == _ann.LAYER_TX:
            return _mig.inject_announce(
                payload, chain_fingerprint=fp, main_pk=main_pk,
                backup_pk=backup_pk, h_inc=height,
                anchor_hash_at_h_l2=anchor, params=params)
        return _mig.inject_announce_tls(
            payload, chain_fingerprint=fp, main_pk=main_pk,
            backup_pk=backup_pk, h_inc=height,
            anchor_hash_at_h_l2_tls=anchor, params=params)

    res = cached(b"announce" + payload + anchor +
                 f"|{height}|{params!r}".encode(), _inject)
    if not res.valid:
        state.rejected.append(RejectedItem(height, "announce", res.reason))
        return
    record = res.record
    assert record is not None
    if record.single_sig_emergency:
        revoked_fp = _envelope_revoked_fingerprint(payload, "announce")
        if revoked_fp != main_fp:
            state.rejected.append(RejectedItem(
                height, "announce",
                "single-sig emergency envelope does not revoke the "
                "main release key"))
            return
    cands = (state.candidates if layer == _ann.LAYER_TX
             else state.tls_candidates)
    if any(c.ann_id == record.ann_id for c in cands):
        state.rejected.append(RejectedItem(
            height, "announce", "duplicate ann_id already on chain"))
        return
    current = winner_of(cands)
    if current is not None and record.seq > current.seq:
        ok, reason = _mig.replacement_valid(record, current)
        if not ok:
            state.rejected.append(RejectedItem(
                height, "announce", f"replacement invalid: {reason}"))
            return
    cands.append(record)
    if layer == _ann.LAYER_TX and state.first_announce_h_l2 is None:
        state.first_announce_h_l2 = record.h_l2
        state.first_announce_level = record.level


def _handle_withdraw(state, payload, height, fp, main_pk, backup_pk,
                     main_fp, backup_fp, cached):
    parsed = _parse_m_withdraw(payload)
    if parsed is None:
        state.rejected.append(RejectedItem(
            height, "withdraw", "payload shorter than M_withdraw"))
        return
    _seq, ann_id = parsed
    target = None
    for c in state.candidates + state.tls_candidates:
        if c.ann_id == ann_id:
            target = c
            break
    if target is None:
        state.rejected.append(RejectedItem(
            height, "withdraw",
            "withdrawal names unknown ann_id (no such candidate "
            "announcement earlier on this chain)"))
        return
    if ann_id in state.withdrawn_ann_ids:
        state.rejected.append(RejectedItem(
            height, "withdraw", "announcement already withdrawn"))
        return
    if main_pk is None or backup_pk is None:
        state.rejected.append(RejectedItem(
            height, "withdraw",
            "release public keys not configured; withdrawal cannot "
            "take effect (fail closed)"))
        return
    res = cached(b"withdraw" + payload, lambda: _ann.verify_withdraw(
        payload, chain_fingerprint=fp, main_pk=main_pk,
        backup_pk=backup_pk))
    if not res.valid:
        state.rejected.append(RejectedItem(height, "withdraw", res.reason))
        return
    if res.single_sig_emergency:
        revoked_fp = _envelope_revoked_fingerprint(payload, "withdraw")
        if revoked_fp != main_fp:
            state.rejected.append(RejectedItem(
                height, "withdraw",
                "single-sig emergency envelope does not revoke the "
                "main release key"))
            return
    seq = _seq
    signers = ((backup_fp,) if res.single_sig_emergency
               else (main_fp, backup_fp))
    for signer_fp in signers:
        if signer_fp is not None and seq <= state.keymgmt_max_seq.get(
                signer_fp, 0):
            state.rejected.append(RejectedItem(
                height, "withdraw",
                f"keymgmt seq {seq} not monotonic for signer "
                f"{signer_fp.hex()[:16]}.. (max seen "
                f"{state.keymgmt_max_seq.get(signer_fp, 0)}); "
                "per-signer global monotonic seq required (F150)"))
            return
    if not _mig.withdraw_effective(height, target.h_cut):
        state.rejected.append(RejectedItem(
            height, "withdraw",
            f"withdrawal inclusion height h_w={height} > H_cut "
            f"{target.h_cut}; announcement can no longer be "
            "withdrawn (F200)"))
        return
    state.withdrawn_ann_ids.add(ann_id)
    for signer_fp in signers:
        if signer_fp is not None:
            state.keymgmt_max_seq[signer_fp] = max(
                seq, state.keymgmt_max_seq.get(signer_fp, 0))


def _handle_revoke(state, payload, height, fp, main_pk, backup_pk,
                   main_fp, backup_fp, cached):
    parsed = _parse_m_revoke(payload)
    if parsed is None:
        state.rejected.append(RejectedItem(
            height, "revoke", "payload shorter than M_revoke"))
        return
    seq, revoked_fp, revoke_seq = parsed
    if main_pk is None or backup_pk is None:
        state.rejected.append(RejectedItem(
            height, "revoke",
            "release public keys not configured; revocation cannot "
            "take effect (fail closed)"))
        return
    sig_count = payload[_ann.M_REVOKE_LEN] if len(payload) > \
        _ann.M_REVOKE_LEN else 0
    # Determine issuer by signature: sig_1 must verify under the
    # issuer key; dual also needs the other key (either order, see
    # module docstring on the draft contradiction).
    issuer = None
    for role, pk, role_fp in (("backup", backup_pk, backup_fp),
                              ("main", main_pk, main_fp)):
        if sig_count == 1:
            res = cached(b"revoke1" + payload + pk,
                         lambda pk=pk: _ann.verify_revoke(
                             payload, chain_fingerprint=fp, issuer_pk=pk))
        elif sig_count == 2:
            other = main_pk if role == "backup" else backup_pk
            res = cached(b"revoke2" + payload + pk,
                         lambda pk=pk, other=other: _ann.verify_revoke(
                             payload, chain_fingerprint=fp, issuer_pk=pk,
                             cosigner_pk=other))
        else:
            res = None
        if res is not None and res.valid:
            issuer = (role, role_fp)
            break
    if issuer is None:
        state.rejected.append(RejectedItem(
            height, "revoke",
            "OP_REVOKE signature does not verify under main or "
            "backup release key"))
        return
    ok, reason = _mig.check_revoke_permission(
        revoked_fingerprint=revoked_fp, issuer_fingerprint=issuer[1],
        main_fingerprint=main_fp, backup_fingerprint=backup_fp)
    if not ok:
        state.rejected.append(RejectedItem(height, "revoke", reason))
        return
    if seq <= state.keymgmt_max_seq.get(issuer[1], 0):
        state.rejected.append(RejectedItem(
            height, "revoke",
            f"keymgmt seq {seq} not monotonic for issuer "
            f"{issuer[1].hex()[:16]}.. (max seen "
            f"{state.keymgmt_max_seq.get(issuer[1], 0)}); "
            "per-signer global monotonic seq required (F150)"))
        return
    state.keymgmt_max_seq[issuer[1]] = seq
    state.revocations.append(Revocation(
        height=height, revoked_fingerprint=revoked_fp,
        issuer_fingerprint=issuer[1], revoke_seq=revoke_seq, seq=seq))


# --- OP_BIND / idbind + OP_ROTATE handlers (2026-12-12 wiring) ---

_BIND_PAYLOAD_LEN = 5297
_ID_PK_LEN = 1952
_BIND_SIG_LEN = 3309
_CTX_IDBIND = b"QAM/v7/idbind"  # 13 B


def build_bind_payload(id_pk: bytes, node_id_v2: bytes,
                       bind_sig: bytes) -> bytes:
    """OP_BIND payload: uint32le(1952) || id_pk || node_id_v2 ||
    bind_sig (5,297 B, draft §15.6)."""
    if len(id_pk) != _ID_PK_LEN or len(node_id_v2) != 32 \
            or len(bind_sig) != _BIND_SIG_LEN:
        raise ValueError("bind payload field length mismatch")
    return struct.pack("<I", _ID_PK_LEN) + id_pk + node_id_v2 + bind_sig


def bind_message(chain_fingerprint: bytes, node_id: bytes,
                 node_id_v2: bytes) -> bytes:
    return (_CTX_IDBIND + b"\x00" + chain_fingerprint
            + node_id + node_id_v2)


def _handle_bind(state, payload, height, fp, cached):
    if len(payload) != _BIND_PAYLOAD_LEN:
        state.rejected.append(RejectedItem(
            height, "bind",
            f"OP_BIND payload {len(payload)} B != {_BIND_PAYLOAD_LEN} B"))
        return
    (pk_len,) = struct.unpack_from("<I", payload, 0)
    if pk_len != _ID_PK_LEN:
        state.rejected.append(RejectedItem(
            height, "bind", f"OP_BIND id_pk length prefix {pk_len}"))
        return
    id_pk = payload[4:4 + _ID_PK_LEN]
    node_id_v2 = payload[4 + _ID_PK_LEN:4 + _ID_PK_LEN + 32]
    bind_sig = payload[4 + _ID_PK_LEN + 32:]
    node_id = hashlib.sha3_256(bytes([0x03]) + id_pk).digest()
    if node_id in state.bindings:
        state.rejected.append(RejectedItem(
            height, "bind",
            "duplicate/conflicting binding for node_id "
            f"{node_id.hex()[:16]}..; first binding wins"))
        return

    def _verify():
        from qam_node.crypto import keys as _keys
        try:
            return bool(_keys.verify(
                _keys.ALG_ML_DSA_65, id_pk,
                bind_message(fp, node_id, node_id_v2),
                bind_sig, _CTX_IDBIND))
        except ValueError:
            return False

    if not cached(b"bind" + payload, _verify):
        state.rejected.append(RejectedItem(
            height, "bind", "bind_sig does not verify under id_pk"))
        return
    state.bindings[node_id] = Binding(node_id, node_id_v2, height)


def _handle_rotate(state, payload, height, tx, fp):
    if len(payload) != 65:
        state.rejected.append(RejectedItem(
            height, "rotate", f"OP_ROTATE payload {len(payload)} B != 65 B"))
        return
    phase = payload[0]
    old_digest = payload[1:33]
    third = payload[33:65]
    # P0-1 defense-in-depth: rotation MUST be authorized by a signed input
    # proving ownership of old_digest (never allow arbitrary third-party freeze).
    from qam_node.consensus.transaction import input_owner_digests
    inputs = getattr(tx, "inputs", ())
    if not inputs or old_digest not in input_owner_digests(tx):
        state.rejected.append(RejectedItem(
            height, "rotate",
            "OP_ROTATE unauthorized: no transaction input proves "
            "ownership of old_digest"))
        return
    if old_digest in state.rotated_dead():
        state.rejected.append(RejectedItem(
            height, "rotate",
            "old_digest already rotated dead; further declare/"
            "finalize/atomic for it is invalid (F220)"))
        return
    if phase == 0x00:  # declare
        from qam_node.consensus.transaction import (
            compute_txid, serialize_tx_body)
        txid = compute_txid(serialize_tx_body(tx), fp)
        state._declares[txid] = (old_digest, third, height)
    elif phase == 0x02:  # atomic: single-tx completion
        state.rotations.append(Rotation(
            old_digest=old_digest, new_digest=third,
            declare_height=height, complete_height=height,
            death_height=height + 5))
    elif phase == 0x01:  # finalize: third = Tx1 txid
        declare = state._declares.get(third)
        if declare is None:
            state.rejected.append(RejectedItem(
                height, "rotate",
                "finalize references unknown declare txid; "
                "no declare, no rotation (R1)"))
            return
        d_old, d_new, d_height = declare
        if d_old != old_digest:
            state.rejected.append(RejectedItem(
                height, "rotate",
                "finalize old_digest does not match declare"))
            return
        state.rotations.append(Rotation(
            old_digest=old_digest, new_digest=d_new,
            declare_height=d_height, complete_height=height,
            death_height=height + 5))
    else:
        state.rejected.append(RejectedItem(
            height, "rotate", f"unknown OP_ROTATE phase {phase:#x}"))


def rotated_violation(tx, height: int, rotated_dead: dict,
                      spent_digests=()) -> str | None:
    """Reason string if ``tx`` at ``height`` spends from or pays to
    a rotated-dead digest, else None.  ``spent_digests`` are the
    owner digests of the tx inputs (caller resolves via UTXO view);
    payment outputs are checked directly."""
    if not rotated_dead:
        return None
    for digest in spent_digests:
        death = rotated_dead.get(digest)
        if death is not None and height >= death:
            return (f"OP_ROTATE: spending rotated-dead old_digest "
                    f"{digest.hex()[:16]}.. at height {height} "
                    f">= death height {death} (F220)")
    for out in tx.outputs:
        if out.type_byte in (0x01, 0x02, 0x04, 0x07, 0x08):
            death = rotated_dead.get(out.payload)
            if death is not None and height >= death:
                return (f"OP_ROTATE: paying rotated-dead old_digest "
                        f"{out.payload.hex()[:16]}.. at height "
                        f"{height} >= death height {death} (F220)")
    return None
