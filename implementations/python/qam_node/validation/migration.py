"""§15 migration wiring (Stage 4 lane 2).

Connects the pieces Stage 3 built separately — the announce signature
checks (:mod:`qam_node.validation.announce`), the 0x08 logic registry
(:mod:`qam_node.validation.registry`) and the transaction verifier
(:mod:`qam_node.consensus.transaction`) — to the draft §15.4/§15.5/
§15.6 height and permission rules. Pure functions wherever the rule
is a pure function of heights; the only chain-state inputs
(``h_inc``, ``anchor_hash_at_h_l2``, the caller's UTXO view) are
explicit parameters, never read from a chain the module does not own.

Rules (draft v7.14 §15.4/§15.5/§15.6, F123/F145/F167/F178/F200/F202/
F212/F224/F240/F241/F284):

- Heights are pure functions of (level, H_L2, single-sig emergency):
  L2 (level 1): notice 86,400, upgrade 40,320;
  L3 (level 2): notice 20,160, upgrade 7,200;
  single-sig emergency doubles the notice: L2 172,800, L3 40,320.
  H_start = H_L2 + notice + upgrade; H_end = H_start + 518,400;
  H_cut = H_start - min(20,160, upgrade_blocks);
  freeze (L3 verification window): L2 20,160, L3 7,200 blocks.
  Four combinations (tx layer; TLS layer is symmetric, same numbers
  with H_L2_tls): L2 dual H_L2+126,720, L3 dual H_L2+27,360,
  L2 single H_L2+213,120, L3 single H_L2+47,520.
- Announcement takes effect on-chain only if (a) the OP_ANNOUNCE
  inclusion height h_inc satisfies H_L2 <= h_inc <= H_L2 + 2,880
  (freshness), (b) anchor_hash equals the best-chain block hash at
  H_L2, (c) it has not been effectively withdrawn, (d) the on-chain
  signatures verify (dual, or single-sig emergency + valid envelope).
- Withdrawal takes effect iff the OP_WITHDRAW inclusion height
  h_w <= H_cut (per the withdrawn announcement's own level/mode).
- Replacement: seq <= 3; the replacement must be on-chain before the
  current winner's H_start; the replacement's own H_cut must be
  <= the replaced announcement's H_start (F240). Conflict: largest
  seq wins; same seq, dual beats single; same seq and mode, smallest
  ann_id wins.
- Revocation permission (§15.6/F284): the backup key may revoke the
  main key; the main key may NOT revoke the backup key; either key
  may revoke itself. A key fingerprint is SHA3-256(public key)
  (draft §2.1 item 7). ``verify_revoke`` checks signatures only;
  :func:`check_revoke_permission` is the permission check the caller
  must apply to the M_revoke payload fingerprint.
- ann_id = SHA3-256("QAM/v7/l2-announce" || 0x00 || fp ||
  canonical_announcement); ann_id_tls = SHA3-256("QAM/v7/tls-announce"
  || 0x00 || fp || tls_announcement). Note the ann_id domain differs
  from the signature ctx ("QAM/v7/announce", 15 B) — do not mix them.

Chain-state tracking (scanning a block list for OP_ANNOUNCE /
OP_WITHDRAW / OP_REVOKE and deriving the current winner) lives in
:mod:`qam_node.validation.section15_state`; the regtest drill that
exercises the whole path is ``internal §15 drill script (not included)``.

Height parameters are injectable ONLY through
:class:`Section15Params` so a regtest drill can compress the
countdown (notice/upgrade/H_end span) to a handful of blocks.  The
default ``CONSENSUS_PARAMS`` carries the draft values unchanged
(L2 notice 86,400 + upgrade 40,320 = H_start at H_L2+126,720;
H_end = H_start+518,400 = H_L2+645,120); nodeapp refuses
non-consensus params outside regtest.  Compressed params are a
TEST-ONLY drill configuration, never a consensus change.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from qam_node.validation import announce as _ann
from qam_node.validation import registry as _reg

# --- §15.4/§15.5 height constants (blocks; 30 s/block => 2,880/day) ---
NOTICE_BLOCKS = {1: 86_400, 2: 20_160}          # L2 30 d, L3 7 d
UPGRADE_BLOCKS = {1: 40_320, 2: 7_200}          # L2 14 d, L3 2.5 d
NOTICE_BLOCKS_SINGLE = {1: 172_800, 2: 40_320}  # single-sig: notice doubled
H_END_SPAN = 518_400                            # H_end - H_start (180 d)
H_CUT_MIN_WINDOW = 20_160                       # H_cut = H_start - min(...)
FREEZE_BLOCKS = {1: 20_160, 2: 7_200}           # L3 verification window
FRESHNESS_WINDOW = 2_880                        # H_L2 <= h_inc <= H_L2+2,880
MAX_SEQ = 3                                     # first announcement + 2 replacements

DOMAIN_L2_ANNOUNCE = b"QAM/v7/l2-announce"
DOMAIN_TLS_ANNOUNCE = b"QAM/v7/tls-announce"


@dataclass(frozen=True)
class Section15Params:
    """§15 height parameters (blocks).  Defaults = draft consensus
    values; a regtest drill may inject compressed values (explicit,
    TEST-ONLY, nodeapp-enforced regtest-only).  ``notice_blocks`` /
    ``upgrade_blocks`` / ``notice_blocks_single`` are (L2, L3) pairs.
    """

    notice_blocks: tuple[int, int] = (86_400, 20_160)
    upgrade_blocks: tuple[int, int] = (40_320, 7_200)
    notice_blocks_single: tuple[int, int] = (172_800, 40_320)
    h_end_span: int = H_END_SPAN                 # 518,400
    h_cut_window: int = H_CUT_MIN_WINDOW         # 20,160
    freshness_window: int = FRESHNESS_WINDOW     # 2,880
    freeze_blocks: tuple[int, int] = (20_160, 7_200)

    def __post_init__(self):
        for name in ("notice_blocks", "upgrade_blocks",
                     "notice_blocks_single", "freeze_blocks"):
            v = getattr(self, name)
            if len(v) != 2 or any(not isinstance(x, int) or x < 0
                                  for x in v):
                raise ValueError(f"{name} must be a (L2, L3) pair of "
                                 f"non-negative ints, got {v!r}")
        for name in ("h_end_span", "h_cut_window", "freshness_window"):
            v = getattr(self, name)
            if not isinstance(v, int) or v < 0:
                raise ValueError(f"{name} must be a non-negative int, "
                                 f"got {v!r}")
        if self.h_end_span < 1:
            raise ValueError("h_end_span must be >= 1")

    @property
    def is_consensus(self) -> bool:
        return self == CONSENSUS_PARAMS


CONSENSUS_PARAMS = Section15Params()


@dataclass(frozen=True)
class AnnounceHeights:
    """Pure-function heights for one announcement (tx or TLS layer)."""

    h_l2: int
    level: int  # 1 = L2, 2 = L3
    single_sig_emergency: bool
    notice_blocks: int
    upgrade_blocks: int
    h_start: int
    h_end: int
    h_cut: int
    freeze_blocks: int


def announcement_heights(level: int, h_l2: int, *,
                         single_sig_emergency: bool = False,
                         params: Section15Params = CONSENSUS_PARAMS
                         ) -> AnnounceHeights:
    """H_start/H_end/H_cut/freeze as a pure function of (level, H_L2,
    single-sig emergency) — draft §15.4 (F123/F178/F200/F240).

    Only two legal (notice, upgrade) combinations exist per level
    (F145); anything else is rejected here, never silently normalised.
    """
    if level not in (1, 2):
        raise ValueError(f"announcement level must be 1 (L2) or 2 (L3), got {level}")
    if h_l2 < 0:
        raise ValueError("H_L2 must be >= 0")
    notice = (params.notice_blocks_single if single_sig_emergency
              else params.notice_blocks)[level - 1]
    upgrade = params.upgrade_blocks[level - 1]
    h_start = h_l2 + notice + upgrade
    return AnnounceHeights(
        h_l2=h_l2, level=level, single_sig_emergency=single_sig_emergency,
        notice_blocks=notice, upgrade_blocks=upgrade,
        h_start=h_start, h_end=h_start + params.h_end_span,
        h_cut=h_start - min(params.h_cut_window, upgrade),
        freeze_blocks=params.freeze_blocks[level - 1])


def parse_canonical_announcement(data: bytes) -> dict:
    """Parse the 214 B canonical_announcement (§15.4 v2 layout)."""
    if len(data) != _ann.ANNOUNCEMENT_TX_LEN:
        raise ValueError(
            f"canonical_announcement must be {_ann.ANNOUNCEMENT_TX_LEN} B, "
            f"got {len(data)}")
    (version,) = struct.unpack_from("<I", data, 0)
    level = data[4]
    (seq,) = struct.unpack_from("<Q", data, 5)
    (h_l2,) = struct.unpack_from("<Q", data, 13)
    anchor_hash = data[21:53]
    (h_start,) = struct.unpack_from("<Q", data, 53)
    (h_end,) = struct.unpack_from("<Q", data, 61)
    pkg_hash = data[69:101]
    evidence_hash = data[101:133]
    (notice_blocks,) = struct.unpack_from("<Q", data, 133)
    (upgrade_blocks,) = struct.unpack_from("<Q", data, 141)
    flags = data[149]
    l3_signal_hash = data[150:182]
    revoke_ref = data[182:214]
    return {"version": version, "level": level, "seq": seq, "h_l2": h_l2,
            "anchor_hash": anchor_hash, "h_start": h_start,
            "h_end": h_end, "pkg_hash": pkg_hash,
            "evidence_hash": evidence_hash, "notice_blocks": notice_blocks,
            "upgrade_blocks": upgrade_blocks, "flags": flags,
            "l3_signal_hash": l3_signal_hash, "revoke_ref": revoke_ref}


def parse_tls_announcement(data: bytes) -> dict:
    """Parse the 182 B tls_announcement (§15.6 layout, no l3_signal_hash)."""
    if len(data) != _ann.ANNOUNCEMENT_TLS_LEN:
        raise ValueError(
            f"tls_announcement must be {_ann.ANNOUNCEMENT_TLS_LEN} B, "
            f"got {len(data)}")
    (version,) = struct.unpack_from("<I", data, 0)
    level = data[4]
    (seq,) = struct.unpack_from("<Q", data, 5)
    (h_l2_tls,) = struct.unpack_from("<Q", data, 13)
    anchor_hash_tls = data[21:53]
    (h_start_tls,) = struct.unpack_from("<Q", data, 53)
    (h_end_tls,) = struct.unpack_from("<Q", data, 61)
    pkg_hash = data[69:101]
    evidence_hash = data[101:133]
    (notice_blocks,) = struct.unpack_from("<Q", data, 133)
    (upgrade_blocks,) = struct.unpack_from("<Q", data, 141)
    flags = data[149]
    revoke_ref = data[150:182]
    return {"version": version, "level": level, "seq": seq,
            "h_l2_tls": h_l2_tls, "anchor_hash_tls": anchor_hash_tls,
            "h_start_tls": h_start_tls, "h_end_tls": h_end_tls,
            "pkg_hash": pkg_hash, "evidence_hash": evidence_hash,
            "notice_blocks": notice_blocks,
            "upgrade_blocks": upgrade_blocks, "flags": flags,
            "revoke_ref": revoke_ref}


def compute_ann_id(chain_fingerprint: bytes,
                   canonical_announcement: bytes) -> bytes:
    """ann_id = SHA3-256("QAM/v7/l2-announce" || 0x00 || fp ||
    canonical_announcement) (F123)."""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    if len(canonical_announcement) != _ann.ANNOUNCEMENT_TX_LEN:
        raise ValueError("canonical_announcement must be 214 B")
    return hashlib.sha3_256(
        DOMAIN_L2_ANNOUNCE + b"\x00" + chain_fingerprint
        + canonical_announcement).digest()


def compute_ann_id_tls(chain_fingerprint: bytes,
                       tls_announcement: bytes) -> bytes:
    """ann_id_tls = SHA3-256("QAM/v7/tls-announce" || 0x00 || fp ||
    tls_announcement) (F171/F202)."""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    if len(tls_announcement) != _ann.ANNOUNCEMENT_TLS_LEN:
        raise ValueError("tls_announcement must be 182 B")
    return hashlib.sha3_256(
        DOMAIN_TLS_ANNOUNCE + b"\x00" + chain_fingerprint
        + tls_announcement).digest()


def public_key_fingerprint(public_key: bytes) -> bytes:
    """Key fingerprint = SHA3-256(public key) (draft §2.1 item 7)."""
    return hashlib.sha3_256(public_key).digest()


def check_revoke_permission(*, revoked_fingerprint: bytes,
                            issuer_fingerprint: bytes,
                            main_fingerprint: bytes,
                            backup_fingerprint: bytes
                            ) -> tuple[bool, str]:
    """Revocation permission (§15.6/F284).

    Inputs are key fingerprints (SHA3-256 of the public keys), not the
    keys themselves. Rules: the backup key may revoke the main key;
    the main key may NOT revoke the backup key; either key may revoke
    itself. An unknown issuer or an unknown revoked key is refused
    (fail closed — the caller must know both keys).
    Returns ``(allowed, reason)``; ``reason`` is "" when allowed.
    """
    for name, fp in (("revoked_fingerprint", revoked_fingerprint),
                     ("issuer_fingerprint", issuer_fingerprint),
                     ("main_fingerprint", main_fingerprint),
                     ("backup_fingerprint", backup_fingerprint)):
        if len(fp) != 32:
            return False, f"{name} must be 32 bytes"
    if main_fingerprint == backup_fingerprint:
        return False, "main and backup fingerprints are identical"
    if issuer_fingerprint == revoked_fingerprint:
        return True, ""  # self-revocation: either key may revoke itself
    if (issuer_fingerprint == backup_fingerprint
            and revoked_fingerprint == main_fingerprint):
        return True, ""  # backup may revoke main
    if (issuer_fingerprint == main_fingerprint
            and revoked_fingerprint == backup_fingerprint):
        return False, "main key may not revoke the backup key (F284)"
    if issuer_fingerprint not in (main_fingerprint, backup_fingerprint):
        return False, "issuer is neither the main nor the backup key"
    return False, "revoked key is neither the main nor the backup key"


@dataclass(frozen=True)
class AnnounceRecord:
    """One injected L2/L3 announcement (tx layer, or TLS layer when
    ``layer == 0x02``). ``h_inc`` is the on-chain inclusion height of
    the OP_ANNOUNCE output; heights are the pure-function values."""

    ann_id: bytes
    layer: int  # 0x01 tx, 0x02 TLS
    level: int
    seq: int
    h_l2: int
    anchor_hash: bytes
    h_start: int
    h_end: int
    h_cut: int
    single_sig_emergency: bool
    h_inc: int


@dataclass(frozen=True)
class InjectResult:
    """Result of :func:`inject_announce` / :func:`inject_announce_tls`."""

    valid: bool
    reason: str = ""
    record: AnnounceRecord | None = None


def _check_announcement_fields(parsed: dict, heights: AnnounceHeights,
                               layer_name: str,
                               expected_version: int | None = None
                               ) -> str | None:
    """The announcement's own (notice, upgrade, H_start, H_end) must
    match the pure function of (level, H_L2, single-sig) — an
    announcement that writes its own heights is invalid (F123)."""
    if expected_version is not None and \
            parsed["version"] != expected_version:
        return (f"{layer_name} version {parsed['version']} != "
                f"{expected_version} (current format version)")
    if parsed["flags"] & ~0x01:
        return (f"{layer_name} flags 0x{parsed['flags']:02X} has "
                "reserved bits set (only bit 0 defined)")
    if parsed["notice_blocks"] != heights.notice_blocks:
        return (f"{layer_name} notice_blocks {parsed['notice_blocks']} != "
                f"{heights.notice_blocks} for level {heights.level} "
                f"({'single-sig' if heights.single_sig_emergency else 'dual'})")
    if parsed["upgrade_blocks"] != heights.upgrade_blocks:
        return (f"{layer_name} upgrade_blocks {parsed['upgrade_blocks']} != "
                f"{heights.upgrade_blocks} for level {heights.level}")
    if parsed["h_start"] != heights.h_start:
        return (f"{layer_name} h_start {parsed['h_start']} != pure-function "
                f"value {heights.h_start}")
    if parsed["h_end"] != heights.h_end:
        return (f"{layer_name} h_end {parsed['h_end']} != pure-function "
                f"value {heights.h_end}")
    if parsed["seq"] > MAX_SEQ:
        return f"{layer_name} seq {parsed['seq']} > MAX_SEQ {MAX_SEQ}"
    if parsed["seq"] < 1:
        return (f"{layer_name} seq {parsed['seq']} < 1 (first "
                "announcement is seq 1)")
    return None


def inject_announce(payload: bytes, *, chain_fingerprint: bytes,
                    main_pk: bytes | None, backup_pk: bytes | None,
                    h_inc: int, anchor_hash_at_h_l2: bytes,
                    params: Section15Params = CONSENSUS_PARAMS
                    ) -> InjectResult:
    """Inject a tx-layer OP_ANNOUNCE (0xB3, layer 0x01) from the chain.

    Checks, in order: signature verification (dual, or single-sig
    emergency + valid envelope — via :func:`announce.verify_announce`),
    level/(notice, upgrade) legality (F145), H_start/H_end against the
    pure function, seq <= 3, freshness (H_L2 <= h_inc <= H_L2+2,880),
    anchor_hash == best-chain block hash at H_L2. Any failure returns
    ``valid=False`` with the reason; missing keys raise ValueError
    (fail closed, same as the announce module).
    """
    ver = _ann.verify_announce(payload, chain_fingerprint=chain_fingerprint,
                               main_pk=main_pk, backup_pk=backup_pk)
    if not ver.valid:
        return InjectResult(False, f"signature: {ver.reason}")
    if len(payload) < 2 or payload[0] != _ann.LAYER_TX:
        return InjectResult(False, "not a tx-layer (0x01) announcement")
    ann_len = _ann.ANNOUNCEMENT_TX_LEN
    parsed = parse_canonical_announcement(payload[2:2 + ann_len])
    single = bool(parsed["flags"] & 0x01)
    try:
        heights = announcement_heights(parsed["level"], parsed["h_l2"],
                                       single_sig_emergency=single,
                                       params=params)
    except ValueError as e:
        return InjectResult(False, str(e))
    err = _check_announcement_fields(parsed, heights, "tx announcement",
                                     expected_version=2)
    if err is not None:
        return InjectResult(False, err)
    if not (parsed["h_l2"] <= h_inc
            <= parsed["h_l2"] + params.freshness_window):
        return InjectResult(
            False,
            f"inclusion height h_inc={h_inc} outside freshness window "
            f"[{parsed['h_l2']}, "
            f"{parsed['h_l2'] + params.freshness_window}]")
    if parsed["anchor_hash"] != anchor_hash_at_h_l2:
        return InjectResult(
            False, "anchor_hash != best-chain block hash at H_L2")
    ann_id = compute_ann_id(
        chain_fingerprint, payload[2:2 + ann_len])
    return InjectResult(True, "", AnnounceRecord(
        ann_id=ann_id, layer=_ann.LAYER_TX, level=parsed["level"],
        seq=parsed["seq"], h_l2=parsed["h_l2"],
        anchor_hash=parsed["anchor_hash"], h_start=heights.h_start,
        h_end=heights.h_end, h_cut=heights.h_cut,
        single_sig_emergency=single, h_inc=h_inc))


def inject_announce_tls(payload: bytes, *, chain_fingerprint: bytes,
                        main_pk: bytes | None, backup_pk: bytes | None,
                        h_inc: int, anchor_hash_at_h_l2_tls: bytes,
                        params: Section15Params = CONSENSUS_PARAMS
                        ) -> InjectResult:
    """Inject a TLS-layer OP_ANNOUNCE (0xB3, layer 0x02). Same checks as
    :func:`inject_announce`, with the TLS announcement layout, the
    ``QAM/v7/tls-announce`` ann_id domain, and TLS-layer heights
    (F171/F202 — symmetric to the tx layer)."""
    ver = _ann.verify_announce(payload, chain_fingerprint=chain_fingerprint,
                               main_pk=main_pk, backup_pk=backup_pk)
    if not ver.valid:
        return InjectResult(False, f"signature: {ver.reason}")
    if len(payload) < 2 or payload[0] != _ann.LAYER_TLS:
        return InjectResult(False, "not a TLS-layer (0x02) announcement")
    ann_len = _ann.ANNOUNCEMENT_TLS_LEN
    parsed = parse_tls_announcement(payload[2:2 + ann_len])
    single = bool(parsed["flags"] & 0x01)
    try:
        heights = announcement_heights(parsed["level"],
                                       parsed["h_l2_tls"],
                                       single_sig_emergency=single,
                                       params=params)
    except ValueError as e:
        return InjectResult(False, str(e))
    err = _check_announcement_fields(
        {**parsed, "h_l2": parsed["h_l2_tls"],
         "h_start": parsed["h_start_tls"], "h_end": parsed["h_end_tls"]},
        heights, "TLS announcement")
    if err is not None:
        return InjectResult(False, err)
    if not (parsed["h_l2_tls"] <= h_inc
            <= parsed["h_l2_tls"] + params.freshness_window):
        return InjectResult(
            False,
            f"inclusion height h_inc={h_inc} outside freshness window "
            f"[{parsed['h_l2_tls']}, "
            f"{parsed['h_l2_tls'] + params.freshness_window}]")
    if parsed["anchor_hash_tls"] != anchor_hash_at_h_l2_tls:
        return InjectResult(
            False, "anchor_hash_tls != best-chain block hash at H_L2_tls")
    ann_id = compute_ann_id_tls(
        chain_fingerprint, payload[2:2 + ann_len])
    return InjectResult(True, "", AnnounceRecord(
        ann_id=ann_id, layer=_ann.LAYER_TLS, level=parsed["level"],
        seq=parsed["seq"], h_l2=parsed["h_l2_tls"],
        anchor_hash=parsed["anchor_hash_tls"],
        h_start=heights.h_start, h_end=heights.h_end,
        h_cut=heights.h_cut, single_sig_emergency=single, h_inc=h_inc))


def withdraw_effective(h_w: int, h_cut: int) -> bool:
    """A withdrawal takes effect iff its OP_WITHDRAW inclusion height
    h_w <= H_cut (per the withdrawn announcement's own level/mode;
    F167/F200). After H_cut the announcement can no longer be
    withdrawn — it will activate at its H_start."""
    return h_w <= h_cut


def announcement_active(record: AnnounceRecord, height: int, *,
                        withdrawn: bool = False) -> bool:
    """True iff the announcement is in its active window [H_start,
    H_end) at ``height`` and has not been effectively withdrawn.
    Before H_start it is announced but not yet active; at/after H_end
    it is spent."""
    if withdrawn:
        return False
    return record.h_start <= height < record.h_end


def resolve_conflict(records: list[AnnounceRecord]
                     ) -> AnnounceRecord | None:
    """Unique conflict rule (F123): largest seq wins; same seq, dual
    beats single-sig emergency; same seq and mode, smallest ann_id
    wins. Returns None for an empty set."""
    if not records:
        return None
    return min(records, key=lambda r: (
        -r.seq, 1 if r.single_sig_emergency else 0, r.ann_id))


def replacement_valid(new: AnnounceRecord, current: AnnounceRecord
                      ) -> tuple[bool, str]:
    """Check a replacement announcement against the current winner
    (F167/F200/F240): seq <= 3, seq strictly increases, it must be
    on-chain before the current winner's H_start, and its own H_cut
    must be <= the current winner's H_start (otherwise the
    replacement could not itself be withdrawn in time)."""
    if new.seq > MAX_SEQ:
        return False, f"replacement seq {new.seq} > MAX_SEQ {MAX_SEQ}"
    if new.seq <= current.seq:
        return False, (
            f"replacement seq {new.seq} does not increase on "
            f"current seq {current.seq}")
    if new.h_inc >= current.h_start:
        return False, (
            f"replacement h_inc {new.h_inc} is not before current "
            f"H_start {current.h_start}")
    if new.h_cut > current.h_start:
        return False, (
            f"replacement H_cut {new.h_cut} > current H_start "
            f"{current.h_start} (F240)")
    if new.ann_id == current.ann_id:
        return False, "replacement is identical to the current winner"
    return True, ""


# ---------------------------------------------------------------------------
# 0x08 activation helper (used by consensus.transaction)

def check_versioned_logic(logic_id: int, height: int, *,
                          activation_heights: dict[int, int] | None = None
                          ):
    """Thin re-export of :func:`registry.check_logic` for the
    transaction layer: the activation heights come from injected L2
    announcements (via :func:`inject_announce`), never from a default."""
    return _reg.check_logic(logic_id, height,
                            activation_heights=activation_heights)
