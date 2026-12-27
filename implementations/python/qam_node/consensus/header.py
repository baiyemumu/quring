"""Block-header validation (F233 Stage 2, lane 1) — implemented.

Draft basis: v7.13 §2.1 (H-HEIGHT, TARGET-CHECK, CHAINWORK, timestamp
rules), §1.4 (initial window, MTP), v7.20 F309/F310/F311 (timestamp
rules: MTP -> (b) future cap 1800 s -> (d1) past-lag cap 900 s; note
(b) is NOT the S-C timestamp-attack fix — (d1) is), §3.2 (header
serialization 116 B + extra_data, header_hash), F102 (chainwork integer
formula), F141 (h <= 60 target frozen at 2**224), F161 (genesis exempt
from PoW), Appendix A.5 (header + genesis vectors).

Order in :func:`validate_header`: H-HEIGHT -> target -> timestamp -> PoW
(§2.1). ``parent is None`` is valid only for the genesis block (h = 0);
a non-genesis block with unknown parent is an orphan — that case is NOT
decided here, it belongs to :mod:`qam_node.validation.block` (F110/F136:
minimum-PoW check, orphan flag, caller-owned orphan cache).

Known draft-vector discrepancy (found by this lane, NOT worked around):
Appendix A.5's h=1 header vector claims header_hash
``29710d04b200d712ceabc91ac7ea19347408d8244d5bb9f3892af9e2b7e3068b``,
but that value was produced by ``internal computation script (not included)`` line 202 with a
literal 4-byte ``b'\\\\x00'`` prefix (backslash, 'x', '0', '0') instead of
the single ``0x00`` separator byte the draft's own §2.1/§3.2 rule
requires — the value was printed, never asserted (the old-target vector
``635d6be7...`` in the same script IS asserted with the correct prefix
and recomputes). Under the normative rule the correct hash for that
header is ``953a494bae95874b3324f403755ad504e8585542f7961d81191c5b107c9421a8``.
This module implements the normative rule; the test pins the correct
value and documents the discrepancy. The draft text must be corrected
by a v7.14 fix (this lane must not edit the draft).
"""

from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass

from qam_node import config
from qam_node.consensus import ethash as _ethash

# Timestamp rules (draft §1.4 MTP; v7.20 F309/F310): check order is
# pinned MTP -> (b) future cap -> (d1) past-lag cap, first triggered
# rule is the rejection reason. (b) tightens the old +2 h bound to
# +1800 s; (b) is NOT the S-C timestamp-attack fix (the draft says so
# repeatedly) — (d1), the 900 s past-lag cap, is.
MTP_WINDOW = 11
TIMESTAMP_FUTURE_LIMIT_SECONDS = 1800  # (b) F310: ts <= local_now + 1800
TIMESTAMP_PAST_LAG_LIMIT_SECONDS = 900  # (d1) F309: local_now - ts <= 900


@dataclass(frozen=True)
class BlockHeader:
    """Block header (draft §3.2 serialization; field order = wire order).

    ``target`` is the integer target value (not a difficulty bit count);
    ``height`` is the Ethash / Yellow Paper ``number`` field (uint64le),
    genesis h = 0. ``merkle_root`` is the tx_root; every block contains at
    least the coinbase, so there is no empty tree.
    """

    height: int
    prev_hash: bytes  # 32-byte parent header hash; genesis = 0x00 x 32
    timestamp: int  # Unix seconds; genesis example T0 = 1798761600
    target: int  # this block's target; h <= 60 must == 2**224 (F141)
    nonce: int
    merkle_root: bytes  # tx_root
    extra_data: bytes = b""  # genesis fixed empty (0 bytes, F142)


@dataclass(frozen=True)
class HeaderValidationResult:
    """Header validation result. ``valid`` False => ``reason`` names the
    violated draft rule."""

    valid: bool
    reason: str = ""
    chainwork_delta: int = 0  # this block's work = floor(2**256 / target)
    header_hash: bytes = b""  # recomputed header hash (32 B when checked)


def chainwork(target: int) -> int:
    """One block's work = floor(2**256 / target) (draft §2.1, F102).

    Arbitrary-precision integer division, rounded DOWN. No floats, no
    rounding, no fixed-point approximation. ``target <= 0`` raises
    ValueError (target = 0 is never valid, TARGET-CHECK).
    """
    if target <= 0:
        raise ValueError("chainwork undefined for target <= 0")
    return config.CHAINWORK_NUMERATOR // target


def serialize_header(header: BlockHeader) -> bytes:
    """Canonical header serialization (draft §3.2).

    ``parent_hash (32 B) || tx_root (32 B) || target (32 B big-endian) ||
    h (uint64le) || timestamp (uint64le) || extra_data (uint32le length +
    bytes, <= 32 B)`` — 116 B + len(extra_data). Raises ValueError on
    malformed fields (wrong hash lengths, extra_data > 32 B, negative or
    out-of-range integers).
    """
    if len(header.prev_hash) != 32:
        raise ValueError("prev_hash must be 32 bytes")
    if len(header.merkle_root) != 32:
        raise ValueError("merkle_root (tx_root) must be 32 bytes")
    if len(header.extra_data) > 32:
        raise ValueError("extra_data must be <= 32 bytes")
    if not (0 <= header.height < 2**64):
        raise ValueError("height must fit uint64")
    if not (0 <= header.timestamp < 2**64):
        raise ValueError("timestamp must fit uint64")
    if not (0 <= header.nonce < 2**64):
        raise ValueError("nonce must fit uint64")
    if header.target < 0 or header.target >= 2**256:
        raise ValueError("target must fit in 32 bytes")
    return (
        header.prev_hash
        + header.merkle_root
        + header.target.to_bytes(32, "big")
        + struct.pack("<Q", header.height)
        + struct.pack("<Q", header.timestamp)
        + struct.pack("<I", len(header.extra_data))
        + header.extra_data
    )


def header_hash(header: BlockHeader,
                chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET) -> bytes:
    """``SHA3-256("QAM/v6/block" || 0x00 || chain_fingerprint ||
    block_header)`` (draft §2.1/§3.2; FIPS SHA3, not Keccak)."""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    return hashlib.sha3_256(
        b"QAM/v6/block" + b"\x00" + chain_fingerprint + serialize_header(header)
    ).digest()


def _check_header_fields(header: BlockHeader) -> str | None:
    """Structural sanity; returns a reason string or None when OK."""
    try:
        serialize_header(header)
    except ValueError as e:
        return f"malformed header: {e}"
    return None


def verify_header_pow(header: BlockHeader,
                      chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
                      *,
                      dataset: bytes | None = None,
                      cache=None, n_cache: int | None = None,
                      full_size: int | None = None,
                      mode: str = "light") -> bool:
    """Ethash PoW check: hashimoto result (big-endian) < header.target.

    Genesis (h = 0) is exempt (F161) and returns True without hashing.
    ``dataset`` (full mode) or ``cache``/``n_cache`` (light mode) select
    the Ethash path; with neither, the epoch cache for this header's
    height is built lazily (slow first call, ~10 s for epoch 0 — see
    :mod:`qam_node.consensus.ethash`). ``target <= 0`` never verifies.
    ``mode="light"`` (default) is the Python-reference / C-light path;
    ``mode="full"`` routes through the C full-DAG path
    (:func:`qam_node.consensus.ethash_c.verify_pow_full`, requires the
    C backend — ``RuntimeError`` when unavailable, never a silent
    light fallback) and ignores ``dataset``/``cache``.
    NOTE: the light/Python path is correctness only — see the
    performance boundary in :mod:`qam_node.consensus.ethash`.
    """
    if header.height == 0:
        return True
    if header.target <= 0:
        return False
    if mode not in ("light", "full"):
        raise ValueError(f"pow mode must be 'light' or 'full', got {mode!r}")
    hh = header_hash(header, chain_fingerprint)
    if mode == "full":
        from qam_node.consensus import ethash_c as _ethash_c

        ok, _mix, _result = _ethash_c.verify_pow_full(
            hh, header.nonce, header.target, block_number=header.height)
        return ok
    if dataset is None and cache is None and full_size is None:
        # No caller-supplied cache: use the C light client when built.
        # The pure-Python path rebuilds the epoch cache (~1M Keccak,
        # tens of seconds on slow runners) on first use per process,
        # which blew the getwork bridge's 20 s submit timeout and
        # slowed every block acceptance. Explicit cache/dataset
        # callers (reference-vector tests) keep the Python path.
        from qam_node.consensus import ethash_c as _ethash_c

        if _ethash_c.c_available():
            ok, _mix, _result = _ethash_c.verify_pow(
                hh, header.nonce, header.target,
                block_number=header.height)
            return ok
    ok, _mix, _result = _ethash.verify_pow(
        hh, header.nonce, header.target,
        dataset=dataset, cache=cache, n_cache=n_cache,
        full_size=full_size, block_number=header.height,
    )
    return ok


def testnet_min_diff_eligible(height: int, timestamp: int,
                              parent_timestamp: int | None,
                              chain_fingerprint: bytes) -> bool:
    """F328 eligibility: testnet fingerprint only (chain_id 3466b0fe),
    height >= activation, and ``timestamp - parent_timestamp >= 3600``.

    Mainnet/regtest fingerprints, a missing parent timestamp, and
    pre-activation heights are never eligible. This is a pure predicate;
    it does not by itself accept a header (see verify_header_target).
    """
    return (
        chain_fingerprint == config.CHAIN_FINGERPRINT_TESTNET
        and height >= config.TESTNET_MIN_DIFF_ACTIVATION_HEIGHT
        and parent_timestamp is not None
        and timestamp - parent_timestamp
        >= config.TESTNET_MIN_DIFF_GAP_SECONDS)


def is_testnet_min_diff_block(header: BlockHeader,
                              parent_timestamp: int | None,
                              chain_fingerprint: bytes) -> bool:
    """True iff ``header`` is an F328 minimum-difficulty block: eligible
    (see above) and ``header.target == TARGET_MAX`` (2**228). Chain
    state accounting (LWMA window/prev anchor) keys off this predicate;
    chainwork always uses the header target itself."""
    return (
        header.target == config.TESTNET_MIN_DIFF_TARGET
        and testnet_min_diff_eligible(
            header.height, header.timestamp, parent_timestamp,
            chain_fingerprint))


def verify_header_target(header: BlockHeader, expected_target: int | None,
                         parent_timestamp: int | None = None,
                         chain_fingerprint: bytes =
                         config.CHAIN_FINGERPRINT_MAINNET) -> bool:
    """TARGET-CHECK (draft §2.1, F124/F141; F328 testnet min-diff).

    Also enforces ``1 <= target <= 2**228`` (target = 0 invalid, target >
    2**228 invalid). h <= 60: only ``header.target == 2**224`` is checked
    (``expected_target`` is ignored there — the frozen value is the rule).
    h >= 61: ``header.target == expected_target``, OR — F328, testnet
    fingerprint only, h >= 4409, ``header.timestamp - parent_timestamp
    >= 3600`` — ``header.target == TARGET_MAX``. ``expected_target is
    None`` fails closed even for a would-be min-diff block (its LWMA
    state target would be unknown). The default fingerprint is mainnet,
    so callers that do not pass parent_timestamp/chain_fingerprint get
    the pre-F328 rule exactly (fail closed, never a min-diff allowance).
    """
    if header.target < 1 or header.target > config.TARGET_MAX:
        return False
    if header.height <= config.INITIAL_WINDOW_END_HEIGHT:
        return header.target == config.TARGET_INITIAL
    if expected_target is None:
        return False
    if header.target == expected_target:
        return True
    return is_testnet_min_diff_block(
        header, parent_timestamp, chain_fingerprint)


def _median_upper(values: list[int]) -> int:
    """Median of a sorted list, upper median for even counts.

    Draft gap (flagged, not silently resolved): §1.4 defines the MTP
    median over the previous 11 timestamps (odd count) and, for h < 11,
    over the existing h timestamps — which can be even. The draft never
    states the even-count convention. This implementation uses the upper
    median (``sorted[n // 2]``: stricter than the lower median, so a
    block passing here also passes under the lower-median reading).
    Needs a draft ruling before testnet (v7.14).
    """
    s = sorted(values)
    return s[len(s) // 2]


def check_header_timestamp(header: BlockHeader, parent: BlockHeader | None,
                           ancestor_timestamps: tuple[int, ...] = (),
                           *, now: float | None = None,
                           enforce_past_lag: bool = True) -> str | None:
    """Timestamp rules (draft §1.4 MTP; v7.20 F309/F310), pinned order.

    Returns None when the timestamp passes; otherwise a rejection reason
    starting with the first triggered rule's label: ``"MTP"`` / ``"FTL"``
    / ``"LAG"``.

    1. MTP: ``header.timestamp`` must be greater than the upper median of
       the previous 11 block timestamps (for h < 11 the median of the
       existing h timestamps — ``parent`` counts as 1,
       ``ancestor_timestamps`` supplies the older ones, newest first, at
       most 10 used).
    2. FTL (b, F310): ``ts <= local_now + 1800`` s. NOTE: (b) is NOT the
       S-C timestamp-attack fix; (d1) below is.
    3. LAG (d1, F309): ``local_now - ts <= 900`` s. Skipped only when
       ``enforce_past_lag=False`` — the IBD historical-sync exemption
       (historical blocks are necessarily far older than now - 900, so
       enforcing (d1) during IBD would make sync impossible and would
       contradict F311's re-sync-after-calibration via the existing IBD
       path). Draft ruling: v7.21 F315 (IBD = historical catch-up
       while the node knows it is behind the peer-advertised tip;
       once caught up, new blocks — gossip, self-mined, orphan-retry
       of gossip origin — are checked against (d1) again; local
       replay of the already-accepted chain is exempt like IBD).
       MTP and (b) are still enforced during IBD.

    Genesis (``parent is None``) has no timestamp constraint. ``now`` is
    injectable (defaults to ``time.time()``) so tests never depend on
    the real clock.
    """
    if parent is None:
        return None
    window = [parent.timestamp] + list(ancestor_timestamps[: MTP_WINDOW - 1])
    median = _median_upper(window)
    if header.timestamp <= median:
        return (f"MTP: ts {header.timestamp} <= median of previous "
                f"{len(window)} timestamps {median}")
    local_now = time.time() if now is None else now
    if header.timestamp > local_now + TIMESTAMP_FUTURE_LIMIT_SECONDS:
        return (f"FTL(b): ts - local_now = "
                f"{header.timestamp - local_now:g} > "
                f"{TIMESTAMP_FUTURE_LIMIT_SECONDS}")
    if enforce_past_lag and \
            local_now - header.timestamp > TIMESTAMP_PAST_LAG_LIMIT_SECONDS:
        return (f"LAG(d1): local_now - ts = "
                f"{local_now - header.timestamp:g} > "
                f"{TIMESTAMP_PAST_LAG_LIMIT_SECONDS}")
    return None


def verify_header_timestamp(header: BlockHeader, parent: BlockHeader | None,
                            ancestor_timestamps: tuple[int, ...] = (),
                            *, now: float | None = None,
                            enforce_past_lag: bool = True) -> bool:
    """Bool wrapper over :func:`check_header_timestamp` (same rules,
    same pinned MTP -> FTL(b) -> LAG(d1) order)."""
    return check_header_timestamp(
        header, parent, ancestor_timestamps, now=now,
        enforce_past_lag=enforce_past_lag) is None


def validate_header(header: BlockHeader, parent: BlockHeader | None,
                    expected_target: int | None = None,
                    ancestor_timestamps: tuple[int, ...] = (),
                    *, now: float | None = None,
                    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
                    dataset: bytes | None = None,
                    cache=None, n_cache: int | None = None,
                    full_size: int | None = None,
                    pow_mode: str = "light",
                    enforce_past_lag: bool = True,
                    regtest_target: int | None = None) -> HeaderValidationResult:
    """Whole-header validation, in draft order (§2.1):
    H-HEIGHT -> target -> timestamp -> PoW.

    ``parent is None`` only for the genesis block (h = 0): genesis skips
    PoW and only checks fields + hash (F161) — prev_hash all zero,
    target == 2**224, extra_data empty, nonce == 0. A non-genesis header
    with ``parent is None`` is INVALID here (unknown parent = orphan;
    orphan handling lives in :mod:`qam_node.validation.block`).
    For h >= 61, ``expected_target`` (LWMA value from the difficulty
    module) is required; ``None`` fails closed. Timestamp failure
    reasons come from :func:`check_header_timestamp` (labels MTP / FTL /
    LAG); ``enforce_past_lag=False`` is the IBD historical-sync
    exemption for (d1) only (draft v7.21 F315 — see
    :func:`check_header_timestamp`).

    TEST-ONLY ``regtest_target``: when not None, TARGET-CHECK becomes
    ``header.target == regtest_target`` (skipping the h <= 60 frozen
    value and the 2**228 cap), and the genesis target check likewise
    becomes ``== regtest_target``; chainwork is still
    ``floor(2**256 / target)``. Default None = consensus behaviour
    unchanged. This is a local test-network hook, NEVER a consensus
    change, and must never be set on a mainnet/testnet node.
    """
    field_err = _check_header_fields(header)
    if field_err is not None:
        return HeaderValidationResult(False, field_err)
    hh = header_hash(header, chain_fingerprint)
    if parent is None:
        if header.height != 0:
            return HeaderValidationResult(
                False, "H-HEIGHT: non-genesis header with unknown parent "
                "(orphan; use validation.block)")
        if header.prev_hash != bytes(32):
            return HeaderValidationResult(
                False, "genesis prev_hash must be 32 zero bytes")
        genesis_target = (config.TARGET_INITIAL if regtest_target is None
                          else regtest_target)
        if header.target != genesis_target or genesis_target < 1:
            if regtest_target is None:
                return HeaderValidationResult(
                    False,
                    "genesis target must equal target_initial (2**224)")
            return HeaderValidationResult(
                False, "genesis target must equal regtest_target "
                f"{regtest_target} (TEST-ONLY)")
        if header.extra_data != b"":
            return HeaderValidationResult(
                False, "genesis extra_data must be empty (F142)")
        if header.nonce != config.GENESIS_NONCE:
            return HeaderValidationResult(
                False, "genesis nonce must be 0")
        return HeaderValidationResult(
            True, "", chainwork(header.target), hh)
    # Non-genesis: H-HEIGHT.
    if header.height != parent.height + 1:
        return HeaderValidationResult(
            False,
            f"H-HEIGHT: h={header.height} != parent.h+1={parent.height + 1}")
    if header.prev_hash != header_hash(parent, chain_fingerprint):
        return HeaderValidationResult(
            False, "prev_hash does not match parent header hash")
    # TARGET-CHECK (TEST-ONLY regtest_target overrides, see docstring).
    if regtest_target is not None:
        if header.target != regtest_target or regtest_target < 1:
            return HeaderValidationResult(
                False, f"TARGET-CHECK(regtest): header.target "
                f"{header.target} != regtest_target {regtest_target} "
                f"(TEST-ONLY)")
    elif not verify_header_target(
            header, expected_target, parent.timestamp,
            chain_fingerprint):
        if header.target < 1 or header.target > config.TARGET_MAX:
            reason = (f"TARGET-CHECK: target out of range [1, 2**228]: "
                      f"{header.target}")
        elif header.height <= config.INITIAL_WINDOW_END_HEIGHT:
            reason = (f"TARGET-CHECK: h={header.height} <= 60 requires "
                      f"target == 2**224, got {header.target}")
        else:
            reason = (f"TARGET-CHECK: header.target {header.target} != "
                      f"expected_target {expected_target}")
        return HeaderValidationResult(False, reason)
    # Timestamp: MTP -> FTL(b) -> LAG(d1), first triggered rule wins.
    ts_reason = check_header_timestamp(
        header, parent, ancestor_timestamps, now=now,
        enforce_past_lag=enforce_past_lag)
    if ts_reason is not None:
        return HeaderValidationResult(False, ts_reason)
    # PoW.
    if not verify_header_pow(header, chain_fingerprint, dataset=dataset,
                             cache=cache, n_cache=n_cache,
                             full_size=full_size, mode=pow_mode):
        return HeaderValidationResult(False, "PoW: hashimoto result >= target")
    return HeaderValidationResult(True, "", chainwork(header.target), hh)


# Frozen-constant re-exports (values live in qam_node.config).
TARGET_INITIAL: int = config.TARGET_INITIAL
TARGET_MAX: int = config.TARGET_MAX
