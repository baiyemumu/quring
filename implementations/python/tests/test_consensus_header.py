"""Header validation tests (lane 1): chainwork F102 + floor-vs-round,
serialization / header_hash (A.5), genesis vectors, TARGET-CHECK,
MTP/FTL(b)/LAG(d1) timestamp rules (v7.20 F309/F310),
validate_header order, TEST-ONLY regtest_target hook.

A.5 HEADER-VECTOR DISCREPANCY (documented, not worked around): the
draft's h=1 header vector claims header_hash
``29710d04b200d712ceabc91ac7ea19347408d8244d5bb9f3892af9e2b7e3068b``,
but that value was produced by ``internal computation script (not included)`` line 202 with
a literal 4-byte ``b'\\\\x00'`` prefix instead of the single 0x00
separator the draft's own §2.1/§3.2 rule requires (printed, never
asserted — the old-target vector 635d6be7... in the same script IS
asserted with the correct prefix and recomputes). Under the normative
rule the correct hash is
``953a494bae95874b3324f403755ad504e8585542f7961d81191c5b107c9421a8``.
These tests pin the CORRECT value and assert the draft value equals
the buggy-prefix computation (proving the root cause).
"""
import hashlib
import struct

import pytest

from lane1_helpers import FP, T0, genesis_header, genesis_tx
from qam_node import config
from qam_node.consensus.header import (
    TIMESTAMP_FUTURE_LIMIT_SECONDS, TIMESTAMP_PAST_LAG_LIMIT_SECONDS,
    BlockHeader, chainwork, check_header_timestamp, header_hash,
    serialize_header, validate_header, verify_header_pow,
    verify_header_target, verify_header_timestamp,
)
from qam_node.consensus.transaction import compute_txid, serialize_tx_body

LEAF_ZERO_TXID = bytes.fromhex(
    "071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77")
HEADER_VEC = BlockHeader(1, bytes(32), 1_700_000_000, 2**224, 0,
                         LEAF_ZERO_TXID, b"")
HEADER_HASH_CORRECT = (
    "953a494bae95874b3324f403755ad504e8585542f7961d81191c5b107c9421a8")
HEADER_HASH_DRAFT_PRINTED = (
    "29710d04b200d712ceabc91ac7ea19347408d8244d5bb9f3892af9e2b7e3068b")


# --- chainwork (F102) -------------------------------------------------------

def test_chainwork_f102_vectors():
    assert chainwork(2**224) == 2**32 == 4_294_967_296
    assert chainwork(2**225) == 2**31
    assert chainwork(2**228) == 2**28


def test_chainwork_competing_chains_a_wins():
    a = 100 * chainwork(2**224)
    b = 101 * chainwork(2**225)
    assert a == 429_496_729_600
    assert b == 216_895_848_448
    assert a > b  # fewer blocks, more work


def test_chainwork_floor_vs_round_discriminator():
    # A = 2 blocks @ target 6, B = 1 block @ target 3; floor: B wins by 1.
    a = 2 * chainwork(6)
    b = 1 * chainwork(3)
    assert a == (2**256 - 4) // 3
    assert a == 38597363079105398474523661669562635951089994888546854679819194669304376546644
    assert b == (2**256 - 1) // 3
    assert b == 38597363079105398474523661669562635951089994888546854679819194669304376546645
    assert b - a == 1
    # Round-half-up would pick A instead; floor must pick B. (Exact
    # rational arithmetic: round-half-up of N/d is floor((2N+d)/2d).)
    from fractions import Fraction

    def _round_half_up(num, den):
        return (2 * num + den) // (2 * den)

    assert 2 * _round_half_up(2**256, 6) > _round_half_up(2**256, 3)


def test_chainwork_target_zero_raises():
    with pytest.raises(ValueError):
        chainwork(0)


# --- serialization / header hash --------------------------------------------

def test_serialize_header_length_and_layout():
    raw = serialize_header(HEADER_VEC)
    assert len(raw) == 116
    assert raw[:32] == bytes(32)
    assert raw[32:64] == LEAF_ZERO_TXID
    assert raw[64:96] == (2**224).to_bytes(32, "big")
    assert struct.unpack_from("<Q", raw, 96)[0] == 1
    assert struct.unpack_from("<Q", raw, 104)[0] == 1_700_000_000
    assert struct.unpack_from("<I", raw, 112)[0] == 0


def test_serialize_header_extra_data_too_long():
    with pytest.raises(ValueError):
        serialize_header(BlockHeader(1, bytes(32), 1, 2**224, 0,
                                     bytes(32), b"x" * 33))


def test_header_hash_a5_correct_value():
    assert header_hash(HEADER_VEC).hex() == HEADER_HASH_CORRECT


def test_header_hash_draft_value_is_buggy_prefix_artifact():
    """Proves the root cause: the draft's printed 29710d04... equals the
    computation with a literal 4-byte b'\\\\x00' prefix (backslash, x,
    0, 0) instead of the single 0x00 separator byte."""
    buggy = hashlib.sha3_256(
        b"QAM/v6/block" + b"\\x00" + FP + serialize_header(HEADER_VEC)
    ).hexdigest()
    assert buggy == HEADER_HASH_DRAFT_PRINTED
    assert buggy != HEADER_HASH_CORRECT


def test_header_hash_old_target_vector_recomputes():
    # v7.7/v7.9 old-target vector (target 2**228) IS asserted with the
    # correct prefix and must recompute.
    old = BlockHeader(1, bytes(32), 1_700_000_000, 2**228, 0,
                      LEAF_ZERO_TXID, b"")
    assert header_hash(old).hex() == (
        "635d6be7c504c68861dcdb7451dad988e2a9dcc25e86cd2de67e43412bf53497")


def test_genesis_vectors():
    tx = genesis_tx()
    body = serialize_tx_body(tx)
    assert len(body) == 86
    txid = compute_txid(body, FP)
    assert txid.hex() == (
        "262af474107e81b104f94346fd9ad1003188feafb965afa23e1638da6e12babe")
    tx_root = hashlib.sha3_256(
        b"QAM/v7/txid-leaf" + b"\x00" + FP + txid).hexdigest()
    assert tx_root == (
        "da5e3b44d04a1ed3f63ffd32b533905b767ea1e34d58aaec6f9b4db16cd886aa")
    gh = genesis_header()
    assert gh.merkle_root.hex() == tx_root
    assert header_hash(gh).hex() == (
        "0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406")
    assert len(serialize_header(gh)) == 116


# --- TARGET-CHECK ------------------------------------------------------------

def test_target_frozen_window():
    for h in (1, 2, 59, 60):
        hdr = BlockHeader(h, bytes(32), T0 + h * 30, 2**224, 0, bytes(32))
        assert verify_header_target(hdr, 2**224) is True
        bad = BlockHeader(h, bytes(32), T0 + h * 30, 2**223, 0, bytes(32))
        assert verify_header_target(bad, 2**224) is False


def test_target_h61_uses_expected():
    hdr = BlockHeader(61, bytes(32), T0, 2**223, 0, bytes(32))
    assert verify_header_target(hdr, 2**223) is True
    assert verify_header_target(hdr, 2**224) is False
    assert verify_header_target(hdr, None) is False  # fails closed


def test_target_range_three_invalid():
    for bad_target in (0, 2**228 + 1):
        hdr = BlockHeader(61, bytes(32), T0, bad_target, 0, bytes(32))
        assert verify_header_target(hdr, bad_target) is False
    # Self-reported low difficulty: target != expected is invalid even
    # when it is inside [1, 2**228].
    hdr = BlockHeader(61, bytes(32), T0, 2**228, 0, bytes(32))
    assert verify_header_target(hdr, 2**224) is False


# --- timestamp (MTP -> FTL(b) 1800 -> LAG(d1) 900, v7.20) --------------------

def _chain_timestamps(base, n, step=30):
    return [base + step * i for i in range(n)]


def test_timestamp_mtp_median():
    parent = BlockHeader(10, bytes(32), T0 + 300, 2**224, 0, bytes(32))
    # Previous 11 timestamps: parent (T0+300) + 10 ancestors T0..T0+270.
    ancestors = tuple(T0 + 30 * i for i in range(9, -1, -1))
    hdr_ok = BlockHeader(11, bytes(32), T0 + 301, 2**224, 0, bytes(32))
    assert verify_header_timestamp(hdr_ok, parent, ancestors,
                                   now=T0 + 400) is True
    # Median of [T0+300, T0+270, ..., T0] is T0+150; == median fails.
    hdr_eq = BlockHeader(11, bytes(32), T0 + 150, 2**224, 0, bytes(32))
    assert verify_header_timestamp(hdr_eq, parent, ancestors,
                                   now=T0 + 400) is False


def test_timestamp_mtp_short_chain():
    # h=3: median over the existing 3 timestamps (parent + 2 ancestors).
    parent = BlockHeader(2, bytes(32), T0 + 60, 2**224, 0, bytes(32))
    ancestors = (T0 + 30, T0)
    # Sorted [T0, T0+30, T0+60]; upper median T0+30.
    assert verify_header_timestamp(
        BlockHeader(3, bytes(32), T0 + 31, 2**224, 0, bytes(32)),
        parent, ancestors, now=T0 + 100) is True
    assert verify_header_timestamp(
        BlockHeader(3, bytes(32), T0 + 30, 2**224, 0, bytes(32)),
        parent, ancestors, now=T0 + 100) is False


def test_timestamp_future_limit_1800_bound():
    # (b) F310: ts <= local_now + 1800 (tightened from the old +2 h).
    # (b) is NOT the S-C timestamp-attack fix; (d1) below is.
    assert TIMESTAMP_FUTURE_LIMIT_SECONDS == 1800
    parent = BlockHeader(5, bytes(32), T0 + 150, 2**224, 0, bytes(32))
    now = T0 + 1000
    assert verify_header_timestamp(
        BlockHeader(6, bytes(32), now + 1800, 2**224, 0, bytes(32)),
        parent, (), now=now) is True
    hdr = BlockHeader(6, bytes(32), now + 1801, 2**224, 0, bytes(32))
    assert verify_header_timestamp(hdr, parent, (), now=now) is False
    assert check_header_timestamp(hdr, parent, (), now=now).startswith("FTL")


def test_timestamp_past_lag_900_bound():
    # (d1) F309: local_now - ts <= 900, else reject (the S-C fix).
    assert TIMESTAMP_PAST_LAG_LIMIT_SECONDS == 900
    parent = BlockHeader(5, bytes(32), T0 + 150, 2**224, 0, bytes(32))
    now = T0 + 2000
    assert verify_header_timestamp(
        BlockHeader(6, bytes(32), now - 900, 2**224, 0, bytes(32)),
        parent, (), now=now) is True
    hdr = BlockHeader(6, bytes(32), now - 901, 2**224, 0, bytes(32))
    assert verify_header_timestamp(hdr, parent, (), now=now) is False
    assert check_header_timestamp(hdr, parent, (), now=now).startswith("LAG")
    # IBD historical-sync exemption: enforce_past_lag=False skips (d1)
    # only; MTP and (b) still apply.
    assert verify_header_timestamp(
        hdr, parent, (), now=now, enforce_past_lag=False) is True
    future = BlockHeader(6, bytes(32), now + 1801, 2**224, 0, bytes(32))
    assert check_header_timestamp(
        future, parent, (), now=now,
        enforce_past_lag=False).startswith("FTL")


def test_timestamp_genesis_no_mtp():
    assert verify_header_timestamp(genesis_header(), None) is True


# --- validate_header ----------------------------------------------------------

def test_validate_header_genesis():
    res = validate_header(genesis_header(), None)
    assert res.valid, res.reason
    assert res.chainwork_delta == 2**32
    assert res.header_hash.hex() == (
        "0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406")


def test_validate_header_genesis_bad_fields():
    gh = genesis_header()
    bad = BlockHeader(0, bytes(32), T0, 2**224, 0, gh.merkle_root, b"x")
    assert validate_header(bad, None).valid is False
    bad2 = BlockHeader(0, bytes(32), T0, 2**223, 0, gh.merkle_root, b"")
    assert validate_header(bad2, None).valid is False
    bad3 = BlockHeader(0, bytes(32), T0, 2**224, 1, gh.merkle_root, b"")
    assert validate_header(bad3, None).valid is False


def test_validate_header_non_genesis_unknown_parent():
    hdr = BlockHeader(5, bytes(32), T0, 2**224, 0, bytes(32))
    res = validate_header(hdr, None)
    assert res.valid is False
    assert "orphan" in res.reason


def test_validate_header_h_height():
    parent = genesis_header()
    child = BlockHeader(5, header_hash(parent), T0 + 30, 2**224, 0,
                        bytes(32))
    res = validate_header(child, parent)
    assert res.valid is False
    assert "H-HEIGHT" in res.reason


def _synthetic_dataset():
    """Tiny synthetic dataset (8 pages x 128 B) for fast PoW tests."""
    import os
    return os.urandom(1024)


def test_validate_header_pow_fails_with_synthetic_dataset():
    parent = genesis_header()
    child = BlockHeader(1, header_hash(parent), T0 + 30, 2**224, 0,
                        bytes(32))
    res = validate_header(child, parent, dataset=_synthetic_dataset(),
                          full_size=1024, now=T0 + 100)
    assert res.valid is False
    assert "PoW" in res.reason


def test_verify_header_pow_easy_target_with_synthetic_dataset():
    # Direct PoW mechanics: with a near-2**256 target a nonce is found
    # in a few tries (synthetic dataset, fast full mode).
    parent = genesis_header()
    hdr = BlockHeader(1, header_hash(parent), T0 + 30, 2**255, 0, bytes(32))
    ds = _synthetic_dataset()
    found = None
    for nonce in range(20):
        h = BlockHeader(1, hdr.prev_hash, hdr.timestamp, hdr.target, nonce,
                        hdr.merkle_root)
        if verify_header_pow(h, dataset=ds, full_size=1024):
            found = nonce
            break
    assert found is not None
    # ...and target 1 never verifies.
    h1 = BlockHeader(1, hdr.prev_hash, hdr.timestamp, 1, found,
                     hdr.merkle_root)
    assert verify_header_pow(h1, dataset=ds, full_size=1024) is False


# --- TEST-ONLY regtest_target hook -------------------------------------------
# Default None = consensus behaviour unchanged; set = TARGET-CHECK is
# header.target == regtest_target (no h<=60 freeze, no 2**228 cap).

def test_regtest_target_default_none_keeps_consensus():
    parent = genesis_header()
    child = BlockHeader(1, header_hash(parent), T0 + 30, 2**255, 0,
                        bytes(32))
    res = validate_header(child, parent, now=T0 + 100)
    assert res.valid is False
    assert "TARGET-CHECK" in res.reason  # h<=60 freeze still applies


def test_regtest_target_genesis():
    gh = genesis_header()
    reg = BlockHeader(0, bytes(32), T0, 2**250, 0, gh.merkle_root, b"")
    assert validate_header(reg, None).valid is False  # consensus: 2**224
    res = validate_header(reg, None, regtest_target=2**250)
    assert res.valid, res.reason
    assert res.chainwork_delta == 2**6  # floor(2**256 / 2**250)
    bad = validate_header(reg, None, regtest_target=2**249)
    assert bad.valid is False
    assert "regtest" in bad.reason


def test_regtest_target_non_genesis_easy_pow():
    parent = genesis_header()
    ds = _synthetic_dataset()
    # target 2**255: ~half of nonces pass PoW on the synthetic dataset.
    found = None
    for nonce in range(64):
        child = BlockHeader(1, header_hash(parent), T0 + 30, 2**255,
                            nonce, bytes(32))
        res = validate_header(child, parent, dataset=ds, full_size=1024,
                              now=T0 + 100, regtest_target=2**255)
        if res.valid:
            found = res
            break
        assert "PoW" in res.reason  # target/timestamp already passed
    assert found is not None
    assert found.chainwork_delta == 2  # floor(2**256 / 2**255)
    # Mismatched regtest target fails TARGET-CHECK before PoW.
    child = BlockHeader(1, header_hash(parent), T0 + 30, 2**255, 0,
                        bytes(32))
    res = validate_header(child, parent, dataset=ds, full_size=1024,
                          now=T0 + 100, regtest_target=2**254)
    assert res.valid is False
    assert res.reason.startswith("TARGET-CHECK(regtest)")


def test_regtest_target_validate_block_genesis_and_orphan():
    from qam_node.validation.block import Block, validate_block

    gh = genesis_header()
    reg_gh = BlockHeader(0, bytes(32), T0, 2**250, 0, gh.merkle_root, b"")
    blk = Block(reg_gh, (genesis_tx(),))
    assert validate_block(blk, None, 2**224).valid is False
    res = validate_block(blk, None, 2**224, regtest_target=2**250)
    assert res.valid, res.reason
    # Orphan cap becomes regtest_target: target 2**250 is over the
    # consensus 2**228 cap but at the regtest cap; vary merkle_root
    # (nonce is not in the header serialization) until the header
    # hash meets the self-reported target.
    orphan_hdr = None
    for i in range(256):
        hdr = BlockHeader(5, bytes(32), T0 + 150, 2**250, 0,
                          i.to_bytes(32, "big"))
        if int.from_bytes(header_hash(hdr), "big") < 2**250:
            orphan_hdr = hdr
            break
    assert orphan_hdr is not None
    oblk = Block(orphan_hdr, (genesis_tx(),))
    assert validate_block(oblk, None, 2**224).valid is False
    res = validate_block(oblk, None, 2**224, regtest_target=2**250)
    assert res.valid and res.orphan, res.reason


def test_sync_headers_ibd_lag_exempt_and_regtest():
    from qam_node.sync.ibd import sync_headers

    parent = genesis_header()
    ds = _synthetic_dataset()
    child = None
    for nonce in range(64):
        hdr = BlockHeader(1, header_hash(parent), T0 + 30, 2**255,
                          nonce, bytes(32))
        if verify_header_pow(hdr, dataset=ds, full_size=1024):
            child = hdr
            break
    assert child is not None
    far_now = T0 + 10_000_000  # historical block: lag >> 900
    # Default IBD: (d1) exempt, regtest target accepted.
    accepted = sync_headers([child], parent, now=far_now, dataset=ds,
                            full_size=1024, regtest_target=2**255)
    assert accepted == [child]
    # Explicitly enforcing (d1) rejects the same historical header.
    assert sync_headers([child], parent, now=far_now, dataset=ds,
                        full_size=1024, regtest_target=2**255,
                        enforce_past_lag=True) == []
    # Without regtest_target the frozen-target rule still rejects it.
    assert sync_headers([child], parent, now=far_now, dataset=ds,
                        full_size=1024) == []
