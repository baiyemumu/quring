"""IBD tests (lane 1, Stage 3).

Draft: v7.13 §2.1 H-HEIGHT, §11.3, D-1 item 4. Header acceptance is
exercised through the real consensus.header.validate_header: the
genesis header is PoW-exempt (F161) so its acceptance is real;
non-genesis acceptance needs ~2**32 Ethash attempts at the frozen
target and is NOT covered here (see LANE3-1-REPORT.md) — rejection
paths (H-HEIGHT / target / prev_hash / PoW-fail) are real.
"""
import pytest

from lane1_helpers import (
    FP, T0, ML_DIGEST_SYN, genesis_header, genesis_tx, make_coinbase,
)
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    TxOutput, compute_txid, serialize_tx_body,
)
from qam_node.sync.ibd import sync_bodies, sync_headers, verify_state
from qam_node.validation.block import (
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)


def _synthetic_dataset():
    import hashlib
    return b"".join(
        hashlib.sha256(f"page-{i}".encode()).digest() * 4 for i in range(8))


def _child_header(parent, height, timestamp, target=2**224, nonce=0):
    return BlockHeader(height, header_hash(parent), timestamp, target, nonce,
                       parent.merkle_root, b"")


def _h1_block():
    """A validate_block-valid h=1 block (PoW not checked by validate_block)."""
    gh = genesis_header()
    wroot = compute_wtxid_root([bytes(32)], FP)
    cb = make_coinbase(1, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)], wroot)
    txids = [compute_txid(serialize_tx_body(cb), FP)]
    hdr = BlockHeader(1, header_hash(gh), T0 + 30, 2**224, 0,
                      compute_tx_root(txids, FP), b"")
    blk = Block(hdr, (cb,))
    assert validate_block(blk, gh, 2**224).valid
    return gh, blk


# --- sync_headers ------------------------------------------------------------

def test_sync_headers_genesis_from_empty_chain():
    gh = genesis_header()
    accepted = sync_headers([gh], None, now=T0 + 100)
    assert accepted == [gh]


def test_sync_headers_empty_input():
    assert sync_headers([], None) == []
    assert sync_headers([], genesis_header()) == []


def test_sync_headers_stops_at_bad_height_prefix_kept():
    gh = genesis_header()
    bad = BlockHeader(5, header_hash(gh), T0 + 30, 2**224, 0,
                      gh.merkle_root, b"")
    accepted = sync_headers([gh, bad], None, now=T0 + 100)
    assert accepted == [gh]  # prefix kept; caller MUST check the length


def test_sync_headers_rejects_bad_target():
    gh = genesis_header()
    bad = _child_header(gh, 1, T0 + 30, target=2**225)
    assert sync_headers([bad], gh, now=T0 + 100) == []


def test_sync_headers_rejects_bad_prev_hash():
    gh = genesis_header()
    bad = BlockHeader(1, bytes(32), T0 + 30, 2**224, 0, gh.merkle_root, b"")
    assert sync_headers([bad], gh, now=T0 + 100) == []


def test_sync_headers_rejects_pow_failure_with_synthetic_dataset():
    # Real validate_header PoW path (synthetic dataset, deterministic).
    gh = genesis_header()
    child = _child_header(gh, 1, T0 + 30)
    accepted = sync_headers([child], gh, now=T0 + 100,
                            dataset=_synthetic_dataset(), full_size=1024)
    assert accepted == []


def test_sync_headers_h61_without_target_fails_closed():
    gh = genesis_header()
    h61 = BlockHeader(61, header_hash(gh), T0 + 30, 2**224, 0,
                      gh.merkle_root, b"")
    # no expected_target and no target_for_height: h>=61 must fail
    assert sync_headers([h61], gh, now=T0 + 100) == []
    # target_for_height returning None: same fail-closed result
    assert sync_headers([h61], gh, now=T0 + 100,
                        target_for_height=lambda h: None) == []


def test_sync_headers_genesis_with_bad_fields_rejected():
    bad_genesis = BlockHeader(0, bytes(32), T0, 2**224, 1,
                              genesis_header().merkle_root, b"")
    assert sync_headers([bad_genesis], None) == []


# --- sync_bodies ---------------------------------------------------------------

def test_sync_bodies_genesis():
    gh = genesis_header()
    gblock = Block(gh, (genesis_tx(),))
    got = sync_bodies([gh], fetch_fn=lambda h: gblock, parent=None)
    assert len(got) == 1 and got[0].header == gh


def test_sync_bodies_h1_with_apply_fn():
    gh, blk = _h1_block()
    applied: list[int] = []
    got = sync_bodies([blk.header], fetch_fn=lambda h: blk, parent=gh,
                      apply_fn=lambda b: applied.append(b.header.height))
    assert len(got) == 1
    assert applied == [1]  # apply_fn seam called after validation


def test_sync_bodies_no_fetch_fn_raises():
    gh = genesis_header()
    with pytest.raises(RuntimeError, match="no fetch_fn"):
        sync_bodies([gh])


def test_sync_bodies_fetch_none_stops_with_prefix():
    gh = genesis_header()
    gblock = Block(gh, (genesis_tx(),))
    # first body present, second missing -> prefix of length 1
    calls = {"n": 0}

    def fetch(h):
        calls["n"] += 1
        return gblock if calls["n"] == 1 else None

    got = sync_bodies([gh, gh], fetch_fn=fetch, parent=None)
    assert len(got) == 1


def test_sync_bodies_header_mismatch_raises():
    gh = genesis_header()
    gblock = Block(gh, (genesis_tx(),))
    other = BlockHeader(0, bytes(32), T0, 2**224, 0, bytes(32), b"")
    with pytest.raises(ValueError, match="header mismatch"):
        sync_bodies([other], fetch_fn=lambda h: gblock, parent=None)


def test_sync_bodies_invalid_body_raises():
    gh, blk = _h1_block()
    bad_header = BlockHeader(1, header_hash(gh), T0 + 30, 2**224, 0,
                             bytes(32), b"")  # wrong tx_root
    bad = Block(bad_header, blk.transactions)
    with pytest.raises(ValueError, match="invalid"):
        sync_bodies([bad_header], fetch_fn=lambda h: bad, parent=gh)


def test_sync_bodies_default_no_apply_means_validate_only():
    # apply_fn=None: validation runs, nothing is persisted (no hook called).
    gh = genesis_header()
    gblock = Block(gh, (genesis_tx(),))
    got = sync_bodies([gh], fetch_fn=lambda h: gblock, parent=None,
                      apply_fn=None)
    assert len(got) == 1  # returned, but no UTXO update happened


# --- verify_state --------------------------------------------------------------

def test_verify_state_genesis_structural_ok():
    assert verify_state(genesis_header()) is True


def test_verify_state_bad_target_rejected():
    gh = genesis_header()
    bad = BlockHeader(1, header_hash(gh), T0 + 30, 2**229, 0,
                      gh.merkle_root, b"")
    assert verify_state(bad) is False


def test_verify_state_bad_genesis_fields_rejected():
    bad = BlockHeader(0, bytes(32), T0, 2**224, 1,
                      genesis_header().merkle_root, b"")
    assert verify_state(bad) is False


def test_verify_state_root_comparison_not_implemented():
    # The draft defines no state-root format: must not invent one.
    with pytest.raises(NotImplementedError, match="state-root"):
        verify_state(genesis_header(), expected_state_root=b"x" * 32)
