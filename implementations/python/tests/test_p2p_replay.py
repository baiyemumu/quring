"""ReplayWindow tests (lane 1, Stage 3).

Draft: v7.13 §2.2 item 6 (highest_seq + 10,000 seen window + ±10 min).
Boundary convention (see qam_node/p2p/replay.py docstring): forward gap
> 10,000 rejected; backward seq <= highest - 10,000 rejected; the
acceptable out-of-order range is [highest - 9,999, highest].
"""
import pytest

from qam_node.crypto import keys
from qam_node.p2p.gossip import node_id_for_public_key
from qam_node.p2p.replay import (
    ReplayWindow,
    SEEN_WINDOW_SIZE,
    TIMESTAMP_TOLERANCE_SECONDS,
    parse_sync_request,
    verify_sync_request,
)

NOW = 1_798_761_600


def test_constants():
    assert SEEN_WINDOW_SIZE == 10_000
    assert TIMESTAMP_TOLERANCE_SECONDS == 600


def test_first_contact_accepts_any_seq():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(987_654_321, NOW, NOW) is True
    assert w.highest_seq == 987_654_321
    assert w.seen == frozenset({987_654_321})


def test_first_contact_rejects_stale_timestamp():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(0, NOW + 601, NOW) is False
    assert w.highest_seq is None  # rejected: no state change
    assert w.accept(0, NOW - 601, NOW) is False
    assert w.highest_seq is None


def test_timestamp_boundaries_exactly_600_ok_601_rejected():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(1, NOW + 600, NOW) is True
    w2 = ReplayWindow(b"s" * 32)
    assert w2.accept(1, NOW - 600, NOW) is True
    w3 = ReplayWindow(b"s" * 32)
    assert w3.accept(1, NOW + 601, NOW) is False
    assert w3.accept(1, NOW - 601, NOW) is False


def test_replay_of_seen_seq_rejected():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(5, NOW, NOW) is True
    assert w.accept(5, NOW, NOW) is False
    assert w.highest_seq == 5


def test_out_of_order_within_window_accepted_once():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(10, NOW, NOW) is True
    assert w.accept(7, NOW, NOW) is True
    assert w.accept(7, NOW, NOW) is False  # second delivery: replay
    assert w.highest_seq == 10  # out-of-order does not move highest


def test_forward_jump_exactly_10000_ok_10001_resync():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(100, NOW, NOW) is True
    assert w.accept(100 + 10_000, NOW, NOW) is True
    assert w.highest_seq == 10_100
    w2 = ReplayWindow(b"s" * 32)
    assert w2.accept(100, NOW, NOW) is True
    assert w2.accept(100 + 10_001, NOW, NOW) is False
    assert w2.highest_seq == 100  # rejected: no state change


def test_backward_window_boundary():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(20_000, NOW, NOW) is True
    # seq == highest - 10,000: rejected (fail-closed boundary)
    assert w.accept(10_000, NOW, NOW) is False
    # seq == highest - 9,999: accepted (window edge)
    assert w.accept(10_001, NOW, NOW) is True


def test_seen_window_bounded_and_pruned():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(0, NOW, NOW) is True
    for s in range(1, 20_001):
        assert w.accept(s, NOW, NOW) is True
    assert len(w.seen) <= 10_000
    assert w.highest_seq == 20_000
    # pruned seqs are outside the window now -> resync, not replay
    assert w.accept(5_000, NOW, NOW) is False
    # newest window edge still replays
    assert w.accept(20_000, NOW, NOW) is False


def test_rejected_messages_do_not_change_state():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(50, NOW, NOW) is True
    assert w.accept(50, NOW, NOW) is False
    assert w.accept(50, NOW + 601, NOW) is False
    assert w.accept(50 + 20_000, NOW, NOW) is False
    assert w.highest_seq == 50
    assert w.seen == frozenset({50})


def test_restore_roundtrip():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(100, NOW, NOW) is True
    assert w.accept(98, NOW, NOW) is True
    w2 = ReplayWindow(b"s" * 32)
    w2.restore(w.highest_seq, w.seen)
    assert w2.highest_seq == 100
    assert w2.accept(98, NOW, NOW) is False  # restored seen: replay
    assert w2.accept(99, NOW, NOW) is True
    with pytest.raises(ValueError):
        w2.restore(-1)
    # out-of-range restored entries are dropped (window is
    # [highest - 9,999, highest])
    w3 = ReplayWindow(b"s" * 32)
    w3.restore(20_000, {1, 2, 19_999, 20_000})
    assert w3.seen == frozenset({19_999, 20_000})


def test_apply_resync():
    w = ReplayWindow(b"s" * 32)
    assert w.accept(5, NOW, NOW) is True
    assert w.accept(6, NOW, NOW) is True
    assert w.apply_resync(500, NOW, NOW) is True
    assert w.highest_seq == 500
    assert w.seen == frozenset({500})
    assert w.apply_resync(501, NOW + 601, NOW) is False
    assert w.highest_seq == 500


# --- sync-request: real liboqs sign + verify (no fake signatures) ----------

def test_request_resync_real_signature_roundtrip():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = node_id_for_public_key(pk)
    w = ReplayWindow(b"p" * 32)
    assert w.accept(42, NOW, NOW) is True
    req = w.request_resync(secret_key=sk, node_id=node_id, now=NOW)
    assert len(req) == 91 + 3_309  # header + ML-DSA-65 signature
    ok, fields = verify_sync_request(req, pk, now=NOW)
    assert ok is True
    assert fields["highest_seq"] == 42
    assert fields["sender_node_id"] == node_id
    assert fields["timestamp"] == NOW
    parsed = parse_sync_request(req)
    assert parsed["highest_seq"] == 42


def test_request_resync_first_contact_uses_zero():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = node_id_for_public_key(pk)
    w = ReplayWindow(b"p" * 32)  # never contacted
    req = w.request_resync(secret_key=sk, node_id=node_id, now=NOW)
    ok, fields = verify_sync_request(req, pk, now=NOW)
    assert ok is True and fields["highest_seq"] == 0


def test_request_resync_unsigned_refused():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = node_id_for_public_key(pk)
    w = ReplayWindow(b"p" * 32)
    with pytest.raises(ValueError, match="must be signed"):
        w.request_resync()
    with pytest.raises(ValueError):
        w.request_resync(secret_key=sk)  # node_id missing
    with pytest.raises(ValueError):
        w.request_resync(node_id=node_id)  # secret_key missing


def test_verify_sync_request_rejects_tamper_and_stale():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = node_id_for_public_key(pk)
    w = ReplayWindow(b"p" * 32)
    w.accept(7, NOW, NOW)
    req = bytearray(w.request_resync(secret_key=sk, node_id=node_id, now=NOW))
    ok, _ = verify_sync_request(bytes(req), pk, now=NOW)
    assert ok is True
    # flip a signature byte
    req[-1] ^= 0x01
    ok, _ = verify_sync_request(bytes(req), pk, now=NOW)
    assert ok is False
    # stale timestamp
    ok, _ = verify_sync_request(
        w.request_resync(secret_key=sk, node_id=node_id, now=NOW),
        pk, now=NOW + 601)
    assert ok is False
    # wrong key
    pk2, _ = keys.generate_keypair(keys.ALG_ML_DSA_65)
    ok, _ = verify_sync_request(
        w.request_resync(secret_key=sk, node_id=node_id, now=NOW),
        pk2, now=NOW)
    assert ok is False
    # garbage
    ok, _ = verify_sync_request(b"not-a-sync-request", pk, now=NOW)
    assert ok is False
