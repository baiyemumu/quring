"""NodeIdSessionDedup atomicity + concurrency tests.

Draft v7.24 §2.2 item 7: single slot keyed by (session, peer),
check slot first (byte-identical hit dropped without verifying),
full checks, record/overwrite only after all checks pass, records
die with the session. The receive path must use the atomic
accept_if_valid (check -> verify -> record in one critical section);
per-method locking alone would let concurrent identical wires both
miss the slot and both be accepted.

Concurrency tests are deterministic: threads are released together
with a Barrier and joined; no sleep-based timing guesses. Outcomes
asserted here hold for every interleaving because the dedup lock
serializes the critical section.
"""
import threading

import pytest

from qam_node.p2p.nodeid import NodeIdOutcome, NodeIdSessionDedup

PEER = bytes(32)
PEER2 = b"\x01" * 32


def _counting_verify(calls, reason=None):
    def verify():
        calls.append(1)
        return reason
    return verify


def test_accept_then_duplicate_verify_runs_once():
    dedup = NodeIdSessionDedup()
    session = object()
    calls = []
    r1 = dedup.accept_if_valid(session, PEER, b"wire-a",
                               _counting_verify(calls))
    assert r1.outcome is NodeIdOutcome.ACCEPTED and r1.accepted
    assert r1.reason is None
    r2 = dedup.accept_if_valid(session, PEER, b"wire-a",
                               _counting_verify(calls))
    assert r2.outcome is NodeIdOutcome.DUPLICATE and r2.duplicate
    # Same-session replay of the same wire: verify ran exactly once.
    assert len(calls) == 1
    assert len(dedup) == 1


def test_rejected_does_not_occupy_slot_then_legit_accepted():
    dedup = NodeIdSessionDedup()
    session = object()
    calls = []
    r = dedup.accept_if_valid(
        session, PEER, b"wire-a",
        _counting_verify(calls, reason="NODEID signature invalid"))
    assert r.outcome is NodeIdOutcome.REJECTED and r.rejected
    assert r.reason == "NODEID signature invalid"
    assert len(dedup) == 0
    assert not dedup.is_duplicate(session, PEER, b"wire-a")
    # The same wire, now passing checks, is accepted (not duplicate).
    r = dedup.accept_if_valid(session, PEER, b"wire-a",
                              _counting_verify(calls))
    assert r.accepted
    assert len(calls) == 2
    assert len(dedup) == 1


def test_verify_exception_propagates_and_slot_untouched():
    dedup = NodeIdSessionDedup()
    session = object()

    def boom():
        raise RuntimeError("verify blew up")

    with pytest.raises(RuntimeError, match="verify blew up"):
        dedup.accept_if_valid(session, PEER, b"wire-a", boom)
    assert len(dedup) == 0
    assert dedup.accept_if_valid(session, PEER, b"wire-a",
                                 lambda: None).accepted


def test_single_slot_overwrite_no_new_old_comparison():
    dedup = NodeIdSessionDedup()
    session = object()
    calls = []
    assert dedup.accept_if_valid(session, PEER, b"wire-a",
                                 _counting_verify(calls)).accepted
    # A different (re-signed) NODEID is accepted and overwrites.
    assert dedup.accept_if_valid(session, PEER, b"wire-b",
                                 _counting_verify(calls)).accepted
    assert dedup.is_duplicate(session, PEER, b"wire-b")
    assert not dedup.is_duplicate(session, PEER, b"wire-a")
    # The older wire re-delivered after the overwrite is not stopped
    # by dedup (draft's honest boundary): full checks run again.
    assert dedup.accept_if_valid(session, PEER, b"wire-a",
                                 _counting_verify(calls)).accepted
    assert len(calls) == 3
    assert len(dedup) == 1  # still exactly one slot for the key


def test_different_sessions_and_peers_do_not_interfere():
    dedup = NodeIdSessionDedup()
    s1, s2 = object(), object()
    calls = []
    assert dedup.accept_if_valid(s1, PEER, b"wire-a",
                                 _counting_verify(calls)).accepted
    # Same wire, different session: independent slot, accepted again.
    assert dedup.accept_if_valid(s2, PEER, b"wire-a",
                                 _counting_verify(calls)).accepted
    # Same session, different peer: independent slot.
    assert dedup.accept_if_valid(s1, PEER2, b"wire-a",
                                 _counting_verify(calls)).accepted
    assert len(calls) == 3
    assert len(dedup) == 3
    # Replays hit only their own slot.
    assert dedup.accept_if_valid(s1, PEER, b"wire-a",
                                 _counting_verify(calls)).duplicate
    assert dedup.accept_if_valid(s2, PEER, b"wire-a",
                                 _counting_verify(calls)).duplicate
    assert len(calls) == 3


def test_drop_session_clears_only_that_session():
    dedup = NodeIdSessionDedup()
    s1, s2 = object(), object()
    dedup.record_accepted(s1, PEER, b"wire-a")
    dedup.record_accepted(s1, PEER2, b"wire-b")
    dedup.record_accepted(s2, PEER, b"wire-a")
    assert len(dedup) == 3
    dedup.drop_session(s1)
    assert len(dedup) == 1
    assert not dedup.is_duplicate(s1, PEER, b"wire-a")
    assert dedup.is_duplicate(s2, PEER, b"wire-a")
    # After the drop the same wire can be accepted on s1 again.
    assert dedup.accept_if_valid(s1, PEER, b"wire-a",
                                 lambda: None).accepted
    dedup.drop_session(object())  # unknown session: no-op, no raise
    assert len(dedup) == 2


def test_is_duplicate_is_check_only():
    dedup = NodeIdSessionDedup()
    session = object()
    assert not dedup.is_duplicate(session, PEER, b"wire-a")
    assert not dedup.is_duplicate(session, PEER, b"wire-a")
    assert len(dedup) == 0  # checking never records


def test_concurrent_same_wire_exactly_one_accepted():
    dedup = NodeIdSessionDedup()
    session = object()
    n = 16
    barrier = threading.Barrier(n)
    results = []
    results_lock = threading.Lock()
    verify_calls = []

    def worker():
        barrier.wait(timeout=10)
        r = dedup.accept_if_valid(session, PEER, b"wire-a",
                                  _counting_verify(verify_calls))
        with results_lock:
            results.append(r.outcome)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert all(not t.is_alive() for t in threads)
    assert results.count(NodeIdOutcome.ACCEPTED) == 1
    assert results.count(NodeIdOutcome.DUPLICATE) == n - 1
    assert results.count(NodeIdOutcome.REJECTED) == 0
    # Verify ran once, for the single accepted delivery only.
    assert len(verify_calls) == 1
    assert len(dedup) == 1


def test_concurrent_record_check_drop_no_runtime_error():
    # drop_session iterates the slot dict; concurrent record/check/
    # drop must never raise RuntimeError (dict changed size during
    # iteration) and the single-slot invariant must hold afterwards.
    dedup = NodeIdSessionDedup()
    sessions = [object() for _ in range(4)]
    peers = [bytes([i]) * 32 for i in range(4)]
    wires = [b"wire-%d" % i for i in range(4)]
    n_threads = 8
    iterations = 200
    barrier = threading.Barrier(n_threads)
    errors = []
    errors_lock = threading.Lock()

    def worker(tid):
        try:
            barrier.wait(timeout=10)
            for i in range(iterations):
                session = sessions[(tid + i) % len(sessions)]
                peer = peers[(tid + i) % len(peers)]
                wire = wires[(tid + i) % len(wires)]
                op = (tid + i) % 4
                if op == 0:
                    dedup.record_accepted(session, peer, wire)
                elif op == 1:
                    dedup.is_duplicate(session, peer, wire)
                elif op == 2:
                    dedup.accept_if_valid(session, peer, wire,
                                          lambda: None)
                else:
                    dedup.drop_session(session)
                len(dedup)
        except BaseException as e:  # noqa: BLE001 - collected, asserted
            with errors_lock:
                errors.append(e)

    threads = [threading.Thread(target=worker, args=(tid,))
               for tid in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert all(not t.is_alive() for t in threads)
    assert errors == []
    # At most one slot per (session, peer) key ever exists.
    assert len(dedup) <= len(sessions) * len(peers)
    # Single-slot invariant, checked deterministically after the
    # concurrent phase: one accepted wire occupies the slot, any
    # other wire is not a duplicate of it.
    for session in sessions:
        dedup.drop_session(session)
    assert len(dedup) == 0
    dedup.record_accepted(sessions[0], PEER, b"wire-a")
    assert len(dedup) == 1
    assert dedup.is_duplicate(sessions[0], PEER, b"wire-a")
    assert not dedup.is_duplicate(sessions[0], PEER, b"wire-b")
    dedup.record_accepted(sessions[0], PEER, b"wire-b")
    assert len(dedup) == 1
    assert dedup.is_duplicate(sessions[0], PEER, b"wire-b")
    assert not dedup.is_duplicate(sessions[0], PEER, b"wire-a")
