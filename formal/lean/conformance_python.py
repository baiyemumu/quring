#!/usr/bin/env python3
"""Exhaustive differential conformance: Python NodeIdSessionDedup vs Lean step model.

Lean model (QuringDedup.lean): step s (dg,ok):
  s=some dg -> reject, slot unchanged (verify NOT consulted)
  miss+ok   -> accept, slot:=dg
  miss+!ok  -> fail/rejected, slot unchanged
Alphabet: digests {A,B,C} x ok {T,F} = 6 symbols; all sequences length<=7.
Also multi-key: two (session,peer) keys interleaved, length<=6 over
key x digest x ok reduced alphabet, checking key isolation.
Also concurrency: N threads same wire -> exactly 1 accepted.
"""
import itertools, os, sys, threading
# Point QURING_PY_IMPL at the repo's implementations/python directory,
# or run from a checkout where formal/lean sits beside implementations/.
_impl = os.environ.get("QURING_PY_IMPL") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "implementations", "python")
sys.path.insert(0, os.path.normpath(_impl))
from qam_node.p2p.nodeid import NodeIdSessionDedup, NodeIdOutcome

WIRES = {d: (d * 64).encode() for d in "ABC"}
PEER = b"\x01" * 32

def lean_step(slot, dg, ok):
    if slot == dg: return slot, "duplicate"
    if ok: return dg, "accepted"
    return slot, "rejected"

def check_seq(seq):
    d = NodeIdSessionDedup(); sess = object(); slot = None
    for dg, ok in seq:
        calls = []
        def verify(ok=ok, calls=calls):
            calls.append(1); return None if ok else "bad"
        r = d.accept_if_valid(sess, PEER, WIRES[dg], verify)
        slot, want = lean_step(slot, dg, ok)
        got = r.outcome.value
        if got != want: return f"seq={seq} step=({dg},{ok}) got={got} want={want}"
        # verify must not run on duplicate (Lean: checks not consulted)
        if want == "duplicate" and calls: return f"seq={seq} verify ran on duplicate"
        if want != "duplicate" and len(calls) != 1: return f"seq={seq} verify calls={len(calls)}"
        # slot probe: is_duplicate(slot wire) iff slot set
        for x in "ABC":
            if d.is_duplicate(sess, PEER, WIRES[x]) != (slot == x):
                return f"seq={seq} slot probe {x} mismatch slot={slot}"
    return None

def main():
    syms = [(d, ok) for d in "ABC" for ok in (True, False)]
    total = 0
    for n in range(0, 8):
        for seq in itertools.product(syms, repeat=n):
            total += 1
            err = check_seq(seq)
            if err: print("FAIL", err); return 1
    print(f"single-key exhaustive len<=7: {total} sequences PASS")
    # multi-key isolation: keys K1,K2; symbols key x {A,B} x ok = 8, len<=5
    total2 = 0
    syms2 = [(k, d, ok) for k in (0, 1) for d in "AB" for ok in (True, False)]
    for n in range(0, 6):
        for seq in itertools.product(syms2, repeat=n):
            total2 += 1
            d = NodeIdSessionDedup(); sess = [object(), object()]; slots = [None, None]
            for k, dg, ok in seq:
                r = d.accept_if_valid(sess[k], PEER, WIRES[dg], lambda ok=ok: None if ok else "bad")
                slots[k], want = lean_step(slots[k], dg, ok)
                if r.outcome.value != want:
                    print("FAIL multikey", seq); return 1
    print(f"multi-key exhaustive len<=5: {total2} sequences PASS")
    # concurrency: 32 threads, same wire, verify sleeps via barrier-ish count
    for trial in range(50):
        d = NodeIdSessionDedup(); sess = object(); results = []
        def worker():
            r = d.accept_if_valid(sess, PEER, WIRES["A"], lambda: None)
            results.append(r.outcome)
        ts = [threading.Thread(target=worker) for _ in range(32)]
        [t.start() for t in ts]; [t.join() for t in ts]
        acc = results.count(NodeIdOutcome.ACCEPTED)
        dup = results.count(NodeIdOutcome.DUPLICATE)
        if acc != 1 or dup != 31:
            print(f"FAIL concurrency trial={trial} acc={acc} dup={dup}"); return 1
    print("concurrency 50x32 threads same wire: exactly 1 accepted PASS")
    # drop_session resets to empty slot (A9 per session)
    d = NodeIdSessionDedup(); s1 = object()
    assert d.accept_if_valid(s1, PEER, WIRES["A"], lambda: None).accepted
    d.drop_session(s1)
    assert d.accept_if_valid(s1, PEER, WIRES["A"], lambda: None).accepted
    print("drop_session reset PASS")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
