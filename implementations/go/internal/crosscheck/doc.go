// Package crosscheck holds the D-1 (Stage 5) dual-client consistency
// tests: Python node vs Go node, driven by the shared golden fixture
// (testdata/d1-golden.json, generated read-only from the Python node by
// scripts/gen_d1_fixtures.py — never hand-edited).
//
// What is compared, and how (draft v7.17):
//   - golden serialization: SerializeHeader / SerializeTxBody /
//     SerializeWitness / ComputeTxid / ComputeWtxid / HeaderHash /
//     tx_root / wtxid root, byte-for-byte against Python values.
//   - LWMA: same solve-time windows -> same targets (h=61..120, real chain).
//   - migration: announcement_heights pure function, registry gating,
//     withdraw/active/conflict/replacement.
//   - reorg: detect_reorg verdicts (incl. equal-work first-seen-wins).
//   - differential validation: 12 whole-block cases + 5 tx cases; Go
//     verdict must match Python's (valid + reason marker, never just
//     "both invalid").
//   - UTXO equivalence: same block sequence -> identical snapshots;
//     fork switch via apply / rollback / apply, snapshots equal.
//   - gossip: Python-signed QAMGSP envelopes decode + verify in Go.
//   - cross-read: Go opens the Python-written node.db (py-node.db) and
//     vice versa (verify_crossread.py opens the Go-written go-node.db).
//
// A mismatch anywhere FAILS the test: verdicts are never tuned to
// agree. What is NOT compared here (blocked, see STAGE5-REPORT.md):
// state-root comparison (the draft defines no state-root format);
// live h>=1 PoW acceptance (needs ~2^32 attempts); §15.7 15-9
// end-to-end migration drill (still 0%).
package crosscheck
