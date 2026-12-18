# Quring proof status — D2/D5/H6 decomposition (2026-12-18)

Plain-language summary first: two previously unverified lemmas (D2, D5) are now
machine-checked in Lean 4 at the abstract state-machine layer, the H6
statement is machine-checked at the multi-key projection layer, and both the
Python and Go implementations were exhaustively differential-tested against
the Lean model. **The whole chain is still not proven.** Nothing here should
be quoted as "defect-free" or "fully quantum-resistant".

## What is now machine-checked (Lean 4.37.1, compile exit 0, no `sorry`)

- `formal/lean/QuringDedup.lean` — single-slot dedup state machine
  (fixed key K=(session,peer)):
  - D5 `D5_single_slot`: the same digest cannot be accepted twice without a
    different digest being accepted in between.
  - D2 `D2_reject_is_latest`: a rejected digest is exactly the most recent
    accepted digest.
  - Axioms: D5 [propext, Classical.choice, Quot.sound],
    D2 [propext, Classical.choice]. No `sorryAx`.
- `formal/lean/QuringH6.lean` — multi-key layer:
  - `krun_projection`: each key's slot/accept sequence in a multi-key run
    equals the single-key run on that key's filtered inputs.
  - `H6_fixed_key`: H6's statement for a fixed key, on the projected
    accept sequence.
  - Axioms: standard only, no `sorryAx`.

## Implementation conformance (testing, not proof)

- Python `NodeIdSessionDedup` vs Lean `step` model
  (`formal/lean/conformance_python.py`, re-run 2026-12-18, exit 0):
  single-key exhaustive length ≤7 = **335,923 sequences PASS**;
  two-key isolation length ≤5 = **37,449 sequences PASS**;
  concurrency 50×32 threads same wire = exactly 1 accepted;
  drop_session reset PASS.
- Go `NodeIDSessionDedup.Process` (`formal/lean/conformance_lean_test.go`):
  single-key **335,923 sequences PASS** + concurrency PASS (run 2026-12-18).

## Honest remaining gaps

1. The full Tamarin handshake model (H6/H1/H2/H3 in complete form) is still
   not verified; earlier searches timed out / ran out of memory. The Lean
   route replaces the decomposed lemmas, per the R1(a) acceptance change
   approved 2026-12-17 — draft text sync (v7.28) still pending.
2. Implementation code itself is not machine-proven; conformance is
   exhaustive testing over a bounded alphabet/length with a boolean stand-in
   for full verification (signatures/transcript/fingerprint are covered by
   separate vector/unit tests, not by this test).
3. Cryptographic/binding assumptions A1/A4/A5/A6 (hash collision resistance,
   ML-DSA unforgeability, transcript binding, TLS peer authentication) are
   assumptions, not proved here.
4. Independent review: 1 external reviewer so far. R1's independent-review
   leg is not complete; A-2 has not passed.
5. Go has no complete production nodeapp binding yet.

## How to check it yourself

```sh
lean formal/lean/QuringDedup.lean   # exit 0, no sorry
lean formal/lean/QuringH6.lean      # exit 0, no sorry
QURING_PY_IMPL=implementations/python python3 formal/lean/conformance_python.py
```

Found a counterexample or a gap in the encoding assumptions (A2/A3/A7/A8/A9)?
That is exactly the contribution this project credits: named, in the
acknowledgements, with review voice. Zero coins, zero privileges — honour
and a say in the protocol, same rules for everyone.
