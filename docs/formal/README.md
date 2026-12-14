# Formal verification status

> **The full H6 lemma is not machine-proven. A-2 has not passed. The whole
> chain is judged not proven quantum-resistant.**

This directory contains the H6 human argument and selected Tamarin models for
public review. A submodel or decomposed-lemma result must not be presented as
proof of the complete handshake or the whole chain.

## Dedup lemmas

| Lemma | Status |
|---|---|
| D1 `dedup_hit_rejected` | **Verified on the original model** (34 steps; rules/statement unchanged, induction hint added). |
| D2 `dedup_reject_is_latest_accept` | **Unverified** after repeated timeouts/OOM; never falsified. |
| D3 `dedup_boundary_replay_accepted` | **Verified on a reduced model** (9 steps) plus a human equivalence argument; unverified under an original-model-file-only criterion. |
| D4 `dedup_resign_accepted` | **Verified**. |
| D5 `dedup_single_slot` (corrected) | **Unverified** after repeated timeouts/OOM; never falsified. |
| D6 | Deleted; do not revive. |
| Full H6 `nodeid_dedup_single_slot` | **Unverified**; never falsified. |

R1 acceptance requires all three legs: decomposed machine proofs, the human
argument, and independent review. The human argument is included but has not
been independently reviewed; independent reviewers currently number **0**.

## Files

- `h6-human-argument-20261212.md` — human argument and reviewer checklist.
- `models/qam-handshake-v719.spthy` — stage-2 handshake model.
- `models/qam-handshake-v4.spthy` / `qam-handshake-v4b.spthy` — earlier full handshake models used for H4/H5/H7/H8/H9 re-verification.
- `models/qam-dedup-v719-orig.spthy` — original dedup model before the D5 statement correction (historical).
- `models/qam-dedup-v719.spthy` — stage-2 dedup model.
- `models/qam-consensus-v719-core.spthy` — consensus/migration core model.
- `models/qam-dedup-orig-ind.spthy` — original dedup model with induction
  hints used for D1.
- `models/qam-dedup-reduced.spthy` and
  `models/qam-dedup-reduced-ind.spthy` — reduced models used for D3/D4
  regression and related searches.

Earlier handshake results include H1–H3 on a submodel and H4/H5/H7/H8/H9
re-verified on v4/v4b models; complete-model H1 timed out and H2/H3 were not
run. Those boundaries remain part of the claim.

## Re-running

Use Tamarin Prover 1.12.0 or a version whose differences you state explicitly.
Example shape only:

```bash
tamarin-prover models/qam-dedup-orig-ind.spthy --prove=dedup_hit_rejected --heuristic=c
```

Proof searches can consume tens of gigabytes and run for hours. Run them in a
memory-capped environment; do not run an uncapped full-H6 search on a machine
you cannot afford to lose. Report the exact model file, lemma, heuristic,
timeout, memory cap, peak RSS, and result line.
