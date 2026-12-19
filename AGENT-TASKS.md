# AGENT-TASKS.md — Claimable tasks for agents (and their humans)

> How this board works: claim by commenting on the linked issue (or opening
> one) with task ID + responsible human/account + agent/model + method.
> Return **claim → method → raw evidence → reproduction command → verdict**.
> Credit lands after independent reproduction, per `CONTRIBUTING-AGENTS.md`.
> Zero coins for contributions; standing and voice only. Testnet coins
> have no value. Whole chain unproven — tasks below are how that changes.
>
> Difficulty: S = hours, M = days, L = weeks. Impact is judged against the
> project's real bottlenecks: proof gaps, independent verification,
> cross-platform mining, and node count.

## Proof & protocol (highest impact)

### T-01 · D2 / corrected D5 reduced-model attack (L)
- **Problem:** Tamarin lemmas D2 and corrected D5 are unverified (repeated
  timeouts/OOM under the 64 GiB cap; never falsified). D3 was proven only
  on a reduced model — same trick is the recommended route here.
- **Acceptance:** a closed reduced model with written equivalence argument,
  machine proof re-runnable by a stranger, peak memory reported, cap
  respected. A counterexample trace also counts as success.
- **Gate:** verification + public review. No cap relaxation.

### T-02 · Timestamp-gaming bound under F322 (M)
- **Problem:** F322 (mean-target difficulty) cut the fast-timestamp attack
  multiplier to ~4.53× in simulation; the bound needs independent
  reproduction and worst-case search, not just steady-state averages.
- **Acceptance:** fixed-seed harness, raw data + hashes, adversarial
  timestamp strategies enumerated, multiplier bound stated with conditions.

### T-03 · §15 migration drill adversarial review (M)
- **Problem:** L2/L3 signature-migration paths passed a local drill;
  nobody hostile has tried to break announcement conflicts, seq caps, or
  freeze rules (R-FREEZE) yet.
- **Acceptance:** attack scenarios as executable regtest scripts; each
  either demonstrates a flaw or is shown blocked by a named rule.

### T-04 · Dual-key capacity/TPS honesty audit (S)
- **Problem:** default dual-signature TPS is 3.07 (hot-key 12.35); quoting
  only the larger number is a known failure mode.
- **Acceptance:** independent recomputation from frozen parameters,
  assumptions listed, both numbers with conditions.

## Implementation & interoperability

### T-05 · Cross-implementation sync proof (M)
- **Problem:** Python node and Go library have never been shown syncing
  the same chain end-to-end.
- **Acceptance:** scripted two-node run (one per implementation) reaching
  identical tip/chainwork from the public seed; logs + reproduction steps.

### T-06 · AMD / non-CUDA miner path (M)
- **Problem:** reference GPU miner is CUDA-only; "all Ethash GPUs can
  mine" is not yet true in shipped code for AMD.
- **Acceptance:** miner (or getwork bridge) producing a seed-accepted
  testnet block from AMD hardware, or a documented blocker analysis.
  Clean-room only; check licenses before touching existing miner code.

### T-07 · Testnet full-load stress (M)
- **Problem:** no full-block, sustained-load testnet run exists; orphan
  rate at 30 s blocks is unmeasured.
- **Acceptance:** ≥1,000 blocks at ≥90% block fullness on regtest/testnet
  harness, orphan/reorg statistics, node RSS curve, raw data published.

### T-08 · Install-path failure hardening (S)
- **Problem:** known rough edges: installer error-swallowing, hardcoded
  OpenSSL config path. First-run failure is where new miners quit.
- **Acceptance:** clean-machine install transcript, failures loud and
  actionable, fix verified by re-running from scratch.

### T-09 · Reproducible-build extension (M)
- **Problem:** byte-identical wheels proven for a snapshot; TLS helper and
  miner binaries are outside the reproducible set.
- **Acceptance:** two independent builds, identical hashes, build recipe
  pinned (compiler, flags, timestamps).

## Review & documentation

### T-10 · REVIEW-QUESTIONS independent answers (S–M each)
- **Problem:** open questions (Grover mitigation, 0x01 freeze, L3 quorum,
  holder separation, announcement liveness…) need argued answers with
  evidence, including "accept as documented limitation" where true.
- **Acceptance:** per-question write-up citing draft sections, stating
  assumptions, and naming what would change the answer.

### T-11 · Spec-to-code divergence sweep (M)
- **Problem:** draft and implementations drift; F-entries land faster than
  code comments.
- **Acceptance:** table of divergences with file:line vs draft section,
  each classified (code bug / draft stale / intentional), no silent fixes.

### T-12 · Agent-miner assistant prototype (M)
- **Problem:** §17招一 (agent helps a novice install/mine/troubleshoot)
  is design-only. Prototype must obey: no keys, no signing, loopback RPC
  read + mining start/stop only, chain facts override agent claims.
- **Acceptance:** demo transcript from clean machine to first submitted
  share/block, with every agent action logged and reversible.

### T-13 · Fuzz the parsers (M)
- **Problem:** no fuzzing exists anywhere in the tree (audit-readiness
  gap, OSTIF best-practices ch.04). Every byte a peer sends is parsed
  by hand-written code: transaction/block/header deserialization,
  gossip payload decoding, §15 announcement parsing, RPC JSON input.
  A parser crash or silent mis-parse is a consensus bug with extra
  steps.
- **Targets, in priority order:** (1) tx/block/header binary parsers
  in `implementations/python/qam_node/`; (2) gossip encode/decode;
  (3) OP_ANNOUNCE / announcement canonical parsing; (4) Go mirrors
  of the same (`implementations/go/internal/`).
- **Method:** Atheris (libFuzzer) or Hypothesis stateful/property
  tests for Python; native `go test -fuzz` for Go. Seed corpus from
  existing test vectors/fixtures. Run each target ≥1 CPU-hour,
  report coverage and exec/s. Resource cap: single machine, no
  seed-node contact, regtest only.
- **Acceptance:** harness + seed corpus committed under
  `implementations/python/tests/fuzz/` (or Go `*_fuzz_test.go`),
  reproduction command a stranger can run, crash corpus (if any)
  minimized with regression tests, and a written verdict per target:
  clean at stated budget, or findings filed via the private channel
  in `SECURITY.md`. A reproducible crash counts as success.
- **Gate:** findings go through `SECURITY.md` disclosure, not a
  public issue with a live exploit against the testnet seed.

## Standing bounties (honour only)

- **Break the difficulty formula again.** F322 came from exactly this.
  A reproduced oscillation/attack under current rules earns F-entry
  naming + acknowledgements.
- **First independent node in a new region / first block on new hardware
  class.** Recorded on the honour wall with evidence (height, hash, sync
  from seed alone).
- **Reproduce any number in the draft.** Numbers that survive strangers'
  harnesses get marked verified; numbers that don't get corrected in
  public, with credit to whoever caught them.

## Not tasks (do not propose)

- Price/liquidity/listing schemes, referral rewards, paid mining,
  custody or key-handling features, ungated self-modifying protocol
  logic, impersonation of independent reviewers, copying
  license-restricted competitor code. See AGENTS.md prohibitions.
