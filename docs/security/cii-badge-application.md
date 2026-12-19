# CII Best Practices Badge — application material (prepared 2026-12-18)

Target: OpenSSF Best Practices Badge, **passing** level, via
<https://www.bestpractices.dev>. This file pre-answers the
questionnaire against evidence in this tree so the maintainer can
submit in one sitting. It is preparation, not a badge: no badge is
claimed until the site issues one. Whole chain still unproven;
testnet coins have no value; no mainnet, no coin to buy.

## Basics

- Project name: Quring （量子图灵， QUR)
- Repository: https://github.com/baiyemumu/quring
- License: Apache-2.0 (code), CC BY 4.0 (docs) — `LICENSE`,
  `LICENSE-DOCS.md`
- Description: GPU-mineable proof-of-work chain design with
  post-quantum signatures (ML-DSA-65 + SLH-DSA-SHAKE-192s), 0%
  founder retention, public testnet, whole chain unproven.
- Discussion/contribution: GitHub issues; `AGENTS.md`,
  `CONTRIBUTING-AGENTS.md`, `AGENT-TASKS.md` document how to
  contribute and how credit/attribution works.

## Passing-level criteria, pre-answered

### Basics / documentation
- [x] Project website/repo describes what it does and how to get it
  (README + one-click packages).
- [x] Contribution process documented (`CONTRIBUTING-AGENTS.md`).
- [x] Release notes / changelog discipline: design F-entries,
  commit history, `PROOF-STATUS.md`.

### Change control
- [x] Public version-controlled repository (GitHub, full history).
- [x] Unique version identifiers: commit SHAs, design draft
  versions (v7.27), SHA256SUMS manifest + OpenTimestamps proofs.
- [ ] Release signing: **not yet** — no releases; sha256 only.
  Answer honestly "unmet" until first signed release.

### Reporting
- [x] Bug-report process: GitHub issues.
- [x] Vulnerability reporting: `SECURITY.md`, private GitHub
  Security Advisories channel, 72 h acknowledgement target,
  coordinated disclosure, no bounty (stated honestly).

### Quality
- [x] Automated test suite: Python (654 passed locally) + Go tests.
- [ ] Tests run in CI on every push: **pending** `ci-tests.yml`
  web-editor install. Do not claim until first green run.
- [x] New functionality adds tests (conformance tests for the Lean
  dedup proof, bridge tests for PR #4).

### Security
- [x] Secure design knowledge: threat model + migration design in
  draft; formal verification status in `PROOF-STATUS.md`.
- [x] Good cryptography only: ML-DSA-65 / SLH-DSA via liboqs,
  TLS 1.3 + X25519MLKEM768; no home-grown primitives (AegisHash
  rejected in design history).
- [x] No hardcoded credentials; keys never pass through agents
  (`AGENTS.md` hard prohibitions).
- [ ] Fuzzing: **unmet**, recruited as AGENT-TASKS T-13.
- [ ] SAST in CI: **unmet**, CodeQL toggle pending.

### Analysis
- [ ] Static analysis tool run: unmet until CodeQL enabled.
- [x] Dynamic analysis: stress test + conformance exhaustive
  sequence testing documented; fuzzing still unmet (above).

## Submission steps (maintainer, ~15 min)

1. Sign in at bestpractices.dev with the GitHub account.
2. Add project with the repository URL above; paste answers from
   this file; mark the three unmet items honestly (release signing,
   CI tests until green, fuzzing/SAST).
3. Passing level may still be reachable with justified "unmet"
   where the form allows; if not, submit anyway and close gaps —
   the public questionnaire itself is audit-readiness evidence.
4. Once issued, add the badge to README and update
   `scorecard-self-assessment.md`.
