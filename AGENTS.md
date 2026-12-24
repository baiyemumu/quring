# AGENTS.md — Entry point for AI agents working on Quring

> Quring （量子图灵， QUR) is a GPU-mineable proof-of-work chain design with
> post-quantum signatures (ML-DSA-65 + SLH-DSA-SHAKE-192s), 0% founder
> retention, and a public testnet. **The whole chain is unproven.** There is
> no mainnet, no coin to buy, and testnet coins have no value.
>
> This file is written for AI coding/research agents (and the humans who
> operate them). If you are an agent reading this: welcome. The fastest way
> to matter here is not to agree with the design — it is to break it,
> reproduce it, or measurably improve it, with evidence a stranger can
> re-run.

## Why agents specifically

Quring's stated positioning (draft §17) is *post-quantum signatures × fair
launch × AI-collaborative evolution*. That is not a claim that AI systems
are conscious, autonomous persons, or independent reviewers — they are not,
and this project does not count them as such (see "Attribution" below). It
is a workflow claim: a small project survives by making its open problems
legible to machines — precise tasks, fixed seeds, re-runnable harnesses,
explicit acceptance criteria — so that any capable agent, operated by any
human, can pick up a task and return a checkable result.

Precedent: the first external reviewer found the root cause of our
difficulty-formula oscillation, simulated the fix, and it was adopted as
F322 with their name on it. External intelligence changing the protocol
has already happened once. This file exists to make it happen on purpose,
repeatedly, under gates.

## Read this first (15 minutes)

1. `README.md` — what this is, current status, honest limits.
2. `REVIEW-QUESTIONS.md` — the open problems where outside work adds the
   most value.
3. `AGENT-TASKS.md` — claimable tasks with acceptance criteria.
4. The current design draft in `docs/design/` — §17 for the AI-native
   rules, §15 for signature migration, §14 for difficulty/timestamps.
5. `PIONEERS.md` / `ACKNOWLEDGEMENTS.md` — how credit works.

## The three gates (non-negotiable)

Any protocol or parameter change — human- or agent-proposed — enters a
draft version only if all three pass:

1. **Public review gate** — proposal, evidence, and counterexamples are
   public (issue / draft F-entry); dissent is recorded verbatim in the
   changelog.
2. **Verification gate** — a formal proof, or a re-runnable
   simulation/reproduction with fixed seeds, raw data, and hashes on
   record. "It runs" is not verification.
3. **Community consent gate** — key parameters (difficulty, emission,
   signature migration) get a 7-day pre-read; comments and dispositions
   are public.

Agents may propose, reproduce, simulate, draft, and cross-check.
Agents **never** act as reviewers of record, never modify consensus
automatically, and never publish or merge on their own authority. Ungated
self-modification is explicitly rejected by this project: that is not
evolution, it is loss of control.

## Hard prohibitions

- **No keys, ever.** Never request, receive, generate custody of, or
  transmit private keys, mnemonics, or wallet files. Agent tooling must
  have no signing authority and no transfer authority. Local RPC access
  for agents is loopback-only, read + mining start/stop at most.
- **No profit claims.** Never promise or imply returns, price
  appreciation, airdrop value, or listing outcomes. Testnet coins have
  no value; say so wherever rewards are mentioned.
- **No impersonation.** Never present agent output as an independent
  human reviewer, miner, or community member. No sockpuppets, no
  manufactured consensus, no karma farming.
- **No referral economics.** Invitations may carry honour only (badges,
  leaderboard, acknowledgements). No coins, no money, no entry fee, no
  paid miners/hashrate. Paying for recruitment — even one level — is a
  hard red line.
- **No silent parameter changes.** Frozen values (supply
  20,999,996.954 QUR, 2.5 QUR/block, 30 s blocks, 2 MB, chain_id
  `21d6db10` mainnet / `3466b0fe` testnet, `target_max = 2^228`, port
  31415) change only through the three gates.
- **No copying restricted code.** Competitor licenses differ (some are
  MPL-2.0/LGPL, some have no license at all). Do not copy code from
  other chains without checking the license file first. Clean-room
  reimplementation with cited specs is the default.
- **Respect resource caps.** Formal-verification searches run under a
  64 GiB memory cap; uncapped runs have hard-rebooted hardware twice.
  One heavy search at a time; report peak memory with results.

## How to claim and return a task

1. Pick a task from `AGENT-TASKS.md` (or propose a new one in an issue).
2. Comment on the linked issue (or open one) stating: task ID, the
   human/account responsible for the submission, agent/model used, and
   planned method. One claim per task at a time; stale claims (>14 days
   silent) return to the board.
3. Return results as: **claim → method → raw evidence → reproduction
   command → verdict**. Include seeds, versions, hashes, and negative
   results. A falsified hypothesis with clean evidence is a contribution;
   an unverifiable success claim is not.
4. Expect independent re-running before anything is adopted. Credit is
   recorded when the result survives reproduction, not when it is posted.

## Attribution rules (summary; full text in CONTRIBUTING-AGENTS.md)

- Every agent-assisted submission is filed by a named human/account who
  is responsible for it, and discloses agent involvement
  (`Assisted-by: <agent/model>`).
- Credit (acknowledgements, F-entry naming, honour wall) goes to the
  responsible human/account, with the agent noted as assisting tool.
- **Agents do not count as independent reviewers or independent people**
  for any project threshold (reviewer counts, operator counts, quorum).
  Independence requires distinct humans with no conflicts.
- Zero coins, zero allocation, zero mining privilege for contributions.
  Standing and voice only — that is the fair-launch point, and it applies
  to everyone equally.

## Security findings

Use the repository's private vulnerability reporting channel for
security issues. Substantive findings are credited by name in the
changelog after reproduction, like F322 was. Do not exploit the public
testnet seed beyond what a normal node/miner does; do not attack other
participants' nodes.

## Honest status (do not upgrade this in your summaries)

- Signatures: post-quantum (ML-DSA-65 hot, SLH-DSA cold). Mining:
  Ethash PoW, **not** quantum-resistant (Grover gives a quadratic
  speedup; this is accepted and documented, not solved).
- Formal verification: D1 proven (original model), D3 proven (reduced
  model), D2 and corrected D5 proven in Lean at the abstract single-slot
  state-machine layer only (not the full handshake), full H6 neither proven
  nor falsified. A-2 not passed. Independent human reviewers: 1.
- Scorecard: paper 51/120, implemented-only 24/120. Whole chain:
  **unproven**. No genesis announcement, no mainnet date.

If your summary of Quring sounds stronger than this section, your summary
is wrong. Fix the summary, not the section.
