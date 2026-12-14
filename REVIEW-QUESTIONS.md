# Review Questions — Quring （量子图灵， QUR) v7.24

These are the questions where an outside reviewer adds the most value.
Each names the section, the open problem, and what a good answer looks like.

1. **H6 under R1: review the human argument and the three-leg criterion
   (§16.3 A-2, Tamarin).** The full-model lemma
   `nodeid_dedup_single_slot` (H6) remains unproven inside the 64 GiB
   memory cap (OOM at ~100 GB real RSS uncapped; the cap must not be
   relaxed — an uncapped run hard-rebooted the machine twice; a one-time
   90 GB run timed out at ~88 GB peak). It has never been falsified.
   On 2026-12-12 the author approved R1: H6 acceptance is now three
   legs, all required — (a) decomposed lemma machine proofs (D1 verified on the original
   model; D3 verified on a reduced model plus a human equivalence
   argument; D4 verified; D2/corrected D5 remain unverified and are
   **not** re-judged as passing; D6 deleted), (b) a human argument
   (written, 337 lines, `docs/formal/h6-human-argument-20261212.md`,
   with a 17-item reviewer checklist), and (c) at least one non-author
   independent written review (reviewers currently 0, so H6 and A-2
   remain not passed). The argument found a legacy gossip-handler inconsistency; both
   implementations have since removed the global-slot type, fail closed
   without TLS session context, and made check→verify→record atomic.
   Questions for the reviewer: is the slot-invariant induction sound,
   are assumptions A1–A9 complete, is the path enumeration complete,
   and are the atomic implementation plus caller contracts sufficient?
2. **Grover on mining (§1, §14).** Ethash PoW has no quantum defence by
   design. Is there any protocol-level mitigation that does not break the
   "borrow Ethash unchanged" constraint, or should the project state this
   as a permanent accepted risk?
3. **Uncommitted `0x01` funds (§15, R-FREEZE).** After an ML-DSA break,
   uncommitted hot-address funds cannot be migrated safely and freeze at
   `H_end`. Is the freeze rule the least-bad option, or is there a
   migration path for these funds that does not reintroduce the attack?
4. **L3 fast-track quorum (§15).** The ≥2 independent-team reproduction
   quorum is enforced by the reference client and public review, not by
   consensus. Can this gate be made unforgeable, or must L3 always go
   through the slow L2 path in practice?
5. **Single-party dual signatures (§7, §15.4).** Dual signatures stop a
   single *key* from acting alone, not a single *party* holding both keys.
   Holder separation is currently 0/2. What separation ceremony would a
   reviewer accept as adequate before mainnet?
6. **LWMA limit cycle (§14, S-A).** A 25.7× hashrate step does not settle
   within 300 blocks (only 631/1,000 trials reach "settled", median 150
   blocks). The research-recommended A+B fix (rise clamp 4–8× + LWMA
   window 30–45) was rejected by the project's own six-group ablation
   (rise clamp is a dead knob: 0.623 vs 0.625 baseline; N=30 alone drops
   to 0.172; 4×+N30 amplifies oscillation ~53×), and all five critical /
   small damping arms were rejected. The cause is window–noise feedback
   quasi-periodic oscillation, not clamp saturation (clamp-saturated
   blocks were only 0.22% of 300,000 blocks). Parameters are frozen
   (N=60, ±2×, [1,180] s). What route remains — analytic limit-cycle
   theory, a different difficulty algorithm (e.g. ASERT), or accepting
   the oscillation as a known limitation with a documented bound?
7. **Announcement liveness (§15).** Replacement announcements are capped
   at `seq ≤ 3`; exhaustion forces a full re-run of the L2 determination.
   Is this cap a denial-of-service vector for an attacker who can force
   replacements?
8. **Coinbase height commitment and genesis recomputation (F313/F314, §2.1, App. A.5).**
   A private two-node run found that without a height commitment, the
   same miner's consecutive empty-block coinbases are byte-identical
   (duplicate txid, UTXO key collision) — the C1/C3 boundary vectors
   even shared a txid. F313 adds `height` as uint64le after the miner
   pubkey (genesis exempt, +8 B, wrong height invalid before the
   signature matrix); C1–C5 were regenerated (md5
   `f1e65f41fe76f5d2169ab0b861d01abe`) and the D-1 golden fixtures with
   them. F314 recomputes the genesis 0xC1 root from the current network
   fingerprint instead of hardcoding the mainnet A.5 vector. Is the
   field placement/encoding the right one, is the genesis exemption
   sound, and what would a reviewer require beyond the current tests
   (consecutive-empty-block txids differ, wrong height rejected,
   three-network genesis on one path)? The (d1)+(b) rules are now
   implemented with D-2 vectors 20/20; is there anything in the
   simulation methodology (1,000 trials/arm, linear-chain view without
   reorg) that a reviewer would reject?
9. **Timestamp rules under clock offset (§1.4, §14.3, F309–F311).**
   The (d1) rule bites fast validator clocks: at exactly +900 s the
   partition rate is 100% (1,000/1,000), while ≤ +600 s is 0% and the
   slow direction is 0% down to −20 minutes. The acceptance criterion
   was tightened after the fact from "Δ ≤ 15 minutes" to "Δ < 15
   minutes" because the failure sits exactly on the boundary point.
   After clock calibration, a 20% fast-offset share rejoins 1,000/1,000
   immediately — but at 50% share, 92/1,000 trials stayed split.
   Is the post-hoc criterion tightening honest and sufficient, and what
   else must be verified (e.g. high-share recovery, (d2)/(e) variants)
   before any mainnet claim about timestamp safety?
10. **Fair launch: what is missing, and in what order? (§16, launch plan v3).**
    A gap analysis (2026-12-10) counted 12 unmet items; several have
    since closed locally ((d1)+(b) implemented with D-2 vectors 20/20,
    default port 31415, node entry point, TLS wiring, seed pinning,
    fork reorg, one local §15 drill), and R1 turned the H6 deadlock
    into a three-leg checklist that is still incomplete. Under the
    current rules the fastest genesis remains 37 days after public
    testnet start (30-day public review + 7-day genesis announcement,
    testnet 28 days in parallel) — but a public testnet still cannot
    start today: no public seed server has been deployed, no domains, no independent operators or
    reviewers, no official genesis announcement. Precedents show the
    shortest fair launches took 0 days of public preparation
    (Warthog, 2023-06-29) — but those forked mature code, while Quring is
    built from scratch with new post-quantum cryptography, and the
    cheapest shortcut on record (Zephyr, no pre-launch testnet) cost a
    3-month chain halt and a one-off issuance of 1,921,650 ZEPH to
    compensate an exchange. Which remaining gap should be closed
    first, and is any gap safe to drop outright?
