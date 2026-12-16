# Abstract — Quring （量子图灵， QUR) v7.24

[中文摘要](ABSTRACT.zh-CN.md) · [README](README.md)

Quring （量子图灵， ticker QUR) is a draft design for a proof-of-work cryptocurrency
that replaces classical signatures with post-quantum signatures while keeping
Ethash mining unchanged. The honest title of the project is: **"post-quantum
signatures + Ethash PoW (mining is not quantum-resistant)"**.

**Motivation.** If a cryptographically relevant quantum computer breaks
ECDSA, every exposed public key on a classical chain becomes spendable by an
attacker. Quring's answer is to commit, at address-creation time, to two
independent signature algorithms (ML-DSA-65 and SLH-DSA-SHAKE-192s), so that
a break of either one alone does not expose funds — provided the user chose
a pre-committed dual-key address (`0x04`). Funds in legacy single-key
addresses (`0x01`) have no such protection and are frozen after the
migration deadline `H_end` (R-FREEZE).

**What this draft specifies.** Address types `0x01`–`0x08`; a three-seed
key-management model (hot / cold / node); dual-signature transactions
(~21.7 KB); on-chain migration announcements with dual-signed release
packages; key revocation via the independent carrier `OP_REVOKE` (0xB5);
a TLS 1.3 handshake migration decoupled from the transaction-layer
migration; LWMA difficulty adjustment with a frozen 60-block initial window
calibrated from a measured 4×V100 hashrate of 143.433 MH/s (calibration anchor only — any Ethash-compatible GPU with enough VRAM for the DAG can mine, no hardware whitelist); timestamp rules
(MTP + 30-minute future cap + 900-second past-lag cap); and a 30-second
block target with ~3.07 TPS at the dual-signature default (~12.35 TPS hot single-signature).

**What changed since v7.11.** Fixes F219–F321 (F302 verified but not
adopted): rekey via `OP_ROTATE`, address versioning
(`0x08`), the `qm1u` unified address, an intra-block double-spend rule,
pinned whole-block validation order, two rejected difficulty fixes (A+B
combination and critical damping — both refuted by the project's own
simulations), the S-C timestamp protection rules (F309–F311), and — after a private
two-node simple-testnet run exposed two real bugs — a coinbase height
commitment (F313, +8 B; minimum coinbase 5,404/16,415 B), genesis
validation recomputed per network fingerprint (F314), an adjudicated
IBD exemption from the past-lag cap (F315), and default P2P port 31415
(F312). Since then: seed identity pinning and automatic fork reorg
(F316), a first local §15 migration drill (F317–F320), and R1 —
H6 acceptance changed to decomposed proofs + human argument +
independent review (F321, author-approved 2026-12-12).
A second, independent Go implementation now exists and agrees with the
Python node byte-for-byte on shared fixtures (D-1, 9/9). The scorecard
moved from paper 42/120 (v7.11) to 51/120 (v7.13 onward); implemented-only
stays 24/120.

**What this draft does not claim.** The chain as a whole is **not proven**
quantum-resistant. The v7.12 four-lane self-review scored a mean of
5.4/10 and judged it unproven; no dual-model review has run since v7.10
. The mining layer has no defence against
Grover's algorithm. The migration protocol has had local regtest
drills but no public-testnet/P2P drill; the production wallet still has
unresolved KDF/closure items; the LWMA limit cycle is unsolved; and the full H6
formal-verification lemma remains unproven inside the 64 GiB memory
cap; under the approved R1 three-leg acceptance it still blocks any
genesis announcement until D2/corrected D5 verify (D1/D3/D4 have the qualified status in
the README), the human argument is independently reviewed, and a
reviewer exists. No independent
audit or cryptanalysis exists. Publication of this draft is a request for
review, not a launch announcement.

**Numbers a reviewer can check first.** Total supply 20,999,996.954 QUR
(3.046 QUR short of 21M). Era 8–27 rounding losses total 0.4677689037 QUR.
Steady-state difficulty ~32.0 bits. Full-network block time at the
difficulty cap: 1.87150 s at 143.433 MH/s; 3.11917 s at 60% hashrate.
Timestamp attack (S-C): stopped at a median of 18 blocks, 643× difficulty,
2.00-day recovery (baseline: 30 blocks, 2,634,060×, 58.08 years). Included test vectors and implementation tests are in the repository;
some historical internal reports cited by the draft are not included.
