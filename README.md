# Quring （量子图灵， QUR) — post-quantum signatures, fairly mined

> *Quring — **Qu**antum + Tu**ring**. Turing broke Enigma; Quring is mined
> fairly and signed so quantum computers can't break it.*
>
> 量子图灵（Quring）——图灵破了 Enigma，我们造了量子计算机破不了的锁；
> 公平挖矿，0% 预留。
>
> **DRAFT — NOT AUDITED — NOT PROVEN QUANTUM-RESISTANT — NO COIN, NO
> PUBLIC TESTNET, NO MAINNET, NO GENESIS DATE.**
> This repository is a design draft and review code published so that
> independent reviewers can try to break it. It is not a finished
> specification, a security claim, a token sale, or an investment proposal.
> A local two-node regtest/simple testnet has been run privately; it has no
> public seeds and is not a launch.

[中文 README](README.zh-CN.md) · [English abstract](ABSTRACT.md) ·
[中文摘要](ABSTRACT.zh-CN.md) · [Review questions](REVIEW-QUESTIONS.md) ·
[Design draft v7.27](docs/design/qac-pow-gpu-design-v7.27-draft.md) ·
[Pioneers](PIONEERS.md) · [Acknowledgements](ACKNOWLEDGEMENTS.md) ·
[Official fingerprints](docs/provenance/FINGERPRINTS.md) ·
[AI agents start here](AGENTS.md) · [Agent tasks](AGENT-TASKS.md) ·
[Contributing (agents)](CONTRIBUTING-AGENTS.md) · [llms.txt](llms.txt)

## Official-source and anti-scam statement

**This repository, as published by the author, is the only official source
for Quring at this stage.** There is no issued QUR coin, no presale, no
ICO, no airdrop, no official mining pool, no cloud-mining offer, and no
authorized exchange listing. Anyone selling “QUR”, asking for payment to
join a launch, or asking for a seed phrase/private key in Quring's name is
not acting for this project.

Do not trust a copied repository merely because it contains this statement:
the statement can be copied too. Verify the release against
[`SHA256SUMS`](SHA256SUMS), [`docs/provenance/FINGERPRINTS.md`](docs/provenance/FINGERPRINTS.md),
and the OpenTimestamps proofs described under
[Verify this release](#verify-this-release), and compare the manifest hash
with the official repository through a channel you trust.

The public name is **Quring （量子图灵）**, ticker **QUR**. `QAM` is only the
historical engineering codename retained inside protocol domain strings
(for example `QAM/v7/...`), package names, and the design draft. Those
internal strings are part of the protocol fingerprints and are deliberately
unchanged by the rename; they do not denote a separate coin.

## Review progress (2026-12-16)

The current design draft is
[v7.27](docs/design/qac-pow-gpu-design-v7.27-draft.md) (Chinese), adding the
AI-native chapter (F325) and the F322 re-run accounting (F326) on top of
the first revision from public review: the first external substantive reviewer,
**hypothesis-next**, located the root cause of the LWMA difficulty swing
(scaling the previous target re-applies corrections the same window already
caused) and proposed the mean-target fix; it was reproduced in the project's
own harness and adopted as **F322**, and the pioneer system (reviewers /
pioneers / operators — standing and a voice, no coins, no allocation, no
mining privilege) entered the draft as **F323**. See the
[pioneer honour wall](PIONEERS.md) and
[acknowledgements](ACKNOWLEDGEMENTS.md). This changes none of the honest
status above: the whole chain is still judged not proven, there is still no
coin and no presale, and nothing here promises returns.

## What Quring is

Quring is a proof-of-work cryptocurrency design with an honest title:
**post-quantum signatures + Ethash PoW (mining itself is not
quantum-resistant)**.

- **Signatures:** ML-DSA-65 for hot keys and SLH-DSA-SHAKE-192s for cold
  keys. The wallet default is a pre-committed dual-key address (`0x04`)
  that commits to both algorithms at address-creation time, so a break of
  either algorithm alone should not expose funds held there.
- **Mining:** Ethash, unchanged — **any GPU can mine** (NVIDIA or AMD,
  gaming or datacenter cards), as long as its VRAM holds the DAG.
  There is no hardware whitelist; the GPU figures in this repo are
  only the founder's local calibration anchor, not a requirement.
  Grover's algorithm gives a quadratic speedup against proof of work; there
  is no protocol-level mitigation for that in this design, and this README
  does not claim otherwise.
- **Fair launch by design:** 0% founder retention, no premine, genesis
  coinbase with zero payment outputs, code and design published for review
  before any genesis announcement.
- **Chain parameters:** 30-second target blocks, 2 MB block cap, UTXO
  model, initial reward 2.5 QUR/block, halving every 4,200,000 blocks,
  total supply **20,999,996.954 QUR** (3.046 QUR short of 21M), default P2P
  port **31415**.
- **Which GPUs? All of them.** Ethash hashrate is mostly VRAM
  bandwidth. The only hard gate is VRAM: the DAG starts at about
  1 GiB (epoch 0) and grows about 8 MiB per epoch (30,000 blocks,
  ~10.4 days at 30 s/block), ~280 MiB/year — reaching 4 GiB in
  ~11 years and 8 GiB in ~25.6 years. At genesis, cards with 3 GiB+
  VRAM can mine and 4 GiB+ is comfortable. Estimated Ethash
  hashrates from public benchmarks (hashrate.no / WhatToMine,
  checked 2026-12-16; tuned values, **estimates — not measured on
  this chain**): RTX 4090 ~125, RTX 3090 ~120, RTX 3080 ~99,
  RTX 4080 ~87, RTX 4070 ~62, RTX 3070 ~62, RX 6800 XT ~62 MH/s.
  The founder's GPU measured 34.5–34.7 MH/s per card locally
  (unoptimized kernel) — one RTX 3080 is roughly three of those
  cards, so the founder has no hardware edge under fair launch.
- **Throughput cost, stated plainly:** a dual-signature transaction is
  about 21.7 KB, so the dual-key default gives roughly 3.07 TPS
  (about 264,960 tx/day), versus about 12.35 TPS for hot single-signature.
  SLH-DSA signing takes about 3.3 seconds per signature in the measured
  Python/liboqs setup. Quantum resistance is not free; the draft prices it.
- **Migration:** if ML-DSA is ever broken, §15 defines a three-level
  announcement process (L1 monitoring / L2 announcement / L3
  determination), on-chain `OP_ANNOUNCE` / `OP_WITHDRAW`, dual-signed
  release packages, `OP_REVOKE` key revocation, and R-FREEZE for
  uncommitted legacy `0x01` funds after `H_end`.
- **Node identity:** TLS 1.3 + X25519MLKEM768 + ML-DSA-65 raw public keys,
  no plaintext fallback, seed identity pinning, automatic fork reorg, and a
  startup official-fingerprint self-check that refuses mismatched identity
  constants and refuses mainnet identity while no mainnet exists.

## Why post-quantum signatures?

Classical signature schemes used by most chains rely on mathematical
problems that a sufficiently large fault-tolerant quantum computer could
solve with Shor's algorithm. For signatures, the practical danger is future
forgery against exposed public keys: an attacker who can derive a private
key can spend as its owner. The timing of such a machine is uncertain, and
this project makes no date prediction.

NIST standardized ML-DSA in FIPS 204 and SLH-DSA in FIPS 205 in 2024.
Quring uses those standardized algorithms rather than inventing a signature
scheme. The design question under review is not whether the primitives are
standard — they are — but whether the combined system (address commitment,
migration, key management, node identity, difficulty, timestamps, and
implementation) is actually sound. At present the whole chain is judged
**not proven** quantum-resistant.

## How Quring compares

Competitor rows are a **2026-12-08 snapshot** from the project's reverse
research; they are not live market data and must be rechecked before reuse.
Quring's row is design/review status, not a launched network.

| Project | Signature approach | Consensus / delivered status at snapshot | Launch / fairness notes | Audit / formal evidence at snapshot |
|---|---|---|---|---|
| **Quring (QUR)** | ML-DSA-65 + SLH-DSA-SHAKE-192s, pre-committed dual-key default | Ethash PoW design; local regtest/simple testnet only; **no public testnet/mainnet** | 0% founder retention and no premine by design; not yet executed | Self-review and Tamarin submodels/decomposed lemmas; **1 independent reviewer (first substantive review 2026-12-15), no paid audit, A-2 not passed** |
| QRL | XMSS on v1; Zond moving to ML-DSA-87 | RandomX PoW mainnet since 2018; about 0.024 TPS observed in snapshot research | ICO and genesis allocation | Multiple third-party audits; no public formal verification found |
| Mochimo | WOTS+ | GPU PoW ended 2026-10-11; moved to PoS with code/validators not public at snapshot | No ICO, but genesis instamine | Early WOTS review; no formal verification found |
| Abelian | Custom lattice construction, not FIPS originals | PoW mainnet since 2022; dual-algorithm mining | Genesis premine about 9.14% in snapshot research | No public third-party audit of core PQ ring construction found |
| Cellframe | Pre-standardization Dilithium parameters by default; other schemes optional | PoS+BFT mainnet; most circulating CELL on classical-token rails at snapshot | Team/advisor allocation | Limited third-party audit evidence; no formal verification found |
| QANplatform | ML-DSA-65 via XLINK binding | No public mainnet at snapshot; token traded on classical rails | Token before public chain | Component audits; integrated-system audit only starting at snapshot |

Two rankings, both kept:

- **By delivered reality, Quring is last:** the others have networks,
  testnets, tokens, users, or audits that Quring does not yet have.
- **By design completeness and formal-verification attempt, Quring aims to
  be first:** pre-committed dual algorithms, a written migration/freeze
  protocol, fair-launch gates, two implementations, and machine-checked
  submodels/decomposed lemmas. That is a paper claim until independent
  reviewers and a public testnet test it.

## Architecture at a glance

```mermaid
flowchart LR
    Wallet["Wallet<br/>hot ML-DSA-65 + cold SLH-DSA<br/>0x04 dual-key default"]
    Node["Python node<br/>consensus / UTXO / mempool<br/>official-fingerprint startup check"]
    Go["Go implementation<br/>library/protocol cross-check<br/>no complete node binary yet"]
    Miner["Ethash miner<br/>GPU PoW<br/>not quantum-resistant"]
    Peers["Peers<br/>TLS 1.3 + X25519MLKEM768<br/>ML-DSA-65 raw public keys"]
    Migration["§15 migration<br/>OP_ANNOUNCE / OP_WITHDRAW<br/>OP_REVOKE / R-FREEZE"]
    Formal["Formal models<br/>Tamarin submodels<br/>D1/D3/D4 qualified status"]

    Wallet --> Node
    Miner --> Node
    Node <--> Peers
    Node --> Migration
    Go -. shared fixtures .-> Node
    Formal -. review evidence .-> Node
```

## What has been measured or run locally

- **Wallet cryptography:** liboqs 0.16.0, 72 tests PASS / 0 FAIL in the MVP
  wallet suite. SLH-DSA-SHAKE-192s signature measured at 16,224 B.
  Benchmark on an x86-64 server CPU through the Python layer: ML-DSA-65
  verify 6,326/s and sign 2,815/s; SLH-DSA-SHAKE-192s verify 391/s and sign
  about 0.3/s.
- **Mining:** full Ethash hashimoto on 4× datacenter-class GPU measured about
  **143.3 MH/s** aggregate (single card about 34.7 MH/s). This is a local
  measurement, not a network hashrate claim.
- **Implementations:** Python **654 passed / 13 skipped** in an isolated
  copy and Go **462 top-level tests** in the 2026-12-12 full local runs.
  Shared-fixture cross-implementation check D-1 passed 9/9 on those
  fixtures. Live Python↔Go P2P chain synchronisation remains **unverified**.
- **Local network:** a private two-node regtest/simple testnet has run
  end-to-end with TLS peer sessions, seed pinning, fork reorg, transfer,
  restart replay, and a local §15 migration drill on compressed regtest
  heights. None of that is a public testnet.
- **Formal verification:** D1 is verified on the original dedup model;
  D3 is verified on a reduced model plus a human equivalence argument;
  D4 is verified. D2 and corrected D5 remain **unverified**; full H6 is
  **unverified**; the human argument is written but not independently
  reviewed. Under R1, H6 acceptance requires decomposed proofs + human
  argument + independent review, all three. A-2 has **not passed**.
- **Scorecard:** paper/design **51/120**, implemented-only **24/120**,
  target 108/120. The gap is the point of publishing for review.

## What is not proven

- The whole chain is judged **not proven quantum-resistant**. There has
  been no independent cryptanalysis and no paid independent audit; the
  first external substantive reviewer arrived on 2026-12-15 (see Review
  progress above), which is a start, not an audit.
- No public testnet, public seeds, domains, independent operators, official
  genesis, mainnet, or genesis date exists.
- Uncommitted `0x01` funds cannot be migrated safely after an ML-DSA break;
  R-FREEZE freezes them after `H_end`. Reviewers should challenge whether
  that is the least-bad rule.
- The L3 fast-track quorum is enforced by reference-client/public-review
  process, not by on-chain consensus.
- Release-key holder separation is 0/2. Dual signatures stop one key acting
  alone, not one party holding both keys.
- LWMA difficulty: the limit-cycle/oscillation root cause found in review
  is fixed on paper by the v7.25 mean-target formula (F322, reproduced in
  simulation), but the S-A/S-C Monte Carlo suites still have to be re-run
  under the new rule, fake-timestamp pressure is not solved by it, and
  testnet measurement is still owed.
- Go is a library/protocol implementation, not a complete runnable node.
  Python↔Go P2P chain synchronisation, public-network/NAT behaviour,
  hostile-peer pressure, long-run stability, and testnet real-difficulty
  mining remain unverified.
- The production wallet exists locally, but mnemonic KDF parameters still
  require draft clarification and closure tests.

Start with [`REVIEW-QUESTIONS.md`](REVIEW-QUESTIONS.md) for the highest-value
open problems.

## Verify this release

Before running code from a downloaded copy, verify it:

```bash
python3 scripts/verify-release.py
sha256sum -c SHA256SUMS
```

`verify-release.py` uses only the Python standard library. It checks every
manifest-listed file, rejects unlisted release files, checks the official
constants and recorded hashes in
[`docs/provenance/FINGERPRINTS.md`](docs/provenance/FINGERPRINTS.md), and
checks the base64 OpenTimestamps proof copies. A manifest cannot list its
own hash, and the fingerprint page records the manifest hash, so those
self-referential provenance artifacts are cross-checked instead of listed;
the script documents the exact exclusions.

OpenTimestamps proofs are in `docs/provenance/`. With the OpenTimestamps
client installed:

```bash
ots verify docs/provenance/qac-pow-gpu-design-v7.24-draft.md.ots \
  -f docs/design/qac-pow-gpu-design-v7.24-draft.md
ots verify docs/provenance/SHA256SUMS.ots -f SHA256SUMS
```

If a transport copy omitted the binary `.ots` files, decode the included
base64 copies first, for example:

```bash
base64 -d docs/provenance/SHA256SUMS.ots.b64 > /tmp/SHA256SUMS.ots
ots verify /tmp/SHA256SUMS.ots -f SHA256SUMS
```

A freshly submitted OpenTimestamps proof may initially contain calendar
attestations and still be pending Bitcoin confirmation; `ots upgrade` can
complete the proof later. Timestamping proves prior existence of a hash; it
does not prove the design is correct, safe, or legally protected.

## Run a local two-node regtest

Prerequisites: Python >= 3.12, liboqs 0.16.0 / `liboqs-python==0.16.0.2`,
and an OpenSSL 3.5.10 build with ML-DSA-65, X25519MLKEM768, RFC 7250 raw
public keys, and the oqs-provider module available. `QAM_OPENSSL35` is a
historical environment-variable name retained from the engineering codename.

```bash
python3 scripts/verify-release.py
cd implementations/python
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export QAM_OPENSSL35=/opt/openssl-3.5.10   # replace with your prefix
bash qam_node/p2p/_tls_c/build.sh
bash scripts/run_tests.sh
```

Terminal A (local regtest only; low difficulty, never a public network):

```bash
.venv/bin/python -m qam_node --network regtest --datadir ./data-a --mine
```

Terminal B (replace the placeholder with node A's logged `node_id`; an
unpinned local seed is possible but prints an `UNPINNED SEED` warning):

```bash
.venv/bin/python -m qam_node --network regtest --datadir ./data-b \
  --port 31417 --rpc-port 31418 \
  --seed 127.0.0.1:31415@node_id=<64-hex-node-id>
```

At startup the node prints `official identity check: PASS` only if the
network fingerprint, chain ID, and deterministic local genesis match the
official constants. It refuses mainnet identity. The local genesis issues
no payment outputs and is not an official public-testnet genesis. RPC has
no authentication and must stay on `127.0.0.1`. Node/miner private keys in
a datadir are plaintext files with mode 600 and are **TESTNET ONLY**.

Dashboard & GPU mining (testnet): open
`implementations/python/qam_node/dashboard.html` in a browser while a node
runs locally to watch height/peers/mining; start the node with `--mine-gpu`
and run `implementations/python/tools/gpu-miner/qam-gpu-miner.py` to mine
with an Ethash GPU (the miner holds no keys; the node builds templates).

Go currently provides a library/protocol implementation and tests, not a
complete runnable node binary:

```bash
cd implementations/go
OQS_ROOT=/opt/liboqs QAM_OPENSSL35=/opt/openssl-3.5.10 ./scripts/build.sh test
```

The binary Go cross-check fixture `py-node.db` is intentionally not shipped
in this review tree. Regenerate it with the Python environment before
running the Go cross-read test that needs it:

```bash
cd implementations/go
../python/.venv/bin/python scripts/gen_d1_fixtures.py
```

That regenerates the D-1 golden fixture and `py-node.db`; the database is a
local test artifact and is git-ignored.

## Fair-launch rules and gates

- 0% founder retention, no premine, genesis coinbase has zero payment
  outputs.
- Total supply 20,999,996.954 QUR; initial reward 2.5 QUR/block; halving
  every 4,200,000 blocks; 30-second target blocks; 2 MB cap.
- The founder hashrate cap (10% → 5% → 2% → 1%) is a public convention,
  **not** a consensus rule, and must not be described as enforceable
  on-chain.
- Genesis cannot be announced until the current gates are met: public
  review, a 28-day public testnet, independent people/operators, and the
  H6/A-2 acceptance legs. The often-quoted 37 days after public-testnet
  start is a lower bound under those rules, not a forecast or promise.
- Publishing this repository does not start a coin and does not start a
  public testnet.

## Roadmap, without launch promises

1. **Public review:** independent cryptanalysis/design review, especially
   §15 migration, R-FREEZE, LWMA, timestamp rules, and the H6 human
   argument.
2. **Close formal gaps:** D2/corrected D5 or a reviewer-accepted equivalent,
   plus at least one genuinely independent written review.
3. **Implementation hardening:** complete Go node or equivalent second
   implementation, Python↔Go P2P sync verification, hostile-peer and
   long-run testing, wallet closure tests.
4. **Public testnet:** public seeds/operators, announced testnet genesis,
   at least 28 days of operation and migration drills under public
   conditions.
5. **Genesis decision only after gates:** if the gates fail, the honest
   outcome is to keep fixing or stop, not to launch anyway.

## FAQ

**Is there a QUR token I can buy or mine for value now?** No. There is no
issued coin, no mainnet, and no public testnet. Local regtest coins are
test artifacts with no monetary value.

**Is Quring quantum-resistant?** The signature design uses standardized
post-quantum algorithms, but the whole chain is judged not proven
quantum-resistant, and Ethash mining is not quantum-resistant.

**Why keep `QAM` strings in the code?** They are historical protocol domain
separators. Changing them would change fingerprints and break the design's
own identity constants. The public project name is Quring; `QAM` is an
internal codename, not a second asset.

**Why Ethash if Grover speeds up mining?** Because the design borrows a
mature GPU PoW unchanged instead of inventing a new mining algorithm. The
cost is explicit: mining has no quantum defence beyond difficulty
adjustment and economic security.

**Why is throughput only about 3 TPS at the default?** Because the default
address requires two large post-quantum signatures. The draft chooses
dual-algorithm commitment over throughput and states the cost.

**How can I help?** Review the design, recompute disputed numbers, attack
the migration and difficulty rules, run the local tests, and file issues
with file/section/line references. Do not post private keys, seed phrases,
credentials, or personal data.

## Repository layout

```text
README.md / README.zh-CN.md        English and Chinese entry points
ABSTRACT.md / ABSTRACT.zh-CN.md    English and Chinese abstracts
REVIEW-QUESTIONS.md                highest-value open questions
SHA256SUMS                         release file hashes
scripts/verify-release.py          stdlib-only release verifier
ACKNOWLEDGEMENTS.md / PIONEERS.md  genesis acknowledgements / honour wall
docs/design/                       design drafts v7.24, v7.25, v7.26 and v7.27 (Chinese)
docs/difficulty-review6-*           F322 reproduction report, results, sim
docs/review-package-v7.24.md       review-package index and status
docs/formal/                       H6 human argument, models, proof status
docs/provenance/                   fingerprints and OpenTimestamps proofs
implementations/python/            Python node, wallet, tests
implementations/go/                Go library/protocol implementation
LICENSE                            Apache-2.0 for code
LICENSE-DOCS.md                    CC BY 4.0 notice for documentation
```

Historical internal report filenames cited by the design draft are not all
included in this review repository. Hostnames and private filesystem paths
have been redacted from public copies; measured values were not changed.

## License

Code: Apache-2.0 (`LICENSE`). Design/documentation text: CC BY 4.0
(`LICENSE-DOCS.md`). The licenses permit copying and forks; they do not
grant trademark rights and do not make a fork official. Attribution should
identify Quring （量子图灵） and indicate whether changes were made. No
warranty of any kind.
