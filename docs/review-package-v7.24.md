# Quring v7.24 public review package

> **DRAFT — NOT AUDITED — NOT PROVEN QUANTUM-RESISTANT — NO MAINNET,
> NO GENESIS DATE.** Publication for review is not a coin launch.

This package is the public-review entry point for Quring （量子图灵， ticker QUR):
post-quantum signatures plus Ethash proof of work. Mining itself is **not**
quantum-resistant.

## Read in this order

1. `../README.md` — honest status, measured results, repository layout,
   local regtest instructions, fair-launch summary, and issue guidance.
2. `../ABSTRACT.md` / `../ABSTRACT.zh-CN.md` — English and Chinese abstracts.
3. `../REVIEW-QUESTIONS.md` — highest-value open questions.
4. `design/qac-pow-gpu-design-v7.24-draft.md` — full design draft (Chinese),
   with a 2026-12-14 status/redaction addendum.
5. `formal/README.md` and `formal/h6-human-argument-20261212.md` — proof
   status, models, and the unreviewed human argument.
6. `../implementations/python/` and `../implementations/go/` — review code
   and tests.

## Current status (2026-12-14)

- Python: **654 passed / 13 skipped** in an isolated copy.
- Go: **462 top-level tests**; library/protocol alignment only, no complete
  runnable node binary.
- D1 verified on the original dedup model; D3 verified on a reduced model
  plus human equivalence argument; D4 verified; D2 and corrected D5
  unverified; full H6 unverified.
- Human argument written but not independently reviewed; independent
  reviewers: **0**. A-2 has not passed.
- No public testnet, public seeds, domains, independent operators, official
  genesis, mainnet, or genesis date.
- Python↔Go P2P chain synchronisation is not verified.

Historical internal report filenames cited inside the design draft are not
all included. Hostnames and private filesystem paths were redacted from the
public copies; measured values were not changed.

`QAM` inside the design draft and protocol strings is the historical
engineering codename; the public project name is Quring （量子图灵， QUR).
