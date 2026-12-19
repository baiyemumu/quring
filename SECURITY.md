# Security policy

Quring （量子图灵， QUR) is a proof-of-work chain design with
post-quantum signatures (ML-DSA-65 + SLH-DSA-SHAKE-192s), 0% founder
retention, and a public testnet. **The whole chain is unproven.**
There is no mainnet, no coin to buy, and testnet coins have no value.
Nothing in this repository should be treated as audited or safe to
hold real assets.

## Reporting a vulnerability

Please report security issues privately through GitHub's private
vulnerability reporting for this repository
(**Security → Report a vulnerability**), not in a public issue.

Include, where you can:

- the claim, in one sentence;
- the affected file, draft section, or protocol rule;
- a reproduction: commands, fixed seeds, inputs, and raw output a
  stranger can re-run;
- the impact you believe it has, and on what (consensus, signatures,
  node, wallet, mining, observer page, packaging).

Substantive findings are credited by name in the changelog after
reproduction — the first external reviewer's difficulty-formula fix
was adopted as F322 with their name on it. Credit is standing and
voice only: zero coins, zero allocation, zero mining privilege,
for everyone equally.

## Scope

In scope: the design draft, the Python and Go implementations, the
formal-verification artifacts, the one-click packaging scripts, and
the observer page in this repository.

Out of scope: attacking other participants' nodes, exploiting the
public testnet seed beyond what a normal node or miner does, social
engineering, and reports that only restate the documented honest
limits (whole chain unproven, Ethash mining is not
quantum-resistant, independent review still open).

## What to expect

This is a small, single-maintainer project in public review. Reports
are read and reproduced before any fix is adopted; protocol changes
additionally pass the three gates in `AGENTS.md` (public review,
verification, community consent). There is no bug bounty and no
payment for reports.

## Supported versions

Only the current `main` branch and the current design draft are
supported. Testnet packages are unsigned pre-release builds; verify
the published SHA-256 before running them.
