# Provenance and anti-impersonation material

This directory contains Quring's public fingerprints and OpenTimestamps
proofs for the v7.24 public-review release.

- [`FINGERPRINTS.md`](FINGERPRINTS.md) — official name/ticker, chain
  fingerprints and IDs, local genesis hashes, supply, port, distinctive
  protocol terms, and recorded SHA-256 hashes.
- `qac-pow-gpu-design-v7.24-draft.md.ots` — OpenTimestamps proof for the
  design draft, with a base64 copy beside it.
- `SHA256SUMS.ots` — OpenTimestamps proof for the release manifest, with a
  base64 copy beside it.

Verify the whole tree from the repository root:

```bash
python3 scripts/verify-release.py
sha256sum -c SHA256SUMS
```

With the OpenTimestamps client installed:

```bash
ots verify docs/provenance/qac-pow-gpu-design-v7.24-draft.md.ots \
  -f docs/design/qac-pow-gpu-design-v7.24-draft.md
ots verify docs/provenance/SHA256SUMS.ots -f SHA256SUMS
```

If a transport copy omitted binary `.ots` files, decode the `.ots.b64`
copies first. A freshly submitted proof may contain calendar attestations
and still be pending Bitcoin confirmation; run `ots upgrade` on the proof
later to complete it.

Limits, stated plainly: hashes and timestamps can prove that a particular
file existed and has not changed since it was stamped. They cannot prove
that the design is correct, that a fork is unofficial in a legal sense, or
that anyone must use this project. Anti-impersonation still depends on
users comparing fingerprints through a trusted official channel.
