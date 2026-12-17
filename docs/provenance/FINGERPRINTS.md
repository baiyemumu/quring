# Quring official fingerprints

This page records the public identity constants of **Quring**
(量子图灵, ticker **QUR**) for the public-review release, updated
2026-12-16 for design draft v7.26 (F324 all-GPU mining wording) on top of the v7.25 (F322/F323) / v7.24
release tree.
The historical engineering codename inside the protocol strings is
**QAM**; those strings are part of the protocol fingerprint and do
not change with the public name.

There is no issued QUR coin, no presale, and no airdrop. Anyone
selling "QUR" today is not us. Compare the constants below through a
channel you trust before believing any repository, binary, or pool
that claims to be Quring.

## Identity constants

- Project name: Quring
- Chinese name: 量子图灵
- Ticker: QUR
- Historical engineering codename: QAM
- Total supply: 20,999,996.954 QUR
- Default P2P port: 31415
- Founder retention: 0% (no premine; see the fair-launch rules in
  the README)

## Chain fingerprints

Full 32-byte chain fingerprints; the chain ID is the first 4 bytes.

- Mainnet fingerprint: `21d6db1009755ae2ed3916c6faabb9ea33c246c1bbdc295f7008a161bb8484a9`
  (chain ID `21d6db10`)
- Testnet fingerprint: `3466b0fe4a3c468db71679826f5c5aa924b3cbe4f16966893f8d50b331e456c8`
  (chain ID `3466b0fe`)
- Regtest fingerprint (test-only): `00e94446178af20805715e947357929051aabd9e87d29e05c8a27e524b15b004`
  (chain ID `00e94446`)

Local simple-testnet genesis hashes (local test genesis only, not an
official public-testnet announcement):

- Testnet local genesis: `69e506717fd1d2ce356eaddfebd1bd63d72203283543d8931b691c27f304ff5a`
- Regtest local genesis: `9d2085bc8d7de100d151c7c76faa3e31e828815a473333db7c072570a5f649a4`

## Distinctive protocol terms

These names appear throughout the design draft and both
implementations and serve as prior-art fingerprints:

H_L2, R-FREEZE, OP_ANNOUNCE, OP_WITHDRAW, OP_REVOKE, OP_ROTATE,
OP_BIND

## Recorded hashes

Design draft SHA-256: `68d8509a69a98e43833419f9eab0287ed94fe739bb94a27ad6c99583d7497518`

(The line above is the v7.24 draft, kept because the OpenTimestamps
proof below attests that file. The current draft is v7.26:)

Design draft v7.25 SHA-256: `64db2616d3782f4edbc67f7e323e08b5683de66457afae117bd09841033ed264`

Design draft v7.26 SHA-256: `504a4793644ac6817f99a10c20c89f6ed6d565a795b829b4407c859d8b393773`

SHA256SUMS SHA-256: `11646c7eefddf35a7ac4a042054728532c07e89434b7b81f3e1fb8bcbf250501`

Design draft OpenTimestamps proof SHA-256: `e49e18f37939a93fe65b9b325a097306eb74fc993a288acaab57ca422726d080`

SHA256SUMS OpenTimestamps proof SHA-256: `ee72491beeddc806240afc32e3dd8a706074460d3d241152365678c429ea3d50`

The OpenTimestamps proofs in this directory were submitted to the
public calendars on 2026-12-14 and have since been upgraded with
Bitcoin attestation confirmed (block 980149); the recorded proof
hashes above are for the upgraded proofs. They attest the v7.24
design draft and the previous `SHA256SUMS` manifest. The v7.25/v7.26 drafts
and the current manifest are recorded by hash on this page and in
git history; their own OpenTimestamps proofs have not been submitted
yet. Base64 copies (`.ots.b64`) are provided for transports that
only carry text.

## How to verify this tree

From the repository root:

```bash
python3 scripts/verify-release.py
sha256sum -c SHA256SUMS
```

`SHA256SUMS` intentionally does not list itself, this page, or the
OpenTimestamps proofs of the manifest (a manifest cannot contain its
own hash, and this page records the manifest hash). Those artifacts
are cross-checked by `scripts/verify-release.py` instead.

## What this proves, and what it does not

Hashes and timestamps prove that these exact files existed at stamp
time and have not changed since. They are prior-art evidence for the
design and a way to recognize the official tree. They do not prove
the design is correct or quantum-resistant — the whole chain is
still judged unproven, independent review is still open, and there
is no mainnet. They also cannot physically stop anyone copying the
code; they make the original identifiable and the copy provably
later.
