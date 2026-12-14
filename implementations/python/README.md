# Quring Python implementation

> **DRAFT — NOT AUDITED — NOT PROVEN QUANTUM-RESISTANT — NO MAINNET,
> NO GENESIS DATE.** This is review code for a local testnet/regtest only.

Current local status (2026-12-12): **654 passed / 13 skipped** in an isolated
copy. The node provides consensus/validation, LWMA difficulty, ML-DSA-65 and
SLH-DSA-SHAKE-192s cryptography, TLS 1.3 + X25519MLKEM768 + ML-DSA-65 raw
public keys, seed identity pinning, automatic fork reorg, §15 migration state,
RPC, mining, and a wallet with a 24-word mnemonic and `qm1u` addresses.

Known limits include: no public testnet or seeds; Python↔Go P2P chain
synchronisation is not verified; wallet mnemonic KDF parameters still require
draft clarification; node/miner datadir keys are plaintext mode-600 files and
are **TESTNET ONLY**; RPC has no authentication and must bind only to
`127.0.0.1`.

## Prerequisites

- Python >= 3.12
- liboqs 0.16.0 available to `liboqs-python==0.16.0.2`
- OpenSSL 3.5.10 with ML-DSA-65, X25519MLKEM768, RFC 7250 raw public keys,
  and the oqs-provider module. Set `QAM_OPENSSL35` to its install prefix.
  The TLS helper fails closed if it or OpenSSL is missing; there is no
  plaintext fallback.

## Install and test

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export QAM_OPENSSL35=/opt/openssl-3.5.10   # replace with your prefix
bash qam_node/p2p/_tls_c/build.sh
bash scripts/run_tests.sh
```

## Local two-node regtest

Terminal A:

```bash
.venv/bin/python -m qam_node --network regtest --datadir ./data-a --mine
```

Terminal B (replace the placeholder with node A's logged `node_id`):

```bash
.venv/bin/python -m qam_node --network regtest --datadir ./data-b \
  --port 31417 --rpc-port 31418 \
  --seed 127.0.0.1:31415@node_id=<64-hex-node-id>
```

Regtest uses a low test-only target and a deterministic local genesis with
zero payment outputs. It is not an official public-testnet genesis and must
never be used as a public network. The default `testnet` network uses P2P
port 31415 and RPC `127.0.0.1:31416`; CPU mining at its initial target is
expected to be impractical.

Seed entries may pin `node_id=<64hex>` and/or `spki_hex=<3948hex>`. A pin
mismatch disconnects before peer registration and never falls back to
accept-any. Unpinned seeds are a local-test convenience and print an
`UNPINNED SEED` warning.

## License

Apache-2.0; see `../../LICENSE`.

`QAM` in package/module/environment names is the historical engineering
codename retained in protocol strings; the public project name is Quring.
