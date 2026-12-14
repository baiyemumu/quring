# Quring Go implementation

> **DRAFT — NOT AUDITED — NOT PROVEN QUANTUM-RESISTANT — NO MAINNET,
> NO GENESIS DATE.**

This is a second, library/protocol-level implementation used for
cross-checking the Python node on shared fixtures and rules. Current local
status (2026-12-12): **462 top-level tests**.

Implemented areas include consensus/validation, LWMA, Ethash reference code,
UTXO/mempool/reorg logic, seed-pin parsing and enforcement, side-chain and
tip persistence, fork-ancestor fetching, the F315 peer boundary, NODEID
session dedup, and TLS 1.3 + ML-DSA-65 raw-public-key transport through the
included C helper.

Important limits:

- There is **no complete runnable `qam-node` binary** yet (no full CLI,
  TOML/config loading, key store, miner, RPC, or wallet).
- Python↔Go P2P chain synchronisation is **not verified**.
- The implementations are not claimed to be fully equivalent; known semantic
  differences are documented in the root README/review material.
- §15 identity-binding/rotation wiring is not complete on the Go side.

## Prerequisites

- Go >= 1.22 and a C compiler (cgo)
- liboqs 0.16.0; set `OQS_ROOT` to its install prefix
- OpenSSL 3.5.10 with ML-DSA-65, X25519MLKEM768, RFC 7250 raw public keys,
  and oqs-provider; set `QAM_OPENSSL35` to its install prefix

## Test

```bash
OQS_ROOT=/opt/liboqs QAM_OPENSSL35=/opt/openssl-3.5.10 ./scripts/build.sh test
```

The build script derives cgo flags from `OQS_ROOT` and builds the TLS helper
when OpenSSL is available. TLS tests fail closed without the helper.

## License

Apache-2.0; see `../../LICENSE`.

`QAM` in package/binary names is the historical engineering codename
retained in protocol strings; the public project name is Quring.
