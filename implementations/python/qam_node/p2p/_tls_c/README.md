# qam_tls_link — TLS 1.3 + ML-DSA-65 RPK framed relay (Stage 4 lane 2)

## Why a separate C process

The TLS handshake cannot run in-process from Python in this repo: the
Python process already has the system OpenSSL 3.0.13 `libcrypto`
loaded (via `hashlib` / liboqs), and loading the 3.5.10 `libssl`
against it fails (`version OPENSSL_3.3.0 not found`); `dlmopen` into a
fresh namespace segfaulted in scratch testing (2026-12-09). This
helper runs in a clean process with an rpath to the locally built
OpenSSL 3.5.10 — the same install and the same parameters the MVP
handshake (`prototype handshake (not included)`) already verified:
TLS 1.3 only, `TLS_AES_256_GCM_SHA384`, `X25519MLKEM768` (0x11EC),
ML-DSA-65 raw public keys (RFC 7250, cert type 2, sigalg 0x0905),
mutual authentication by ML-DSA-65 RPK. Known peers are pinned by
exact SPKI DER (`--peer-spki`); without it (nodeapp seed/inbound) any
ML-DSA-65 RPK is accepted at the TLS layer and the identity is learned
from the handshake — the caller must bind it via NODEID + hello and
disconnect on mismatch. The sigalg list is pinned to `mldsa65`
(0x0905) in both modes.

## Interface

```
qam_tls_link --mode server|client --fd N --key key.pem \
    [--peer-spki peer.der] [--idle-timeout S]
```

`--fd N` is an already-connected TCP socket passed by the parent
(Python `pass_fds`). After a successful handshake the helper prints
one `[tls-info] {...}` JSON line to stderr (negotiated version,
cipher, group, cert types, peer X.509 presence, peer RPK raw length,
peer node_id = SHA3-256(0x03 || raw_pk), peer public key / SPKI DER
hex, transcript_hash = SHA-384 over all handshake messages — the
NODEID binding value), then relays
length-prefixed frames (`uint32be length || bytes`, same framing as
`p2p/transport.py`) between stdin/stdout and the TLS connection.

Exit codes: 0 clean close, 1 TLS/IO error, 2 handshake failure,
3 usage error.

## SLH-DSA

Not implemented (F282: oqs-provider exposes no SLH-DSA, libssl has
no 0x0919 scheme). Only ML-DSA-65 (0x0905) is the live track.

## Build

```bash
bash qam_node/p2p/_tls_c/build.sh
```

Requires the MVP OpenSSL 3.5.10 install (default path in `build.sh`,
override with `QAM_OPENSSL35`).
