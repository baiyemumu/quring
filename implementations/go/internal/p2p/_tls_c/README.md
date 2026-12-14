# qam_tls_link — TLS 1.3 + ML-DSA-65 RPK framed relay (Go Stage 4, lane ①)

Vendored copy of the Python node's helper
(`qam-node/qam_node/p2p/_tls_c/qam_tls_link.c`, md5-identical at
vendoring time — see `LANE4-1-REPORT.md`). The Go node is
self-contained: it builds and runs its own copy from this directory;
it never shells out to the Python repo's binary.

## Why a separate C process (and not pure Go)

Two routes were checked before choosing this one (2026-12-09, see
`internal/p2p/tls_transport.go` for the full note):

1. **Pure Go is not feasible for RPK.** Go 1.27.5 stdlib
   `crypto/tls` supports TLS 1.3, `X25519MLKEM768` (0x11EC) and the
   ML-DSA-65 signature scheme 0x0905 — but it has **no RFC 7250 raw
   public key support**: there is no `client_certificate_type` /
   `server_certificate_type` extension and certificates are always
   parsed as X.509 (`x509.ParseCertificate` in the handshake paths).
   Pure Go therefore cannot do RPK and cannot satisfy the draft's
   "no X.509" rule.
2. **In-process cgo OpenSSL 3.5.10 is possible in principle but
   rejected.** A fresh C process linking both liboqs and the 3.5.10
   libssl works when the 3.5.10 libcrypto loads first (probe
   2026-12-09: `SSL_CTX_new` OK). But inside the Go process the
   load order is linker-dependent, and liboqs would silently run
   against the 3.5.10 libcrypto instead of the system 3.0.13 it was
   built and verified against — an unverified coupling on the
   consensus-critical verify path, with Python's exact failure mode
   (`version OPENSSL_3.3.0 not found`) one load-order change away.

So the handshake lives in this helper: a clean process with an
rpath to the locally built OpenSSL 3.5.10 — the same install and the
same parameters the MVP handshake (`prototype handshake (not included)`)
already verified: TLS 1.3 only, `TLS_AES_256_GCM_SHA384`,
`X25519MLKEM768` (0x11EC), ML-DSA-65 raw public keys (RFC 7250,
cert type 2, sigalg 0x0905), mutual authentication by pinning the
peer's exact SPKI DER.

## Interface

```
qam_tls_link --mode server|client --fd N --key key.pem \
    --peer-spki peer.der [--idle-timeout S]
```

`--fd N` is an already-connected TCP socket passed by the parent
(the Go wrapper passes it as fd 3 via `exec.Cmd.ExtraFiles`). After
a successful handshake the helper prints one `[tls-info] {...}`
JSON line to stderr (negotiated version, cipher, group, cert types,
peer X.509 presence, peer RPK raw length, peer node_id =
SHA3-256(0x03 || raw_pk)), then relays length-prefixed frames
(`uint32be length || bytes`, same framing as the plaintext
transport) between stdin/stdout and the TLS connection.

Exit codes: 0 clean close, 1 TLS/IO error, 2 handshake failure,
3 usage error.

## SLH-DSA

Not implemented (F282: oqs-provider exposes no SLH-DSA, libssl has
no 0x0919 scheme). Only ML-DSA-65 (0x0905) is the live track.

## Build

```bash
bash internal/p2p/_tls_c/build.sh
```

Requires the MVP OpenSSL 3.5.10 install (default path in
`build.sh`, override with `QAM_OPENSSL35`).
