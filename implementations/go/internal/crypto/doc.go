// Package crypto is the QAM cryptography layer for the Go node.
//
// Stage 1 (lane ②, 2026-12-09) implements the password layer on top of
// internal/oqs (liboqs 0.16.0, same library and version as the Python
// node), ported line-by-line from qam_node/crypto/ (keys.py, address.py,
// drbg.py, kmac.py) so the same input gives the same output byte-for-byte:
//
//   - KMAC256 (SP 800-185) + key derivation (draft §2.2 item 3, A.5 six
//     vectors) and drbg_seed (F232/F281) — kmac.go
//   - Deterministic SHAKE256 DRBG stream + deterministic keypair
//     derivation via liboqs randombytes callback injection (F232) —
//     drbg.go, keys.go (DeriveKeypair)
//   - Address derivation 0x01/0x02/0x04/0x07 + Bech32m (draft §2.1/§2.2
//     item 4, A.5 four vectors) — address.go
//   - 19-item ctx table, M' construction, R-DUAL-04 dual verify (F278),
//     coinbase signature matrix (F243, C1–C5) — keys.go
//   - OpenSSL DER readers for ML-DSA-65 SPKI / PKCS#8 keys — der.go
//
// All cryptography goes through liboqs; this package adds no second
// implementation of ML-DSA or SLH-DSA. Signing is hedged (fresh opt_rand
// from the OS CSPRNG — production rule, draft §2.2 item 5).
package crypto
