// Package oqs is a minimal cgo binding to liboqs (Open Quantum Safe), the
// same C library the Python node uses (liboqs 0.16.0, via liboqs-python
// 0.16.0.2). Stage 1 exposes only what the crypto layer needs:
//
//   - key generation (ML-DSA-65, SLH-DSA-SHAKE-192s)
//   - sign / verify with a context string (FIPS 204 Alg. 2 / FIPS 205
//     Alg. 22: liboqs builds M' = 0x00 || len(ctx) || ctx || M internally;
//     callers pass ctx only, never splice it into M by hand)
//   - key / signature lengths per FIPS 204 / FIPS 205 Table 2
//
// Design decisions (see README.md "liboqs 接入决策"):
//
//   - cgo direct call, NOT a pure-Go reimplementation: the Go node must
//     verify signatures produced by the Python node and vice versa
//     (goal D-1: byte-identical block hashes). Using the same library at
//     the same version removes a whole class of interop risk.
//   - One fresh OQS_SIG object per operation. liboqs signature objects
//     are not documented as thread-safe; per-call construction keeps
//     this package safe for concurrent use at a small cost.
//   - Length mismatches are structural refusals (error), a failed
//     verification is (false, nil) — same contract as the Python
//     qam_node.crypto.keys module.
//   - No deterministic keypair-from-seed: liboqs 0.16.0's public C API
//     (oqs/sig.h) exposes no keypair_from_seed. Deterministic keys
//     derived from KMAC key material (draft §2.2 item 3) are a Stage 2
//     design point (options: OQS_randombytes custom-algorithm injection,
//     the F232 DRBG path — see README).
//
// Build requirements: liboqs headers + shared library, and a C compiler.
// This package sets no absolute paths: the caller (scripts/build.sh, or
// the environment) must supply CGO_CFLAGS / CGO_LDFLAGS pointing at the
// liboqs install, e.g. OQS_ROOT=$HOME/_oqs. See README.md.
package oqs

/*
#cgo LDFLAGS: -loqs
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// Algorithm names as liboqs spells them (OQS_SIG_new identifiers).
const (
	// AlgMLDSA65 is FIPS 204 ML-DSA-65 (draft alg_id 0x01).
	AlgMLDSA65 = "ML-DSA-65"
	// AlgSLHDSASHAKE192s is FIPS 205 SLH-DSA-SHAKE-192s, pure signing
	// (draft alg_id 0x02 / 0x07).
	AlgSLHDSASHAKE192s = "SLH_DSA_PURE_SHAKE_192S"
)

// Key / signature lengths (FIPS 204 / FIPS 205 Table 2; draft v7.14 §2).
// The old draft value "SLH sig 35,664 B" was the 192f size and is wrong.
const (
	MLDSA65PublicKeyLen         = 1952
	MLDSA65SecretKeyLen         = 4032
	MLDSA65SignatureLen         = 3309
	SLHDSASHAKE192sPublicKeyLen = 48
	SLHDSASHAKE192sSecretKeyLen = 96
	SLHDSASHAKE192sSignatureLen = 16224
)

// MaxContextLen is the FIPS 204 / FIPS 205 limit on ctx (1-byte length).
const MaxContextLen = 255

var (
	// ErrUnknownAlg is returned for an algorithm name this package does not know.
	ErrUnknownAlg = errors.New("oqs: unknown algorithm")
	// ErrBadLength is returned for a wrong-length key or signature.
	ErrBadLength = errors.New("oqs: wrong length")
	// ErrContextTooLong is returned for a ctx longer than 255 bytes.
	ErrContextTooLong = errors.New("oqs: ctx longer than 255 bytes")
)

// Lengths returns (public-key, secret-key, signature) lengths in bytes.
func Lengths(alg string) (pk, sk, sig int, err error) {
	switch alg {
	case AlgMLDSA65:
		return MLDSA65PublicKeyLen, MLDSA65SecretKeyLen, MLDSA65SignatureLen, nil
	case AlgSLHDSASHAKE192s:
		return SLHDSASHAKE192sPublicKeyLen, SLHDSASHAKE192sSecretKeyLen, SLHDSASHAKE192sSignatureLen, nil
	default:
		return 0, 0, 0, fmt.Errorf("%w: %q", ErrUnknownAlg, alg)
	}
}

// Version returns the liboqs version string, e.g. "0.16.0".
func Version() string {
	return C.GoString(C.OQS_version())
}

// IsEnabled reports whether liboqs has the algorithm compiled in.
func IsEnabled(alg string) bool {
	cAlg := C.CString(alg)
	defer C.free(unsafe.Pointer(cAlg))
	return C.OQS_SIG_alg_is_enabled(cAlg) == 1
}

// GenerateKeypair generates a fresh keypair with the liboqs RNG.
// Returns (publicKey, secretKey). Lengths match Lengths(alg).
func GenerateKeypair(alg string) (pk, sk []byte, err error) {
	pkLen, skLen, _, err := Lengths(alg)
	if err != nil {
		return nil, nil, err
	}
	sig, err := newSig(alg)
	if err != nil {
		return nil, nil, err
	}
	defer C.OQS_SIG_free(sig)

	cPK := (*C.uint8_t)(C.malloc(C.size_t(pkLen)))
	cSK := (*C.uint8_t)(C.malloc(C.size_t(skLen)))
	defer C.free(unsafe.Pointer(cPK))
	defer C.free(unsafe.Pointer(cSK))
	if C.OQS_SIG_keypair(sig, cPK, cSK) != C.OQS_SUCCESS {
		return nil, nil, fmt.Errorf("oqs: %s keypair generation failed", alg)
	}
	return C.GoBytes(unsafe.Pointer(cPK), C.int(pkLen)),
		C.GoBytes(unsafe.Pointer(cSK), C.int(skLen)), nil
}

// Sign signs msg under ctx (pure signature; hedged ML-DSA / hedged
// SLH-DSA with fresh randomness from the OS CSPRNG — production rule,
// draft §2.2 item 5). The returned signature length matches Lengths(alg).
func Sign(alg string, secretKey, msg, ctx []byte) ([]byte, error) {
	_, skLen, sigLen, err := Lengths(alg)
	if err != nil {
		return nil, err
	}
	if len(secretKey) != skLen {
		return nil, fmt.Errorf("%w: secret key is %d B, expected %d for %s",
			ErrBadLength, len(secretKey), skLen, alg)
	}
	if len(ctx) > MaxContextLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrContextTooLong, len(ctx))
	}
	sig, err := newSig(alg)
	if err != nil {
		return nil, err
	}
	defer C.OQS_SIG_free(sig)

	cSK := C.CBytes(secretKey)
	cMsg := C.CBytes(msg)
	cCtx := C.CBytes(ctx)
	defer C.free(cSK)
	defer C.free(cMsg)
	defer C.free(cCtx)
	cSig := (*C.uint8_t)(C.malloc(C.size_t(sigLen)))
	defer C.free(unsafe.Pointer(cSig))
	var cSigLen C.size_t = C.size_t(sigLen)
	st := C.OQS_SIG_sign_with_ctx_str(sig, cSig, &cSigLen,
		(*C.uint8_t)(cMsg), C.size_t(len(msg)),
		(*C.uint8_t)(cCtx), C.size_t(len(ctx)),
		(*C.uint8_t)(cSK))
	if st != C.OQS_SUCCESS {
		return nil, fmt.Errorf("oqs: %s sign failed", alg)
	}
	if int(cSigLen) != sigLen {
		return nil, fmt.Errorf("oqs: %s signature is %d B, expected %d",
			alg, int(cSigLen), sigLen)
	}
	return C.GoBytes(unsafe.Pointer(cSig), C.int(sigLen)), nil
}

// Verify verifies a signature over msg under ctx. It returns (false, nil)
// for a bad signature or a wrong ctx — no error. It returns an error only
// for structural problems (unknown alg, wrong-length key/signature,
// over-long ctx).
func Verify(alg string, publicKey, msg, signature, ctx []byte) (bool, error) {
	pkLen, _, sigLen, err := Lengths(alg)
	if err != nil {
		return false, err
	}
	if len(publicKey) != pkLen {
		return false, fmt.Errorf("%w: public key is %d B, expected %d for %s",
			ErrBadLength, len(publicKey), pkLen, alg)
	}
	if len(signature) != sigLen {
		return false, fmt.Errorf("%w: signature is %d B, expected %d for %s",
			ErrBadLength, len(signature), sigLen, alg)
	}
	if len(ctx) > MaxContextLen {
		return false, fmt.Errorf("%w: %d bytes", ErrContextTooLong, len(ctx))
	}
	sig, err := newSig(alg)
	if err != nil {
		return false, err
	}
	defer C.OQS_SIG_free(sig)

	cPK := C.CBytes(publicKey)
	cMsg := C.CBytes(msg)
	cSig := C.CBytes(signature)
	cCtx := C.CBytes(ctx)
	defer C.free(cPK)
	defer C.free(cMsg)
	defer C.free(cSig)
	defer C.free(cCtx)
	st := C.OQS_SIG_verify_with_ctx_str(sig,
		(*C.uint8_t)(cMsg), C.size_t(len(msg)),
		(*C.uint8_t)(cSig), C.size_t(len(signature)),
		(*C.uint8_t)(cCtx), C.size_t(len(ctx)),
		(*C.uint8_t)(cPK))
	return st == C.OQS_SUCCESS, nil
}

// newSig allocates a liboqs signature object for alg, or an error if the
// algorithm is unknown or not enabled in this liboqs build.
func newSig(alg string) (*C.OQS_SIG, error) {
	if _, _, _, err := Lengths(alg); err != nil {
		return nil, err
	}
	if !IsEnabled(alg) {
		return nil, fmt.Errorf("oqs: %s not enabled in this liboqs build", alg)
	}
	cAlg := C.CString(alg)
	defer C.free(unsafe.Pointer(cAlg))
	sig := C.OQS_SIG_new(cAlg)
	if sig == nil {
		return nil, fmt.Errorf("oqs: OQS_SIG_new failed for %s", alg)
	}
	return sig, nil
}
