// ML-DSA-65 / SLH-DSA-SHAKE-192s signing and verification.
//
// Draft: v7.14 §2 (sizes), §2.2 item 1 (pure ML-DSA, M' construction),
// §2.2 item 2 (19-item ctx table), §2.2 item 4 / F278 (R-DUAL-04 dual
// verify), §2.1 coinbase signature matrix (F243, C1–C5).
// Python counterpart: qam_node/crypto/keys.py.
//
// All cryptography goes through liboqs (internal/oqs, liboqs 0.16.0 —
// the same library and version as the Python node). Key generation uses
// the liboqs RNG unless the caller injects a deterministic source first
// — see DeriveKeypair (F232 callback injection).
//
// Sizes (FIPS 204 / FIPS 205 Table 2; draft §2):
//
//	ML-DSA-65:            pk 1952 B, sk 4032 B, sig 3309 B
//	SLH-DSA-SHAKE-192s:  pk 48 B,   sk 96 B,   sig 16224 B
//
// The old draft value "SLH sig 35,664 B" was the 192f size and is wrong.
//
// ctx: liboqs builds M' = 0x00 || len(ctx) || ctx || M internally (FIPS 204
// Alg. 2 line 10 / FIPS 205 Alg. 22). Callers pass the ctx string only;
// never splice ctx into M by hand.
package crypto

import (
	"encoding/hex"
	"fmt"
	"sync"

	"qam-node-go/internal/oqs"
)

// Key / signature lengths (FIPS 204 / FIPS 205 Table 2).
const (
	// MLDSA65PublicKeyLen is 1952.
	MLDSA65PublicKeyLen = 1952
	// MLDSA65SecretKeyLen is 4032.
	MLDSA65SecretKeyLen = 4032
	// MLDSA65SignatureLen is 3309.
	MLDSA65SignatureLen = 3309
	// SLHDSA192sPublicKeyLen is 48.
	SLHDSA192sPublicKeyLen = 48
	// SLHDSA192sSecretKeyLen is 96.
	SLHDSA192sSecretKeyLen = 96
	// SLHDSA192sSignatureLen is 16224.
	SLHDSA192sSignatureLen = 16224
)

// PublicKeyLen maps alg_id -> public-key length in bytes.
var PublicKeyLen = map[byte]int{
	AlgMLDSA65: MLDSA65PublicKeyLen,
	AlgSLHDSA:  SLHDSA192sPublicKeyLen,
	AlgHotSLH:  SLHDSA192sPublicKeyLen,
	AlgNodeID:  MLDSA65PublicKeyLen,
	AlgDual:    0, // dual has no single public key; see AddressDigest04
}

// SecretKeyLen maps alg_id -> secret-key length in bytes.
var SecretKeyLen = map[byte]int{
	AlgMLDSA65: MLDSA65SecretKeyLen,
	AlgSLHDSA:  SLHDSA192sSecretKeyLen,
	AlgHotSLH:  SLHDSA192sSecretKeyLen,
	AlgNodeID:  MLDSA65SecretKeyLen,
}

// SignatureLen maps alg_id -> signature length in bytes.
var SignatureLen = map[byte]int{
	AlgMLDSA65: MLDSA65SignatureLen,
	AlgSLHDSA:  SLHDSA192sSignatureLen,
	AlgHotSLH:  SLHDSA192sSignatureLen,
}

// liboqsAlg maps draft alg_id -> liboqs algorithm name.
func liboqsAlg(algID byte) (string, error) {
	switch algID {
	case AlgMLDSA65, AlgNodeID:
		return oqs.AlgMLDSA65, nil
	case AlgSLHDSA, AlgHotSLH:
		return oqs.AlgSLHDSASHAKE192s, nil
	default:
		return "", fmt.Errorf("crypto: unknown alg_id: %#x", algID)
	}
}

// CtxEntry is one row of the 19-item ctx table (draft §2.2 item 2).
type CtxEntry struct {
	// Name is the table key, e.g. "tx".
	Name string
	// Ctx is the context string passed to liboqs.
	Ctx []byte
	// AlgID is the algorithm id for this ctx. AlgDual ("dual") means both
	// algorithms sign the same M_dual under this one ctx string (R-DUAL-04).
	AlgID byte
}

// CtxTable is the 19-item ctx table (draft §2.2 item 2; F237 added
// QAM/v7/announce as #19). Ordered as in Python keys.CTX_TABLE.
var CtxTable = []CtxEntry{
	{"tx", []byte("QAM/v6/tx"), AlgMLDSA65},
	{"dual-tx", []byte("QAM/v7/dual-tx"), AlgDual},
	{"nodeid-v2", []byte("QAM/v7/nodeid-v2"), AlgSLHDSA},
	{"p2p-slh", []byte("QAM/v7/p2p-slh"), AlgSLHDSA},
	{"idbind", []byte("QAM/v7/idbind"), AlgMLDSA65},
	{"unauth-decl", []byte("QAM/v7/unauth-decl"), AlgSLHDSA},
	{"release", []byte("QAM/v7/release"), AlgSLHDSA},
	{"announce", []byte("QAM/v7/announce"), AlgSLHDSA},
	{"coinbase", []byte("QAM/v6/coinbase"), AlgMLDSA65},
	{"coinbase-slh", []byte("QAM/v7/coinbase-slh"), AlgSLHDSA},
	{"nodeid", []byte("QAM/v6/nodeid"), AlgMLDSA65},
	{"cold-tx", []byte("QAM/v6/cold-tx"), AlgSLHDSA},
	{"hot-slh-tx", []byte("QAM/v7/hot-slh-tx"), AlgSLHDSA},
	{"keymgmt", []byte("QAM/v7/keymgmt"), AlgSLHDSA},
	{"tls-ann", []byte("QAM/v7/tls-ann"), AlgSLHDSA},
	{"decision", []byte("QAM/v7/decision"), AlgSLHDSA},
	{"l3-signal", []byte("QAM/v7/l3-signal"), AlgSLHDSA},
	{"testnet-tx", []byte("QAM/v6/testnet-tx"), AlgMLDSA65},
	{"p2p", []byte("QAM/v6/p2p"), AlgMLDSA65},
}

// CtxByName looks a ctx up by its table name.
func CtxByName(name string) ([]byte, byte, error) {
	for _, e := range CtxTable {
		if e.Name == name {
			return e.Ctx, e.AlgID, nil
		}
	}
	return nil, 0, fmt.Errorf("crypto: unknown ctx name: %q", name)
}

// Frequently used ctx strings.
// "QAM/v6/txid" (11 B) is a txid hash domain label, NOT a signature ctx.
var (
	// CtxTx is "QAM/v6/tx".
	CtxTx = []byte("QAM/v6/tx")
	// CtxDualTx is "QAM/v7/dual-tx".
	CtxDualTx = []byte("QAM/v7/dual-tx")
	// CtxCoinbase is "QAM/v6/coinbase".
	CtxCoinbase = []byte("QAM/v6/coinbase")
	// CtxCoinbaseSLH is "QAM/v7/coinbase-slh".
	CtxCoinbaseSLH = []byte("QAM/v7/coinbase-slh")
	// CtxColdTx is "QAM/v6/cold-tx".
	CtxColdTx = []byte("QAM/v6/cold-tx")
	// CtxHotSLHTx is "QAM/v7/hot-slh-tx".
	CtxHotSLHTx = []byte("QAM/v7/hot-slh-tx")
)

// Chain fingerprints (draft §2.1/§2.2): SHA3-256("QAM/mainnet/v6") and
// SHA3-256("QAM/testnet/v6"). chain_id is only the first 4 bytes.
var (
	// ChainFingerprintMainnet is 21d6db10...8484a9 (32 B).
	ChainFingerprintMainnet = mustHex("21d6db1009755ae2ed3916c6faabb9ea33c246c1bbdc295f7008a161bb8484a9")
	// ChainFingerprintTestnet is 3466b0fe...456c8 (32 B).
	ChainFingerprintTestnet = mustHex("3466b0fe4a3c468db71679826f5c5aa924b3cbe4f16966893f8d50b331e456c8")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// BuildMPrime builds M' per FIPS 204 Alg. 2 line 10 / FIPS 205 Alg. 22:
// M' = 0x00 || IntegerToBytes(len(ctx), 1) || ctx || M.
// liboqs builds this internally; this function exists so the A.5 worked
// example (ctx QAM/v6/tx, M = QAM-v6-test-message) can be checked
// byte-for-byte.
func BuildMPrime(ctx, msg []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("crypto: ctx longer than 255 bytes: %d", len(ctx))
	}
	out := make([]byte, 0, 2+len(ctx)+len(msg))
	out = append(out, 0x00, byte(len(ctx)))
	out = append(out, ctx...)
	out = append(out, msg...)
	return out, nil
}

// GenerateKeypair generates a fresh keypair with the liboqs RNG (or the
// injected DRBG if DeriveKeypair installed one). Returns (publicKey,
// secretKey). Lengths are asserted against FIPS 204 / FIPS 205 Table 2
// by the oqs layer.
func GenerateKeypair(algID byte) ([]byte, []byte, error) {
	alg, err := liboqsAlg(algID)
	if err != nil {
		return nil, nil, err
	}
	return oqs.GenerateKeypair(alg)
}

// Sign signs msg under ctx (pure signature; hedged ML-DSA / hedged
// SLH-DSA with fresh opt_rand from the OS CSPRNG — production rule,
// draft §2.2 item 5). Signature length is asserted by the oqs layer.
func Sign(algID byte, secretKey, msg, ctx []byte) ([]byte, error) {
	alg, err := liboqsAlg(algID)
	if err != nil {
		return nil, err
	}
	return oqs.Sign(alg, secretKey, msg, ctx)
}

// Verify verifies a signature. It returns (false, nil) on a bad signature
// or wrong ctx. It returns an error on a wrong-length key or signature —
// a length mismatch is a structural refusal, not a failed verify.
func Verify(algID byte, publicKey, msg, signature, ctx []byte) (bool, error) {
	alg, err := liboqsAlg(algID)
	if err != nil {
		return false, err
	}
	return oqs.Verify(alg, publicKey, msg, signature, ctx)
}

// VerifyForAddress is the consensus-level check (draft §2.2 item 4):
// the signature algorithm must match the address alg_id. 0x01 address ->
// ML-DSA-65 only; 0x02/0x07 address -> SLH-DSA-SHAKE-192s only. A
// mismatched key or signature length is REFUSED with an error before
// liboqs is called.
func VerifyForAddress(algID byte, msg, signature, publicKey, ctx []byte) (bool, error) {
	switch algID {
	case AlgMLDSA65, AlgSLHDSA, AlgHotSLH:
	default:
		return false, fmt.Errorf("crypto: unknown address alg_id: %#x", algID)
	}
	checkID := algID
	if algID == AlgHotSLH {
		checkID = AlgSLHDSA
	}
	return Verify(checkID, publicKey, msg, signature, ctx)
}

// --- R-DUAL-04 (F278) ---

// DualMessage builds M_dual = "QAM/v7/dual-tx" || 0x00 ||
// chain_fingerprint || tx_body.
func DualMessage(chainFingerprint, txBody []byte) []byte {
	out := make([]byte, 0, len(CtxDualTx)+1+len(chainFingerprint)+len(txBody))
	out = append(out, CtxDualTx...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, txBody...)
	return out
}

// VerifyDualTx implements R-DUAL-04 (F278) steps ②–③ for a 0x04 input:
// the witness must be exactly 2 signatures, ML-DSA (3,309 B) first,
// SLH-DSA (16,224 B) second (lengths enforced by the oqs layer); both
// signatures must be over the SAME M_dual with ctx QAM/v7/dual-tx; both
// verifications must pass. Any single-signature path is invalid: there
// is no single-sign path for 0x04. The commitment step ① (address
// digest recompute) lives in AddressDigest04 and must be checked by the
// caller before this function.
func VerifyDualTx(mlPublicKey, slhPublicKey, mlSignature, slhSignature, chainFingerprint, txBody []byte) (bool, error) {
	mDual := DualMessage(chainFingerprint, txBody)
	okML, err := Verify(AlgMLDSA65, mlPublicKey, mDual, mlSignature, CtxDualTx)
	if err != nil {
		return false, err
	}
	if !okML {
		return false, nil
	}
	return Verify(AlgSLHDSA, slhPublicKey, mDual, slhSignature, CtxDualTx)
}

// --- coinbase matrix (F243) ---

// HStart / HEnd are the H_L2=0 example offsets of the §15 pure
// functions (L2 dual: H_start=H_L2+126,720, H_end=H_L2+645,120),
// NOT absolute consensus heights.  With no effective announcement
// there is no H_start/H_end at all; node code must pass the
// chain-derived heights (CoinbaseMatrixAcceptAt).  The defaults
// remain for the C1-C5 boundary vectors, which are stated at
// H_L2=0.  (2026-12-12 §15 drill; draft F317.)
const HStart = 126720
const HEnd = 645120

// CoinbaseMatrixAccept implements the coinbase signature matrix (draft
// §2.1 / §3.2, F243).
//
//	h = 0: no signature (genesis) — not handled here (error).
//	0 < h < HStart: ML-DSA-65 only.
//	HStart <= h < HEnd: ML-DSA-65 or SLH-DSA (transition, either).
//	h >= HEnd: SLH-DSA only — an ML-DSA coinbase is REJECTED (R-FREEZE).
//
// It returns false for the ML-DSA-at-H_END case (vector C3): the
// signature itself may verify, but the matrix rejects it. That is the
// correct behaviour, not a contradiction.
func CoinbaseMatrixAccept(height int64, algID byte) (bool, error) {
	return CoinbaseMatrixAcceptAt(height, algID, HStart, HEnd)
}

// CoinbaseMatrixAcceptAt is CoinbaseMatrixAccept with explicit
// chain-derived H_start/H_end (no announcement: pass a sentinel
// far-future height for both, so ML-DSA stays the only coinbase).
func CoinbaseMatrixAcceptAt(height int64, algID byte, hStart, hEnd int64) (bool, error) {
	if height < 0 {
		return false, fmt.Errorf("crypto: negative height: %d", height)
	}
	if height == 0 {
		return false, fmt.Errorf("crypto: genesis coinbase has no signature")
	}
	if height < hStart {
		return algID == AlgMLDSA65, nil
	}
	if height < hEnd {
		return algID == AlgMLDSA65 || algID == AlgSLHDSA, nil
	}
	return algID == AlgSLHDSA, nil
}

// --- deterministic derivation (F232 callback injection, F281) ---

// deriveMu serializes deterministic key generation: the liboqs RNG
// injection is process-global, so two concurrent derivations would mix
// streams. It also serializes against nothing else — plain GenerateKeypair
// callers are unaffected (they use the system RNG once the switch-back
// has happened), but a derivation must never overlap another derivation.
var deriveMu sync.Mutex

// AlgForKeyType maps a key type to its draft alg_id: 0x01/0x03 ->
// ML-DSA-65; 0x02/0x05/0x06/0x07 -> SLH-DSA-SHAKE-192s.
func AlgForKeyType(keyType byte) (byte, error) {
	kt, ok := KeyTypes[keyType]
	if !ok {
		return 0, fmt.Errorf("crypto: unknown key type: %#x", keyType)
	}
	if kt.Family == FamilyMLDSA {
		return AlgMLDSA65, nil
	}
	return AlgSLHDSA, nil
}

// DeriveKeypair derives a deterministic keypair from a master seed only
// (draft §2.2 item 3).
//
// key_material -> drbg_seed -> callback injection -> generate_keypair ->
// switch back to system RNG. Returns (algID, publicKey, secretKey). The
// same (masterSeed, keyType, seq) always yields the same keypair, on any
// machine with the same liboqs version — that is the "only back up the
// master seed" property (F281, verified end-to-end by Exp 1).
//
// After key generation the function switches back to the system RNG and
// FAILS (returns an error) if the switch-back did not succeed — leaving
// the deterministic stream installed would make every later keypair
// deterministic.
func DeriveKeypair(masterSeed []byte, keyType byte, seq uint32) (byte, []byte, []byte, error) {
	drbgSeed, err := DeriveDRBGSeedFromMaster(masterSeed, keyType, seq)
	if err != nil {
		return 0, nil, nil, err
	}
	algID, err := AlgForKeyType(keyType)
	if err != nil {
		return 0, nil, nil, err
	}
	deriveMu.Lock()
	defer deriveMu.Unlock()
	drbg, err := NewShakeDRBG(drbgSeed)
	if err != nil {
		return 0, nil, nil, err
	}
	oqs.InstallCustomRandomBytes(func(out []byte) { drbg.Fill(out) })
	pk, sk, genErr := GenerateKeypair(algID)
	// Switch back is mandatory and asserted: a failed switch-back is
	// fatal — do not continue with the deterministic stream installed.
	if swErr := oqs.SwitchRandomBytes("system"); swErr != nil {
		return 0, nil, nil, fmt.Errorf("crypto: switch back to system RNG failed: %w", swErr)
	}
	if genErr != nil {
		return 0, nil, nil, genErr
	}
	return algID, pk, sk, nil
}

// DerivePublicKeyFromMaster recomputes a public key from the master seed
// only (recompute helper).
func DerivePublicKeyFromMaster(masterSeed []byte, keyType byte, seq uint32) ([]byte, error) {
	_, pk, _, err := DeriveKeypair(masterSeed, keyType, seq)
	return pk, err
}
