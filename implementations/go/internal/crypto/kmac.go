// KMAC256 (SP 800-185) and QAM key derivation.
//
// Draft: v7.14 §2.2 item 3 (key derivation) and F232 (drbg_seed).
// Python counterpart: qam_node/crypto/kmac.py — this file is a line-by-line
// port; the same input must produce the same output byte-for-byte.
//
// Key derivation (draft §2.2 item 3):
//
//	key_material = KMAC256(key=master_seed,
//	    message = key_type || uint32le(seq),
//	    customization = "QAM/v6/key-derivation", L)
//	L=32 for ML-DSA-65 types (0x01, 0x03); L=72 for SLH-DSA types
//	(0x02, 0x05, 0x06, 0x07). 72 B is the key-generation INPUT
//	(SK.seed 24 + SK.prf 24 + PK.seed 24); the SLH private key is 96 B
//	(PK.root 24 B is derived by key generation, F236). L=96 would produce
//	an INVALID keypair — never recompute the A.5 L=72 vectors at L=96.
//
// drbg_seed (F232, F281):
//
//	drbg_seed(type, seq) = KMAC256(key_material(type, seq),
//	    type || uint32le(seq), L=48, S="QAM/v7/drbg-seed")
//
// The sponge is Go's standard-library crypto/sha3 cSHAKE256 (N="KMAC").
// The SP 800-185 encodings (left_encode / right_encode / encode_string /
// bytepad) are implemented here to match kmac.py exactly.
package crypto

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
)

// Customization strings (draft §2.2 item 3, F232).
const (
	// CustomKeyDerivation is the KMAC customization string for key_material.
	CustomKeyDerivation = "QAM/v6/key-derivation"
	// CustomDRBGSeed is the KMAC customization string for drbg_seed.
	CustomDRBGSeed = "QAM/v7/drbg-seed"
)

// Test master seeds (draft A.5, definitions only — never use for real keys).
var (
	// SeedA is the hot-funds master seed (test): bytes 0x00..0x1f.
	SeedA = rangeSeed(0)
	// SeedB is the cold-funds master seed (test): bytes 0x20..0x3f.
	SeedB = rangeSeed(32)
	// SeedC is the node-identity master seed (test): bytes 0x40..0x5f.
	SeedC = rangeSeed(64)
)

func rangeSeed(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// KeyFamily is the signature family a key type belongs to.
type KeyFamily string

const (
	// FamilyMLDSA is ML-DSA-65.
	FamilyMLDSA KeyFamily = "ml"
	// FamilySLHDSA is SLH-DSA-SHAKE-192s.
	FamilySLHDSA KeyFamily = "slh"
)

// KeyType describes one key type: its test master seed, the key_material
// length L, and its family. Families: "ml" = ML-DSA-65, "slh" =
// SLH-DSA-SHAKE-192s.
type KeyType struct {
	Seed   []byte
	OutLen int
	Family KeyFamily
}

// KeyTypes maps key_type -> KeyType (draft §2.2 item 3).
var KeyTypes = map[byte]KeyType{
	0x01: {Seed: SeedA, OutLen: 32, Family: FamilyMLDSA},  // hot wallet
	0x02: {Seed: SeedB, OutLen: 72, Family: FamilySLHDSA}, // cold wallet
	0x03: {Seed: SeedC, OutLen: 32, Family: FamilyMLDSA},  // node identity v1
	0x05: {Seed: SeedC, OutLen: 72, Family: FamilySLHDSA}, // node identity v2
	0x06: {Seed: SeedA, OutLen: 72, Family: FamilySLHDSA}, // dual-address (0x04) SLH half
	0x07: {Seed: SeedA, OutLen: 72, Family: FamilySLHDSA}, // hot SLH single-sign
}

// leftEncode encodes a non-negative integer as a length-prefixed
// big-endian byte string (SP 800-185 §2.3.1). x==0 encodes as a single
// zero byte.
func leftEncode(x int) []byte {
	if x == 0 {
		return []byte{1, 0}
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(x))
	i := 0
	for i < 7 && b[i] == 0 {
		i++
	}
	body := b[i:]
	out := make([]byte, 1+len(body))
	out[0] = byte(len(body))
	copy(out[1:], body)
	return out
}

// rightEncode encodes a non-negative integer as a big-endian byte string
// with a length suffix (SP 800-185 §2.3.2). x==0 encodes as a single zero
// byte followed by length 1.
func rightEncode(x int) []byte {
	if x == 0 {
		return []byte{0, 1}
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(x))
	i := 0
	for i < 7 && b[i] == 0 {
		i++
	}
	body := b[i:]
	out := make([]byte, len(body)+1)
	copy(out, body)
	out[len(body)] = byte(len(body))
	return out
}

// encodeString encodes a byte string as left_encode(bitlen) || s
// (SP 800-185 §2.3.3).
func encodeString(s []byte) []byte {
	out := leftEncode(len(s) * 8)
	return append(out, s...)
}

// bytepad pads x to a multiple of w bytes after a left_encode(w) prefix
// (SP 800-185 §2.3.4).
func bytepad(x []byte, w int) []byte {
	z := append(leftEncode(w), x...)
	if r := len(z) % w; r != 0 {
		z = append(z, make([]byte, w-r)...)
	}
	return z
}

// KMAC256 computes KMAC256 per SP 800-185: cSHAKE256 with function name
// "KMAC" and customization string custom, over
// bytepad(encode_string(key), 136) || msg || right_encode(outLen*8).
// outLen is the output length in bytes.
func KMAC256(key, msg []byte, outLen int, custom []byte) []byte {
	h := sha3.NewCSHAKE256([]byte("KMAC"), custom)
	_, _ = h.Write(bytepad(encodeString(key), 136))
	_, _ = h.Write(msg)
	_, _ = h.Write(rightEncode(outLen * 8))
	out := make([]byte, outLen)
	_, _ = h.Read(out)
	return out
}

// DeriveKeyMaterial derives key_material from a master seed (draft §2.2
// item 3). L is fixed by keyType (32 for 0x01/0x03, 72 for
// 0x02/0x05/0x06/0x07); the caller does not choose L. masterSeed must be
// 32 bytes.
func DeriveKeyMaterial(masterSeed []byte, keyType byte, seq uint32) ([]byte, error) {
	if len(masterSeed) != 32 {
		return nil, fmt.Errorf("crypto: master seed must be 32 bytes, got %d", len(masterSeed))
	}
	kt, ok := KeyTypes[keyType]
	if !ok {
		return nil, fmt.Errorf("crypto: unknown key type: %#x", keyType)
	}
	msg := make([]byte, 5)
	msg[0] = keyType
	binary.LittleEndian.PutUint32(msg[1:], seq)
	return KMAC256(masterSeed, msg, kt.OutLen, []byte(CustomKeyDerivation)), nil
}

// DeriveDRBGSeed derives drbg_seed(type, seq) from key_material
// (F232/F281): KMAC256(key_material, type || uint32le(seq), L=48,
// S="QAM/v7/drbg-seed").
func DeriveDRBGSeed(keyMaterial []byte, keyType byte, seq uint32) ([]byte, error) {
	if _, ok := KeyTypes[keyType]; !ok {
		return nil, fmt.Errorf("crypto: unknown key type: %#x", keyType)
	}
	msg := make([]byte, 5)
	msg[0] = keyType
	binary.LittleEndian.PutUint32(msg[1:], seq)
	return KMAC256(keyMaterial, msg, 48, []byte(CustomDRBGSeed)), nil
}

// DeriveDRBGSeedFromMaster derives key_material then drbg_seed in one
// call, from the master seed only.
func DeriveDRBGSeedFromMaster(masterSeed []byte, keyType byte, seq uint32) ([]byte, error) {
	km, err := DeriveKeyMaterial(masterSeed, keyType, seq)
	if err != nil {
		return nil, err
	}
	return DeriveDRBGSeed(km, keyType, seq)
}
