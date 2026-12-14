// Address derivation: 0x01 / 0x04 (+0x02/0x07) and Bech32m encoding.
//
// Draft: v7.14 §2.1/§2.2 item 4. Python counterpart:
// qam_node/crypto/address.py — ported line-by-line; same input must give
// the same address string byte-for-byte.
//
//	address digest = SHA3-256(alg_id || public_key)
//	  0x01: ML-DSA-65 pk (1,952 B)
//	  0x02: SLH-DSA-SHAKE-192s pk (48 B) — cold, offline only
//	  0x04: ML-DSA-65 pk (1,952 B) || SLH-DSA-SHAKE-192s pk (48 B), ML first
//	  0x07: SLH-DSA-SHAKE-192s pk (48 B) — hot single-sign
//	address = "qm1" + Bech32m(digest).
//
// The type byte does NOT enter the address string as a separate field —
// the digest commits to it, and the Bech32m human-readable part is
// literally "qm1", so rendered addresses start "qm11..." (HRP "qm1" +
// separator "1"). HRP "qm" gives a different checksum and FAILS the A.5
// vectors. The type byte is stored in the transaction output (draft §2.1
// output sum type) and is the authority at spend time; an address string
// alone does not carry the type.
package crypto

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"strings"
)

// Address algorithm identifiers (draft §2.1 output sum type).
const (
	// AlgMLDSA65 is the hot ML-DSA-65 single-sign address (0x01).
	AlgMLDSA65 byte = 0x01
	// AlgSLHDSA is the cold SLH-DSA-SHAKE-192s address (0x02).
	AlgSLHDSA byte = 0x02
	// AlgNodeID is the node-identity address (0x03).
	AlgNodeID byte = 0x03
	// AlgDual is the pre-committed dual-key address (0x04).
	AlgDual byte = 0x04
	// AlgHotSLH is the hot SLH-DSA-SHAKE-192s single-sign address (0x07).
	AlgHotSLH byte = 0x07
)

// AddressHRP is the Bech32m human-readable part — literally "qm1"
// (A.5 vectors pin this).
const AddressHRP = "qm1"

// SHA3-256 of data.
func sha3_256(data []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

// --- Bech32m (BIP-350) ---

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
const bech32mConst = 0x2BC830A3
const bech32Const = 1

func bech32Polymod(values []int) int {
	chk := 1
	gen := []int{0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3}
	for _, v := range values {
		b := chk >> 25
		chk = ((chk & 0x1FFFFFF) << 5) ^ v
		for i := 0; i < 5; i++ {
			if (b>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []int {
	out := make([]int, 0, 2*len(hrp)+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, int(hrp[i])>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, int(hrp[i])&31)
	}
	return out
}

// convertBits regroups data from fromBits-bit groups to toBits-bit groups.
// pad=true pads the last group; pad=false rejects non-zero padding and
// excess bits (BIP-173/350 semantics). Returns nil on invalid input.
func convertBits(data []byte, fromBits, toBits int, pad bool) []int {
	acc := 0
	bits := 0
	var ret []int
	maxv := (1 << toBits) - 1
	for _, value := range data {
		v := int(value)
		if v < 0 || (v>>fromBits) != 0 {
			return nil
		}
		acc = (acc << fromBits) | v
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, (acc>>bits)&maxv)
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, (acc<<(toBits-bits))&maxv)
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil
	}
	return ret
}

func bech32CreateChecksum(hrp string, data []int, specConst int) []int {
	values := append(append([]int{}, hrpExpand(hrp)...), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ specConst
	out := make([]int, 6)
	for i := 0; i < 6; i++ {
		out[i] = (polymod >> (5 * (5 - i))) & 31
	}
	return out
}

// Bech32mEncode encodes data5 (5-bit groups) as a Bech32m string.
func Bech32mEncode(hrp string, data5 []int) string {
	combined := append(append([]int{}, data5...), bech32CreateChecksum(hrp, data5, bech32mConst)...)
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range combined {
		sb.WriteByte(bech32Charset[d])
	}
	return sb.String()
}

// ErrInvalidAddress is returned when an address string is not a valid
// Bech32m qm1 address.
var ErrInvalidAddress = errors.New("crypto: invalid address")

// Bech32mVerify returns (hrp, data5 without checksum) if addr is a valid
// Bech32m string, else an error. Strings valid as Bech32 (const 1) but
// not Bech32m are rejected.
func Bech32mVerify(addr string) (string, []int, error) {
	if addr != strings.ToLower(addr) && addr != strings.ToUpper(addr) {
		return "", nil, ErrInvalidAddress
	}
	addr = strings.ToLower(addr)
	if len(addr) < 8 || len(addr) > 90 {
		return "", nil, ErrInvalidAddress
	}
	pos := strings.LastIndex(addr, "1")
	if pos < 1 || pos+7 > len(addr) {
		return "", nil, ErrInvalidAddress
	}
	hrp := addr[:pos]
	data := make([]int, 0, len(addr)-pos-1)
	for i := pos + 1; i < len(addr); i++ {
		d := strings.IndexByte(bech32Charset, addr[i])
		if d < 0 {
			return "", nil, ErrInvalidAddress
		}
		data = append(data, d)
	}
	chkInput := append(append([]int{}, hrpExpand(hrp)...), data...)
	if bech32Polymod(chkInput) != bech32mConst {
		return "", nil, ErrInvalidAddress
	}
	return hrp, data[:len(data)-6], nil
}

// --- address derivation ---

func checkPK(algID byte, publicKey []byte) error {
	want, ok := PublicKeyLen[algID]
	if !ok {
		return fmt.Errorf("crypto: unknown alg_id: %#x", algID)
	}
	if len(publicKey) != want {
		return fmt.Errorf("crypto: public key length %d != %d for alg_id %#x",
			len(publicKey), want, algID)
	}
	return nil
}

// AddressDigest returns the 32-byte digest SHA3-256(alg_id || public_key)
// for 0x01/0x02/0x07.
func AddressDigest(algID byte, publicKey []byte) ([]byte, error) {
	switch algID {
	case AlgMLDSA65, AlgSLHDSA, AlgHotSLH:
	default:
		return nil, fmt.Errorf("crypto: unknown single-key alg_id: %#x", algID)
	}
	checkID := algID
	if algID == AlgHotSLH {
		checkID = AlgSLHDSA
	}
	if err := checkPK(checkID, publicKey); err != nil {
		return nil, err
	}
	pre := make([]byte, 1+len(publicKey))
	pre[0] = algID
	copy(pre[1:], publicKey)
	return sha3_256(pre), nil
}

// AddressDigest04 returns the 0x04 dual-key digest (F278/R-DUAL-04 step ①
// commitment): SHA3-256(0x04 || ML-DSA pk 1,952 B || SLH-DSA pk 48 B),
// ML first. The digest commits to both public-key bytes; it does NOT
// commit to the derivation path.
func AddressDigest04(mlPublicKey, slhPublicKey []byte) ([]byte, error) {
	if err := checkPK(AlgMLDSA65, mlPublicKey); err != nil {
		return nil, err
	}
	if err := checkPK(AlgSLHDSA, slhPublicKey); err != nil {
		return nil, err
	}
	pre := make([]byte, 1+len(mlPublicKey)+len(slhPublicKey))
	pre[0] = AlgDual
	copy(pre[1:], mlPublicKey)
	copy(pre[1+len(mlPublicKey):], slhPublicKey)
	return sha3_256(pre), nil
}

// AddressFromDigest renders a 32-byte digest as "qm1" + Bech32m(digest).
func AddressFromDigest(digest []byte) (string, error) {
	if len(digest) != 32 {
		return "", fmt.Errorf("crypto: digest must be 32 bytes, got %d", len(digest))
	}
	data5 := convertBits(digest, 8, 5, true)
	return Bech32mEncode(AddressHRP, data5), nil
}

// Address returns the single-key address (0x01 / 0x02 / 0x07).
func Address(algID byte, publicKey []byte) (string, error) {
	digest, err := AddressDigest(algID, publicKey)
	if err != nil {
		return "", err
	}
	return AddressFromDigest(digest)
}

// Address04 returns the dual-key address (0x04).
func Address04(mlPublicKey, slhPublicKey []byte) (string, error) {
	digest, err := AddressDigest04(mlPublicKey, slhPublicKey)
	if err != nil {
		return "", err
	}
	return AddressFromDigest(digest)
}

// DigestToBytes decodes a qm1 address back to its 32-byte digest, or an
// error if the string is not a valid Bech32m qm1 address.
func DigestToBytes(addr string) ([]byte, error) {
	hrp, data5, err := Bech32mVerify(addr)
	if err != nil {
		return nil, err
	}
	if hrp != AddressHRP {
		return nil, ErrInvalidAddress
	}
	raw := convertBits(intsToBytes(data5), 5, 8, false)
	if raw == nil || len(raw) != 32 {
		return nil, ErrInvalidAddress
	}
	return intsToBytes(raw), nil
}

func intsToBytes(v []int) []byte {
	out := make([]byte, len(v))
	for i, x := range v {
		out[i] = byte(x)
	}
	return out
}
