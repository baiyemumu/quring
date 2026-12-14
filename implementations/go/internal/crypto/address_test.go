// A.5 address vectors + Bech32m (draft §2.1/§2.2 item 4, F278).
//
// Synthetic public keys (A.5 definitions):
//
//	ML-DSA-65 synthetic pk, 1,952 B: byte i = (7i+1) mod 256.
//	SLH-DSA-SHAKE-192s synthetic pk, 48 B: byte i = (13i+5) mod 256.
//
// Expected digests / addresses are copied from draft A.5 (and Python
// tests/test_address.py), not computed by the code under test.
package crypto

import (
	"encoding/hex"
	"testing"
)

func synthMLPK() []byte {
	b := make([]byte, 1952)
	for i := range b {
		b[i] = byte((7*i + 1) % 256)
	}
	return b
}

func synthSLHPK() []byte {
	b := make([]byte, 48)
	for i := range b {
		b[i] = byte((13*i + 5) % 256)
	}
	return b
}

func TestSyntheticKeysMatchA5Definition(t *testing.T) {
	if got := hex.EncodeToString(synthMLPK()[:16]); got != "01080f161d242b323940474e555c636a" {
		t.Fatalf("ML synthetic pk prefix = %s", got)
	}
	if got := hex.EncodeToString(synthSLHPK()[:16]); got != "05121f2c394653606d7a8794a1aebbc8" {
		t.Fatalf("SLH synthetic pk prefix = %s", got)
	}
}

// algID -> (digest hex, address)
var expectedAddr = map[byte][2]string{
	0x01: {"b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d",
		"qm11k3cpvrxf0lrxc8nlydg0fmjsrrh4mlgmlcyyglpf8mzk0mkw8uwsc79kyf"},
	0x02: {"94018b9eb741a01323f28c8b6feafc5e7dcf11d817d7045ffc268c4ddb0cc383",
		"qm11jsqch84hgxspxglj3j9kl6hute7u7ywczltsghluy6xymkcvcwpsajgrq3"},
	0x04: {"6c10231ec30be14c18fd19cf5e1f7993756f5104869c707a52206ab3eaf8b766",
		"qm11dsgzx8krp0s5cx8ar884u8mejd6k75gys6w8q7jjyp4t86hckanqewct62"},
	0x07: {"6b9d7b520ed68955fa00da91a809a947071b48b3361a33c001d010d0f28fab52",
		"qm11dwwhk5sw66y4t7sqm2g6szdfgur3kj9nxcdr8sqp6qgdpu504dfqf0pv2d"},
}

func TestA5Address0x01(t *testing.T) {
	pair := expectedAddr[0x01]
	digest, expected := pair[0], pair[1]
	got, err := AddressDigest(0x01, synthMLPK())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != digest {
		t.Errorf("0x01 digest = %x, want %s", got, digest)
	}
	addr, err := Address(0x01, synthMLPK())
	if err != nil {
		t.Fatal(err)
	}
	if addr != expected {
		t.Errorf("0x01 address = %s, want %s", addr, expected)
	}
}

func TestA5Address0x02(t *testing.T) {
	pair := expectedAddr[0x02]
	digest, expected := pair[0], pair[1]
	got, err := AddressDigest(0x02, synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != digest {
		t.Errorf("0x02 digest = %x, want %s", got, digest)
	}
	addr, err := Address(0x02, synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	if addr != expected {
		t.Errorf("0x02 address = %s, want %s", addr, expected)
	}
}

func TestA5Address0x04Dual(t *testing.T) {
	pair := expectedAddr[0x04]
	digest, expected := pair[0], pair[1]
	got, err := AddressDigest04(synthMLPK(), synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != digest {
		t.Errorf("0x04 digest = %x, want %s", got, digest)
	}
	addr, err := Address04(synthMLPK(), synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	if addr != expected {
		t.Errorf("0x04 address = %s, want %s", addr, expected)
	}
}

func TestA5Address0x07(t *testing.T) {
	pair := expectedAddr[0x07]
	digest, expected := pair[0], pair[1]
	got, err := AddressDigest(0x07, synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != digest {
		t.Errorf("0x07 digest = %x, want %s", got, digest)
	}
	addr, err := Address(0x07, synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	if addr != expected {
		t.Errorf("0x07 address = %s, want %s", addr, expected)
	}
}

func Test0x04DigestOrderMatters(t *testing.T) {
	// ML-first is the fixed order (F278 step ①); SLH-first must differ.
	got, err := AddressDigest04(synthMLPK(), synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	reversed := sha3_256(append(append([]byte{0x04}, synthSLHPK()...), synthMLPK()...))
	if hex.EncodeToString(got) == hex.EncodeToString(reversed) {
		t.Error("0x04 digest equals SLH-first digest (order not committed)")
	}
}

func Test0x01And0x04DifferForSameMLKey(t *testing.T) {
	// Same ML public key, different alg_id -> different address (draft
	// §2.2 item 4: algorithm-substitution attack closed at consensus layer).
	a, err := Address(0x01, synthMLPK())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Address04(synthMLPK(), synthSLHPK())
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("0x01 and 0x04 addresses collide for the same ML key")
	}
}

func TestBech32mBIP350Vectors(t *testing.T) {
	// BIP-350: 'A1LQFN3A' is valid Bech32m; 'A12UEL5L' is valid Bech32
	// (const 1) and must FAIL as Bech32m.
	if _, _, err := Bech32mVerify("A1LQFN3A"); err != nil {
		t.Errorf("A1LQFN3A rejected as Bech32m: %v", err)
	}
	if _, _, err := Bech32mVerify("a1lqfn3a"); err != nil {
		t.Errorf("a1lqfn3a rejected as Bech32m: %v", err)
	}
	if _, _, err := Bech32mVerify("A12UEL5L"); err == nil {
		t.Error("A12UEL5L accepted as Bech32m (it is Bech32-only)")
	}
}

func TestBech32mRoundTripAllA5Addresses(t *testing.T) {
	for algID, pair := range expectedAddr {
		digest, expected := pair[0], pair[1]
		got, err := DigestToBytes(expected)
		if err != nil {
			t.Fatalf("DigestToBytes(%s): %v", expected, err)
		}
		if hex.EncodeToString(got) != digest {
			t.Errorf("round-trip digest for 0x%02x = %x, want %s", algID, got, digest)
		}
		hrp, _, err := Bech32mVerify(expected)
		if err != nil {
			t.Fatalf("Bech32mVerify(%s): %v", expected, err)
		}
		if hrp != "qm1" {
			t.Errorf("hrp = %q, want qm1", hrp)
		}
		if len(expected) < 4 || expected[:4] != "qm11" {
			t.Errorf("address %s does not start with qm11", expected)
		}
	}
}

func TestHRPQMIsNotTheA5Address(t *testing.T) {
	// Regression guard (MVP wallet): HRP "qm" gives a different checksum
	// and is NOT the A.5 address.
	digest := mustHexBytes(t, expectedAddr[0x01][0])
	data5 := convertBits(digest, 8, 5, true)
	wrong := Bech32mEncode("qm", data5)
	if wrong == expectedAddr[0x01][1] {
		t.Error("HRP qm produced the A.5 address")
	}
	if _, err := DigestToBytes(wrong); err == nil {
		t.Error("HRP qm address accepted by DigestToBytes")
	}
}

func TestAddressRejectsWrongLengthKeys(t *testing.T) {
	if _, err := Address(0x01, make([]byte, 48)); err == nil {
		t.Error("ML address accepted a 48-byte key")
	}
	if _, err := Address(0x02, make([]byte, 1952)); err == nil {
		t.Error("SLH address accepted a 1952-byte key")
	}
	if _, err := Address04(synthMLPK(), make([]byte, 1952)); err == nil {
		t.Error("0x04 accepted a 1952-byte SLH key")
	}
	if _, err := Address(0x09, synthMLPK()); err == nil {
		t.Error("unknown alg_id 0x09 accepted")
	}
	if _, err := AddressFromDigest(make([]byte, 31)); err == nil {
		t.Error("31-byte digest accepted")
	}
}
