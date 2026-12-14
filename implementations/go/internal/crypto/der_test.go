// DER reader tests.
//
// Fixtures are built inside the test with a minimal DER encoder (no
// OpenSSL needed — the local OpenSSL 3.0.13 cannot generate ML-DSA
// keys). Layouts mirror OpenSSL 3.5.10 output as documented in der.go
// and Python qam_node/crypto/keys.py.
package crypto

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// derLen encodes a DER length (short form < 128, long form otherwise).
func derLen(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var body []byte
	for v := n; v > 0; v >>= 8 {
		body = append([]byte{byte(v)}, body...)
	}
	return append([]byte{0x80 | byte(len(body))}, body...)
}

// derTLV wraps value in tag+length.
func derTLV(tag byte, value []byte) []byte {
	out := []byte{tag}
	out = append(out, derLen(len(value))...)
	return append(out, value...)
}

// derSeq wraps children in a SEQUENCE.
func derSeq(children ...[]byte) []byte {
	var body []byte
	for _, c := range children {
		body = append(body, c...)
	}
	return derTLV(0x30, body)
}

// mlDSA65OID is the ML-DSA-65 algorithm OID 2.16.840.1.101.3.4.3.18.
var mlDSA65OID = []byte{0x06, 0x0b, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11}

func TestDERToRawPublicKey(t *testing.T) {
	rawPK := synthMLPK()
	algID := derSeq(mlDSA65OID)
	bitString := derTLV(0x03, append([]byte{0x00}, rawPK...))
	spki := derSeq(algID, bitString)
	got, err := DERToRawPublicKey(spki)
	if err != nil {
		t.Fatalf("DERToRawPublicKey: %v", err)
	}
	if !bytes.Equal(got, rawPK) {
		t.Errorf("raw pk mismatch:\n got %x\nwant %x", got[:32], rawPK[:32])
	}
}

func TestDERToRawPublicKeyRejectsBadInput(t *testing.T) {
	rawPK := synthMLPK()
	algID := derSeq(mlDSA65OID)
	// Wrong length public key (48 B instead of 1952 B).
	bitString := derTLV(0x03, append([]byte{0x00}, make([]byte, 48)...))
	if _, err := DERToRawPublicKey(derSeq(algID, bitString)); err == nil {
		t.Error("48-byte public key accepted")
	}
	// Not a SEQUENCE.
	if _, err := DERToRawPublicKey([]byte{0x02, 0x01, 0x00}); err == nil {
		t.Error("non-SEQUENCE SPKI accepted")
	}
	// Truncated input.
	spki := derSeq(algID, derTLV(0x03, append([]byte{0x00}, rawPK...)))
	if _, err := DERToRawPublicKey(spki[:len(spki)-10]); err == nil {
		t.Error("truncated SPKI accepted")
	}
}

func TestPKCS8MLDSA65SecretKey(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	sk := make([]byte, 4032)
	for i := range sk {
		sk[i] = byte((3*i + 7) % 256)
	}
	inner := derSeq(derTLV(0x04, seed), derTLV(0x04, sk))
	algID := derSeq(mlDSA65OID)
	priv := derSeq(derTLV(0x02, []byte{0x00}), algID, derTLV(0x04, inner))
	pemBody := "-----BEGIN PRIVATE KEY-----\n" +
		chunk64(base64.StdEncoding.EncodeToString(priv)) +
		"-----END PRIVATE KEY-----\n"
	got, err := PKCS8MLDSA65SecretKey([]byte(pemBody))
	if err != nil {
		t.Fatalf("PKCS8MLDSA65SecretKey: %v", err)
	}
	if !bytes.Equal(got, sk) {
		t.Errorf("secret key mismatch:\n got %x\nwant %x", got[:32], sk[:32])
	}
}

func TestPKCS8RejectsBadInput(t *testing.T) {
	if _, err := PKCS8MLDSA65SecretKey([]byte("not a pem key")); err == nil {
		t.Error("non-PEM input accepted")
	}
	// Wrong inner secret-key length (96 B instead of 4032 B).
	seed := make([]byte, 32)
	inner := derSeq(derTLV(0x04, seed), derTLV(0x04, make([]byte, 96)))
	algID := derSeq(mlDSA65OID)
	priv := derSeq(derTLV(0x02, []byte{0x00}), algID, derTLV(0x04, inner))
	pemBody := "-----BEGIN PRIVATE KEY-----\n" +
		chunk64(base64.StdEncoding.EncodeToString(priv)) +
		"-----END PRIVATE KEY-----\n"
	if _, err := PKCS8MLDSA65SecretKey([]byte(pemBody)); err == nil {
		t.Error("96-byte inner secret key accepted")
	}
}

func chunk64(s string) string {
	var out string
	for len(s) > 64 {
		out += s[:64] + "\n"
		s = s[64:]
	}
	return out + s + "\n"
}
