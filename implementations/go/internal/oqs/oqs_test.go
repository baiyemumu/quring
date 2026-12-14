package oqs_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"qam-node-go/internal/oqs"
)

// pythonVectors are fixtures produced by the Python node
// (qam_node.crypto.keys, liboqs-python 0.16.0.2 / liboqs 0.16.0) with the
// draft A.5 test message. They prove the Go binding verifies signatures
// made by the Python implementation — the interop direction D-1 depends
// on. Regenerate with: python3 scripts/gen_python_vectors.py (see
// testdata/README.md). The reverse direction (Python verifies a Go-made
// signature) is checked by cmd/oqs-xcheck + scripts/xcheck_python.py.
type pythonVector struct {
	Alg string `json:"alg"`
	Ctx string `json:"ctx"`
	Msg string `json:"msg"`
	PK  string `json:"pk"`
	SK  string `json:"sk"`
	Sig string `json:"sig"`
}

func loadPythonVectors(t *testing.T) map[string]pythonVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_vectors.json"))
	if err != nil {
		t.Fatalf("read python_vectors.json: %v", err)
	}
	var vecs map[string]pythonVector
	if err := json.Unmarshal(raw, &vecs); err != nil {
		t.Fatalf("parse python_vectors.json: %v", err)
	}
	return vecs
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func TestVersion(t *testing.T) {
	v := oqs.Version()
	if v != "0.16.0" {
		t.Fatalf("liboqs version = %q, want 0.16.0 (Python side pins liboqs 0.16.0)", v)
	}
	t.Logf("liboqs version %s", v)
}

func TestIsEnabled(t *testing.T) {
	for _, alg := range []string{oqs.AlgMLDSA65, oqs.AlgSLHDSASHAKE192s} {
		if !oqs.IsEnabled(alg) {
			t.Fatalf("%s not enabled in this liboqs build", alg)
		}
	}
	if oqs.IsEnabled("NO-SUCH-ALG") {
		t.Fatalf("bogus algorithm reported enabled")
	}
}

func TestLengths(t *testing.T) {
	pk, sk, sig, err := oqs.Lengths(oqs.AlgMLDSA65)
	if err != nil || pk != 1952 || sk != 4032 || sig != 3309 {
		t.Fatalf("ML-DSA-65 lengths = %d/%d/%d, err %v; want 1952/4032/3309", pk, sk, sig, err)
	}
	pk, sk, sig, err = oqs.Lengths(oqs.AlgSLHDSASHAKE192s)
	if err != nil || pk != 48 || sk != 96 || sig != 16224 {
		t.Fatalf("SLH-DSA-SHAKE-192s lengths = %d/%d/%d, err %v; want 48/96/16224", pk, sk, sig, err)
	}
	if _, _, _, err := oqs.Lengths("NO-SUCH-ALG"); !errors.Is(err, oqs.ErrUnknownAlg) {
		t.Fatalf("unknown alg error = %v, want ErrUnknownAlg", err)
	}
}

// roundTrip exercises keygen -> sign -> verify, plus the failure modes
// the consensus layer relies on: wrong ctx fails, tampered message fails,
// wrong-length keys/signatures are structural errors.
func roundTrip(t *testing.T, alg, ctx string) {
	t.Helper()
	pk, sk, err := oqs.GenerateKeypair(alg)
	if err != nil {
		t.Fatalf("GenerateKeypair(%s): %v", alg, err)
	}
	pkLen, skLen, sigLen, _ := oqs.Lengths(alg)
	if len(pk) != pkLen || len(sk) != skLen {
		t.Fatalf("%s key lengths = %d/%d, want %d/%d", alg, len(pk), len(sk), pkLen, skLen)
	}
	msg := []byte("QAM-v6-test-message")
	sig, err := oqs.Sign(alg, sk, msg, []byte(ctx))
	if err != nil {
		t.Fatalf("Sign(%s): %v", alg, err)
	}
	if len(sig) != sigLen {
		t.Fatalf("%s signature length = %d, want %d", alg, len(sig), sigLen)
	}
	ok, err := oqs.Verify(alg, pk, msg, sig, []byte(ctx))
	if err != nil || !ok {
		t.Fatalf("Verify(%s) own signature: ok=%v err=%v", alg, ok, err)
	}
	// Wrong ctx must fail (not error).
	ok, err = oqs.Verify(alg, pk, msg, sig, []byte(ctx+"-wrong"))
	if err != nil || ok {
		t.Fatalf("Verify(%s) wrong ctx: ok=%v err=%v, want false/nil", alg, ok, err)
	}
	// Tampered message must fail.
	bad := bytes.Clone(msg)
	bad[0] ^= 0x01
	ok, err = oqs.Verify(alg, pk, bad, sig, []byte(ctx))
	if err != nil || ok {
		t.Fatalf("Verify(%s) tampered msg: ok=%v err=%v, want false/nil", alg, ok, err)
	}
	// Wrong-length key / signature are structural errors.
	if _, err := oqs.Verify(alg, pk[:len(pk)-1], msg, sig, []byte(ctx)); !errors.Is(err, oqs.ErrBadLength) {
		t.Fatalf("Verify(%s) short pk: err=%v, want ErrBadLength", alg, err)
	}
	if _, err := oqs.Verify(alg, pk, msg, sig[:len(sig)-1], []byte(ctx)); !errors.Is(err, oqs.ErrBadLength) {
		t.Fatalf("Verify(%s) short sig: err=%v, want ErrBadLength", alg, err)
	}
	if _, err := oqs.Sign(alg, sk[:len(sk)-1], msg, []byte(ctx)); !errors.Is(err, oqs.ErrBadLength) {
		t.Fatalf("Sign(%s) short sk: err=%v, want ErrBadLength", alg, err)
	}
	// ctx > 255 bytes is a structural error (FIPS 204/205 limit).
	longCtx := bytes.Repeat([]byte("x"), 256)
	if _, err := oqs.Sign(alg, sk, msg, longCtx); !errors.Is(err, oqs.ErrContextTooLong) {
		t.Fatalf("Sign(%s) 256-byte ctx: err=%v, want ErrContextTooLong", alg, err)
	}
}

func TestMLDSA65RoundTrip(t *testing.T) {
	roundTrip(t, oqs.AlgMLDSA65, "QAM/v6/tx")
}

func TestSLHDSASHAKE192sRoundTrip(t *testing.T) {
	roundTrip(t, oqs.AlgSLHDSASHAKE192s, "QAM/v7/nodeid-v2")
}

// TestVerifyPythonSignatures: the Go binding must verify signatures the
// Python node produced with the same liboqs 0.16.0. This is the
// cross-implementation direction D-1 depends on.
func TestVerifyPythonSignatures(t *testing.T) {
	vecs := loadPythonVectors(t)
	for _, name := range []string{"ml-dsa-65", "slh-dsa-shake-192s"} {
		v := vecs[name]
		ok, err := oqs.Verify(v.Alg, mustHex(t, v.PK), []byte(v.Msg),
			mustHex(t, v.Sig), []byte(v.Ctx))
		if err != nil {
			t.Fatalf("Verify Python %s sig: err=%v", name, err)
		}
		if !ok {
			t.Fatalf("Go binding REJECTED a valid Python-made %s signature", name)
		}
		t.Logf("Python-made %s signature verified by Go binding", name)
	}
}
