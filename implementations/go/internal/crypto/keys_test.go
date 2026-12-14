// ctx table, M' construction, dual message, coinbase matrix tests.
//
// Sources: draft v7.14 §2.2 items 1–2 (19-item ctx table, F237/F295),
// Appendix A.5 M' worked example; Python tests/test_keys_roundtrip.py
// (ctx lengths) and qam_node/crypto/keys.py.
package crypto

import (
	"encoding/hex"
	"testing"
)

func TestCtxTableHas19Entries(t *testing.T) {
	if len(CtxTable) != 19 {
		t.Fatalf("ctx table has %d entries, want 19", len(CtxTable))
	}
	seen := map[string]bool{}
	for _, e := range CtxTable {
		if seen[e.Name] {
			t.Errorf("duplicate ctx name %q", e.Name)
		}
		seen[e.Name] = true
		if len(e.Ctx) > 255 {
			t.Errorf("ctx %q is %d bytes (>255)", e.Name, len(e.Ctx))
		}
	}
}

func TestCtxLengths(t *testing.T) {
	// Lengths rechecked against the draft (F70, F295): nodeid-v2 is 16,
	// idbind is 13, announce is 15 (not 14).
	want := map[string]int{
		"tx": 9, "dual-tx": 14, "nodeid-v2": 16, "p2p-slh": 14,
		"idbind": 13, "unauth-decl": 18, "release": 14, "announce": 15,
		"coinbase": 15, "coinbase-slh": 19, "nodeid": 13, "cold-tx": 14,
		"hot-slh-tx": 17, "keymgmt": 14, "tls-ann": 14, "decision": 15,
		"l3-signal": 16, "testnet-tx": 17, "p2p": 10,
	}
	for name, wantLen := range want {
		ctx, _, err := CtxByName(name)
		if err != nil {
			t.Fatalf("CtxByName(%q): %v", name, err)
		}
		if len(ctx) != wantLen {
			t.Errorf("ctx %q len = %d, want %d", name, len(ctx), wantLen)
		}
	}
	if _, _, err := CtxByName("no-such-ctx"); err == nil {
		t.Error("unknown ctx name accepted")
	}
}

func TestCtxTableAlgIDs(t *testing.T) {
	// ML-DSA ctx set and SLH-DSA ctx set, per keys.py CTX_TABLE.
	ml := map[string]bool{"tx": true, "idbind": true, "coinbase": true,
		"nodeid": true, "testnet-tx": true, "p2p": true}
	for _, e := range CtxTable {
		if e.Name == "dual-tx" {
			if e.AlgID != AlgDual {
				t.Errorf("dual-tx alg = %#x, want 0x04", e.AlgID)
			}
			continue
		}
		if ml[e.Name] {
			if e.AlgID != AlgMLDSA65 {
				t.Errorf("ctx %q alg = %#x, want ML-DSA-65 (0x01)", e.Name, e.AlgID)
			}
		} else if e.AlgID != AlgSLHDSA {
			t.Errorf("ctx %q alg = %#x, want SLH-DSA (0x02)", e.Name, e.AlgID)
		}
	}
}

func TestBuildMPrimeA5Example(t *testing.T) {
	// A.5 worked example (draft :2229): ctx QAM/v6/tx, M =
	// QAM-v6-test-message.
	// M' = 0x00 || len(ctx)=9 (1 byte) || ctx || M.
	got, err := BuildMPrime([]byte("QAM/v6/tx"), []byte("QAM-v6-test-message"))
	if err != nil {
		t.Fatal(err)
	}
	want := "000951414d2f76362f747851414d2d76362d746573742d6d657373616765"
	if hex.EncodeToString(got) != want {
		t.Errorf("M' = %x, want %s", got, want)
	}
}

func TestBuildMPrimeRejectsLongCtx(t *testing.T) {
	if _, err := BuildMPrime(make([]byte, 256), []byte("m")); err == nil {
		t.Error("256-byte ctx accepted")
	}
}

func TestChainFingerprints(t *testing.T) {
	if got := hex.EncodeToString(ChainFingerprintMainnet); got != "21d6db1009755ae2ed3916c6faabb9ea33c246c1bbdc295f7008a161bb8484a9" {
		t.Errorf("mainnet fingerprint = %s", got)
	}
	if got := hex.EncodeToString(ChainFingerprintTestnet); got != "3466b0fe4a3c468db71679826f5c5aa924b3cbe4f16966893f8d50b331e456c8" {
		t.Errorf("testnet fingerprint = %s", got)
	}
	if len(ChainFingerprintMainnet) != 32 || len(ChainFingerprintTestnet) != 32 {
		t.Error("fingerprint is not 32 bytes")
	}
}

func TestDualMessageLayout(t *testing.T) {
	fp := ChainFingerprintMainnet
	body := []byte("tx-body")
	got := DualMessage(fp, body)
	want := append(append(append([]byte{}, []byte("QAM/v7/dual-tx")...), 0x00), append(append([]byte{}, fp...), body...)...)
	if hex.EncodeToString(got) != hex.EncodeToString(want) {
		t.Errorf("M_dual = %x, want %x", got, want)
	}
	// The 0x00 separator byte sits exactly after the ctx string.
	if got[len("QAM/v7/dual-tx")] != 0x00 {
		t.Error("M_dual has no 0x00 separator after ctx")
	}
}

func TestCoinbaseMatrixBoundaries(t *testing.T) {
	cases := []struct {
		height int64
		alg    byte
		want   bool
	}{
		{1, AlgMLDSA65, true},
		{1, AlgSLHDSA, false},
		{HStart - 1, AlgMLDSA65, true},
		{HStart - 1, AlgSLHDSA, false},
		{HStart, AlgMLDSA65, true},
		{HStart, AlgSLHDSA, true},
		{HEnd - 1, AlgMLDSA65, true}, // C1 / C5 heights
		{HEnd - 1, AlgSLHDSA, true},
		{HEnd, AlgMLDSA65, false}, // C3: R-FREEZE
		{HEnd, AlgSLHDSA, true},   // C2 / C4 heights
		{HEnd + 1, AlgMLDSA65, false},
		{HEnd + 1, AlgSLHDSA, true},
	}
	for _, c := range cases {
		got, err := CoinbaseMatrixAccept(c.height, c.alg)
		if err != nil {
			t.Fatalf("height %d alg %#x: %v", c.height, c.alg, err)
		}
		if got != c.want {
			t.Errorf("matrix(h=%d, alg=%#x) = %v, want %v", c.height, c.alg, got, c.want)
		}
	}
	if _, err := CoinbaseMatrixAccept(0, AlgMLDSA65); err == nil {
		t.Error("genesis height 0 accepted (has no signature)")
	}
	if _, err := CoinbaseMatrixAccept(-1, AlgMLDSA65); err == nil {
		t.Error("negative height accepted")
	}
}

func TestCoinbaseMatrixConstants(t *testing.T) {
	if HStart != 126720 {
		t.Errorf("H_START = %d, want 126720", HStart)
	}
	if HEnd != 645120 {
		t.Errorf("H_END = %d, want 645120", HEnd)
	}
}

func TestAlgForKeyType(t *testing.T) {
	for _, kt := range []byte{0x01, 0x03} {
		alg, err := AlgForKeyType(kt)
		if err != nil || alg != AlgMLDSA65 {
			t.Errorf("key type %#x -> alg %#x, err %v", kt, alg, err)
		}
	}
	for _, kt := range []byte{0x02, 0x05, 0x06, 0x07} {
		alg, err := AlgForKeyType(kt)
		if err != nil || alg != AlgSLHDSA {
			t.Errorf("key type %#x -> alg %#x, err %v", kt, alg, err)
		}
	}
	if _, err := AlgForKeyType(0x04); err == nil {
		t.Error("key type 0x04 accepted (dual is an address, not a key type)")
	}
}

func TestVerifyForAddressRejectsUnknownAlg(t *testing.T) {
	if _, err := VerifyForAddress(0x09, []byte("m"), make([]byte, 3309), make([]byte, 1952), CtxTx); err == nil {
		t.Error("unknown address alg_id 0x09 accepted")
	}
}
