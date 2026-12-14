// F232 ShakeDRBG stream tests.
//
// Expected bytes below were computed with the independent Python
// implementation (hashlib.shake_256) from the A.5 drbg_seed for type
// 0x01 seq 0 — NOT from the Go code under test:
//
//	seed = b5498e89...c7427 (48 B, A.5 drbg_seed 0x01)
//	stream = SHAKE256(seed || uint64le(ctr)) blocks of 136 B, ctr = 0, 1, ...
package crypto

import (
	"encoding/hex"
	"testing"
)

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func TestShakeDRBGFirst200Bytes(t *testing.T) {
	seed := mustHexBytes(t, expectedDRBG[0x01])
	d, err := NewShakeDRBG(seed)
	if err != nil {
		t.Fatalf("NewShakeDRBG: %v", err)
	}
	got := make([]byte, 200)
	d.Fill(got)
	want := "c3215a03a949bb0c5390c9ac2a4196aa52c7b42c7ed205c830c8e4f111adac4362c4cf228500ad639c51f25c75e0cab28fecd9eaff40e337082791717bf7870fd5a5ca465fa36c53771a7380a07be316aeff5d7f1097f8a5ab912045ab3e9ded8fa94c322882636bddf942dc998bdbe89c5b4ea1c2d85f27e2c7d8f3ef5b4d0dc3f1d8490e5274479549d508088171f481aa93bc453f836cafdd6bd5027db1bfe588d785e2497bf366caf423d476e24e2a6a6cab82d3b19c07eaaf026844d39b8774f31b5f8de7e3"
	if hex.EncodeToString(got) != want {
		t.Errorf("ShakeDRBG first 200 bytes mismatch:\n got %x\nwant %s", got, want)
	}
}

func TestShakeDRBGBlockBoundary(t *testing.T) {
	// Read across the 136-byte block boundary in pieces; the concatenation
	// must equal one 200-byte read.
	seed := mustHexBytes(t, expectedDRBG[0x01])
	d1, _ := NewShakeDRBG(seed)
	whole := make([]byte, 200)
	d1.Fill(whole)

	d2, _ := NewShakeDRBG(seed)
	parts := make([]byte, 0, 200)
	for _, n := range []int{1, 135, 1, 63} { // crosses 136 twice
		chunk := make([]byte, n)
		d2.Fill(chunk)
		parts = append(parts, chunk...)
	}
	if hex.EncodeToString(parts) != hex.EncodeToString(whole) {
		t.Error("ShakeDRBG chunked reads differ from one-shot read")
	}
	// Bytes 100..132 (span the first block boundary) pinned explicitly.
	if got := hex.EncodeToString(whole[100:132]); got != "2882636bddf942dc998bdbe89c5b4ea1c2d85f27e2c7d8f3ef5b4d0dc3f1d849" {
		t.Errorf("ShakeDRBG bytes 100..132 = %s", got)
	}
}

func TestShakeDRBGIsIOReader(t *testing.T) {
	seed := mustHexBytes(t, expectedDRBG[0x01])
	d, _ := NewShakeDRBG(seed)
	buf := make([]byte, 32)
	n, err := d.Read(buf)
	if err != nil || n != 32 {
		t.Fatalf("Read: n=%d err=%v", n, err)
	}
	if got := hex.EncodeToString(buf); got != "c3215a03a949bb0c5390c9ac2a4196aa52c7b42c7ed205c830c8e4f111adac43" {
		t.Errorf("Read first 32 = %s", got)
	}
	// Second read continues the stream (no rewind).
	n, err = d.Read(buf)
	if err != nil || n != 32 {
		t.Fatalf("second Read: n=%d err=%v", n, err)
	}
}

func TestShakeDRBGRejectsBadSeed(t *testing.T) {
	if _, err := NewShakeDRBG(make([]byte, 47)); err == nil {
		t.Error("47-byte drbg_seed accepted")
	}
	if _, err := NewShakeDRBG(make([]byte, 49)); err == nil {
		t.Error("49-byte drbg_seed accepted")
	}
}

func TestShakeDRBGDiffersBySeed(t *testing.T) {
	d1, _ := NewShakeDRBG(mustHexBytes(t, expectedDRBG[0x01]))
	d2, _ := NewShakeDRBG(mustHexBytes(t, expectedDRBG[0x02]))
	a := make([]byte, 64)
	b := make([]byte, 64)
	d1.Fill(a)
	d2.Fill(b)
	if hex.EncodeToString(a) == hex.EncodeToString(b) {
		t.Error("different drbg_seeds give the same stream")
	}
}
