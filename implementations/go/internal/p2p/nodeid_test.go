package p2p_test

import (
	"bytes"
	"crypto/sha512"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"qam-node-go/internal/p2p"
	"qam-node-go/internal/testutil"
)

// Synthetic transcript hashes for tests: deterministic 48-byte
// values standing in for a TLS session transcript hash. They prove
// the verify/dedup logic only, not production session binding.
func syntheticTranscriptHash(label string) []byte {
	sum := sha512.Sum384([]byte("synthetic NODEID transcript: " + label))
	return sum[:]
}

func buildWire(t *testing.T, nodeID, transcriptHash, sk []byte) []byte {
	t.Helper()
	wire, err := p2p.BuildNodeIDWire(testutil.FP, nodeID, transcriptHash, sk)
	if err != nil {
		t.Fatalf("BuildNodeIDWire: %v", err)
	}
	return wire
}

func TestBuildAndVerifyNodeIDWireRoundtrip(t *testing.T) {
	pk, sk := mustMLKeys(t)
	nodeID, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		t.Fatalf("node id: %v", err)
	}
	th := syntheticTranscriptHash("roundtrip")
	wire := buildWire(t, nodeID, th, sk)
	if len(wire) != p2p.NodeIDHeaderLen+3309 {
		t.Fatalf("wire len = %d, want %d", len(wire), p2p.NodeIDHeaderLen+3309)
	}
	if string(wire[:4]) != "QNID" || wire[4] != 1 {
		t.Fatalf("magic/version = %q/%d, want QNID/1", wire[:4], wire[4])
	}
	if !bytes.Equal(wire[5:37], testutil.FP) || !bytes.Equal(wire[37:69], nodeID) ||
		!bytes.Equal(wire[69:117], th) {
		t.Fatal("header fields must carry fingerprint / node_id / transcript_hash verbatim")
	}
	if reason := p2p.VerifyNodeIDWire(wire, testutil.FP, nodeID, pk, th); reason != "" {
		t.Fatalf("valid wire rejected: %s", reason)
	}
	// Build-side length errors.
	if _, err := p2p.BuildNodeIDWire(testutil.FP[:31], nodeID, th, sk); err == nil {
		t.Fatal("short fingerprint must fail build")
	}
	if _, err := p2p.BuildNodeIDWire(testutil.FP, nodeID[:31], th, sk); err == nil {
		t.Fatal("short node_id must fail build")
	}
	if _, err := p2p.BuildNodeIDWire(testutil.FP, nodeID, th[:47], sk); err == nil {
		t.Fatal("47-byte transcript_hash must fail build")
	}
	if _, err := p2p.BuildNodeIDWire(testutil.FP, nodeID, th, sk[:100]); err == nil {
		t.Fatal("short secret key must fail build")
	}
}

func TestVerifyNodeIDWireRejectsEveryCheck(t *testing.T) {
	pk, sk := mustMLKeys(t)
	pkOther, _ := mustMLKeys(t)
	nodeID, _ := p2p.NodeIDForPublicKey(pk)
	otherID, _ := p2p.NodeIDForPublicKey(pkOther)
	th := syntheticTranscriptHash("checks")
	wire := buildWire(t, nodeID, th, sk)

	mutate := func(f func(w []byte)) []byte {
		w := append([]byte(nil), wire...)
		f(w)
		return w
	}
	cases := []struct {
		name string
		wire []byte
		fp   []byte
		peer []byte
		pk   []byte
		th   []byte
		want string
	}{
		{"too short", wire[:100], testutil.FP, nodeID, pk, th, "too short"},
		{"bad magic", mutate(func(w []byte) { w[0] ^= 0x01 }), testutil.FP, nodeID, pk, th, "bad magic"},
		{"bad version", mutate(func(w []byte) { w[4] = 2 }), testutil.FP, nodeID, pk, th, "bad version"},
		{"truncated sig", wire[:len(wire)-1], testutil.FP, nodeID, pk, th, "length mismatch"},
		{"trailing byte", append(append([]byte(nil), wire...), 0x00), testutil.FP, nodeID, pk, th, "length mismatch"},
		{"wrong fingerprint", wire, syntheticTranscriptHash("fp")[:32], nodeID, pk, th, "chain fingerprint mismatch"},
		{"wrong peer node_id", wire, testutil.FP, otherID, pkOther, th, "node_id !="},
		{"pk does not hash to peer", wire, testutil.FP, nodeID, pkOther, th, "does not hash"},
		{"wrong transcript", wire, testutil.FP, nodeID, pk, syntheticTranscriptHash("other"), "transcript_hash !="},
		{"tampered signature", mutate(func(w []byte) { w[len(w)-1] ^= 0x01 }), testutil.FP, nodeID, pk, th, "signature invalid"},
		{"short expected transcript", wire, testutil.FP, nodeID, pk, th[:47], "must be 48 bytes"},
		{"short peer pk", wire, testutil.FP, nodeID, pk[:100], th, "1952"},
	}
	for _, c := range cases {
		if reason := p2p.VerifyNodeIDWire(c.wire, c.fp, c.peer, c.pk, c.th); !strings.Contains(reason, c.want) {
			t.Errorf("%s: reason = %q, want containing %q", c.name, reason, c.want)
		}
	}
}

func TestNodeIDSessionDedupProcessOrder(t *testing.T) {
	peer := bytes.Repeat([]byte{0x11}, 32)
	wireA := []byte("wire-A")
	wireB := []byte("wire-B")
	var d p2p.NodeIDSessionDedup // zero value must be usable
	verifyCalls := 0
	accept := func() string { verifyCalls++; return "" }

	// First delivery: miss -> verify -> accept + record.
	out, reason := d.Process("sess-1", peer, wireA, accept)
	if out != p2p.NodeIDAccepted || reason != "" {
		t.Fatalf("first = %v/%q, want accepted", out, reason)
	}
	if verifyCalls != 1 || d.Len() != 1 {
		t.Fatalf("verifyCalls=%d len=%d, want 1/1", verifyCalls, d.Len())
	}
	// Byte-identical repeat: duplicate, verify NOT run again.
	out, _ = d.Process("sess-1", peer, wireA, accept)
	if out != p2p.NodeIDDuplicate {
		t.Fatalf("repeat = %v, want duplicate", out)
	}
	if verifyCalls != 1 {
		t.Fatalf("duplicate must not re-verify; verifyCalls=%d, want 1", verifyCalls)
	}
	// A different accepted wire overwrites unconditionally (no seq).
	out, _ = d.Process("sess-1", peer, wireB, accept)
	if out != p2p.NodeIDAccepted || verifyCalls != 2 {
		t.Fatalf("overwrite = %v verifyCalls=%d, want accepted/2", out, verifyCalls)
	}
	// Honest boundary: the older wire is no longer the slot, so it
	// is verified again (dedup alone does not stop it).
	out, _ = d.Process("sess-1", peer, wireA, accept)
	if out != p2p.NodeIDAccepted || verifyCalls != 3 {
		t.Fatalf("older wire after overwrite = %v verifyCalls=%d, want accepted/3", out, verifyCalls)
	}
	if !d.IsDuplicate("sess-1", peer, wireA) || d.IsDuplicate("sess-1", peer, wireB) {
		t.Fatal("IsDuplicate must reflect only the most recently accepted wire")
	}
}

func TestNodeIDSessionDedupRejectedDoesNotOccupyOrOverwrite(t *testing.T) {
	peer := bytes.Repeat([]byte{0x22}, 32)
	wire := []byte("legit-wire")
	var d p2p.NodeIDSessionDedup
	reject := func() string { return "signature invalid (test)" }
	accept := func() string { return "" }

	// Rejected first: no slot; the same wire can still be accepted.
	out, reason := d.Process("sess-1", peer, wire, reject)
	if out != p2p.NodeIDRejected || reason == "" || d.Len() != 0 {
		t.Fatalf("rejected = %v/%q len=%d, want rejected/reason/0", out, reason, d.Len())
	}
	out, _ = d.Process("sess-1", peer, wire, accept)
	if out != p2p.NodeIDAccepted || d.Len() != 1 {
		t.Fatalf("after rejection = %v len=%d, want accepted/1", out, d.Len())
	}
	// A rejected different wire must not overwrite the slot.
	out, _ = d.Process("sess-1", peer, []byte("attacker-wire"), reject)
	if out != p2p.NodeIDRejected {
		t.Fatalf("attacker wire = %v, want rejected", out)
	}
	out, _ = d.Process("sess-1", peer, wire, accept)
	if out != p2p.NodeIDDuplicate {
		t.Fatalf("legit wire after rejected overwrite attempt = %v, want duplicate (slot intact)", out)
	}
	// Nil verify fails closed and records nothing.
	var d2 p2p.NodeIDSessionDedup
	out, _ = d2.Process("sess-1", peer, wire, nil)
	if out != p2p.NodeIDRejected || d2.Len() != 0 {
		t.Fatalf("nil verify = %v len=%d, want rejected/0", out, d2.Len())
	}
	// Invalid keys fail closed without calling verify.
	called := false
	spy := func() string { called = true; return "" }
	if out, _ := d2.Process("", peer, wire, spy); out != p2p.NodeIDRejected || called {
		t.Fatalf("empty session = %v called=%v, want rejected/false", out, called)
	}
	if out, _ := d2.Process("sess-1", peer[:31], wire, spy); out != p2p.NodeIDRejected || called {
		t.Fatalf("short peer = %v called=%v, want rejected/false", out, called)
	}
	if d2.RecordAccepted("", peer, wire) || d2.Len() != 0 {
		t.Fatal("RecordAccepted with empty session must record nothing")
	}
}

func TestNodeIDSessionDedupSessionAndPeerIsolation(t *testing.T) {
	peer1 := bytes.Repeat([]byte{0x33}, 32)
	peer2 := bytes.Repeat([]byte{0x44}, 32)
	wire := []byte("same-wire")
	var d p2p.NodeIDSessionDedup
	accept := func() string { return "" }

	for _, key := range []struct {
		session string
		peer    []byte
	}{
		{"sess-1", peer1},
		{"sess-2", peer1}, // different session: independent slot
		{"sess-1", peer2}, // different peer: independent slot
	} {
		if out, _ := d.Process(key.session, key.peer, wire, accept); out != p2p.NodeIDAccepted {
			t.Fatalf("(%s, %x…) = %v, want accepted (isolated slot)", key.session, key.peer[:2], out)
		}
	}
	if d.Len() != 3 {
		t.Fatalf("len = %d, want 3", d.Len())
	}
	// Dropping one session removes only its slots; the same wire is
	// then accepted again in a fresh session with that ID.
	d.DropSession("sess-1")
	if d.Len() != 1 {
		t.Fatalf("len after DropSession(sess-1) = %d, want 1", d.Len())
	}
	if out, _ := d.Process("sess-2", peer1, wire, accept); out != p2p.NodeIDDuplicate {
		t.Fatalf("sess-2 after dropping sess-1 = %v, want duplicate (untouched)", out)
	}
	if out, _ := d.Process("sess-1", peer1, wire, accept); out != p2p.NodeIDAccepted {
		t.Fatalf("sess-1 after drop = %v, want accepted", out)
	}
}

func TestNodeIDSessionDedupConcurrentSameWireExactlyOneAccepted(t *testing.T) {
	pk, sk := mustMLKeys(t)
	nodeID, _ := p2p.NodeIDForPublicKey(pk)
	th := syntheticTranscriptHash("concurrent")
	wire := buildWire(t, nodeID, th, sk)

	var d p2p.NodeIDSessionDedup
	var verifyCalls atomic.Int64
	verify := func() string {
		verifyCalls.Add(1)
		return p2p.VerifyNodeIDWire(wire, testutil.FP, nodeID, pk, th)
	}
	const n = 16
	outcomes := make([]p2p.NodeIDProcessOutcome, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			out, _ := d.Process("sess-concurrent", nodeID, wire, verify)
			outcomes[i] = out
		}(i)
	}
	close(start)
	wg.Wait()

	accepted, duplicate, rejected := 0, 0, 0
	for _, out := range outcomes {
		switch out {
		case p2p.NodeIDAccepted:
			accepted++
		case p2p.NodeIDDuplicate:
			duplicate++
		default:
			rejected++
		}
	}
	if accepted != 1 || duplicate != n-1 || rejected != 0 {
		t.Fatalf("accepted=%d duplicate=%d rejected=%d, want 1/%d/0", accepted, duplicate, rejected, n-1)
	}
	if verifyCalls.Load() != 1 {
		t.Fatalf("verify ran %d times, want exactly 1 (duplicates must not re-verify)", verifyCalls.Load())
	}
	if d.Len() != 1 {
		t.Fatalf("len = %d, want 1", d.Len())
	}
}
