package p2p_test

import (
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/p2p"
)

const fixedNow int64 = 1_700_000_000

func senderID() []byte {
	id := make([]byte, 32)
	id[0] = 0xAB
	return id
}

func TestConstants(t *testing.T) {
	if p2p.SeenWindowSize != 10000 {
		t.Fatalf("SeenWindowSize = %d, want 10000", p2p.SeenWindowSize)
	}
	if p2p.TimestampToleranceSeconds != 600 {
		t.Fatalf("TimestampToleranceSeconds = %d, want 600", p2p.TimestampToleranceSeconds)
	}
	if p2p.SyncRequestHeaderLen != 91 {
		t.Fatalf("SyncRequestHeaderLen = %d, want 91", p2p.SyncRequestHeaderLen)
	}
}

func TestFirstContactAcceptsAnySeq(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	if !w.Accept(424242, fixedNow, fixedNow) {
		t.Fatal("first contact must accept any seq")
	}
	if w.HighestSeq == nil || *w.HighestSeq != 424242 {
		t.Fatalf("highest_seq = %v, want 424242", w.HighestSeq)
	}
	if w.SeenCount() != 1 {
		t.Fatalf("seen = %d entries, want 1", w.SeenCount())
	}
}

func TestFirstContactRejectsStaleTimestamp(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	if w.Accept(1, fixedNow-601, fixedNow) {
		t.Fatal("first contact must still reject a stale timestamp")
	}
	if w.HighestSeq != nil {
		t.Fatal("rejected message must not change state")
	}
	if w.Accept(1, fixedNow+601, fixedNow) {
		t.Fatal("first contact must reject a future timestamp beyond +600 s")
	}
}

func TestTimestampBoundariesExactly600OK601Rejected(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	if !w.Accept(1, fixedNow+600, fixedNow) {
		t.Fatal("timestamp exactly +600 s must be accepted")
	}
	w2 := p2p.NewReplayWindow(senderID())
	if !w2.Accept(1, fixedNow-600, fixedNow) {
		t.Fatal("timestamp exactly -600 s must be accepted")
	}
	w3 := p2p.NewReplayWindow(senderID())
	if w3.Accept(1, fixedNow+601, fixedNow) {
		t.Fatal("timestamp +601 s must be rejected")
	}
}

func TestReplayOfSeenSeqRejected(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(10, fixedNow, fixedNow)
	if w.Accept(10, fixedNow, fixedNow) {
		t.Fatal("replay of a seen seq must be rejected")
	}
	if *w.HighestSeq != 10 {
		t.Fatalf("highest_seq changed after replay: %d", *w.HighestSeq)
	}
}

func TestOutOfOrderWithinWindowAcceptedOnce(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(100, fixedNow, fixedNow)
	if !w.Accept(97, fixedNow, fixedNow) {
		t.Fatal("out-of-order seq inside the window must be accepted")
	}
	if w.Accept(97, fixedNow, fixedNow) {
		t.Fatal("the same out-of-order seq twice is a replay")
	}
	if *w.HighestSeq != 100 {
		t.Fatalf("out-of-order accept must not move highest_seq: %d", *w.HighestSeq)
	}
}

func TestForwardJumpExactly10000OK10001Resync(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(100, fixedNow, fixedNow)
	if !w.Accept(10100, fixedNow, fixedNow) {
		t.Fatal("forward jump of exactly 10,000 must be accepted")
	}
	w2 := p2p.NewReplayWindow(senderID())
	w2.Accept(100, fixedNow, fixedNow)
	if w2.Accept(10101, fixedNow, fixedNow) {
		t.Fatal("forward jump of 10,001 must be rejected (resync required)")
	}
	if *w2.HighestSeq != 100 {
		t.Fatalf("rejected jump must not move highest_seq: %d", *w2.HighestSeq)
	}
}

func TestBackwardWindowBoundary(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(20000, fixedNow, fixedNow)
	// highest - 9,999 = 10001 is the oldest acceptable seq.
	if !w.Accept(10001, fixedNow, fixedNow) {
		t.Fatal("seq == highest - 9,999 must be accepted")
	}
	// highest - 10,000 = 10000 needs resync (fail-closed boundary).
	if w.Accept(10000, fixedNow, fixedNow) {
		t.Fatal("seq == highest - 10,000 must be rejected (resync required)")
	}
}

func TestSeenWindowBoundedAndPruned(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(0, fixedNow, fixedNow)
	for seq := int64(1); seq <= 20000; seq++ {
		if !w.Accept(seq, fixedNow, fixedNow) {
			t.Fatalf("sequential accept failed at seq=%d", seq)
		}
	}
	if w.SeenCount() > 10000 {
		t.Fatalf("seen window has %d entries, must stay <= 10,000", w.SeenCount())
	}
	if w.SeenCount() != 10000 {
		t.Fatalf("seen window has %d entries, want exactly 10,000", w.SeenCount())
	}
	// The oldest kept seq is highest - 9,999 = 10001.
	seen := w.Seen()
	if _, ok := seen[10001]; !ok {
		t.Fatal("seq 10001 (highest - 9,999) must still be in the window")
	}
	if _, ok := seen[10000]; ok {
		t.Fatal("seq 10000 must have been pruned")
	}
}

func TestRejectedMessagesDoNotChangeState(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(20000, fixedNow, fixedNow)
	before := w.Seen()
	// Stale timestamp.
	w.Accept(20001, fixedNow-1000, fixedNow)
	// Replay.
	w.Accept(20000, fixedNow, fixedNow)
	// Too-large forward jump.
	w.Accept(30001, fixedNow, fixedNow)
	// Too-far-back seq (== highest - 10,000, the fail-closed boundary).
	w.Accept(10000, fixedNow, fixedNow)
	// Negative seq.
	w.Accept(-5, fixedNow, fixedNow)
	if *w.HighestSeq != 20000 {
		t.Fatalf("highest_seq = %d after rejections, want 20000", *w.HighestSeq)
	}
	after := w.Seen()
	if len(before) != len(after) {
		t.Fatalf("seen changed after rejections: %d -> %d", len(before), len(after))
	}
	for s := range before {
		if _, ok := after[s]; !ok {
			t.Fatalf("seen lost seq %d after rejections", s)
		}
	}
}

func TestRestoreRoundtrip(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(100, fixedNow, fixedNow)
	w.Accept(95, fixedNow, fixedNow)
	w.Accept(101, fixedNow, fixedNow)
	w2 := p2p.NewReplayWindow(senderID())
	if err := w2.Restore(101, w.Seen()); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if *w2.HighestSeq != 101 {
		t.Fatalf("restored highest_seq = %d, want 101", *w2.HighestSeq)
	}
	// A seq seen before restore is still a replay after restore.
	if w2.Accept(95, fixedNow, fixedNow) {
		t.Fatal("seq seen before restore must still be a replay")
	}
	// Out-of-range seen entries are dropped on restore.
	w3 := p2p.NewReplayWindow(senderID())
	if err := w3.Restore(101, map[int64]struct{}{1: {}, 101: {}}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if w3.Accept(1, fixedNow, fixedNow) {
		t.Fatal("seq 1 is outside [highest-9999, highest] and must be rejected after restore")
	}
	if err := w3.Restore(-1, nil); err == nil {
		t.Fatal("restore with highest_seq < 0 must fail")
	}
}

func TestApplyResync(t *testing.T) {
	w := p2p.NewReplayWindow(senderID())
	w.Accept(100, fixedNow, fixedNow)
	if !w.ApplyResync(5000, fixedNow, fixedNow) {
		t.Fatal("resync with a fresh timestamp must apply")
	}
	if *w.HighestSeq != 5000 {
		t.Fatalf("highest_seq = %d after resync, want 5000", *w.HighestSeq)
	}
	if w.SeenCount() != 1 {
		t.Fatalf("seen must be cleared to 1 entry after resync, got %d", w.SeenCount())
	}
	if w.ApplyResync(6000, fixedNow+1000, fixedNow) {
		t.Fatal("resync with a stale timestamp must not apply")
	}
	if *w.HighestSeq != 5000 {
		t.Fatal("failed resync must not change state")
	}
	if w.ApplyResync(-1, fixedNow, fixedNow) {
		t.Fatal("resync with seq < 0 must not apply")
	}
}

func TestRequestResyncRealSignatureRoundtrip(t *testing.T) {
	pk, sk := mustMLKeys(t)
	nodeID, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		t.Fatalf("node id: %v", err)
	}
	w := p2p.NewReplayWindow(senderID())
	w.Accept(77, fixedNow, fixedNow)
	raw, err := w.RequestResync(sk, nodeID, fixedNow, consensus.ChainFingerprintMainnet)
	if err != nil {
		t.Fatalf("request_resync: %v", err)
	}
	ok, fields := p2p.VerifySyncRequest(raw, pk, fixedNow, consensus.ChainFingerprintMainnet)
	if !ok || fields == nil {
		t.Fatal("sync-request must verify with the real ML-DSA-65 signature")
	}
	if fields.HighestSeq != 77 {
		t.Fatalf("highest_seq = %d, want 77", fields.HighestSeq)
	}
	if len(p2p.SyncRequestTicket(raw)) != 16 {
		t.Fatalf("ticket must be 16 hex chars, got %q", p2p.SyncRequestTicket(raw))
	}
}

func TestRequestResyncFirstContactUsesZero(t *testing.T) {
	pk, sk := mustMLKeys(t)
	nodeID, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		t.Fatalf("node id: %v", err)
	}
	w := p2p.NewReplayWindow(senderID())
	raw, err := w.RequestResync(sk, nodeID, fixedNow, consensus.ChainFingerprintMainnet)
	if err != nil {
		t.Fatalf("request_resync: %v", err)
	}
	ok, fields := p2p.VerifySyncRequest(raw, pk, fixedNow, consensus.ChainFingerprintMainnet)
	if !ok || fields == nil || fields.HighestSeq != 0 {
		t.Fatalf("first-contact sync-request must carry highest_seq=0, got %+v", fields)
	}
}

func TestRequestResyncUnsignedRefused(t *testing.T) {
	pk, _ := mustMLKeys(t)
	nodeID, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		t.Fatalf("node id: %v", err)
	}
	w := p2p.NewReplayWindow(senderID())
	if _, err := w.RequestResync(nil, nodeID, fixedNow, consensus.ChainFingerprintMainnet); err == nil {
		t.Fatal("sync-request without secret_key must be refused")
	}
	if _, err := w.RequestResync(make([]byte, 4032), nil, fixedNow, consensus.ChainFingerprintMainnet); err == nil {
		t.Fatal("sync-request without node_id must be refused")
	}
}

func TestVerifySyncRequestRejectsTamperAndStale(t *testing.T) {
	pk, sk := mustMLKeys(t)
	nodeID, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		t.Fatalf("node id: %v", err)
	}
	w := p2p.NewReplayWindow(senderID())
	raw, err := w.RequestResync(sk, nodeID, fixedNow, consensus.ChainFingerprintMainnet)
	if err != nil {
		t.Fatalf("request_resync: %v", err)
	}
	// Tampered signature.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0x01
	if ok, _ := p2p.VerifySyncRequest(tampered, pk, fixedNow, consensus.ChainFingerprintMainnet); ok {
		t.Fatal("tampered sync-request must not verify")
	}
	// Stale timestamp.
	if ok, _ := p2p.VerifySyncRequest(raw, pk, fixedNow+601, consensus.ChainFingerprintMainnet); ok {
		t.Fatal("stale sync-request must not verify")
	}
	// Wrong chain fingerprint.
	if ok, _ := p2p.VerifySyncRequest(raw, pk, fixedNow, consensus.ChainFingerprintTestnet); ok {
		t.Fatal("sync-request with the wrong chain fingerprint must not verify")
	}
	// Wrong public key.
	otherPK, _, err := crypto.GenerateKeypair(crypto.AlgMLDSA65)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if ok, _ := p2p.VerifySyncRequest(raw, otherPK, fixedNow, consensus.ChainFingerprintMainnet); ok {
		t.Fatal("sync-request must not verify under another public key")
	}
	// Structurally broken input.
	if ok, _ := p2p.VerifySyncRequest([]byte("short"), pk, fixedNow, consensus.ChainFingerprintMainnet); ok {
		t.Fatal("structurally broken sync-request must not verify")
	}
	if _, err := p2p.ParseSyncRequest([]byte("short")); err == nil {
		t.Fatal("ParseSyncRequest must reject short input")
	}
}

func mustMLKeys(t *testing.T) (pk, sk []byte) {
	t.Helper()
	var err error
	pk, sk, err = crypto.GenerateKeypair(crypto.AlgMLDSA65)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return pk, sk
}
