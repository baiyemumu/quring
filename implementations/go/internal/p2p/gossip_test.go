package p2p_test

import (
	"bytes"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/p2p"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

// nodePair builds two GossipNodes with fixed clocks, each registered
// with the other's key, and SendFn wired to deliver in-process to the
// peer's HandleGossipMessage (mirrors the Python gossip tests, which
// deliver directly rather than over TCP; the TCP path is covered by
// the two-node test).
func nodePair(t *testing.T) (a, b *p2p.GossipNode) {
	t.Helper()
	pkA, skA := mustMLKeys(t)
	pkB, skB := mustMLKeys(t)
	var err error
	a, err = p2p.NewGossipNode(pkA, skA, nil)
	if err != nil {
		t.Fatalf("node A: %v", err)
	}
	b, err = p2p.NewGossipNode(pkB, skB, nil)
	if err != nil {
		t.Fatalf("node B: %v", err)
	}
	a.NowFn = func() int64 { return fixedNow }
	b.NowFn = func() int64 { return fixedNow }
	if err := a.RegisterPeer(b.NodeID, pkB); err != nil {
		t.Fatalf("A register B: %v", err)
	}
	if err := b.RegisterPeer(a.NodeID, pkA); err != nil {
		t.Fatalf("B register A: %v", err)
	}
	a.TxAdmission = func(tx *consensus.Transaction) bool { return true }
	a.BlockValidator = func(block *validation.Block) (bool, string) { return true, "" }
	b.TxAdmission = func(tx *consensus.Transaction) bool { return true }
	b.BlockValidator = func(block *validation.Block) (bool, string) { return true, "" }
	a.SendFn = func(raw []byte) error { return b.HandleGossipMessage(raw, a.NodeID) }
	b.SendFn = func(raw []byte) error { return a.HandleGossipMessage(raw, b.NodeID) }
	return a, b
}

func makeTestTx(t *testing.T) consensus.Transaction {
	t.Helper()
	tx, _ := testutil.MakeTx0x01(t, [32]byte{}, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1_000_000, Payload: testutil.MLDigestSyn},
	})
	return tx
}

func makeTestBlock(t *testing.T) validation.Block {
	t.Helper()
	gh := testutil.GenesisHeader(t)
	return testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil, 1_000_000, "ml", 0x01, testutil.MLPKDigest())
}

func TestTxPayloadRoundtrip(t *testing.T) {
	tx := makeTestTx(t)
	payload, err := p2p.EncodeTxPayload(&tx)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := p2p.DecodeTxPayload(payload, nil)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	body, _ := consensus.SerializeTxBody(&tx)
	wantTxid, _ := consensus.ComputeTxid(body, testutil.FP)
	if !bytes.Equal(got.TxID, wantTxid) {
		t.Fatalf("txid mismatch: %x != %x", got.TxID, wantTxid)
	}
	body2, _ := consensus.SerializeTxBody(got)
	if !bytes.Equal(body, body2) {
		t.Fatal("tx_body must round-trip byte-identically")
	}
	wit, _ := consensus.SerializeWitness(&tx)
	wit2, _ := consensus.SerializeWitness(got)
	if !bytes.Equal(wit, wit2) {
		t.Fatal("witness must round-trip byte-identically")
	}
}

func TestBlockPayloadRoundtripPreservesHeaderHash(t *testing.T) {
	blk := makeTestBlock(t)
	payload, err := p2p.EncodeBlockPayload(&blk)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := p2p.DecodeBlockPayload(payload, nil)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	h1, _ := consensus.HeaderHash(&blk.Header, testutil.FP)
	h2, _ := consensus.HeaderHash(&got.Header, testutil.FP)
	if !bytes.Equal(h1, h2) {
		t.Fatalf("header hash mismatch after roundtrip: %x != %x", h1, h2)
	}
	if got.Header.Nonce != blk.Header.Nonce {
		t.Fatalf("nonce = %d, want %d", got.Header.Nonce, blk.Header.Nonce)
	}
	if len(got.Transactions) != len(blk.Transactions) {
		t.Fatalf("tx count = %d, want %d", len(got.Transactions), len(blk.Transactions))
	}
}

func TestTxPayloadTruncatedRejected(t *testing.T) {
	tx := makeTestTx(t)
	payload, err := p2p.EncodeTxPayload(&tx)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if _, err := p2p.DecodeTxPayload(payload[:len(payload)-1], nil); err == nil {
		t.Fatal("truncated tx payload must be rejected")
	}
	if _, err := p2p.DecodeTxPayload([]byte{1, 2, 3}, nil); err == nil {
		t.Fatal("short tx payload must be rejected")
	}
	blk := makeTestBlock(t)
	bpayload, err := p2p.EncodeBlockPayload(&blk)
	if err != nil {
		t.Fatalf("encode block: %v", err)
	}
	if _, err := p2p.DecodeBlockPayload(bpayload[:len(bpayload)-1], nil); err == nil {
		t.Fatal("truncated block payload must be rejected")
	}
}

func TestBroadcastTxReceivedOnce(t *testing.T) {
	a, b := nodePair(t)
	var received []consensus.Transaction
	b.OnTransaction = func(tx *consensus.Transaction) bool {
		received = append(received, *tx)
		return true
	}
	tx := makeTestTx(t)
	if _, err := a.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("broadcast: %v", err)
	}
	if len(received) != 1 {
		t.Fatalf("B received %d txs, want 1", len(received))
	}
	if b.Stats.ReceivedTx != 1 {
		t.Fatalf("B received_tx = %d, want 1", b.Stats.ReceivedTx)
	}
	if a.Stats.SentTx != 1 {
		t.Fatalf("A sent_tx = %d, want 1", a.Stats.SentTx)
	}
}

func TestBroadcastBlockReceivedAndValidates(t *testing.T) {
	a, b := nodePair(t)
	gh := testutil.GenesisHeader(t)
	var valid []bool
	var reasons []string
	b.OnBlock = func(block *validation.Block) bool {
		res := validation.ValidateBlock(block, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
		valid = append(valid, res.Valid)
		reasons = append(reasons, res.Reason)
		return res.Valid
	}
	blk := makeTestBlock(t)
	if _, err := a.BroadcastBlock(&blk); err != nil {
		t.Fatalf("broadcast: %v", err)
	}
	if len(valid) != 1 || !valid[0] {
		t.Fatalf("B block validation = %v (%v), want [true]", valid, reasons)
	}
	if reasons[0] != "" {
		t.Fatalf("reason on full success must be empty, got %q", reasons[0])
	}
	if b.Stats.ReceivedBlock != 1 {
		t.Fatalf("B received_block = %d, want 1", b.Stats.ReceivedBlock)
	}
}

func TestDuplicateTxDedupedByTxid(t *testing.T) {
	a, b := nodePair(t)
	count := 0
	b.OnTransaction = func(tx *consensus.Transaction) bool { count++; return true }
	tx := makeTestTx(t)
	if _, err := a.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("broadcast 1: %v", err)
	}
	if _, err := a.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("broadcast 2: %v", err)
	}
	if count != 1 {
		t.Fatalf("handler called %d times, want 1 (dedup by txid)", count)
	}
	if b.Stats.ReceivedTx != 1 || b.Stats.DuplicateTx != 1 {
		t.Fatalf("stats: received_tx=%d duplicate_tx=%d, want 1/1", b.Stats.ReceivedTx, b.Stats.DuplicateTx)
	}
}

func TestDuplicateBlockDedupedByHash(t *testing.T) {
	a, b := nodePair(t)
	count := 0
	b.OnBlock = func(block *validation.Block) bool { count++; return true }
	blk := makeTestBlock(t)
	if _, err := a.BroadcastBlock(&blk); err != nil {
		t.Fatalf("broadcast 1: %v", err)
	}
	if _, err := a.BroadcastBlock(&blk); err != nil {
		t.Fatalf("broadcast 2: %v", err)
	}
	if count != 1 {
		t.Fatalf("handler called %d times, want 1 (dedup by block hash)", count)
	}
	if b.Stats.ReceivedBlock != 1 || b.Stats.DuplicateBlock != 1 {
		t.Fatalf("stats: received_block=%d duplicate_block=%d, want 1/1", b.Stats.ReceivedBlock, b.Stats.DuplicateBlock)
	}
}

func TestReplaySameEnvelopeDiscarded(t *testing.T) {
	a, b := nodePair(t)
	count := 0
	b.OnTransaction = func(tx *consensus.Transaction) bool { count++; return true }
	tx := makeTestTx(t)
	raw, err := a.BroadcastTransaction(&tx)
	if err != nil {
		t.Fatalf("broadcast: %v", err)
	}
	// Replay the exact same envelope bytes: same seq -> replay check fails.
	if err := b.HandleGossipMessage(raw, a.NodeID); err != nil {
		t.Fatalf("replay must be discarded, not error: %v", err)
	}
	if count != 1 {
		t.Fatalf("handler called %d times, want 1", count)
	}
	if b.Stats.DiscardReplay != 1 {
		t.Fatalf("discard_replay = %d, want 1", b.Stats.DiscardReplay)
	}
}

func TestTamperedSignatureDiscarded(t *testing.T) {
	a, b := nodePair(t)
	count := 0
	b.OnTransaction = func(tx *consensus.Transaction) bool { count++; return true }
	tx := makeTestTx(t)
	// Capture the envelope without delivering it.
	var raw []byte
	a.SendFn = func(r []byte) error { raw = append([]byte(nil), r...); return nil }
	if _, err := a.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("broadcast: %v", err)
	}
	// Tamper the last byte (inside the signature).
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0x01
	if err := b.HandleGossipMessage(tampered, a.NodeID); err != nil {
		t.Fatalf("tampered signature must be discarded, not error: %v", err)
	}
	if count != 0 {
		t.Fatalf("handler called %d times, want 0 (tampered sig dropped)", count)
	}
	if b.Stats.DiscardBadSignature != 1 {
		t.Fatalf("discard_bad_signature = %d, want 1", b.Stats.DiscardBadSignature)
	}
	// The untampered envelope still verifies afterwards.
	if err := b.HandleGossipMessage(raw, a.NodeID); err != nil {
		t.Fatalf("untampered envelope must be handled: %v", err)
	}
	if count != 1 {
		t.Fatalf("handler called %d times, want 1 after the good envelope", count)
	}
}

func TestTamperedPayloadDiscarded(t *testing.T) {
	a, b := nodePair(t)
	count := 0
	b.OnTransaction = func(tx *consensus.Transaction) bool { count++; return true }
	tx := makeTestTx(t)
	var raw []byte
	a.SendFn = func(r []byte) error { raw = append([]byte(nil), r...); return nil }
	if _, err := a.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("broadcast: %v", err)
	}
	// Flip a payload byte (the signature then no longer matches M).
	tampered := append([]byte(nil), raw...)
	tampered[p2p.GossipHeaderLen] ^= 0x01
	if err := b.HandleGossipMessage(tampered, a.NodeID); err != nil {
		t.Fatalf("tampered payload must be discarded, not error: %v", err)
	}
	if count != 0 {
		t.Fatalf("handler called %d times, want 0", count)
	}
	if b.Stats.DiscardBadSignature != 1 {
		t.Fatalf("discard_bad_signature = %d, want 1", b.Stats.DiscardBadSignature)
	}
}

func TestUnknownSenderFailClosed(t *testing.T) {
	a, b := nodePair(t)
	b.OnTransaction = func(tx *consensus.Transaction) bool { return true }
	// Build an envelope from an unregistered third node.
	pkC, skC := mustMLKeys(t)
	c, err := p2p.NewGossipNode(pkC, skC, nil)
	if err != nil {
		t.Fatalf("node C: %v", err)
	}
	c.NowFn = func() int64 { return fixedNow }
	c.TxAdmission = func(tx *consensus.Transaction) bool { return true }
	var raw []byte
	c.SendFn = func(r []byte) error { raw = append([]byte(nil), r...); return nil }
	tx := makeTestTx(t)
	if _, err := c.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("C broadcast: %v", err)
	}
	if err := b.HandleGossipMessage(raw, c.NodeID); err == nil {
		t.Fatal("unknown sender must fail closed (error), not silent accept")
	}
	_ = a
}

func TestSenderMismatchFailClosed(t *testing.T) {
	a, b := nodePair(t)
	b.OnTransaction = func(tx *consensus.Transaction) bool { return true }
	tx := makeTestTx(t)
	var raw []byte
	a.SendFn = func(r []byte) error { raw = append([]byte(nil), r...); return nil }
	if _, err := a.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("broadcast: %v", err)
	}
	// Deliver with the wrong sender_node_id argument.
	if err := b.HandleGossipMessage(raw, b.NodeID); err == nil {
		t.Fatal("sender mismatch must fail closed (error)")
	}
}

func TestStaleTimestampDiscarded(t *testing.T) {
	a, b := nodePair(t)
	count := 0
	b.OnTransaction = func(tx *consensus.Transaction) bool { count++; return true }
	tx := makeTestTx(t)
	// A signs with a clock 1000 s ahead of B's clock.
	a.NowFn = func() int64 { return fixedNow + 1000 }
	var raw []byte
	a.SendFn = func(r []byte) error { raw = append([]byte(nil), r...); return nil }
	if _, err := a.BroadcastTransaction(&tx); err != nil {
		t.Fatalf("broadcast: %v", err)
	}
	if err := b.HandleGossipMessage(raw, a.NodeID); err != nil {
		t.Fatalf("stale timestamp must be discarded, not error: %v", err)
	}
	if count != 0 {
		t.Fatalf("handler called %d times, want 0", count)
	}
	if b.Stats.DiscardStaleTime != 1 {
		t.Fatalf("discard_stale_timestamp = %d, want 1", b.Stats.DiscardStaleTime)
	}
	if b.LastDiscardReason == "" {
		t.Fatal("last_discard_reason must be set on a discard")
	}
}

func TestMissingHandlerRaisesNotSilentDrop(t *testing.T) {
	a, b := nodePair(t)
	b.OnTransaction = nil // no handler: inbound tx must error, not vanish
	tx := makeTestTx(t)
	if _, err := a.BroadcastTransaction(&tx); err == nil {
		t.Fatal("inbound tx with no OnTransaction must return an error")
	}
}

func TestBroadcastWithoutAdmissionOrValidatorRaises(t *testing.T) {
	a, _ := nodePair(t)
	a.TxAdmission = nil
	tx := makeTestTx(t)
	if _, err := a.BroadcastTransaction(&tx); err == nil {
		t.Fatal("broadcast without TxAdmission must return an error")
	}
	a.BlockValidator = nil
	blk := makeTestBlock(t)
	if _, err := a.BroadcastBlock(&blk); err == nil {
		t.Fatal("broadcast without BlockValidator must return an error")
	}
	// No transport at all: broadcast must error, not drop silently.
	a.TxAdmission = func(tx *consensus.Transaction) bool { return true }
	a.SendFn = nil
	if _, err := a.BroadcastTransaction(&tx); err == nil {
		t.Fatal("broadcast without SendFn must return an error")
	}
}

func TestBroadcastAdmissionRejectionDoesNotSend(t *testing.T) {
	a, b := nodePair(t)
	sent := 0
	a.SendFn = func(raw []byte) error { sent++; return nil }
	a.TxAdmission = func(tx *consensus.Transaction) bool { return false }
	tx := makeTestTx(t)
	if _, err := a.BroadcastTransaction(&tx); err == nil {
		t.Fatal("admission rejection must return an error")
	}
	if sent != 0 {
		t.Fatalf("rejected tx was sent %d times, want 0", sent)
	}
	a.BlockValidator = func(block *validation.Block) (bool, string) { return false, "bad block" }
	blk := makeTestBlock(t)
	if _, err := a.BroadcastBlock(&blk); err == nil {
		t.Fatal("validator rejection must return an error")
	}
	if sent != 0 {
		t.Fatalf("rejected block was sent %d times, want 0", sent)
	}
	_ = b
}

// nodeIDEnvelope wraps a NODEID wire (or fake payload) in a gossip
// envelope from a, without delivering it.
func nodeIDEnvelope(t *testing.T, a *p2p.GossipNode, payload []byte) []byte {
	t.Helper()
	raw, err := p2p.EncodeGossipEnvelope(testutil.FP, p2p.MsgTypeNodeID, a.NodeID, 7, fixedNow, payload, nil)
	if err != nil {
		t.Fatalf("encode NODEID envelope: %v", err)
	}
	return raw
}

// syntheticNodeIDContext is an explicitly synthetic session context
// (tests have no real TLS session/transcript); it proves the
// verify/dedup logic, not production session binding.
func syntheticNodeIDContext(a *p2p.GossipNode, sessionID string, th []byte) p2p.NodeIDSessionContext {
	return p2p.NodeIDSessionContext{
		SessionID:      sessionID,
		PeerNodeID:     a.NodeID,
		PeerPublicKey:  a.PublicKey,
		TranscriptHash: th,
	}
}

func TestNodeIDWithoutContextDiscardedUnboundAndDoesNotOccupySlot(t *testing.T) {
	a, b := nodePair(t)
	th := syntheticTranscriptHash("gossip-unbound")
	wire, err := p2p.BuildNodeIDWire(testutil.FP, a.NodeID, th, a.SecretKey)
	if err != nil {
		t.Fatalf("build wire: %v", err)
	}
	// Fake payload and even a fully valid wire are both discarded
	// fail-closed without a session context — never accepted, never
	// recorded.
	for _, payload := range [][]byte{[]byte("QNID-test-001"), wire, wire} {
		if err := b.HandleGossipMessage(nodeIDEnvelope(t, a, payload), a.NodeID); err != nil {
			t.Fatalf("unbound NODEID must be discarded, not error: %v", err)
		}
	}
	if b.Stats.ReceivedNodeID != 3 || b.Stats.DiscardNodeIDUnbound != 3 ||
		b.Stats.AcceptedNodeID != 0 || b.Stats.DuplicateNodeID != 0 {
		t.Fatalf("stats received=%d unbound=%d accepted=%d duplicate=%d, want 3/3/0/0",
			b.Stats.ReceivedNodeID, b.Stats.DiscardNodeIDUnbound,
			b.Stats.AcceptedNodeID, b.Stats.DuplicateNodeID)
	}
	if b.NodeIDDedup.Len() != 0 {
		t.Fatalf("unbound NODEID occupied %d slot(s), want 0", b.NodeIDDedup.Len())
	}
	// The same valid wire with a session context is then accepted
	// (the unbound deliveries did not block it), and its repeat is a
	// duplicate.
	ctx := syntheticNodeIDContext(a, "synthetic-session-1", th)
	raw := nodeIDEnvelope(t, a, wire)
	if err := b.HandleGossipMessageWithNodeIDContext(raw, a.NodeID, ctx); err != nil {
		t.Fatalf("bound NODEID: %v", err)
	}
	if b.Stats.AcceptedNodeID != 1 || b.NodeIDDedup.Len() != 1 {
		t.Fatalf("accepted=%d slots=%d, want 1/1", b.Stats.AcceptedNodeID, b.NodeIDDedup.Len())
	}
	if err := b.HandleGossipMessageWithNodeIDContext(raw, a.NodeID, ctx); err != nil {
		t.Fatalf("bound NODEID repeat: %v", err)
	}
	if b.Stats.DuplicateNodeID != 1 || b.Stats.AcceptedNodeID != 1 {
		t.Fatalf("duplicate=%d accepted=%d, want 1/1", b.Stats.DuplicateNodeID, b.Stats.AcceptedNodeID)
	}
	// A NODEID envelope carrying an envelope signature is discarded.
	before := b.Stats.DiscardBadSignature
	signedNodeID, err := p2p.EncodeGossipEnvelope(
		testutil.FP, p2p.MsgTypeNodeID, a.NodeID, 99, fixedNow,
		[]byte("QNID-test-003"), make([]byte, 3309))
	if err != nil {
		t.Fatalf("encode signed NODEID envelope: %v", err)
	}
	if err := b.HandleGossipMessageWithNodeIDContext(signedNodeID, a.NodeID, ctx); err != nil {
		t.Fatalf("signed NODEID envelope must be discarded, not error: %v", err)
	}
	if b.Stats.DiscardBadSignature != before+1 {
		t.Fatalf("discard_bad_signature = %d, want %d", b.Stats.DiscardBadSignature, before+1)
	}
}

func TestNodeIDInvalidSignatureOrTranscriptDoesNotOccupySlot(t *testing.T) {
	a, b := nodePair(t)
	th := syntheticTranscriptHash("gossip-invalid")
	wire, err := p2p.BuildNodeIDWire(testutil.FP, a.NodeID, th, a.SecretKey)
	if err != nil {
		t.Fatalf("build wire: %v", err)
	}
	ctx := syntheticNodeIDContext(a, "synthetic-session-1", th)

	// Tampered signature: rejected, no slot.
	tampered := append([]byte(nil), wire...)
	tampered[len(tampered)-1] ^= 0x01
	if err := b.HandleGossipMessageWithNodeIDContext(nodeIDEnvelope(t, a, tampered), a.NodeID, ctx); err != nil {
		t.Fatalf("tampered NODEID must be discarded, not error: %v", err)
	}
	// Valid wire but wrong session transcript in the context:
	// rejected, no slot.
	wrongCtx := syntheticNodeIDContext(a, "synthetic-session-1", syntheticTranscriptHash("other-session"))
	if err := b.HandleGossipMessageWithNodeIDContext(nodeIDEnvelope(t, a, wire), a.NodeID, wrongCtx); err != nil {
		t.Fatalf("wrong-transcript NODEID must be discarded, not error: %v", err)
	}
	// Fake payload with a context: rejected by the full checks.
	if err := b.HandleGossipMessageWithNodeIDContext(nodeIDEnvelope(t, a, []byte("QNID-fake")), a.NodeID, ctx); err != nil {
		t.Fatalf("fake NODEID must be discarded, not error: %v", err)
	}
	if b.Stats.DiscardNodeIDInvalid != 3 || b.Stats.AcceptedNodeID != 0 || b.NodeIDDedup.Len() != 0 {
		t.Fatalf("invalid=%d accepted=%d slots=%d, want 3/0/0",
			b.Stats.DiscardNodeIDInvalid, b.Stats.AcceptedNodeID, b.NodeIDDedup.Len())
	}
	// The legitimate wire is still accepted afterwards.
	if err := b.HandleGossipMessageWithNodeIDContext(nodeIDEnvelope(t, a, wire), a.NodeID, ctx); err != nil {
		t.Fatalf("legitimate NODEID after invalid ones: %v", err)
	}
	if b.Stats.AcceptedNodeID != 1 || b.NodeIDDedup.Len() != 1 {
		t.Fatalf("accepted=%d slots=%d, want 1/1", b.Stats.AcceptedNodeID, b.NodeIDDedup.Len())
	}
}

func TestNodeIDInconsistentContextDiscardedUnbound(t *testing.T) {
	a, b := nodePair(t)
	th := syntheticTranscriptHash("gossip-context")
	wire, err := p2p.BuildNodeIDWire(testutil.FP, a.NodeID, th, a.SecretKey)
	if err != nil {
		t.Fatalf("build wire: %v", err)
	}
	raw := nodeIDEnvelope(t, a, wire)
	good := syntheticNodeIDContext(a, "synthetic-session-1", th)

	badContexts := []p2p.NodeIDSessionContext{}
	c := good
	c.SessionID = ""
	badContexts = append(badContexts, c)
	c = good
	c.PeerNodeID = b.NodeID // context peer != envelope sender
	badContexts = append(badContexts, c)
	c = good
	c.PeerPublicKey = b.PublicKey // RPK does not hash to peer node_id
	badContexts = append(badContexts, c)
	c = good
	c.TranscriptHash = th[:47]
	badContexts = append(badContexts, c)
	c = good
	c.PeerPublicKey = a.PublicKey[:100]
	badContexts = append(badContexts, c)

	for i, bad := range badContexts {
		if err := b.HandleGossipMessageWithNodeIDContext(raw, a.NodeID, bad); err != nil {
			t.Fatalf("bad context %d must be discarded, not error: %v", i, err)
		}
	}
	if b.Stats.DiscardNodeIDUnbound != len(badContexts) || b.Stats.AcceptedNodeID != 0 ||
		b.NodeIDDedup.Len() != 0 {
		t.Fatalf("unbound=%d accepted=%d slots=%d, want %d/0/0",
			b.Stats.DiscardNodeIDUnbound, b.Stats.AcceptedNodeID,
			b.NodeIDDedup.Len(), len(badContexts))
	}
	if err := b.HandleGossipMessageWithNodeIDContext(raw, a.NodeID, good); err != nil {
		t.Fatalf("good context after bad ones: %v", err)
	}
	if b.Stats.AcceptedNodeID != 1 {
		t.Fatalf("accepted=%d, want 1", b.Stats.AcceptedNodeID)
	}
}

func TestNodeIDDifferentSessionsIndependentAndDropSession(t *testing.T) {
	a, b := nodePair(t)
	th := syntheticTranscriptHash("gossip-sessions")
	wire, err := p2p.BuildNodeIDWire(testutil.FP, a.NodeID, th, a.SecretKey)
	if err != nil {
		t.Fatalf("build wire: %v", err)
	}
	raw := nodeIDEnvelope(t, a, wire)
	ctx1 := syntheticNodeIDContext(a, "synthetic-session-1", th)
	ctx2 := syntheticNodeIDContext(a, "synthetic-session-2", th)

	// Same wire, two sessions: accepted in both (independent slots).
	for _, ctx := range []p2p.NodeIDSessionContext{ctx1, ctx2} {
		if err := b.HandleGossipMessageWithNodeIDContext(raw, a.NodeID, ctx); err != nil {
			t.Fatalf("session %s: %v", ctx.SessionID, err)
		}
	}
	if b.Stats.AcceptedNodeID != 2 || b.Stats.DuplicateNodeID != 0 || b.NodeIDDedup.Len() != 2 {
		t.Fatalf("accepted=%d duplicate=%d slots=%d, want 2/0/2",
			b.Stats.AcceptedNodeID, b.Stats.DuplicateNodeID, b.NodeIDDedup.Len())
	}
	// Repeat within session 1 is a duplicate; after dropping
	// session 1 it is accepted again, session 2 untouched.
	if err := b.HandleGossipMessageWithNodeIDContext(raw, a.NodeID, ctx1); err != nil {
		t.Fatal(err)
	}
	if b.Stats.DuplicateNodeID != 1 {
		t.Fatalf("duplicate=%d, want 1", b.Stats.DuplicateNodeID)
	}
	b.DropNodeIDSession("synthetic-session-1")
	if b.NodeIDDedup.Len() != 1 {
		t.Fatalf("slots after drop = %d, want 1", b.NodeIDDedup.Len())
	}
	if err := b.HandleGossipMessageWithNodeIDContext(raw, a.NodeID, ctx1); err != nil {
		t.Fatal(err)
	}
	if b.Stats.AcceptedNodeID != 3 || b.NodeIDDedup.Len() != 2 {
		t.Fatalf("accepted=%d slots=%d, want 3/2", b.Stats.AcceptedNodeID, b.NodeIDDedup.Len())
	}
}

func TestRegisterPeerRejectsMismatchedNodeID(t *testing.T) {
	_, b := nodePair(t)
	pk, _ := mustMLKeys(t)
	wrongID := make([]byte, 32)
	wrongID[0] = 0xFF
	if err := b.RegisterPeer(wrongID, pk); err == nil {
		t.Fatal("registering a node_id that does not match its public key must fail")
	}
	if err := b.RegisterPeer(make([]byte, 31), pk); err == nil {
		t.Fatal("registering a 31-byte node_id must fail")
	}
	if err := b.RegisterPeer(make([]byte, 32), []byte{1, 2, 3}); err == nil {
		t.Fatal("registering a short public key must fail")
	}
}

func TestNodeIDForPublicKey(t *testing.T) {
	pk, _ := mustMLKeys(t)
	id, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		t.Fatalf("node id: %v", err)
	}
	if len(id) != 32 {
		t.Fatalf("node id must be 32 bytes, got %d", len(id))
	}
	id2, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		t.Fatalf("node id again: %v", err)
	}
	if !bytes.Equal(id, id2) {
		t.Fatal("node id derivation must be deterministic")
	}
	if _, err := p2p.NodeIDForPublicKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("short public key must fail node id derivation")
	}
}
