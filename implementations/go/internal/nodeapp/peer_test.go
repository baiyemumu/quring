package nodeapp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"strings"
	"sync"
	"testing"

	"qam-node-go/internal/p2p"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

// fakeConn captures sent frames; protocol logic tests inject
// inbound frames via pm.onFrame directly.
type fakeConn struct {
	mu     sync.Mutex
	sent   [][]byte
	closed bool
}

func (f *fakeConn) SendFrame(payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, append([]byte(nil), payload...))
	return nil
}
func (f *fakeConn) RecvFrame() ([]byte, error) { return nil, nil }
func (f *fakeConn) Close()                     { f.closed = true }
func (f *fakeConn) sentJSON(t *testing.T) []map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, raw := range f.sent {
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err == nil {
			out = append(out, msg)
		}
	}
	return out
}
func (f *fakeConn) sentTypes(t *testing.T) []string {
	t.Helper()
	var types []string
	for _, msg := range f.sentJSON(t) {
		if kind, ok := msg["type"].(string); ok {
			types = append(types, kind)
		}
	}
	return types
}

// peerHarness: one chain + gossip + manager (not started; sessions
// are fabricated with explicit TLS facts) plus a peer identity.
type peerHarness struct {
	h          *chainHarness
	pm         *PeerManager
	gossip     *p2p.GossipNode
	peerPK     []byte
	peerSK     []byte
	peerID     []byte
	transcript []byte
}

func newPeerHarnessWithKeys(t *testing.T) *peerHarness {
	t.Helper()
	h := newChainHarness(t, nil)
	ownID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Skipf("TLS identity generation unavailable (OpenSSL 3.5.10): %v", err)
	}
	ownSK, err := ownID.SecretKey()
	if err != nil {
		t.Fatal(err)
	}
	gossip, err := p2p.NewGossipNode(ownID.RawPublicKey, ownSK, h.chain.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peerSK, err := peerID.SecretKey()
	if err != nil {
		t.Fatal(err)
	}
	pm, err := NewPeerManager(h.chain, gossip, PeerManagerOptions{
		Network: "regtest", ListenHost: "127.0.0.1", ListenPort: 0,
		Identity: ownID,
		Logger:   log.New(io.Discard, "", 0),
		NowFn:    func() float64 { return h.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	transcript := bytes.Repeat([]byte{0x5A}, 48)
	return &peerHarness{h: h, pm: pm, gossip: gossip,
		peerPK: peerID.RawPublicKey, peerSK: peerSK, peerID: peerID.NodeID,
		transcript: transcript}
}

func (ph *peerHarness) newSession() (*session, *fakeConn) {
	fc := &fakeConn{}
	sess := &session{
		conn: fc, host: "127.0.0.1", outbound: true, id: "test-session-1",
		nodeID: ph.peerID, publicKey: ph.peerPK,
		spkiDER: mustSPKI(ph.peerPK), transcriptHash: ph.transcript,
		tipHeight: -1, alive: true,
		pendingSyncHeights:  map[int64]bool{},
		pendingForkHashes:   map[[32]byte]bool{},
		forkRequestedHashes: map[[32]byte]bool{},
	}
	return sess, fc
}

func mustSPKI(pk []byte) []byte {
	spki, err := SPKIDERForPublicKey(pk)
	if err != nil {
		panic(err)
	}
	return spki
}

func (ph *peerHarness) nodeIDWire(t *testing.T, transcript []byte) []byte {
	t.Helper()
	wire, err := p2p.BuildNodeIDWire(ph.h.chain.Fingerprint, ph.peerID, transcript, ph.peerSK)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func (ph *peerHarness) hello(t *testing.T, tipHeight int64, tipHash string, chainwork string) []byte {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"type": "hello", "network": "regtest",
		"fingerprint_hex": hex.EncodeToString(ph.h.chain.Fingerprint),
		"node_id":         hex.EncodeToString(ph.peerID),
		"public_key_hex":  hex.EncodeToString(ph.peerPK),
		"listen_port":     31415,
		"tip_height":      tipHeight,
		"tip_hash":        tipHash,
		"tip_chainwork":   chainwork,
	})
	return raw
}

// establish runs NODEID + hello binding for a fabricated session.
func (ph *peerHarness) establish(t *testing.T, sess *session, tipHeight int64, tipHash, chainwork string) {
	t.Helper()
	if err := ph.pm.onFrame(sess, ph.nodeIDWire(t, ph.transcript)); err != nil {
		t.Fatalf("NODEID: %v", err)
	}
	if err := ph.pm.onFrame(sess, ph.hello(t, tipHeight, tipHash, chainwork)); err != nil {
		t.Fatalf("hello: %v", err)
	}
	if !sess.established() || ph.pm.PeerCount() != 1 {
		t.Fatalf("established=%v peers=%d", sess.established(), ph.pm.PeerCount())
	}
}

func blockMsg(t *testing.T, ph *peerHarness, block *validation.Block, tipHeightClaim int64) []byte {
	t.Helper()
	encoded, err := p2p.EncodeBlockPayload(block)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"type": "block", "height": block.Header.Height,
		"payload_hex": hex.EncodeToString(encoded),
		"node_id":     hex.EncodeToString(ph.peerID),
		"tip_height":  tipHeightClaim,
	})
	return raw
}

func TestPeerNodeIDHelloBindingAndDedup(t *testing.T) {
	if testing.Short() {
		t.Skip("needs OpenSSL identity generation")
	}
	ph := newPeerHarnessWithKeys(t)
	sess, _ := ph.newSession()
	// Gossip/control before binding disconnects (fail closed).
	if err := ph.pm.onFrame(sess, []byte(`{"type":"getblocks","from_height":1,"to_height":2}`)); err == nil {
		t.Fatal("getblocks before NODEID+hello must disconnect")
	}
	// Wrong-transcript NODEID rejected, slot not occupied.
	badWire := ph.nodeIDWire(t, bytes.Repeat([]byte{0x11}, 48))
	if err := ph.pm.onFrame(sess, badWire); err == nil {
		t.Fatal("wrong-transcript NODEID must disconnect")
	}
	if sess.nodeidOK {
		t.Fatal("rejected NODEID must not set nodeidOK")
	}
	// Correct NODEID then accepted (slot was free); byte-identical
	// redelivery is a duplicate (ML-DSA signatures are randomized,
	// so resend the exact wire bytes).
	wire := ph.nodeIDWire(t, ph.transcript)
	if err := ph.pm.onFrame(sess, wire); err != nil {
		t.Fatalf("NODEID: %v", err)
	}
	if err := ph.pm.onFrame(sess, ph.hello(t, 0,
		hex.EncodeToString(hashBytes(ph.h.chain.TipHash())), "0")); err != nil {
		t.Fatalf("hello: %v", err)
	}
	if err := ph.pm.onFrame(sess, wire); err != nil {
		t.Fatalf("duplicate NODEID must drop, not disconnect: %v", err)
	}
	if ph.pm.NodeIDDuplicatesDropped() != 1 {
		t.Fatalf("duplicates dropped = %d", ph.pm.NodeIDDuplicatesDropped())
	}
	// Hello identity mismatch disconnects.
	sess2, _ := ph.newSession()
	sess2.id = "test-session-2"
	raw, _ := json.Marshal(map[string]any{
		"type": "hello", "network": "regtest",
		"fingerprint_hex": hex.EncodeToString(ph.h.chain.Fingerprint),
		"node_id":         hex.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		"public_key_hex":  hex.EncodeToString(ph.peerPK),
		"listen_port":     31415, "tip_height": 0,
	})
	if err := ph.pm.onFrame(sess2, raw); err == nil ||
		!strings.Contains(err.Error(), "hello identity") {
		t.Fatalf("hello identity mismatch: %v", err)
	}
}

// F315: only hello-advertised, explicitly requested heights are
// (d1)-exempt, each once; block-msg tip_height never widens it;
// post-catch-up sync blocks are new blocks.
func TestPeerF315SyncExemptionBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("needs OpenSSL identity generation")
	}
	ph := newPeerHarnessWithKeys(t)
	h := ph.h
	ml := testutil.MLDigestSyn
	genesis := h.tip()
	b1 := h.buildBlock(genesis, reward, ml, 0)
	b2 := h.buildBlock(b1, reward, ml, 0)
	// Local clock far ahead: b1/b2 are old (>900 s lag).
	h.now = float64(b2.Header.Timestamp) + 10000
	sess, fc := ph.newSession()
	// Hello advertises tip height 2: getblocks 1..2 requested.
	ph.establish(t, sess, 2, hex.EncodeToString(hashBytes(hashOf(t, h, b2))), "999999999")
	if types := fc.sentTypes(t); len(types) == 0 || types[0] != "getblocks" {
		t.Fatalf("hello behind tip must request getblocks, sent %v", types)
	}
	if !sess.pendingSyncHeights[1] || !sess.pendingSyncHeights[2] {
		t.Fatalf("pending heights = %v", sess.pendingSyncHeights)
	}
	// Solicited old blocks accepted under exemption, consumed once.
	if err := ph.pm.onFrame(sess, blockMsg(t, ph, b1, 2)); err != nil {
		t.Fatal(err)
	}
	if h.chain.Height() != 1 || sess.pendingSyncHeights[1] {
		t.Fatalf("after solicited b1 height=%d pending=%v", h.chain.Height(), sess.pendingSyncHeights)
	}
	if err := ph.pm.onFrame(sess, blockMsg(t, ph, b2, 2)); err != nil {
		t.Fatal(err)
	}
	if h.chain.Height() != 2 {
		t.Fatalf("after solicited b2 height=%d", h.chain.Height())
	}
	// Post-catch-up: another old tip extension via sync channel,
	// claiming tip_height 999 in the block message, is a new block
	// and fails (d1). The claim must not widen the exemption.
	b3 := h.buildBlock(b2, reward, ml, 0)
	if err := ph.pm.onFrame(sess, blockMsg(t, ph, b3, 999)); err != nil {
		t.Fatal(err)
	}
	if h.chain.Height() != 2 {
		t.Fatal("unsolicited old block with inflated tip_height claim must be (d1)-rejected")
	}
	// Fresh version of b3 (timestamp near now) is accepted as new.
	b3.Header.Timestamp = uint64(h.now) - 10
	if err := ph.pm.onFrame(sess, blockMsg(t, ph, b3, 999)); err != nil {
		t.Fatal(err)
	}
	if h.chain.Height() != 3 {
		t.Fatalf("fresh unsolicited block height=%d", h.chain.Height())
	}
}

// Fork ancestry: hello unknown heavier tip triggers getblocksbyhash
// walk along prev_hash to the known ancestor; segment arrival
// switches the chain. Anti-flood: each hash requested once.
func TestPeerForkAncestryWalkSwitches(t *testing.T) {
	if testing.Short() {
		t.Skip("needs OpenSSL identity generation")
	}
	ph := newPeerHarnessWithKeys(t)
	h := ph.h
	ml := testutil.MLDigestSyn
	genesis := h.tip()
	// Local chain h1; peer fork h1'..h3' from genesis.
	a1 := h.buildBlock(genesis, reward, ml, 0)
	h.mustAccept(a1, StatusAccepted)
	f1 := h.buildBlock(genesis, reward, ml, 7)
	f2 := h.buildBlock(f1, reward, ml, 7)
	f3 := h.buildBlock(f2, reward, ml, 7)
	h.now = float64(f3.Header.Timestamp) + 10
	sess, fc := ph.newSession()
	// Hello: tip h3 unknown, behind => getblocks + fork walk.
	ph.establish(t, sess, 3, hex.EncodeToString(hashBytes(hashOf(t, h, f3))), "999999999999")
	types := fc.sentTypes(t)
	foundFork := false
	for _, kind := range types {
		if kind == "getblocksbyhash" {
			foundFork = true
		}
	}
	if !foundFork {
		t.Fatalf("unknown heavier tip must trigger getblocksbyhash, sent %v", types)
	}
	// Feed fork tip first (orphan), walk requests parent, etc.
	for _, b := range []*validation.Block{f3, f2, f1} {
		if err := ph.pm.onFrame(sess, blockMsg(t, ph, b, 3)); err != nil {
			t.Fatal(err)
		}
	}
	if h.chain.Height() != 3 || h.chain.TipHash() != hashOf(t, h, f3) {
		t.Fatalf("after fork walk height=%d tip match=%v",
			h.chain.Height(), h.chain.TipHash() == hashOf(t, h, f3))
	}
	// Each hash requested at most once across the whole walk.
	counts := map[string]int{}
	for _, msg := range fc.sentJSON(t) {
		if msg["type"] == "getblocksbyhash" {
			for _, hx := range msg["hashes"].([]any) {
				counts[hx.(string)]++
			}
		}
	}
	for hx, n := range counts {
		if n != 1 {
			t.Errorf("hash %s requested %d times (anti-flood: once)", hx[:16], n)
		}
	}
	// Repeated hello with same tip: known now, no new requests.
	before := len(fc.sentTypes(t))
	if err := ph.pm.onFrame(sess, ph.hello(t, 3,
		hex.EncodeToString(hashBytes(hashOf(t, h, f3))), "999999999999")); err != nil {
		t.Fatal(err)
	}
	if len(fc.sentTypes(t)) != before {
		t.Fatal("known tip hello must not re-request (anti-flood)")
	}
}

// Equal-height heavier claim triggers the walk but an old withheld
// branch does not switch until a fresh extension (F316), even
// though the segment was solicited.
func TestPeerForkWithheldBranchGate(t *testing.T) {
	if testing.Short() {
		t.Skip("needs OpenSSL identity generation")
	}
	ph := newPeerHarnessWithKeys(t)
	h := ph.h
	ml := testutil.MLDigestSyn
	genesis := h.tip()
	a1 := h.buildBlock(genesis, reward, ml, 0)
	h.mustAccept(a1, StatusAccepted)
	a2 := h.buildBlock(a1, reward, ml, 0)
	h.mustAccept(a2, StatusAccepted)
	a3 := h.buildBlock(a2, reward, ml, 0)
	h.mustAccept(a3, StatusAccepted)
	f1 := h.buildBlock(genesis, reward, ml, 8)
	f2 := h.buildBlock(f1, reward, ml, 8)
	f3 := h.buildBlock(f2, reward, ml, 8)
	// Clock far ahead: fork segment is old; hello tip height equal
	// (not behind) but chainwork claim heavier => walk, no IBD.
	h.now = float64(f3.Header.Timestamp) + 10000
	sess, fc := ph.newSession()
	ph.establish(t, sess, 3, hex.EncodeToString(hashBytes(hashOf(t, h, f3))),
		"999999999999999")
	if sess.forkWalkIBD {
		t.Fatal("equal-height walk must not be marked IBD")
	}
	foundFork := false
	for _, kind := range fc.sentTypes(t) {
		if kind == "getblocksbyhash" {
			foundFork = true
		}
		if kind == "getblocks" {
			t.Fatal("not behind advertised tip: no getblocks expected")
		}
	}
	if !foundFork {
		t.Fatal("heavier claim must trigger fork walk")
	}
	for _, b := range []*validation.Block{f3, f2, f1} {
		if err := ph.pm.onFrame(sess, blockMsg(t, ph, b, 3)); err != nil {
			t.Fatal(err)
		}
	}
	if h.chain.Height() != 3 || h.chain.TipHash() != hashOf(t, h, a3) {
		t.Fatalf("withheld old branch switched: height=%d (F316 gate failed)", h.chain.Height())
	}
	if h.chain.SideBlockCount() == 0 {
		t.Fatal("withheld segment should be retained in side index")
	}
	// Fresh extension switches.
	f4 := h.buildBlock(f3, reward, ml, 8)
	f4.Header.Timestamp = uint64(h.now) - 10
	if err := ph.pm.onFrame(sess, blockMsg(t, ph, f4, 4)); err != nil {
		t.Fatal(err)
	}
	if h.chain.Height() != 4 || h.chain.TipHash() != hashOf(t, h, f4) {
		t.Fatalf("fresh extension must switch: height=%d", h.chain.Height())
	}
}

// Responder side: getblocksbyhash serves main/side, blocknotfound
// for unknown/invalid; getblocks serves main chain by height.
func TestPeerBlockServing(t *testing.T) {
	if testing.Short() {
		t.Skip("needs OpenSSL identity generation")
	}
	ph := newPeerHarnessWithKeys(t)
	h := ph.h
	ml := testutil.MLDigestSyn
	b1 := h.buildBlock(h.tip(), reward, ml, 0)
	h.mustAccept(b1, StatusAccepted)
	sess, fc := ph.newSession()
	ph.establish(t, sess, 1, hex.EncodeToString(hashBytes(h.chain.TipHash())), "0")
	unknown := strings.Repeat("ef", 32)
	raw, _ := json.Marshal(map[string]any{
		"type": "getblocksbyhash",
		"hashes": []string{
			hex.EncodeToString(hashBytes(hashOf(t, h, b1))), unknown},
		"node_id": hex.EncodeToString(ph.peerID),
	})
	if err := ph.pm.onFrame(sess, raw); err != nil {
		t.Fatal(err)
	}
	types := fc.sentTypes(t)
	if len(types) != 2 || types[0] != "block" || types[1] != "blocknotfound" {
		t.Fatalf("serving types = %v", types)
	}
	raw, _ = json.Marshal(map[string]any{
		"type": "getblocks", "from_height": 0, "to_height": 99,
		"node_id": hex.EncodeToString(ph.peerID),
	})
	if err := ph.pm.onFrame(sess, raw); err != nil {
		t.Fatal(err)
	}
	types = fc.sentTypes(t)
	if len(types) != 4 { // genesis + b1, capped at local height
		t.Fatalf("getblocks serving types = %v", types)
	}
	// Malformed getblocksbyhash disconnects.
	raw, _ = json.Marshal(map[string]any{"type": "getblocksbyhash", "hashes": "nope"})
	if err := ph.pm.onFrame(sess, raw); err == nil {
		t.Fatal("malformed getblocksbyhash must disconnect")
	}
}
