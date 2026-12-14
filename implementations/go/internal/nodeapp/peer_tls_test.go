package nodeapp

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"testing"
	"time"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/p2p"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

// Real TLS two-node evidence for item 5: PeerManager sessions are
// established through the C helper (TLS 1.3, X25519MLKEM768,
// ML-DSA-65 RPK), NODEID is bound to the actual handshake transcript,
// seed pins are enforced before registration, and a gossip block
// crosses the established session into the peer chain. This is the
// production-path counterpart to p2p-smoke's synthetic context.

type realTLSNode struct {
	h      *chainHarness
	id     *p2p.TLSIdentity
	gossip *p2p.GossipNode
	pm     *PeerManager
}

func newRealTLSNode(t *testing.T, seeds []any) *realTLSNode {
	t.Helper()
	h := newChainHarness(t, nil)
	id, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate TLS identity (helper/OpenSSL required, not a skip): %v", err)
	}
	sk, err := id.SecretKey()
	if err != nil {
		t.Fatal(err)
	}
	gossip, err := p2p.NewGossipNode(id.RawPublicKey, sk, h.chain.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := NewPeerManager(h.chain, gossip, PeerManagerOptions{
		Network:    "regtest",
		ListenHost: "127.0.0.1",
		ListenPort: 0,
		Seeds:      seeds,
		Identity:   id,
		Logger:     log.New(io.Discard, "", 0),
		NowFn:      func() float64 { return h.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	node := &realTLSNode{h: h, id: id, gossip: gossip, pm: pm}
	gossip.SendFn = pm.Fanout
	gossip.OnBlock = func(block *validation.Block) bool {
		status, _ := h.chain.AcceptBlock(block, AcceptOptions{Source: "gossip-test"})
		return status == StatusAccepted || status == StatusSide || status == StatusDuplicate
	}
	gossip.OnTransaction = func(tx *consensus.Transaction) bool {
		ok, _, _ := h.chain.AddTransaction(tx)
		return ok
	}
	return node
}

func waitForPeerCondition(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func sessionSnapshot(pm *PeerManager) []*session {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	out := make([]*session, 0, len(pm.sessions))
	for sess := range pm.sessions {
		out = append(out, sess)
	}
	return out
}

func TestPeerRealTLSPinnedSeedNodeIDAndGossipBlock(t *testing.T) {
	if testing.Short() {
		t.Skip("real TLS helper handshake skipped in -short mode")
	}
	a := newRealTLSNode(t, nil)
	if err := a.pm.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.pm.Stop()

	seed := fmt.Sprintf("127.0.0.1:%d@node_id=%s,spki_hex=%s",
		a.pm.ListenPort(), hex.EncodeToString(a.id.NodeID), hex.EncodeToString(a.id.SPKIDER))
	b := newRealTLSNode(t, []any{seed})
	if err := b.pm.Start(); err != nil {
		t.Fatal(err)
	}
	defer b.pm.Stop()

	waitForPeerCondition(t, "both sides register the pinned peer", func() bool {
		return a.pm.PeerCount() == 1 && b.pm.PeerCount() == 1
	})
	if a.pm.HandshakesOK() < 1 || b.pm.HandshakesOK() < 1 {
		t.Fatalf("handshakes ok a=%d b=%d", a.pm.HandshakesOK(), b.pm.HandshakesOK())
	}
	aSessions := sessionSnapshot(a.pm)
	bSessions := sessionSnapshot(b.pm)
	if len(aSessions) != 1 || len(bSessions) != 1 {
		t.Fatalf("sessions a=%d b=%d", len(aSessions), len(bSessions))
	}
	as, bs := aSessions[0], bSessions[0]
	if as.outbound {
		t.Fatal("A session is inbound and must not be marked outbound")
	}
	if !bs.outbound {
		t.Fatal("B seed session must be outbound")
	}
	if !bytes.Equal(as.nodeID, b.id.NodeID) || !bytes.Equal(bs.nodeID, a.id.NodeID) {
		t.Fatal("TLS-authenticated peer identities are not the expected opposite nodes")
	}
	if !bytes.Equal(as.publicKey, b.id.RawPublicKey) || !bytes.Equal(bs.publicKey, a.id.RawPublicKey) {
		t.Fatal("TLS RPKs do not match peer identities")
	}
	if !bytes.Equal(as.spkiDER, b.id.SPKIDER) || !bytes.Equal(bs.spkiDER, a.id.SPKIDER) {
		t.Fatal("TLS SPKI DERs do not match peer identities")
	}
	if len(as.transcriptHash) != 48 || !bytes.Equal(as.transcriptHash, bs.transcriptHash) {
		t.Fatalf("real transcript hashes differ or wrong length: a=%d b=%d equal=%v",
			len(as.transcriptHash), len(bs.transcriptHash), bytes.Equal(as.transcriptHash, bs.transcriptHash))
	}
	for _, sess := range []*session{as, bs} {
		if sess.details == nil || sess.details.Version != 0x0304 ||
			sess.details.Cipher != "TLS_AES_256_GCM_SHA384" ||
			sess.details.Group != "X25519MLKEM768" ||
			sess.details.ServerCertType != 2 || sess.details.ClientCertType != 2 ||
			sess.details.PeerX509Present {
			t.Fatalf("unexpected negotiated TLS details: %+v", sess.details)
		}
	}

	// Byte-identical NODEID redelivery on the real session is dropped
	// by the (session, peer) slot; registration remains intact. The
	// first send uses a fresh ML-DSA signature, so it replaces the
	// slot; the second identical send is the duplicate.
	wire, err := p2p.BuildNodeIDWire(a.h.chain.Fingerprint, a.gossip.NodeID,
		as.transcriptHash, a.gossip.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := as.conn.SendFrame(wire); err != nil {
		t.Fatal(err)
	}
	if err := as.conn.SendFrame(wire); err != nil {
		t.Fatal(err)
	}
	waitForPeerCondition(t, "duplicate NODEID dropped on real session", func() bool {
		return b.pm.NodeIDDuplicatesDropped() == 1
	})
	if a.pm.PeerCount() != 1 || b.pm.PeerCount() != 1 {
		t.Fatalf("peer registration lost after duplicate NODEID: a=%d b=%d",
			a.pm.PeerCount(), b.pm.PeerCount())
	}

	// A fresh regtest block accepted by A crosses gossip/Fanout and
	// is accepted by B's chain.
	b1 := a.h.buildBlock(a.h.tip(), reward, testutil.MLDigestSyn, 0)
	a.h.mustAccept(b1, StatusAccepted)
	a.gossip.BlockValidator = func(block *validation.Block) (bool, string) {
		if a.h.chain.KnowsHash(hashOf(t, a.h, block)) {
			return true, ""
		}
		return false, "block not in local chain"
	}
	if _, err := a.gossip.BroadcastBlock(b1); err != nil {
		t.Fatal(err)
	}
	waitForPeerCondition(t, "B accepts gossip block", func() bool {
		return b.h.chain.Height() == 1
	})
	if b.h.chain.TipHash() != a.h.chain.TipHash() {
		t.Fatal("B tip does not match A after gossip block")
	}
}

func TestPeerRealTLSWrongSeedPinsDoNotRegister(t *testing.T) {
	if testing.Short() {
		t.Skip("real TLS helper handshake skipped in -short mode")
	}
	a := newRealTLSNode(t, nil)
	if err := a.pm.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.pm.Stop()

	stranger, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatal(err)
	}

	// Wrong node_id pin: TLS itself completes, then CheckSeedPin
	// disconnects before NODEID/hello and registration. Do not assert
	// A's handshake counter: its inbound session may already have
	// counted the completed TLS handshake.
	wrongNodeSeed := fmt.Sprintf("127.0.0.1:%d@node_id=%s",
		a.pm.ListenPort(), hex.EncodeToString(stranger.NodeID))
	c := newRealTLSNode(t, []any{wrongNodeSeed})
	if err := c.pm.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.pm.Stop()
	waitForPeerCondition(t, "wrong node_id pin connect failure", func() bool {
		return c.pm.HandshakesFailed() >= 1
	})
	// Give A a bounded moment to observe the disconnect; neither side
	// may register the other.
	time.Sleep(300 * time.Millisecond)
	if c.pm.PeerCount() != 0 || a.pm.PeerCount() != 0 {
		t.Fatalf("wrong node_id pin registered: c=%d a=%d", c.pm.PeerCount(), a.pm.PeerCount())
	}

	// Wrong SPKI pin: handshake-layer rejection, no session and no
	// registration. Direct connectSeed keeps this deterministic and
	// avoids maintain-loop retry timing.
	d := newRealTLSNode(t, nil)
	entry, err := ParseSeedEntry(fmt.Sprintf("127.0.0.1:%d@spki_hex=%s",
		a.pm.ListenPort(), hex.EncodeToString(stranger.SPKIDER)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.pm.connectSeed(entry); err == nil {
		t.Fatal("wrong SPKI pin must fail the TLS handshake")
	}
	if d.pm.PeerCount() != 0 {
		t.Fatalf("wrong SPKI pin registered %d peers", d.pm.PeerCount())
	}
	time.Sleep(300 * time.Millisecond)
	if a.pm.PeerCount() != 0 {
		t.Fatalf("A registered a wrong-pin peer: %d", a.pm.PeerCount())
	}
}
