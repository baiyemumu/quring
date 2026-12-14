package p2p_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"qam-node-go/internal/p2p"
)

// TestTwoNodeGossipInteropTLS runs the p2p-smoke runner as two
// independent OS processes (one sender, one receiver) over real TLS
// 1.3 + ML-DSA-65 RPK — not a single-process mock — and asserts the
// receiver got the tx and the block, validated the block with the
// real block validation, and deduplicated the repeated tx and NODEID.
//
// This mirrors Python's tests/test_p2p_twonode_tls.py: same gossip
// assertions as TestTwoNodeGossipInterop, plus the TLS evidence —
// every connection completed a mutual-RPK TLS 1.3 handshake (version
// 0x0304, TLS_AES_256_GCM_SHA384, X25519MLKEM768, cert types 2/2, no
// X.509 certificate on either side, peer RPK raw 1,952 B, peer
// node_id == A's node_id), zero handshake errors. The negative
// control (wrong pinned key => handshake fails, no message
// delivered) lives in tls_transport_test.go.
func TestTwoNodeGossipInteropTLS(t *testing.T) {
	if testing.Short() {
		t.Skip("two-node TLS interop needs real processes + the helper; skipped in -short mode")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(os.Getenv("HOME"), ".local/go/bin/go")
	}
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "p2p-smoke")
	build := exec.Command(goBin, "build", "-o", binPath, "./cmd/p2p-smoke")
	build.Dir = repoRoot(t)
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("building p2p-smoke runner: %v", err)
	}

	rendezvous := filepath.Join(tmp, "rendezvous")
	out := filepath.Join(tmp, "out")
	if err := os.MkdirAll(rendezvous, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmdB := exec.CommandContext(ctx, binPath, "--role", "b", "--rendezvous", rendezvous, "--out", out, "--tls")
	cmdA := exec.CommandContext(ctx, binPath, "--role", "a", "--rendezvous", rendezvous, "--out", out, "--tls")
	cmdB.Stdout = os.Stdout
	cmdB.Stderr = os.Stderr
	cmdA.Stdout = os.Stdout
	cmdA.Stderr = os.Stderr
	if err := cmdB.Start(); err != nil {
		t.Fatalf("starting role B: %v", err)
	}
	// Give B a moment to bind before A starts asking for b.json
	// (A waits up to 60 s anyway; this only shortens the run).
	time.Sleep(500 * time.Millisecond)
	if err := cmdA.Start(); err != nil {
		t.Fatalf("starting role A: %v", err)
	}
	if err := cmdA.Wait(); err != nil {
		t.Fatalf("role A exited with error: %v", err)
	}
	if err := cmdB.Wait(); err != nil {
		t.Fatalf("role B exited with error: %v", err)
	}

	var aOut struct {
		Role          string          `json:"role"`
		SentTxid      string          `json:"sent_txid"`
		SentBlockHash string          `json:"sent_block_hash"`
		SeqAfter      int64           `json:"seq_after"`
		Stats         p2p.GossipStats `json:"stats"`
		NodeID        string          `json:"node_id"`
	}
	var bOut struct {
		Role     string `json:"role"`
		Received struct {
			Txids      []string `json:"txids"`
			Blocks     []string `json:"blocks"`
			BlockValid []struct {
				Valid  bool   `json:"valid"`
				Reason string `json:"reason"`
			} `json:"block_valid"`
		} `json:"received"`
		Stats             p2p.GossipStats  `json:"stats"`
		LastDiscardReason string           `json:"last_discard_reason"`
		Errors            []string         `json:"errors"`
		HandshakeErrors   []string         `json:"handshake_errors"`
		Handshakes        []p2p.TLSDetails `json:"handshakes"`
		TimedOut          bool             `json:"timed_out"`
	}
	readJSON(t, filepath.Join(out, "a.json"), &aOut)
	readJSON(t, filepath.Join(out, "b.json"), &bOut)

	if bOut.TimedOut {
		t.Fatal("role B timed out waiting for the expected messages")
	}
	if len(bOut.Errors) != 0 {
		t.Fatalf("role B server errors: %v", bOut.Errors)
	}
	if len(bOut.HandshakeErrors) != 0 {
		t.Fatalf("role B handshake errors: %v", bOut.HandshakeErrors)
	}
	// Five TLS connections (one per envelope), all mutual-RPK TLS 1.3.
	if len(bOut.Handshakes) != 5 {
		t.Fatalf("B handshakes = %d, want 5: %+v", len(bOut.Handshakes), bOut.Handshakes)
	}
	for i, h := range bOut.Handshakes {
		if h.Version != 0x0304 {
			t.Fatalf("handshake %d: version 0x%04X, want 0x0304", i, h.Version)
		}
		if h.Cipher != "TLS_AES_256_GCM_SHA384" {
			t.Fatalf("handshake %d: cipher %q, want TLS_AES_256_GCM_SHA384", i, h.Cipher)
		}
		if h.Group != "X25519MLKEM768" {
			t.Fatalf("handshake %d: group %q, want X25519MLKEM768", i, h.Group)
		}
		if h.ServerCertType != 2 || h.ClientCertType != 2 {
			t.Fatalf("handshake %d: cert types server=%d client=%d, want 2/2", i, h.ServerCertType, h.ClientCertType)
		}
		if h.PeerX509Present {
			t.Fatalf("handshake %d: peer presented an X.509 certificate", i)
		}
		if h.PeerRPKRawLen != 1952 {
			t.Fatalf("handshake %d: peer RPK raw length %d, want 1952", i, h.PeerRPKRawLen)
		}
		if h.PeerNodeID != aOut.NodeID {
			t.Fatalf("handshake %d: peer_node_id %s, want A's node_id %s", i, h.PeerNodeID, aOut.NodeID)
		}
	}
	if len(bOut.Received.Txids) != 1 || bOut.Received.Txids[0] != aOut.SentTxid {
		t.Fatalf("B received txids = %v, want [%s]", bOut.Received.Txids, aOut.SentTxid)
	}
	if len(bOut.Received.Blocks) != 1 || bOut.Received.Blocks[0] != aOut.SentBlockHash {
		t.Fatalf("B received blocks = %v, want [%s]", bOut.Received.Blocks, aOut.SentBlockHash)
	}
	if len(bOut.Received.BlockValid) != 1 || !bOut.Received.BlockValid[0].Valid {
		t.Fatalf("B block validation = %+v, want one valid block", bOut.Received.BlockValid)
	}
	if bOut.Received.BlockValid[0].Reason != "" {
		t.Fatalf("B block validation reason = %q, want empty", bOut.Received.BlockValid[0].Reason)
	}
	if bOut.Stats.ReceivedTx != 1 {
		t.Fatalf("B received_tx = %d, want 1", bOut.Stats.ReceivedTx)
	}
	if bOut.Stats.DuplicateTx != 1 {
		t.Fatalf("B duplicate_tx = %d, want 1", bOut.Stats.DuplicateTx)
	}
	if bOut.Stats.ReceivedBlock != 1 {
		t.Fatalf("B received_block = %d, want 1", bOut.Stats.ReceivedBlock)
	}
	if bOut.Stats.DuplicateBlock != 0 {
		t.Fatalf("B duplicate_block = %d, want 0", bOut.Stats.DuplicateBlock)
	}
	if bOut.Stats.ReceivedNodeID != 2 {
		t.Fatalf("B received_nodeid = %d, want 2", bOut.Stats.ReceivedNodeID)
	}
	if bOut.Stats.DuplicateNodeID != 1 {
		t.Fatalf("B duplicate_nodeid = %d, want 1", bOut.Stats.DuplicateNodeID)
	}
	// Real signed NODEID wire under the smoke runner's explicitly
	// synthetic session context: accepted once, duplicate once,
	// nothing discarded unbound/invalid. (Synthetic context proves
	// verify/dedup logic, not production TLS session binding.)
	if bOut.Stats.AcceptedNodeID != 1 {
		t.Fatalf("B accepted_nodeid = %d, want 1", bOut.Stats.AcceptedNodeID)
	}
	if bOut.Stats.DiscardNodeIDUnbound != 0 || bOut.Stats.DiscardNodeIDInvalid != 0 {
		t.Fatalf("B discard_nodeid_unbound=%d discard_nodeid_invalid=%d, want 0/0",
			bOut.Stats.DiscardNodeIDUnbound, bOut.Stats.DiscardNodeIDInvalid)
	}
	if aOut.SeqAfter != 5 {
		t.Fatalf("A seq_after = %d, want 5 (tx + block + dup tx + nodeid x2)", aOut.SeqAfter)
	}
	if aOut.Stats.SentTx != 2 {
		t.Fatalf("A sent_tx = %d, want 2", aOut.Stats.SentTx)
	}
	if aOut.Stats.SentBlock != 1 {
		t.Fatalf("A sent_block = %d, want 1", aOut.Stats.SentBlock)
	}
	if aOut.Stats.SentNodeID != 2 {
		t.Fatalf("A sent_nodeid = %d, want 2", aOut.Stats.SentNodeID)
	}
	t.Logf("two-node TLS interop OK: 5 mutual-RPK TLS 1.3 handshakes, B got tx %s and block %s (valid), dedup tx/nodeid confirmed, A seq_after=%d",
		aOut.SentTxid, aOut.SentBlockHash, aOut.SeqAfter)
}
