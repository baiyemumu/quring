package p2p_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"qam-node-go/internal/p2p"
)

// TestTwoNodeGossipInterop runs the p2p-smoke runner as two
// independent OS processes (one sender, one receiver) over real
// loopback TCP — not a single-process mock — and asserts the receiver
// got the tx and the block, validated the block with the real block
// validation, and deduplicated the repeated tx and NODEID.
//
// This mirrors Python's tests/test_p2p_twonode.py.
func TestTwoNodeGossipInterop(t *testing.T) {
	if testing.Short() {
		t.Skip("two-node interop needs real processes; skipped in -short mode")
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

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmdB := exec.CommandContext(ctx, binPath, "--role", "b", "--rendezvous", rendezvous, "--out", out)
	cmdA := exec.CommandContext(ctx, binPath, "--role", "a", "--rendezvous", rendezvous, "--out", out)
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
		Stats             p2p.GossipStats `json:"stats"`
		LastDiscardReason string          `json:"last_discard_reason"`
		Errors            []string        `json:"errors"`
		TimedOut          bool            `json:"timed_out"`
	}
	readJSON(t, filepath.Join(out, "a.json"), &aOut)
	readJSON(t, filepath.Join(out, "b.json"), &bOut)

	if bOut.TimedOut {
		t.Fatal("role B timed out waiting for the expected messages")
	}
	if len(bOut.Errors) != 0 {
		t.Fatalf("role B server errors: %v", bOut.Errors)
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
	t.Logf("two-node interop OK: B got tx %s and block %s (valid), dedup tx/nodeid confirmed, A seq_after=%d",
		aOut.SentTxid, aOut.SentBlockHash, aOut.SeqAfter)
}

func readJSON(t *testing.T, path string, dst any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

// repoRoot finds the module root (the directory holding go.mod) by
// walking up from the test's working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found walking up from the test directory")
		}
		dir = parent
	}
}
