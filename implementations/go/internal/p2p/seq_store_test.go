// Stage 4 lane ② — last_seq persistence tests.
//
// Mirrors Python tests/test_stage4_lane1_seq.py: save / load restores
// the window and replay is still rejected, unknown sender returns
// nil, last_seq is keyed by (sender, chain), a never-contacted window
// writes nothing, the seen window is pruned on restore, and a corrupt
// seen blob fails closed.
package p2p_test

import (
	"bytes"
	"crypto/sha3"
	"path/filepath"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/p2p"
)

var (
	seqTestFP      = consensus.ChainFingerprintMainnet
	seqTestOtherFP = sha3.Sum256([]byte("QAM/testnet/v6"))
	seqSender      = bytes.Repeat([]byte{0xAB}, 32)
	seqOtherSender = bytes.Repeat([]byte{0xCD}, 32)
	seqNow         = int64(1_798_761_600)
)

func windowWithSeqs(t *testing.T, seqs []int64) *p2p.ReplayWindow {
	t.Helper()
	w := p2p.NewReplayWindow(seqSender)
	for i, seq := range seqs {
		if !w.Accept(seq, seqNow+int64(i), seqNow+int64(i)) {
			t.Fatalf("accept seq %d must succeed", seq)
		}
	}
	return w
}

func TestSeqStoreSaveLoadRestoresWindowAndReplayStillRejected(t *testing.T) {
	db := filepath.Join(t.TempDir(), "node.db")
	w := windowWithSeqs(t, []int64{5, 6, 7})
	if *w.HighestSeq != 7 || len(w.Seen()) != 3 {
		t.Fatalf("window: highest=%v seen=%d", w.HighestSeq, len(w.Seen()))
	}
	store, err := p2p.NewSeqStore(db)
	if err != nil {
		t.Fatalf("open seq store: %v", err)
	}
	if err := store.Save(seqSender, seqTestFP, w); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Simulated restart: new store object on the same file.
	store2, err := p2p.NewSeqStore(db)
	if err != nil {
		t.Fatalf("reopen seq store: %v", err)
	}
	defer store2.Close()
	restored, err := store2.Load(seqSender, seqTestFP)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if restored == nil {
		t.Fatal("restored window must not be nil")
	}
	if *restored.HighestSeq != 7 {
		t.Fatalf("highest_seq = %d, want 7", *restored.HighestSeq)
	}
	seen := restored.Seen()
	for _, seq := range []int64{5, 6, 7} {
		if _, ok := seen[seq]; !ok {
			t.Fatalf("seen must contain %d", seq)
		}
	}
	// Old seq replay still refused; new seq still accepted.
	if restored.Accept(6, seqNow+10, seqNow+10) {
		t.Fatal("replay of seq 6 must be refused")
	}
	if restored.Accept(5, seqNow+10, seqNow+10) {
		t.Fatal("replay of seq 5 must be refused")
	}
	if !restored.Accept(8, seqNow+10, seqNow+10) {
		t.Fatal("new seq 8 must be accepted")
	}
	if *restored.HighestSeq != 8 {
		t.Fatalf("highest_seq after accept = %d, want 8", *restored.HighestSeq)
	}
}

func TestSeqStoreLoadUnknownSenderReturnsNil(t *testing.T) {
	store, err := p2p.NewSeqStore(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatalf("open seq store: %v", err)
	}
	defer store.Close()
	w, err := store.Load(seqSender, seqTestFP)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if w != nil {
		t.Fatal("unknown sender must load nil")
	}
}

func TestSeqStoreLastSeqKeyedBySenderAndChain(t *testing.T) {
	// Same sender on a different chain is an independent window
	// (draft: last_seq per (sender, chain)).
	db := filepath.Join(t.TempDir(), "node.db")
	store, err := p2p.NewSeqStore(db)
	if err != nil {
		t.Fatalf("open seq store: %v", err)
	}
	defer store.Close()
	if err := store.Save(seqSender, seqTestFP, windowWithSeqs(t, []int64{42})); err != nil {
		t.Fatalf("save: %v", err)
	}
	w, err := store.Load(seqSender, seqTestOtherFP[:])
	if err != nil || w != nil {
		t.Fatalf("other chain must load nil, got w=%v err=%v", w, err)
	}
	w, err = store.Load(seqOtherSender, seqTestFP)
	if err != nil || w != nil {
		t.Fatalf("other sender must load nil, got w=%v err=%v", w, err)
	}
	w, err = store.Load(seqSender, seqTestFP)
	if err != nil || w == nil || *w.HighestSeq != 42 {
		t.Fatalf("same sender+chain must load highest 42, got w=%v err=%v", w, err)
	}
}

func TestSeqStoreSaveNeverContactedWindowWritesNothing(t *testing.T) {
	store, err := p2p.NewSeqStore(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatalf("open seq store: %v", err)
	}
	defer store.Close()
	w := p2p.NewReplayWindow(seqSender)
	if w.HighestSeq != nil {
		t.Fatal("fresh window must have nil highest_seq")
	}
	if err := store.Save(seqSender, seqTestFP, w); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := store.Load(seqSender, seqTestFP)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded != nil {
		t.Fatal("never-contacted window must write no row")
	}
}

func TestSeqStoreSeenWindowPrunedOnRestore(t *testing.T) {
	// A window whose seen set was saved with stale entries outside the
	// live interval is restored pruned to [highest-9999, highest].
	db := filepath.Join(t.TempDir(), "node.db")
	store, err := p2p.NewSeqStore(db)
	if err != nil {
		t.Fatalf("open seq store: %v", err)
	}
	w := p2p.NewReplayWindow(seqSender)
	seen := make(map[int64]struct{}, 20_001)
	for i := int64(0); i <= 20_000; i++ {
		seen[i] = struct{}{}
	}
	if err := w.Restore(20_000, seen); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if len(w.Seen()) != 10_000 {
		t.Fatalf("restore must prune to 10,000, got %d", len(w.Seen()))
	}
	if err := store.Save(seqSender, seqTestFP, w); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	store2, err := p2p.NewSeqStore(db)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store2.Close()
	restored, err := store2.Load(seqSender, seqTestFP)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if restored == nil || *restored.HighestSeq != 20_000 {
		t.Fatalf("restored highest = %v, want 20000", restored)
	}
	if len(restored.Seen()) != 10_000 {
		t.Fatalf("restored seen len = %d, want 10000", len(restored.Seen()))
	}
	for i := int64(10_001); i <= 20_000; i++ {
		if _, ok := restored.Seen()[i]; !ok {
			t.Fatalf("restored seen must contain %d", i)
		}
	}
}

func TestSeqStoreCorruptSeenBlobFailsClosed(t *testing.T) {
	db := filepath.Join(t.TempDir(), "node.db")
	store, err := p2p.NewSeqStore(db)
	if err != nil {
		t.Fatalf("open seq store: %v", err)
	}
	w := windowWithSeqs(t, []int64{1, 2})
	if err := store.Save(seqSender, seqTestFP, w); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := store.DB().Exec(
		"UPDATE last_seq SET seen = ? WHERE sender = ?",
		[]byte{0x01, 0x02, 0x03}, seqSender); err != nil { // 3 bytes: not a multiple of 8
		t.Fatalf("corrupt seen blob: %v", err)
	}
	if _, err := store.Load(seqSender, seqTestFP); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("not a multiple of 8")) {
		t.Fatalf("corrupt seen blob must fail with 'not a multiple of 8', got %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}
