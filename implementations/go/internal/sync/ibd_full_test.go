// Stage 4 lane ② — IBD -> UTXO complete wiring tests.
//
// Covers the four gaps closed by ibd_full.go: resume (a re-fed
// header batch is skipped, never re-applied; a restarted session
// resumes from a restored tip), parallel fetch (same UTXO set as the
// sequential path, key by key; a fetch error applies nothing),
// orphan cache (a body cached before its parent is reused instead of
// re-fetched), and reorg rollback + replay (rollback to the fork
// point restores the pre-fork set key by key, then replaying the fork
// applies it).
package sync_test

import (
	"bytes"
	"errors"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/sync"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/utxo"
	"qam-node-go/internal/validation"
)

// snapshotsEqual compares two UTXO snapshots key by key (Utxo holds a
// []byte digest, so the comparison is field by field).
func snapshotsEqual(a, b map[consensus.UTXOKey]utxo.Utxo) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok {
			return false
		}
		if v.TxID != w.TxID || v.Index != w.Index || v.AmountQunit != w.AmountQunit ||
			v.TypeByte != w.TypeByte || !bytes.Equal(v.OwnerDigest, w.OwnerDigest) {
			return false
		}
	}
	return true
}

func fetchFrom(t *testing.T, byHeight map[uint64]validation.Block, calls *int) sync.FetchFn {
	t.Helper()
	return func(header consensus.BlockHeader) (*validation.Block, error) {
		if calls != nil {
			*calls++
		}
		blk, ok := byHeight[header.Height]
		if !ok {
			return nil, nil
		}
		b := blk
		return &b, nil
	}
}

func TestIBDSessionResumeSkipsAppliedHeaders(t *testing.T) {
	genesisBlock, h1, h2, _ := testutil.MakeChain(t)
	byHeight := map[uint64]validation.Block{0: genesisBlock, 1: h1, 2: h2}
	headers := []consensus.BlockHeader{genesisBlock.Header, h1.Header, h2.Header}

	set := utxo.NewUtxoSet()
	session := sync.NewIBDSession()
	synced, err := session.SyncBodies(headers, sync.SyncBodiesOptions{
		FetchFn: fetchFrom(t, byHeight, nil),
		ApplyFn: utxo.IBDApplyFn(set, nil),
	})
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if len(synced) != 3 || set.Len() != 3 {
		t.Fatalf("first sync: synced=%d set len=%d, want 3/3", len(synced), set.Len())
	}
	before := utxo.SnapshotUtxoSet(set)

	// Re-feed the same headers: resume must skip all three (no
	// re-validation, no re-apply — a re-apply would fail on spent
	// inputs, so len==0 plus an unchanged set proves the skip).
	calls := 0
	synced, err = session.SyncBodies(headers, sync.SyncBodiesOptions{
		FetchFn: fetchFrom(t, byHeight, &calls),
		ApplyFn: utxo.IBDApplyFn(set, nil),
	})
	if err != nil {
		t.Fatalf("resume sync: %v", err)
	}
	if len(synced) != 0 {
		t.Fatalf("resume must sync 0 blocks, got %d", len(synced))
	}
	if calls != 0 {
		t.Fatalf("resume must not fetch at all, got %d fetch calls", calls)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(set), before) {
		t.Fatal("set must be unchanged by a resumed (skipped) sync")
	}
	if h, ok := session.LastHeight(); !ok || h != 2 {
		t.Fatalf("last height = %d ok=%v, want 2/true", h, ok)
	}
}

func TestIBDSessionResumeFromRestoredTip(t *testing.T) {
	genesisBlock, h1, h2, _ := testutil.MakeChain(t)
	byHeight := map[uint64]validation.Block{0: genesisBlock, 1: h1, 2: h2}
	headers := []consensus.BlockHeader{genesisBlock.Header, h1.Header, h2.Header}

	// Simulate a restart: the set is already at h2, the new session
	// only knows the tip header.
	set := utxo.NewUtxoSet()
	for _, blk := range []validation.Block{genesisBlock, h1, h2} {
		if _, err := utxo.ApplyBlockToUTXO(&blk, set, nil); err != nil {
			t.Fatalf("pre-apply: %v", err)
		}
	}
	before := utxo.SnapshotUtxoSet(set)

	session := sync.NewIBDSession()
	session.RestoreTip(&h2.Header)
	calls := 0
	synced, err := session.SyncBodies(headers, sync.SyncBodiesOptions{
		FetchFn: fetchFrom(t, byHeight, &calls),
		ApplyFn: utxo.IBDApplyFn(set, nil),
	})
	if err != nil {
		t.Fatalf("resumed sync: %v", err)
	}
	if len(synced) != 0 || calls != 0 {
		t.Fatalf("resumed sync must skip everything (synced=%d calls=%d)", len(synced), calls)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(set), before) {
		t.Fatal("set must be unchanged by a resumed sync")
	}
	// Rolling back below a restored tip (no receipts in this session)
	// fails closed.
	if err := session.RollbackTo(1, func(*validation.Block) error { return nil }); err == nil {
		t.Fatal("RollbackTo below a restored tip must fail closed")
	}
}

func TestSyncBodiesParallelMatchesSequential(t *testing.T) {
	genesisBlock, h1, h2, _ := testutil.MakeChain(t)
	byHeight := map[uint64]validation.Block{0: genesisBlock, 1: h1, 2: h2}
	headers := []consensus.BlockHeader{genesisBlock.Header, h1.Header, h2.Header}

	// Sequential reference (per-block apply on a fresh set).
	reference := utxo.NewUtxoSet()
	for _, blk := range []validation.Block{genesisBlock, h1, h2} {
		if _, err := utxo.ApplyBlockToUTXO(&blk, reference, nil); err != nil {
			t.Fatalf("reference apply: %v", err)
		}
	}

	// Parallel fetch + in-order validate/apply.
	live := utxo.NewUtxoSet()
	synced, err := sync.SyncBodiesParallel(headers, sync.SyncBodiesOptions{
		FetchFn: fetchFrom(t, byHeight, nil),
		ApplyFn: utxo.IBDApplyFn(live, nil),
	}, 2)
	if err != nil {
		t.Fatalf("parallel sync: %v", err)
	}
	if len(synced) != 3 {
		t.Fatalf("parallel synced = %d, want 3", len(synced))
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(live), utxo.SnapshotUtxoSet(reference)) {
		t.Fatal("parallel-synced set must match the sequential reference key by key")
	}
}

func TestSyncBodiesParallelFetchErrorAppliesNothing(t *testing.T) {
	genesisBlock, h1, h2, _ := testutil.MakeChain(t)
	byHeight := map[uint64]validation.Block{0: genesisBlock, 1: h1, 2: h2}
	headers := []consensus.BlockHeader{genesisBlock.Header, h1.Header, h2.Header}
	boom := errors.New("peer dropped the connection")
	applied := 0
	_, err := sync.SyncBodiesParallel(headers, sync.SyncBodiesOptions{
		FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
			if header.Height == 2 {
				return nil, boom
			}
			blk := byHeight[header.Height]
			b := blk
			return &b, nil
		},
		ApplyFn: func(*validation.Block) error { applied++; return nil },
	}, 3)
	if !errors.Is(err, boom) {
		t.Fatalf("parallel fetch error must propagate, got %v", err)
	}
	if applied != 0 {
		t.Fatalf("a fetch error must apply nothing, got %d applies", applied)
	}
}

func TestOrphanCacheReusedBySession(t *testing.T) {
	genesisBlock, h1, h2, _ := testutil.MakeChain(t)
	byHeight := map[uint64]validation.Block{0: genesisBlock, 1: h1, 2: h2}
	headers := []consensus.BlockHeader{genesisBlock.Header, h1.Header, h2.Header}

	session := sync.NewIBDSession()
	// h2 arrives before its parent is known: cache it.
	if err := session.CacheOrphan(&h2, nil); err != nil {
		t.Fatalf("cache orphan: %v", err)
	}
	if session.OrphanCount() != 1 {
		t.Fatalf("orphan count = %d, want 1", session.OrphanCount())
	}
	set := utxo.NewUtxoSet()
	calls := 0
	synced, err := session.SyncBodies(headers, sync.SyncBodiesOptions{
		FetchFn: fetchFrom(t, byHeight, &calls),
		ApplyFn: utxo.IBDApplyFn(set, nil),
	})
	if err != nil {
		t.Fatalf("sync with orphan cache: %v", err)
	}
	if len(synced) != 3 {
		t.Fatalf("synced = %d, want 3", len(synced))
	}
	if calls != 2 {
		t.Fatalf("fetch calls = %d, want 2 (h2 must come from the cache)", calls)
	}
	if session.OrphanCount() != 0 {
		t.Fatalf("orphan cache must be drained, got %d", session.OrphanCount())
	}
	if set.Len() != 3 {
		t.Fatalf("set len = %d, want 3", set.Len())
	}
}

// TestIBDSessionRollbackAndReplay: sync [g,h1,h2], roll back h2 to
// the fork point (set must equal the [g,h1] state key by key), then
// replay a fork h2' (same parent, different spend outputs) and check
// the set equals a fresh per-block apply of [g,h1,h2'].
func TestIBDSessionRollbackAndReplay(t *testing.T) {
	genesisBlock, h1, h2, _ := testutil.MakeChain(t)
	byHeight := map[uint64]validation.Block{0: genesisBlock, 1: h1, 2: h2}
	headers := []consensus.BlockHeader{genesisBlock.Header, h1.Header, h2.Header}

	set := utxo.NewUtxoSet()
	receipts := map[uint64]*utxo.BlockApplyReceipt{}
	applyFn := func(block *validation.Block) error {
		receipt, err := utxo.ApplyBlockToUTXO(block, set, nil)
		if err != nil {
			return err
		}
		receipts[block.Header.Height] = receipt
		return nil
	}
	session := sync.NewIBDSession()
	if _, err := session.SyncBodies(headers, sync.SyncBodiesOptions{
		FetchFn: fetchFrom(t, byHeight, nil),
		ApplyFn: applyFn,
	}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if set.Len() != 3 {
		t.Fatalf("set len after sync = %d, want 3", set.Len())
	}

	// Reference state after [g,h1] only.
	refAfterH1 := utxo.NewUtxoSet()
	for _, blk := range []validation.Block{genesisBlock, h1} {
		if _, err := utxo.ApplyBlockToUTXO(&blk, refAfterH1, nil); err != nil {
			t.Fatalf("reference apply: %v", err)
		}
	}

	rollbackFn := func(block *validation.Block) error {
		receipt, ok := receipts[block.Header.Height]
		if !ok {
			return errors.New("no receipt for this block")
		}
		return utxo.RollbackBlock(block, set, receipt, nil)
	}
	if err := session.RollbackTo(1, rollbackFn); err != nil {
		t.Fatalf("rollback to h=1: %v", err)
	}
	if session.AppliedCount() != 2 {
		t.Fatalf("applied count after rollback = %d, want 2", session.AppliedCount())
	}
	if h, ok := session.LastHeight(); !ok || h != 1 {
		t.Fatalf("last height after rollback = %d ok=%v, want 1/true", h, ok)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(set), utxo.SnapshotUtxoSet(refAfterH1)) {
		t.Fatal("set after rollback must equal the [g,h1] state key by key")
	}

	// Fork h2': same parent (h1), different spend (different output
	// amounts -> different txid -> different block).
	h1Key := testutil.H1CoinbaseKey(t, h1)
	spendTx2, _ := testutil.MakeSpendTx(t, h1Key.TxID, 2_000_000, 3_000_000)
	h2Fork := testutil.BuildBlock(t, 2, &h1.Header, testutil.T0+60, []consensus.Transaction{spendTx2}, testutil.H2CoinbasePay, "ml", 0x01, testutil.MLPKDigest())
	if res := validation.ValidateBlock(&h2Fork, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{}); !res.Valid {
		t.Fatalf("fork h2' invalid: %s", res.Reason)
	}
	forkByHeight := map[uint64]validation.Block{2: h2Fork}
	synced, err := session.SyncBodies([]consensus.BlockHeader{h2Fork.Header}, sync.SyncBodiesOptions{
		FetchFn: fetchFrom(t, forkByHeight, nil),
		ApplyFn: applyFn,
	})
	if err != nil {
		t.Fatalf("replay fork: %v", err)
	}
	if len(synced) != 1 {
		t.Fatalf("replayed = %d, want 1", len(synced))
	}
	reference := utxo.NewUtxoSet()
	for _, blk := range []validation.Block{genesisBlock, h1, h2Fork} {
		if _, err := utxo.ApplyBlockToUTXO(&blk, reference, nil); err != nil {
			t.Fatalf("reference fork apply: %v", err)
		}
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(set), utxo.SnapshotUtxoSet(reference)) {
		t.Fatal("set after fork replay must equal the [g,h1,h2'] reference key by key")
	}
}
