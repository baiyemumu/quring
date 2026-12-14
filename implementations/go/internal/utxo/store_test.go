// Stage 4 lane ② — SQLite persistence backend + prune physical
// delete tests.
//
// Mirrors Python tests/test_stage4_lane1_store.py: save / reopen /
// rebuild key by key, single-UTXO round-trip, duplicate-key rejection,
// empty-set persistence, the 0xB5 hard veto on the persistence path,
// and prune physical delete (rows really gone, protected heights
// refused, missing height / protection data fail closed).
package utxo_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/utxo"
)

func testUtxo(b byte, index uint32) utxo.Utxo {
	txid := bytes.Repeat([]byte{b}, 32)
	var tx [32]byte
	copy(tx[:], txid)
	return utxo.Utxo{
		TxID: tx, Index: index, AmountQunit: 1_000_000, TypeByte: 0x01,
		OwnerDigest: bytes.Repeat([]byte{b + 1}, 32),
	}
}

func cleanPruneOpts(upToHeight int64, over func(*utxo.PrunePhysicalOptions)) utxo.PrunePhysicalOptions {
	prunable := make(map[int64]int64)
	for h := int64(0); h < 10; h++ {
		prunable[h] = 100
	}
	o := utxo.PrunePhysicalOptions{
		UpToHeight:            upToHeight,
		KeepRotatedSet:        true,
		RotatedUtxoHeights:    map[int64]struct{}{50: {}, 60: {}},
		RevokeHeights:         map[int64]struct{}{70: {}},
		PrunableBytesByHeight: prunable,
	}
	if over != nil {
		over(&o)
	}
	return o
}

// --- save / reopen / rebuild -------------------------------------------------

func TestStoreSaveAllReopenRebuildKeyByKey(t *testing.T) {
	_, h1, h2, _ := testutil.MakeChain(t)
	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&h1, s, nil); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	if _, err := utxo.ApplyBlockToUTXO(&h2, s, nil); err != nil {
		t.Fatalf("apply h2: %v", err)
	}
	if s.Len() != 3 {
		t.Fatalf("len = %d, want 3", s.Len())
	}

	db := filepath.Join(t.TempDir(), "node.db")
	store, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := store.SaveAll(s); err != nil {
		t.Fatalf("save_all: %v", err)
	}
	n, err := store.Len()
	if err != nil || n != 3 {
		t.Fatalf("len = %d err=%v, want 3", n, err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Simulated restart: new store object on the same file.
	store2, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer store2.Close()
	rebuilt, err := store2.LoadSet()
	if err != nil {
		t.Fatalf("load_set: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(rebuilt), utxo.SnapshotUtxoSet(s)) {
		t.Fatal("rebuilt set must match the live set key by key")
	}
}

func TestStoreSaveSingleUtxoRoundtrip(t *testing.T) {
	db := filepath.Join(t.TempDir(), "node.db")
	store, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	u := testUtxo(0x11, 0)
	if err := store.SaveUTXO(u); err != nil {
		t.Fatalf("save_utxo: %v", err)
	}
	got, found, err := store.Get(u.TxID, u.Index)
	if err != nil || !found {
		t.Fatalf("get: found=%v err=%v", found, err)
	}
	if got.TxID != u.TxID || got.Index != u.Index || got.AmountQunit != u.AmountQunit ||
		got.TypeByte != u.TypeByte || !bytes.Equal(got.OwnerDigest, u.OwnerDigest) {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, u)
	}
	var zero [32]byte
	if _, found, _ := store.Get(zero, 9); found {
		t.Fatal("absent key must not be found")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	store2, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store2.Close()
	all, err := store2.LoadAll()
	if err != nil {
		t.Fatalf("load_all: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("load_all len = %d, want 1", len(all))
	}
	key := consensus.UTXOKey{TxID: u.TxID, Index: u.Index}
	if all[key].TxID != u.TxID {
		t.Fatal("load_all key mismatch")
	}
}

func TestStoreSaveDuplicateKeyRejected(t *testing.T) {
	store, err := utxo.NewUtxoStore(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	if err := store.SaveUTXO(testUtxo(0x11, 0)); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if err := store.SaveUTXO(testUtxo(0x11, 0)); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate save must fail with 'already exists', got %v", err)
	}
	n, _ := store.Len()
	if n != 1 {
		t.Fatalf("len = %d, want 1", n)
	}
}

func TestStoreEmptySetPersistsAndRebuildsEmpty(t *testing.T) {
	db := filepath.Join(t.TempDir(), "node.db")
	store, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := store.SaveAll(utxo.NewUtxoSet()); err != nil {
		t.Fatalf("save_all empty: %v", err)
	}
	n, _ := store.Len()
	if n != 0 {
		t.Fatalf("len = %d, want 0", n)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	store2, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store2.Close()
	rebuilt, err := store2.LoadSet()
	if err != nil {
		t.Fatalf("load_set: %v", err)
	}
	if rebuilt.Len() != 0 {
		t.Fatalf("rebuilt len = %d, want 0", rebuilt.Len())
	}
}

// --- 0xB5 hard veto on the persistence path ----------------------------------

func TestStoreRevokeOutputRejectedOnPersistPath(t *testing.T) {
	store, err := utxo.NewUtxoStore(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	bad := testUtxo(0x11, 0)
	bad.TypeByte = 0xB5
	if err := store.SaveUTXO(bad); err == nil || !strings.Contains(err.Error(), "0xB5") {
		t.Fatalf("0xB5 save must fail mentioning 0xB5, got %v", err)
	}
	n, _ := store.Len()
	if n != 0 {
		t.Fatalf("len = %d, want 0", n)
	}
	s := utxo.NewUtxoSet()
	if err := s.Create(testUtxo(0x22, 0)); err != nil {
		t.Fatalf("create: %v", err)
	}
	// A set can never hold a 0xB5 entry (create vetoes it), so save_all
	// cannot smuggle one in; prove the veto fires even if a caller
	// hand-builds the row: direct SQL insert then load_set must fail.
	if err := store.SaveAll(s); err != nil {
		t.Fatalf("save_all: %v", err)
	}
	if _, err := store.DB().Exec(
		"INSERT INTO utxo (txid, idx, amount, type, digest) VALUES (?, ?, ?, ?, ?)",
		bytes.Repeat([]byte{0x33}, 32), 0, 0, 0xB5, bytes.Repeat([]byte{0}, 32)); err != nil {
		t.Fatalf("hand-insert 0xB5 row: %v", err)
	}
	if _, err := store.LoadSet(); err == nil || !strings.Contains(err.Error(), "0xB5") {
		t.Fatalf("load_set with a smuggled 0xB5 row must fail mentioning 0xB5, got %v", err)
	}
}

// --- prune physical delete ----------------------------------------------------

func TestStorePrunePhysicalDeletesRowsOthersIntact(t *testing.T) {
	db := filepath.Join(t.TempDir(), "node.db")
	store, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	keep := testUtxo(0x11, 0)
	drop1 := testUtxo(0x22, 0)
	drop2 := testUtxo(0x33, 1)
	for _, u := range []utxo.Utxo{keep, drop1, drop2} {
		if err := store.SaveUTXO(u); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	n, _ := store.Len()
	if n != 3 {
		t.Fatalf("len = %d, want 3", n)
	}

	nBytes, deleted, err := utxo.PrunePhysical(store,
		[]consensus.UTXOKey{drop1.Key(), drop2.Key()},
		map[consensus.UTXOKey]int64{
			drop1.Key(): 2, drop2.Key(): 5, keep.Key(): 1,
		},
		cleanPruneOpts(10, nil))
	if err != nil {
		t.Fatalf("prune_physical: %v", err)
	}
	if nBytes != 1_000 || deleted != 2 {
		t.Fatalf("(n_bytes, deleted) = (%d, %d), want (1000, 2)", nBytes, deleted)
	}
	if _, found, _ := store.Get(drop1.TxID, drop1.Index); found {
		t.Fatal("drop1 must be deleted")
	}
	if _, found, _ := store.Get(drop2.TxID, drop2.Index); found {
		t.Fatal("drop2 must be deleted")
	}
	if _, found, _ := store.Get(keep.TxID, keep.Index); !found {
		t.Fatal("keep must survive")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Reopen: the deleted rows are really gone from disk, not flagged.
	store2, err := utxo.NewUtxoStore(db)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store2.Close()
	all, err := store2.LoadAll()
	if err != nil {
		t.Fatalf("load_all: %v", err)
	}
	if len(all) != 1 || all[keep.Key()].TxID != keep.TxID {
		t.Fatalf("after reopen only keep must remain, got %d rows", len(all))
	}
}

func TestStorePrunePhysicalRefusesProtectedHeight(t *testing.T) {
	store, err := utxo.NewUtxoStore(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	u := testUtxo(0x11, 0)
	if err := store.SaveUTXO(u); err != nil {
		t.Fatalf("save: %v", err)
	}
	_, _, err = utxo.PrunePhysical(store, []consensus.UTXOKey{u.Key()},
		map[consensus.UTXOKey]int64{u.Key(): 5},
		cleanPruneOpts(10, func(o *utxo.PrunePhysicalOptions) {
			o.RevokeHeights = map[int64]struct{}{5: {}, 70: {}}
		}))
	if err == nil || !strings.Contains(err.Error(), "protected heights") {
		t.Fatalf("protected-height prune must fail with 'protected heights', got %v", err)
	}
	if _, found, _ := store.Get(u.TxID, u.Index); !found {
		t.Fatal("nothing must be deleted on refusal")
	}
}

func TestStorePrunePhysicalMissingHeightFailsClosed(t *testing.T) {
	store, err := utxo.NewUtxoStore(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	u := testUtxo(0x11, 0)
	if err := store.SaveUTXO(u); err != nil {
		t.Fatalf("save: %v", err)
	}
	_, _, err = utxo.PrunePhysical(store, []consensus.UTXOKey{u.Key()},
		map[consensus.UTXOKey]int64{}, cleanPruneOpts(10, nil))
	if err == nil || !strings.Contains(err.Error(), "no height recorded") {
		t.Fatalf("missing height must fail with 'no height recorded', got %v", err)
	}
	if _, found, _ := store.Get(u.TxID, u.Index); !found {
		t.Fatal("nothing must be deleted on refusal")
	}
}

func TestStorePrunePhysicalMissingProtectionDataFailsClosed(t *testing.T) {
	store, err := utxo.NewUtxoStore(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	u := testUtxo(0x11, 0)
	if err := store.SaveUTXO(u); err != nil {
		t.Fatalf("save: %v", err)
	}
	_, _, err = utxo.PrunePhysical(store, []consensus.UTXOKey{u.Key()},
		map[consensus.UTXOKey]int64{u.Key(): 1},
		utxo.PrunePhysicalOptions{
			UpToHeight:            10,
			KeepRotatedSet:        true,
			RotatedUtxoHeights:    map[int64]struct{}{50: {}},
			RevokeHeights:         map[int64]struct{}{70: {}},
			PrunableBytesByHeight: nil,
		})
	if err == nil || !strings.Contains(err.Error(), "protection data missing") {
		t.Fatalf("missing protection data must fail with 'protection data missing', got %v", err)
	}
	if _, found, _ := store.Get(u.TxID, u.Index); !found {
		t.Fatal("nothing must be deleted on refusal")
	}
}
