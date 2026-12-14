package utxo_test

import (
	"bytes"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/sync"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/utxo"
	"qam-node-go/internal/validation"
)

func h2BlockWithExtra(t *testing.T, parent *consensus.BlockHeader, extraTxs []consensus.Transaction) validation.Block {
	t.Helper()
	return testutil.BuildBlock(t, 2, parent, testutil.T0+60, extraTxs, testutil.H2CoinbasePay, "ml", 0x01, testutil.MLPKDigest())
}

func snapshotsEqual(a, b map[consensus.UTXOKey]utxo.Utxo) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok {
			return false
		}
		// Utxo holds a []byte digest, so compare field by field.
		if v.TxID != w.TxID || v.Index != w.Index || v.AmountQunit != w.AmountQunit ||
			v.TypeByte != w.TypeByte || !bytes.Equal(v.OwnerDigest, w.OwnerDigest) {
			return false
		}
	}
	return true
}

// --- item 1: IBD -> UTXO wiring ----------------------------------------------

func TestIBDSyncAppliesBlocksToUTXOKeyByKey(t *testing.T) {
	genesisBlock, h1, h2, _ := testutil.MakeChain(t)
	byHeight := map[uint64]validation.Block{
		0: genesisBlock, 1: h1, 2: h2,
	}
	live := utxo.NewUtxoSet()
	synced, err := sync.SyncBodies(
		[]consensus.BlockHeader{genesisBlock.Header, h1.Header, h2.Header},
		sync.SyncBodiesOptions{
			FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
				blk := byHeight[header.Height]
				return &blk, nil
			},
			ApplyFn: utxo.IBDApplyFn(live, nil),
		})
	if err != nil {
		t.Fatalf("sync_bodies: %v", err)
	}
	if len(synced) != 3 || synced[0].Header.Height != 0 || synced[1].Header.Height != 1 || synced[2].Header.Height != 2 {
		t.Fatalf("synced heights = %v, want [0 1 2]", synced)
	}

	// Independent per-block apply on a fresh set: must match key by key
	// (not just by count).
	reference := utxo.NewUtxoSet()
	for _, blk := range []validation.Block{genesisBlock, h1, h2} {
		if _, err := utxo.ApplyBlockToUTXO(&blk, reference, nil); err != nil {
			t.Fatalf("reference apply: %v", err)
		}
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(live), utxo.SnapshotUtxoSet(reference)) {
		t.Fatal("IBD-applied set must match the reference set key by key")
	}
	// Genesis creates nothing (0xC1 only); h1 coinbase spent by h2.
	if live.Len() != 3 {
		t.Fatalf("len = %d, want 3", live.Len())
	}
	if live.Lookup(testutil.H1CoinbaseKey(t, h1).TxID, 0) != nil {
		t.Fatal("h1 coinbase output must be spent by h2")
	}
	h2CBBody, _ := consensus.SerializeTxBody(&h2.Transactions[0])
	h2CBTxid, _ := consensus.ComputeTxid(h2CBBody, testutil.FP)
	h2CB := live.Lookup(must32(h2CBTxid), 0)
	if h2CB == nil || h2CB.AmountQunit != testutil.H2CoinbasePay {
		t.Fatalf("h2 coinbase = %+v, want %d", h2CB, testutil.H2CoinbasePay)
	}
	spendBody, _ := consensus.SerializeTxBody(&h2.Transactions[1])
	spendTxid, _ := consensus.ComputeTxid(spendBody, testutil.FP)
	if got := live.Lookup(must32(spendTxid), 0); got == nil || got.AmountQunit != 1_000_000 {
		t.Fatalf("spend out0 = %+v, want 1,000,000", got)
	}
	if got := live.Lookup(must32(spendTxid), 1); got == nil || got.AmountQunit != 500_000 {
		t.Fatalf("spend out1 = %+v, want 500,000", got)
	}
}

func must32(b []byte) [32]byte {
	var out [32]byte
	copy(out[:], b)
	return out
}

func TestApplyGenesisCreatesNothingWitnessCommitNotInSet(t *testing.T) {
	genesisBlock, _, _, _ := testutil.MakeChain(t)
	s := utxo.NewUtxoSet()
	receipt, err := utxo.ApplyBlockToUTXO(&genesisBlock, s, nil)
	if err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if s.Len() != 0 {
		t.Fatalf("len = %d after genesis, want 0 (0xC1 only)", s.Len())
	}
	if len(receipt.Spent) != 0 || len(receipt.CreatedKeys) != 0 {
		t.Fatalf("genesis receipt must be empty, got %+v", receipt)
	}
}

func TestApplyMissingInputFailsAtomically(t *testing.T) {
	// A block that passes validation WITHOUT UTXO state (checks
	// skipped) but whose tx spends a nonexistent UTXO: apply must fail
	// and the set must be unchanged — including the block's own
	// coinbase output.
	_, h1, _, _ := testutil.MakeChain(t)
	var ghost [32]byte
	for i := range ghost {
		ghost[i] = 0xAA
	}
	ghostTx, _ := testutil.MakeSpendTx(t, ghost)
	badH2 := h2BlockWithExtra(t, &h1.Header, []consensus.Transaction{ghostTx})
	if res := validation.ValidateBlock(&badH2, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{}); !res.Valid {
		t.Fatalf("ghost-spend block must pass validation without state, got: %s", res.Reason)
	}

	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&h1, s, nil); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	before := utxo.SnapshotUtxoSet(s)
	if _, err := utxo.ApplyBlockToUTXO(&badH2, s, nil); err == nil {
		t.Fatal("applying a block with a missing input must fail")
	} else if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("error must say 'not found', got: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("atomicity violated: the set changed after a failed apply")
	}
}

func TestApplyIntraBlockDoubleSpendRejectedAtomically(t *testing.T) {
	// Two different txs spending the same UTXO. Since Stage 5 lane 1,
	// ValidateBlock rejects the block at the validation layer
	// ("intra-block double-spend"); apply still rejects it atomically
	// (ErrUTXONotFound) as defense in depth when called directly on an
	// unvalidated block, and ApplyValidatedBlock refuses at the
	// validation step (ValueError-shaped error).
	_, h1, _, _ := testutil.MakeChain(t)
	h1Key := testutil.H1CoinbaseKey(t, h1)
	txA, _ := testutil.MakeSpendTx(t, h1Key.TxID, 1_000_000, 500_000)
	txB, _ := testutil.MakeSpendTx(t, h1Key.TxID, 900_000, 400_000)
	badH2 := h2BlockWithExtra(t, &h1.Header, []consensus.Transaction{txA, txB})
	res := validation.ValidateBlock(&badH2, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || !strings.Contains(res.Reason, "intra-block double-spend") {
		t.Fatalf("double-spend block must fail validation with intra-block double-spend, got valid=%v reason=%q", res.Valid, res.Reason)
	}

	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&h1, s, nil); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	before := utxo.SnapshotUtxoSet(s)
	if _, err := utxo.ApplyBlockToUTXO(&badH2, s, nil); err == nil {
		t.Fatal("direct apply of a double-spend block must fail")
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("atomicity violated after direct apply failure")
	}
	if _, err := utxo.ApplyValidatedBlock(&badH2, s, &h1.Header, nil, utxo.ApplyValidatedOptions{}); err == nil {
		t.Fatal("validated apply of a double-spend block must fail")
	} else if !strings.Contains(err.Error(), "intra-block double-spend") {
		t.Fatalf("validated apply error must say intra-block double-spend, got: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("atomicity violated after validated apply failure")
	}
}

func TestApplySameBlockCreateThenSpendNetsZero(t *testing.T) {
	// tx2 spends an output created by tx1 in the SAME block: allowed,
	// net effect on the set is zero for that key.
	_, h1, _, _ := testutil.MakeChain(t)
	h1Key := testutil.H1CoinbaseKey(t, h1)
	tx1, _ := testutil.MakeSpendTx(t, h1Key.TxID, 2_000_000, 1_000_000)
	tx1Body, _ := consensus.SerializeTxBody(&tx1)
	tx1Txid, _ := consensus.ComputeTxid(tx1Body, testutil.FP)
	tx2, _ := testutil.MakeSpendTx(t, must32(tx1Txid), 500_000, 400_000)
	blk := h2BlockWithExtra(t, &h1.Header, []consensus.Transaction{tx1, tx2})
	if res := validation.ValidateBlock(&blk, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{}); !res.Valid {
		t.Fatalf("create-then-spend block must validate: %s", res.Reason)
	}

	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&h1, s, nil); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	receipt, err := utxo.ApplyBlockToUTXO(&blk, s, nil)
	if err != nil {
		t.Fatalf("apply blk: %v", err)
	}
	// tx2 spends only tx1's output 0; tx1's output 1 survives. Set
	// holds: h2 coinbase + tx1 out1 + tx2 out0 + tx2 out1.
	if s.Lookup(must32(tx1Txid), 0) != nil {
		t.Fatal("tx1 out0 must be spent by tx2 in the same block")
	}
	if got := s.Lookup(must32(tx1Txid), 1); got == nil || got.AmountQunit != 1_000_000 {
		t.Fatalf("tx1 out1 = %+v, want 1,000,000", got)
	}
	if s.Len() != 4 {
		t.Fatalf("len = %d, want 4", s.Len())
	}
	// Rollback of the same block restores the pre-block snapshot exactly.
	if err := utxo.RollbackBlock(&blk, s, receipt, nil); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	afterH1Only := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&h1, afterH1Only, nil); err != nil {
		t.Fatalf("apply h1 to reference: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), utxo.SnapshotUtxoSet(afterH1Only)) {
		t.Fatal("rollback must restore the pre-block snapshot exactly")
	}
}

// --- item 2: apply_validated_block + rollback ---------------------------------

func TestApplyValidatedBlockValidChain(t *testing.T) {
	genesisBlock, h1, h2, gh := testutil.MakeChain(t)
	s := utxo.NewUtxoSet()
	r0, err := utxo.ApplyValidatedBlock(&genesisBlock, s, nil, nil, utxo.ApplyValidatedOptions{})
	if err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if len(r0.CreatedKeys) != 0 {
		t.Fatalf("genesis must create nothing, got %+v", r0.CreatedKeys)
	}
	if _, err := utxo.ApplyValidatedBlock(&h1, s, &gh, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("len = %d after h1, want 1", s.Len())
	}
	if got := s.Lookup(testutil.H1CoinbaseKey(t, h1).TxID, 0); got == nil || got.AmountQunit != testutil.H1CoinbasePay {
		t.Fatalf("h1 coinbase = %+v, want %d", got, testutil.H1CoinbasePay)
	}
	r2, err := utxo.ApplyValidatedBlock(&h2, s, &h1.Header, nil, utxo.ApplyValidatedOptions{})
	if err != nil {
		t.Fatalf("apply h2: %v", err)
	}
	if s.Len() != 3 {
		t.Fatalf("len = %d after h2, want 3", s.Len())
	}
	if len(r2.Spent) == 0 || r2.Spent[0].TxID != testutil.H1CoinbaseKey(t, h1).TxID {
		t.Fatalf("receipt spent[0] = %+v, want the h1 coinbase key", r2.Spent)
	}
	if r2.Spent[0].AmountQunit != testutil.H1CoinbasePay {
		t.Fatalf("receipt spent[0].amount = %d, want %d", r2.Spent[0].AmountQunit, testutil.H1CoinbasePay)
	}
}

func TestApplyValidatedBlockRFreezeRejectedSetUnchanged(t *testing.T) {
	// R-FREEZE violating block at h == H_END: SLH coinbase paying 0x07
	// (valid at H_END: F63 item ② only bans 0x01 coinbase payouts) +
	// a 0x01-input tx -> validation fails on the tx-level R-FREEZE
	// rule, set untouched.
	genesisBlock, h1, _, gh := testutil.MakeChain(t)
	_ = genesisBlock
	hEnd := int64(crypto.HEnd)
	parentHEnd1 := consensus.BlockHeader{Height: uint64(hEnd - 1), PrevHash: must32(mustHeaderHash(t, &gh)),
		Timestamp: testutil.T0, Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: gh.MerkleRoot, ExtraData: []byte{}}
	var ghost [32]byte
	for i := range ghost {
		ghost[i] = 0xAA
	}
	spendTx, _ := testutil.MakeSpendTx(t, ghost)
	bad := testutil.BuildBlock(t, hEnd, &parentHEnd1, testutil.T0+30, []consensus.Transaction{spendTx}, 1_000_000, "slh", 0x07, testutil.HotSLHPKDigest())
	res := validation.ValidateBlock(&bad, &parentHEnd1, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || !strings.Contains(res.Reason, "R-FREEZE") {
		t.Fatalf("R-FREEZE block must fail validation with R-FREEZE, got valid=%v reason=%q", res.Valid, res.Reason)
	}

	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&h1, s, nil); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	before := utxo.SnapshotUtxoSet(s)
	if _, err := utxo.ApplyValidatedBlock(&bad, s, &parentHEnd1, nil, utxo.ApplyValidatedOptions{}); err == nil {
		t.Fatal("R-FREEZE block must be refused by validated apply")
	} else if !strings.Contains(err.Error(), "R-FREEZE") {
		t.Fatalf("error must say R-FREEZE, got: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("set must be unchanged after an R-FREEZE refusal")
	}
}

func mustHeaderHash(t *testing.T, h *consensus.BlockHeader) []byte {
	t.Helper()
	hash, err := consensus.HeaderHash(h, testutil.FP)
	if err != nil {
		t.Fatalf("header hash: %v", err)
	}
	return hash
}

func TestApplyValidatedBlockDuplicateTxidRejectedSetUnchanged(t *testing.T) {
	// F128: two identical non-coinbase txs in one block.
	_, h1, _, _ := testutil.MakeChain(t)
	tx, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID)
	dup := h2BlockWithExtra(t, &h1.Header, []consensus.Transaction{tx, tx})
	res := validation.ValidateBlock(&dup, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || !strings.Contains(res.Reason, "duplicate txid") {
		t.Fatalf("duplicate-txid block must fail with duplicate txid, got valid=%v reason=%q", res.Valid, res.Reason)
	}

	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&h1, s, nil); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	before := utxo.SnapshotUtxoSet(s)
	if _, err := utxo.ApplyValidatedBlock(&dup, s, &h1.Header, nil, utxo.ApplyValidatedOptions{}); err == nil {
		t.Fatal("duplicate-txid block must be refused by validated apply")
	} else if !strings.Contains(err.Error(), "duplicate txid") {
		t.Fatalf("error must say duplicate txid, got: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("set must be unchanged after a duplicate-txid refusal")
	}
}

func TestRollbackRestoresSnapshotKeyByKey(t *testing.T) {
	genesisBlock, h1, h2, gh := testutil.MakeChain(t)
	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyValidatedBlock(&genesisBlock, s, nil, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if _, err := utxo.ApplyValidatedBlock(&h1, s, &gh, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	beforeH2 := utxo.SnapshotUtxoSet(s)
	receipt, err := utxo.ApplyValidatedBlock(&h2, s, &h1.Header, nil, utxo.ApplyValidatedOptions{})
	if err != nil {
		t.Fatalf("apply h2: %v", err)
	}
	if s.Len() != 3 {
		t.Fatalf("len = %d after h2, want 3", s.Len())
	}
	if err := utxo.RollbackBlock(&h2, s, receipt, nil); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), beforeH2) {
		t.Fatal("rollback must restore the pre-h2 snapshot key by key")
	}
}

func TestRollbackViaSpentOutputsMap(t *testing.T) {
	genesisBlock, h1, h2, gh := testutil.MakeChain(t)
	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyValidatedBlock(&genesisBlock, s, nil, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if _, err := utxo.ApplyValidatedBlock(&h1, s, &gh, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	beforeH2 := utxo.SnapshotUtxoSet(s)
	if _, err := utxo.ApplyValidatedBlock(&h2, s, &h1.Header, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h2: %v", err)
	}
	// Rebuild the spent-outputs map from the pre-h2 snapshot
	// (caller-side record) and roll back without the receipt.
	spentMap := make(map[consensus.UTXOKey]consensus.SpentOutput, len(beforeH2))
	for key, u := range beforeH2 {
		spentMap[key] = consensus.SpentOutput{Amount: u.AmountQunit, HasAmount: true, Type: u.TypeByte, Digest: u.OwnerDigest}
	}
	if err := utxo.RollbackBlock(&h2, s, nil, spentMap); err != nil {
		t.Fatalf("rollback via map: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), beforeH2) {
		t.Fatal("rollback via spent-outputs map must restore the pre-h2 snapshot")
	}
}

func TestRollbackWithoutReceiptOrMapFailsClosed(t *testing.T) {
	_, h1, h2, gh := testutil.MakeChain(t)
	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyValidatedBlock(&h1, s, &gh, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	if _, err := utxo.ApplyValidatedBlock(&h2, s, &h1.Header, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h2: %v", err)
	}
	before := utxo.SnapshotUtxoSet(s)
	if err := utxo.RollbackBlock(&h2, s, nil, nil); err == nil {
		t.Fatal("rollback without receipt or map must fail closed")
	} else if !strings.Contains(err.Error(), "need receipt") {
		t.Fatalf("error must say 'need receipt', got: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("set must be unchanged after a failed rollback")
	}
}

func TestRollbackWrongStateFailsClosedSetUnchanged(t *testing.T) {
	// Roll back a block whose created keys are already gone (e.g.
	// rolled back twice): the second rollback must fail and change
	// nothing.
	genesisBlock, h1, h2, gh := testutil.MakeChain(t)
	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyValidatedBlock(&genesisBlock, s, nil, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if _, err := utxo.ApplyValidatedBlock(&h1, s, &gh, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	receipt, err := utxo.ApplyValidatedBlock(&h2, s, &h1.Header, nil, utxo.ApplyValidatedOptions{})
	if err != nil {
		t.Fatalf("apply h2: %v", err)
	}
	if err := utxo.RollbackBlock(&h2, s, receipt, nil); err != nil {
		t.Fatalf("first rollback: %v", err)
	}
	mid := utxo.SnapshotUtxoSet(s)
	if err := utxo.RollbackBlock(&h2, s, receipt, nil); err == nil {
		t.Fatal("a second rollback of the same block must fail")
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), mid) {
		t.Fatal("set must be unchanged after a failed second rollback")
	}
}

func TestOrphanBlockNeverApplied(t *testing.T) {
	// Orphan (parent unknown, minimum PoW passed) must not be applied.
	_, h1, _, _ := testutil.MakeChain(t)
	orphanHeader := consensus.BlockHeader{Height: 5, PrevHash: [32]byte{}, Timestamp: testutil.T0 + 30,
		Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: h1.Header.MerkleRoot, ExtraData: []byte{}}
	orphan := validation.Block{Header: orphanHeader, Transactions: h1.Transactions}
	s := utxo.NewUtxoSet()
	before := utxo.SnapshotUtxoSet(s)
	if _, err := utxo.ApplyValidatedBlock(&orphan, s, nil, nil, utxo.ApplyValidatedOptions{}); err == nil {
		t.Fatal("an orphan block must be refused by validated apply")
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("set must be unchanged after an orphan refusal")
	}
}

// --- Stage 2 leftover: the 2 doublespend apply-layer tests -------------
// (Python: tests/test_stage5_lane1_doublespend.py —
// test_create_then_spend_applies_via_validated_path and
// test_apply_validated_block_rejects_double_spend_set_unchanged.
// These needed the UTXO apply layer, so they land here, in Stage 3.)

func TestCreateThenSpendAppliesViaValidatedPath(t *testing.T) {
	// End-to-end: ApplyValidatedBlock accepts the create-then-spend
	// block (it rejected it before the evolving view: "not in provided
	// UTXO view") and the set ends up exactly as the direct apply.
	genesisBlock, h1, _, gh := testutil.MakeChain(t)
	h1Key := testutil.H1CoinbaseKey(t, h1)
	tx1, _ := testutil.MakeSpendTx(t, h1Key.TxID, 2_000_000, 1_000_000)
	tx1Body, _ := consensus.SerializeTxBody(&tx1)
	tx1Txid, _ := consensus.ComputeTxid(tx1Body, testutil.FP)
	tx2, _ := testutil.MakeSpendTx(t, must32(tx1Txid), 500_000, 400_000)
	blk := h2BlockWithExtra(t, &h1.Header, []consensus.Transaction{tx1, tx2})

	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyValidatedBlock(&genesisBlock, s, nil, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if _, err := utxo.ApplyValidatedBlock(&h1, s, &gh, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	receipt, err := utxo.ApplyValidatedBlock(&blk, s, &h1.Header, nil, utxo.ApplyValidatedOptions{})
	if err != nil {
		t.Fatalf("apply blk: %v", err)
	}
	if s.Len() != 4 { // h2 coinbase + tx1 out1 + tx2 out0 + tx2 out1
		t.Fatalf("len = %d, want 4", s.Len())
	}
	if s.Lookup(must32(tx1Txid), 0) != nil {
		t.Fatal("tx1 out0 must be spent by tx2")
	}
	if got := s.Lookup(must32(tx1Txid), 1); got == nil || got.AmountQunit != 1_000_000 {
		t.Fatalf("tx1 out1 = %+v, want 1,000,000", got)
	}

	ref := utxo.NewUtxoSet()
	if _, err := utxo.ApplyBlockToUTXO(&genesisBlock, ref, nil); err != nil {
		t.Fatalf("ref apply genesis: %v", err)
	}
	if _, err := utxo.ApplyBlockToUTXO(&h1, ref, nil); err != nil {
		t.Fatalf("ref apply h1: %v", err)
	}
	if _, err := utxo.ApplyBlockToUTXO(&blk, ref, nil); err != nil {
		t.Fatalf("ref apply blk: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), utxo.SnapshotUtxoSet(ref)) {
		t.Fatal("validated-path set must match the direct-apply set")
	}
	if receipt.BlockHeight != 2 {
		t.Fatalf("receipt block height = %d, want 2", receipt.BlockHeight)
	}
}

func TestApplyValidatedBlockRejectsDoubleSpendSetUnchanged(t *testing.T) {
	genesisBlock, h1, _, gh := testutil.MakeChain(t)
	txA, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID, 1_000_000, 500_000)
	txB, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID, 900_000, 400_000)
	bad := h2BlockWithExtra(t, &h1.Header, []consensus.Transaction{txA, txB})
	s := utxo.NewUtxoSet()
	if _, err := utxo.ApplyValidatedBlock(&genesisBlock, s, nil, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if _, err := utxo.ApplyValidatedBlock(&h1, s, &gh, nil, utxo.ApplyValidatedOptions{}); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	before := utxo.SnapshotUtxoSet(s)
	if _, err := utxo.ApplyValidatedBlock(&bad, s, &h1.Header, nil, utxo.ApplyValidatedOptions{}); err == nil {
		t.Fatal("validated apply of a double-spend block must fail")
	} else if !strings.Contains(err.Error(), "intra-block double-spend") {
		t.Fatalf("error must say intra-block double-spend, got: %v", err)
	}
	if !snapshotsEqual(utxo.SnapshotUtxoSet(s), before) {
		t.Fatal("set must be unchanged after the double-spend refusal")
	}
}
