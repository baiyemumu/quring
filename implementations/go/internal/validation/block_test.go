// Whole-block validation tests (Stage 2 lane 1).
//
// Note on scope (see validation docstring): PoW and MTP timestamp are
// verified by consensus.ValidateHeader, NOT by ValidateBlock (except
// the orphan minimum-PoW check and the genesis PoW exemption). A
// fully-valid non-genesis block end-to-end would need ~2**32 Ethash
// attempts at the frozen target 2**224 — infeasible in a unit test;
// the draft itself ships PoW-unsatisfied vectors (A.5: "PoW 未满足").
// The orphan fixture below is a one-time mined header_hash < 2**228
// (single SHA3 search, ~2**28 tries); under F316 that alone no
// longer admits an orphan — the Ethash PoW result must meet the
// self-reported target — so the fixture now pins the divergence:
// header-hash-met + Ethash-unmet is rejected.
//
// Python counterpart: qam-node/tests/test_validation_block.py.
package validation_test

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

// One-time mined orphan fixture (see package note): h=5 header,
// parent unknown, target 2**228, extra_data = 4-byte LE counter,
// mined 2026-12-08 by 3 parallel SHA3 shards (shard 0 found it after
// 57,837,008 tries in 591.0 s; counter 173,511,021).
const (
	orphanExtraHex      = "6d91570a"
	orphanHeaderHashHex = "0000000e62469ddeb711c49d17af84cfb21e25de0cde405ec248cbbf4b5e69ab"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func tx0x01WithFee(t *testing.T, prevTxID [32]byte, totalIn int64) (consensus.Transaction, int64, map[consensus.UTXOKey]consensus.SpentOutput) {
	t.Helper()
	outs := []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
		{TypeByte: 0x01, AmountQunit: 500000, Payload: testutil.MLDigestSyn},
	}
	tx, minFee := testutil.MakeTx0x01(t, prevTxID, outs)
	spent := map[consensus.UTXOKey]consensus.SpentOutput{
		{TxID: prevTxID, Index: 0}: {Amount: totalIn, HasAmount: true, Type: 0x01},
	}
	return tx, minFee, spent
}

// --- reward ---

func TestBlockRewardEraBoundaries(t *testing.T) {
	cases := []struct {
		height int64
		want   int64
	}{
		{0, 0}, // genesis pays 0 by rule
		{1, 250000000},
		{4199999, 250000000},
		{4200000, 125000000},
		{4200001, 125000000},
		{8400000, 62500000},
		{27 * 4200000, 1},
		{28 * 4200000, 0},
		{100 * 4200000, 0},
	}
	for _, tc := range cases {
		if got := validation.BlockRewardQunit(tc.height); got != tc.want {
			t.Errorf("BlockRewardQunit(%d) = %d, want %d", tc.height, got, tc.want)
		}
	}
}

// --- merkle roots ---

func TestTxRootSingleLeafAndWtxidVectors(t *testing.T) {
	leaf := sha3.New256()
	_, _ = leaf.Write([]byte("QAM/v7/txid-leaf"))
	_, _ = leaf.Write([]byte{0x00})
	_, _ = leaf.Write(testutil.FP)
	_, _ = leaf.Write(make([]byte, 32))
	leafHash := leaf.Sum(nil)
	root, err := validation.ComputeTxRoot([][]byte{make([]byte, 32)}, testutil.FP)
	if err != nil {
		t.Fatalf("tx root: %v", err)
	}
	if !bytes.Equal(root, leafHash) {
		t.Errorf("single-leaf tx root mismatch")
	}
	if hex.EncodeToString(leafHash) != "071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77" {
		t.Errorf("leaf hash = %s", hex.EncodeToString(leafHash))
	}
	// wtxid vectors (A.5, F139): only-coinbase + coinbase+2 synthetic.
	w1 := sha3.Sum256([]byte("tx1-synthetic-wtxid"))
	w2 := sha3.Sum256([]byte("tx2-synthetic-wtxid"))
	r1, err := validation.ComputeWtxidRoot([][]byte{make([]byte, 32)}, testutil.FP)
	if err != nil {
		t.Fatalf("wtxid root: %v", err)
	}
	if hex.EncodeToString(r1) != "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736" {
		t.Errorf("only-coinbase wtxid root = %s", hex.EncodeToString(r1))
	}
	r3, err := validation.ComputeWtxidRoot([][]byte{make([]byte, 32), w1[:], w2[:]}, testutil.FP)
	if err != nil {
		t.Fatalf("wtxid root: %v", err)
	}
	if hex.EncodeToString(r3) != "13ca86c5db0793ada6edfad27c177ddef13b4fabfbc5322822c4c8d8e6f9054b" {
		t.Errorf("coinbase+2 wtxid root = %s", hex.EncodeToString(r3))
	}
}

// --- genesis block ---

func TestGenesisBlockValidEndToEnd(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	block := validation.Block{Header: gh, Transactions: []consensus.Transaction{testutil.GenesisTx()}}
	res := validation.ValidateBlock(&block, nil, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if !res.Valid {
		t.Fatalf("genesis block invalid: %s", res.Reason)
	}
	if res.Orphan {
		t.Errorf("genesis block must not be an orphan")
	}
}

func TestGenesisBlockWrongTxRoot(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	bad := gh
	bad.MerkleRoot = [32]byte{}
	res := validation.ValidateBlock(&validation.Block{Header: bad, Transactions: []consensus.Transaction{testutil.GenesisTx()}},
		nil, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || !strings.Contains(res.Reason, "tx_root") {
		t.Errorf("wrong tx_root must fail with tx_root reason: %s", res.Reason)
	}
}

func TestGenesisBlockTwoTransactionsInvalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	root := mustHex("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
	cb := testutil.MakeCoinbase(t, 1, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1, Payload: testutil.MLDigestSyn}}, root, "ml")
	res := validation.ValidateBlock(&validation.Block{Header: gh,
		Transactions: []consensus.Transaction{testutil.GenesisTx(), cb}},
		nil, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid {
		t.Errorf("genesis block with 2 transactions must fail")
	}
}

// --- h=1 / h=2 chain ---

func TestH1H2ContinuousValid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	r1 := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if !r1.Valid {
		t.Fatalf("h1 invalid: %s", r1.Reason)
	}
	b2 := testutil.BuildBlock(t, 2, &b1.Header, testutil.T0+60, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	r2 := validation.ValidateBlock(&b2, &b1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if !r2.Valid {
		t.Fatalf("h2 invalid: %s", r2.Reason)
	}
}

func TestH5AfterH2Invalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	b2 := testutil.BuildBlock(t, 2, &b1.Header, testutil.T0+60, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	b5 := testutil.BuildBlock(t, 5, &b2.Header, testutil.T0+150, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	res := validation.ValidateBlock(&b5, &b2.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || !strings.Contains(res.Reason, "H-HEIGHT") {
		t.Errorf("h5 after h2 must fail with H-HEIGHT: %s", res.Reason)
	}
}

func TestH1WithFeePayingTxValidAndCap(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	prev := mustHex32(bytes.Repeat([]byte{0xaa}, 32))
	tx, minFee, spent := tx0x01WithFee(t, prev, 1500000+640400)
	if minFee != 640400 {
		t.Fatalf("min fee = %d, want 640400", minFee)
	}
	// Coinbase claims exactly R(1) + fee.
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, []consensus.Transaction{tx}, 250000000+640400, "ml", 0x01, testutil.MLDigestSyn)
	res := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spent})
	if !res.Valid {
		t.Fatalf("h1 with fee tx invalid: %s", res.Reason)
	}
	// One qunit over the cap -> invalid.
	b1Over := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, []consensus.Transaction{tx}, 250000000+640401, "ml", 0x01, testutil.MLDigestSyn)
	res2 := validation.ValidateBlock(&b1Over, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spent})
	if res2.Valid || !strings.Contains(res2.Reason, "coinbase payment total") {
		t.Errorf("over-cap coinbase must fail: %s", res2.Reason)
	}
}

func mustHex32(b []byte) [32]byte {
	var h [32]byte
	copy(h[:], b)
	return h
}

func TestH1NoUTXOStateSkipsCapWithNote(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	prev := mustHex32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _, _ := tx0x01WithFee(t, prev, 1500000+640400)
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, []consensus.Transaction{tx}, 250000000+640400, "ml", 0x01, testutil.MLDigestSyn)
	res := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if !res.Valid {
		t.Fatalf("h1 without state must pass: %s", res.Reason)
	}
	if !strings.Contains(res.Reason, "skipped") {
		t.Errorf("reason must note skipped checks: %s", res.Reason)
	}
}

// --- target / size / count / coinbase shape ---

func TestTargetCheckThreeInvalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	b := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	// target != expected
	bad := b
	bad.Header.Target = consensus.TargetPow2(223)
	if validation.ValidateBlock(&bad, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{}).Valid {
		t.Errorf("target != expected must fail")
	}
	// target = 0
	bad0 := b
	bad0.Header.Target = big.NewInt(0)
	if validation.ValidateBlock(&bad0, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{}).Valid {
		t.Errorf("target 0 must fail")
	}
	// target > 2**228
	badMax := b
	badMax.Header.Target = new(big.Int).Add(consensus.TargetPow2(228), big.NewInt(1))
	if validation.ValidateBlock(&badMax, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{}).Valid {
		t.Errorf("target > 2**228 must fail")
	}
}

func TestOversizeBlockInvalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	big := b1
	big.RawSizeBytes = 2000001
	if validation.ValidateBlock(&big, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{}).Valid {
		t.Errorf("oversize block must fail")
	}
}

func TestTooManyTransactionsInvalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	root := mustHex("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
	cb := testutil.MakeCoinbase(t, 1, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 250000000, Payload: testutil.MLDigestSyn}}, root, "ml")
	dummies := make([]consensus.Transaction, 0, 370)
	for i := 0; i < 370; i++ {
		var prevID [32]byte
		for j := range prevID {
			prevID[j] = byte(i % 256)
		}
		dummies = append(dummies, consensus.Transaction{Version: 1,
			Inputs:  []consensus.TxInput{{PrevTxID: prevID, PrevIndex: 0, AddrType: 0x01}},
			Outputs: []consensus.TxOutput{{TypeByte: 0x01, AmountQunit: 1, Payload: testutil.MLDigestSyn}}})
	}
	txs := append([]consensus.Transaction{cb}, dummies...)
	txids := make([][]byte, len(txs))
	for i := range txs {
		body, err := consensus.SerializeTxBody(&txs[i])
		if err != nil {
			t.Fatalf("serialize: %v", err)
		}
		txid, err := consensus.ComputeTxid(body, testutil.FP)
		if err != nil {
			t.Fatalf("txid: %v", err)
		}
		txids[i] = txid
	}
	txRoot, err := validation.ComputeTxRoot(txids, testutil.FP)
	if err != nil {
		t.Fatalf("tx root: %v", err)
	}
	parentHash, err := consensus.HeaderHash(&gh, testutil.FP)
	if err != nil {
		t.Fatalf("parent hash: %v", err)
	}
	var merkle [32]byte
	copy(merkle[:], txRoot)
	header := consensus.BlockHeader{Height: 1, PrevHash: mustHex32(parentHash),
		Timestamp: testutil.T0 + 30, Target: consensus.TargetPow2(224), MerkleRoot: merkle}
	res := validation.ValidateBlock(&validation.Block{Header: header, Transactions: txs},
		&gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || !strings.Contains(res.Reason, "transaction count") {
		t.Errorf("371 txs must fail with count reason: %s", res.Reason)
	}
}

func TestFirstTxNotCoinbaseInvalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	prev := mustHex32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _, _ := tx0x01WithFee(t, prev, 2140400)
	root := testutil.WtxidRootFor(t, []consensus.Transaction{tx})
	cb := testutil.MakeCoinbase(t, 1, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 250000000, Payload: testutil.MLDigestSyn}}, root, "ml")
	txs := []consensus.Transaction{tx, cb}
	txids := make([][]byte, len(txs))
	for i := range txs {
		body, _ := consensus.SerializeTxBody(&txs[i])
		txid, _ := consensus.ComputeTxid(body, testutil.FP)
		txids[i] = txid
	}
	txRoot, _ := validation.ComputeTxRoot(txids, testutil.FP)
	parentHash, _ := consensus.HeaderHash(&gh, testutil.FP)
	var merkle [32]byte
	copy(merkle[:], txRoot)
	header := consensus.BlockHeader{Height: 1, PrevHash: mustHex32(parentHash),
		Timestamp: testutil.T0 + 30, Target: consensus.TargetPow2(224), MerkleRoot: merkle}
	res := validation.ValidateBlock(&validation.Block{Header: header, Transactions: txs},
		&gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || !strings.Contains(res.Reason, "first transaction") {
		t.Errorf("non-coinbase first tx must fail: %s", res.Reason)
	}
}

func TestDuplicateTxidInvalidF128(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	prev := mustHex32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _, spent := tx0x01WithFee(t, prev, 2140400)
	// Twin with the SAME tx_body but a fresh (hedged, randomized)
	// ML-DSA signature: same txid (txid covers tx_body only),
	// different witness and wtxid. Only the txid rule fires — exactly
	// the F128 case.
	pk, sk := testutil.MLKeys()
	body, _ := consensus.SerializeTxBody(&tx)
	msg := append(append(append([]byte{}, consensus.CtxTx...), 0x00), append(append([]byte{}, testutil.FP...), body...)...)
	sig2, err := crypto.Sign(crypto.AlgMLDSA65, sk, msg, crypto.CtxTx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if bytes.Equal(sig2, tx.Inputs[0].Signatures[0]) {
		t.Fatalf("hedged re-sign must differ (sanity check)")
	}
	twin := consensus.Transaction{Version: 1,
		Inputs:  []consensus.TxInput{{PrevTxID: prev, PrevIndex: 0, AddrType: 0x01, Pubkeys: [][]byte{pk}, Signatures: [][]byte{sig2}}},
		Outputs: tx.Outputs}
	twinTxid, _ := consensus.ComputeTxid(body, testutil.FP)
	origTxid, _ := consensus.ComputeTxid(body, testutil.FP)
	if !bytes.Equal(twinTxid, origTxid) {
		t.Fatalf("twin txid must equal original txid")
	}
	wtxOrig, _ := consensus.ComputeWtxid(&tx, testutil.FP)
	wtxTwin, _ := consensus.ComputeWtxid(&twin, testutil.FP)
	if bytes.Equal(wtxOrig, wtxTwin) {
		t.Fatalf("twin wtxid must differ")
	}
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, []consensus.Transaction{tx, twin},
		250000000+2*640400, "ml", 0x01, testutil.MLDigestSyn)
	res := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spent})
	if res.Valid || !strings.Contains(res.Reason, "duplicate txid") {
		t.Errorf("duplicate txid must fail: %s", res.Reason)
	}
}

func TestWtxidRootMismatchInvalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	prev := mustHex32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _, spent := tx0x01WithFee(t, prev, 2140400)
	// Build the block, then corrupt the coinbase 0xC1 root.
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, []consensus.Transaction{tx},
		250000000+640400, "ml", 0x01, testutil.MLDigestSyn)
	cb := b1.Transactions[0]
	badCb := consensus.Transaction{Version: 1, Inputs: cb.Inputs,
		Outputs: []consensus.TxOutput{cb.Outputs[0], {TypeByte: 0xC1, AmountQunit: 0, Payload: make([]byte, 32)}}}
	bad := validation.Block{Header: b1.Header, Transactions: []consensus.Transaction{badCb, tx}}
	res := validation.ValidateBlock(&bad, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spent})
	if res.Valid || !strings.Contains(res.Reason, "wtxid") {
		t.Errorf("wtxid root mismatch must fail: %s", res.Reason)
	}
}

// --- R-FREEZE + announce cap inside a block ---

func TestBlockAtHEndWith0x01TxInvalid(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	ghHash, err := consensus.HeaderHash(&gh, testutil.FP)
	if err != nil {
		t.Fatalf("genesis hash: %v", err)
	}
	parent := consensus.BlockHeader{Height: uint64(crypto.HEnd - 1), PrevHash: mustHex32(ghHash),
		Timestamp: testutil.T0, Target: consensus.TargetPow2(224), MerkleRoot: gh.MerkleRoot}
	prev := mustHex32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _, spent := tx0x01WithFee(t, prev, 2140400)
	block := testutil.BuildBlock(t, crypto.HEnd, &parent, testutil.T0+30, []consensus.Transaction{tx},
		250000000, "slh", 0x07, testutil.HotSLHDigestSyn)
	res := validation.ValidateBlock(&block, &parent, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spent})
	if res.Valid || !strings.Contains(res.Reason, "R-FREEZE") {
		t.Errorf("0x01 tx at H_end must fail with R-FREEZE: %s", res.Reason)
	}
}

func TestAnnounceCap16Ok17Rejected(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	revokeTx := func(i int) (consensus.Transaction, int64, map[consensus.UTXOKey]consensus.SpentOutput) {
		prev := mustHex32(bytes.Repeat([]byte{byte(i + 1)}, 32))
		rev := make([]byte, 16329)
		rev[104] = 1
		outs := []consensus.TxOutput{
			{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
			{TypeByte: 0xB5, AmountQunit: 0, Payload: rev},
		}
		tx, minFee := testutil.MakeTx0x01(t, prev, outs)
		spent := map[consensus.UTXOKey]consensus.SpentOutput{
			{TxID: prev, Index: 0}: {Amount: 1000000 + minFee, HasAmount: true, Type: 0x01},
		}
		return tx, minFee, spent
	}
	var txs []consensus.Transaction
	var fees int64
	spentAll := map[consensus.UTXOKey]consensus.SpentOutput{}
	for i := 0; i < 16; i++ {
		tx, fee, spent := revokeTx(i)
		txs = append(txs, tx)
		fees += fee
		for k, v := range spent {
			spentAll[k] = v
		}
	}
	b16 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, txs, 250000000+fees, "ml", 0x01, testutil.MLDigestSyn)
	r16 := validation.ValidateBlock(&b16, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spentAll})
	if !r16.Valid {
		t.Fatalf("16 announcement outputs must pass: %s", r16.Reason)
	}
	tx17, fee17, spent17 := revokeTx(16)
	for k, v := range spent17 {
		spentAll[k] = v
	}
	b17 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, append(append([]consensus.Transaction{}, txs...), tx17),
		250000000+fees+fee17, "ml", 0x01, testutil.MLDigestSyn)
	r17 := validation.ValidateBlock(&b17, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spentAll})
	if r17.Valid || !strings.Contains(r17.Reason, "announcement-class") {
		t.Errorf("17 announcement outputs must fail: %s", r17.Reason)
	}
}

// --- orphans ---

func orphanCoinbase(t *testing.T, height int64) consensus.Transaction {
	t.Helper()
	root := mustHex("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
	return testutil.MakeCoinbase(t, height, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 250000000, Payload: testutil.MLDigestSyn}}, root, "ml")
}

func TestOrphanRejectedTargetTooBig(t *testing.T) {
	merkle := mustHex32(mustHex("071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77"))
	header := consensus.BlockHeader{Height: 5, Timestamp: 1700000000,
		Target: new(big.Int).Add(consensus.TargetPow2(228), big.NewInt(1)), MerkleRoot: merkle}
	cb := orphanCoinbase(t, 5)
	res := validation.ValidateBlock(&validation.Block{Header: header, Transactions: []consensus.Transaction{cb}},
		nil, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || res.Orphan {
		t.Errorf("orphan with target > 2**228 must be rejected (not orphan): %s", res.Reason)
	}
}

func TestOrphanRejectedPoWNotMet(t *testing.T) {
	merkle := mustHex32(mustHex("071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77"))
	header := consensus.BlockHeader{Height: 5, Timestamp: 1700000000,
		Target: consensus.TargetPow2(0), MerkleRoot: merkle}
	cb := orphanCoinbase(t, 5)
	res := validation.ValidateBlock(&validation.Block{Header: header, Transactions: []consensus.Transaction{cb}},
		nil, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid || res.Orphan {
		t.Errorf("orphan with unmet PoW must be rejected (not orphan): %s", res.Reason)
	}
}

func TestOrphanF316HeaderHashAloneNotEnough(t *testing.T) {
	merkle := mustHex32(mustHex("071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77"))
	extra := mustHex(orphanExtraHex)
	header := consensus.BlockHeader{Height: 5, Timestamp: 1700000000,
		Target: consensus.TargetPow2(228), MerkleRoot: merkle, ExtraData: extra}
	hh, err := consensus.HeaderHash(&header, testutil.FP)
	if err != nil {
		t.Fatalf("header hash: %v", err)
	}
	if hex.EncodeToString(hh) != orphanHeaderHashHex {
		t.Fatalf("orphan fixture header hash = %s, want %s", hex.EncodeToString(hh), orphanHeaderHashHex)
	}
	// The fixture header hash meets the target (old literal reading
	// would admit); F316 requires the Ethash result to meet it.
	cb := orphanCoinbase(t, 5)
	blk := &validation.Block{Header: header, Transactions: []consensus.Transaction{cb}}
	ethashUnmet := func(*consensus.BlockHeader, []byte) bool { return false }
	res := validation.ValidateBlock(blk, nil, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{PoWVerifier: ethashUnmet})
	if res.Valid || res.Orphan || !strings.Contains(res.Reason, "Ethash PoW result") {
		t.Errorf("F316: header-hash-met but Ethash-unmet orphan must be rejected: valid=%v orphan=%v reason=%s",
			res.Valid, res.Orphan, res.Reason)
	}
	ethashMet := func(*consensus.BlockHeader, []byte) bool { return true }
	res = validation.ValidateBlock(blk, nil, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{PoWVerifier: ethashMet})
	if !res.Valid || !res.Orphan {
		t.Errorf("F316: Ethash-met orphan within cap must be valid+orphan: valid=%v orphan=%v reason=%s",
			res.Valid, res.Orphan, res.Reason)
	}
	// Cap boundary: target == 2**228 admitted (above), 2**228+1 and
	// 0 rejected even when Ethash would pass; regtest cap is
	// <= regtest_target (below-cap admitted, above-cap rejected).
	for _, tc := range []struct {
		target  *big.Int
		regtest *big.Int
		wantOK  bool
	}{
		{consensus.TargetPow2(228), nil, true},
		{new(big.Int).Add(consensus.TargetPow2(228), big.NewInt(1)), nil, false},
		{big.NewInt(0), nil, false},
		{consensus.TargetPow2(250), consensus.TargetPow2(254), true},
		{consensus.TargetPow2(254), consensus.TargetPow2(254), true},
		{consensus.TargetPow2(255), consensus.TargetPow2(254), false},
	} {
		h := header
		h.Target = tc.target
		reason := validation.CheckOrphanMinPoW(&h, testutil.FP, tc.regtest, ethashMet)
		if (reason == "") != tc.wantOK {
			t.Errorf("CheckOrphanMinPoW target=%v regtest=%v: reason=%q wantOK=%v",
				tc.target, tc.regtest, reason, tc.wantOK)
		}
	}
}

// RegtestTarget (TEST-ONLY): ValidateBlock's normal TARGET-CHECK
// and genesis check become == RegtestTarget, skipping the h<=60
// freeze and 2**228 cap; the orphan bound becomes target <=
// RegtestTarget (F316 cap semantics). Nil keeps the consensus rule.
func TestValidateBlockRegtestTarget(t *testing.T) {
	easy := consensus.TargetPow2(240) // > 2**228 cap, != frozen 2**224
	gh := testutil.GenesisHeader(t)

	// Normal h=1 block retargeted to the regtest target.
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	b1.Header.Target = new(big.Int).Set(easy)
	if res := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{RegtestTarget: easy}); !res.Valid {
		t.Errorf("regtest h1 block must pass: %s", res.Reason)
	}
	if res := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{}); res.Valid {
		t.Errorf("consensus h1 block with target 2**240 must fail (nil RegtestTarget)")
	}
	if res := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{RegtestTarget: consensus.TargetPow2(239)}); res.Valid {
		t.Errorf("block target != RegtestTarget must fail")
	}

	// Genesis block with regtest target.
	rgh := gh
	rgh.Target = new(big.Int).Set(easy)
	gb := validation.Block{Header: rgh, Transactions: []consensus.Transaction{testutil.GenesisTx()}}
	if res := validation.ValidateBlock(&gb, nil, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{RegtestTarget: easy}); !res.Valid {
		t.Errorf("regtest genesis block must pass: %s", res.Reason)
	}
	if res := validation.ValidateBlock(&gb, nil, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{}); res.Valid {
		t.Errorf("consensus genesis block with target 2**240 must fail (nil RegtestTarget)")
	}

	// Orphan with regtest target 2**256-1: Ethash result < target
	// always (result is a 256-bit value), real Ethash verifier.
	maxTarget := new(big.Int).Sub(consensus.TargetPow2(256), big.NewInt(1))
	orphan := testutil.BuildBlock(t, 5, &gh, testutil.T0+150, nil, 250000000, "ml", 0x01, testutil.MLDigestSyn)
	orphan.Header.Target = new(big.Int).Set(maxTarget)
	res := validation.ValidateBlock(&orphan, nil, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{RegtestTarget: maxTarget})
	if !res.Valid || !res.Orphan {
		t.Errorf("regtest orphan must pass minimum-PoW: valid=%v orphan=%v reason=%q",
			res.Valid, res.Orphan, res.Reason)
	}
	if res := validation.ValidateBlock(&orphan, nil, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{}); res.Valid {
		t.Errorf("consensus orphan with target > 2**228 must fail (nil RegtestTarget)")
	}
}
