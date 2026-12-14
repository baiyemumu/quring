// Stage 5 lane 1 — intra-block double-spend ruling + fix (F296).
//
// Ruling: validate_block must reject a block in which the same UTXO
// is spent twice — two different transactions spending the same
// pre-existing UTXO, or one transaction spending the same UTXO twice
// — while still accepting a later transaction spending an output
// created by an earlier transaction in the SAME block (Bitcoin-shaped,
// draft does not forbid it). The check needs no UTXO state, so it
// fires with and without spent_outputs.
//
// Positive case runs through BOTH paths: without state (Stage 3
// semantics) and with the pre-block spent_outputs view — the latter
// needs the evolving view in ValidateBlock (Stage 5 lane 1), otherwise
// the second transaction fails "not in provided UTXO view".
//
// Python counterpart: qam-node/tests/test_stage5_lane1_doublespend.py
// (8 of 10 tests; the 2 apply-layer tests need the UTXO set / apply
// lane — Stage 3 — and are NOT portable here, see LANE2-1-REPORT.md).
package validation_test

import (
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

// h2Block builds an h=2 block on parent with extraTxs and a coinbase
// paying coinbasePay (mirrors Python's _h2_block).
func h2Block(t *testing.T, parentHeader *consensus.BlockHeader, extraTxs []consensus.Transaction, coinbasePay int64) validation.Block {
	t.Helper()
	return testutil.BuildBlock(t, 2, parentHeader, testutil.T0+60, extraTxs, coinbasePay, "ml", 0x01, testutil.MLPKDigest())
}

// doubleInputTx builds ONE transaction with TWO inputs both spending
// (prevTxID, 0). Both inputs show the same ML key and sign the same
// tx_body (hedged signatures may differ per call — identical inputs
// is the point). Input amount is counted twice by VerifyTransaction
// (2 x 10,000,000 for the h=1 coinbase output), so the fee check
// passes and ONLY the intra-block double-spend check fires.
func doubleInputTx(t *testing.T, prevTxID [32]byte, outputs []int64) consensus.Transaction {
	t.Helper()
	pk, sk := testutil.MLKeys()
	outs := make([]consensus.TxOutput, len(outputs))
	for i, a := range outputs {
		outs[i] = consensus.TxOutput{TypeByte: 0x01, AmountQunit: a, Payload: testutil.MLPKDigest()}
	}
	inp := consensus.TxInput{PrevTxID: prevTxID, PrevIndex: 0, AddrType: 0x01, Pubkeys: [][]byte{pk}}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp, inp}, Outputs: outs}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	msg := append(append(append([]byte{}, consensus.CtxTx...), 0x00), append(append([]byte{}, testutil.FP...), body...)...)
	sig, err := crypto.Sign(crypto.AlgMLDSA65, sk, msg, crypto.CtxTx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	inpSig := consensus.TxInput{PrevTxID: prevTxID, PrevIndex: 0, AddrType: 0x01, Pubkeys: [][]byte{pk}, Signatures: [][]byte{sig}}
	return consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inpSig, inpSig}, Outputs: outs}
}

// h1View returns the pre-block spent_outputs view after h=1 is applied.
func h1View(t *testing.T, h1 validation.Block) map[consensus.UTXOKey]consensus.SpentOutput {
	t.Helper()
	key := testutil.H1CoinbaseKey(t, h1)
	return map[consensus.UTXOKey]consensus.SpentOutput{
		key: {Amount: 10000000, HasAmount: true, Type: 0x01, Digest: testutil.MLPKDigest()},
	}
}

// --- rejection 1: two different txs spend the same pre-existing UTXO ---

func TestTwoTxsSpendSameUTXORejectedWithState(t *testing.T) {
	_, h1, _, _ := testutil.MakeChain(t)
	txA, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID, 1000000, 500000)
	txB, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID, 900000, 400000)
	bodyA, _ := consensus.SerializeTxBody(&txA)
	bodyB, _ := consensus.SerializeTxBody(&txB)
	txidA, _ := consensus.ComputeTxid(bodyA, testutil.FP)
	txidB, _ := consensus.ComputeTxid(bodyB, testutil.FP)
	if bytesEqual(txidA, txidB) {
		t.Fatalf("tx_a and tx_b must have different txids")
	}
	bad := h2Block(t, &h1.Header, []consensus.Transaction{txA, txB}, 1000000)
	res := validation.ValidateBlock(&bad, &h1.Header, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: h1View(t, h1)})
	if res.Valid {
		t.Fatalf("double-spend block must fail")
	}
	if !strings.Contains(res.Reason, "intra-block double-spend") {
		t.Errorf("reason must mention intra-block double-spend: %s", res.Reason)
	}
	if !strings.Contains(res.Reason, "transaction 1 and transaction 2") {
		t.Errorf("reason must name transactions 1 and 2: %s", res.Reason)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTwoTxsSpendSameUTXORejectedWithoutState(t *testing.T) {
	// The check needs no UTXO state: it only compares input keys
	// inside the block, so it fires with spent_outputs=nil too.
	_, h1, _, _ := testutil.MakeChain(t)
	txA, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID, 1000000, 500000)
	txB, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID, 900000, 400000)
	bad := h2Block(t, &h1.Header, []consensus.Transaction{txA, txB}, 1000000)
	res := validation.ValidateBlock(&bad, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid {
		t.Fatalf("double-spend block must fail without state")
	}
	if !strings.Contains(res.Reason, "intra-block double-spend") {
		t.Errorf("reason must mention intra-block double-spend: %s", res.Reason)
	}
}

// --- rejection 2: one tx spends the same UTXO twice ---

func TestSameTxSpendsSameUTXOTwiceRejectedWithState(t *testing.T) {
	_, h1, _, _ := testutil.MakeChain(t)
	tx := doubleInputTx(t, testutil.H1CoinbaseKey(t, h1).TxID, []int64{1000000, 500000})
	bad := h2Block(t, &h1.Header, []consensus.Transaction{tx}, 1000000)
	res := validation.ValidateBlock(&bad, &h1.Header, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: h1View(t, h1)})
	if res.Valid {
		t.Fatalf("same-tx double-spend must fail")
	}
	if !strings.Contains(res.Reason, "intra-block double-spend") ||
		!strings.Contains(res.Reason, "twice in the same transaction") {
		t.Errorf("reason must name same-transaction double-spend: %s", res.Reason)
	}
}

func TestSameTxSpendsSameUTXOTwiceRejectedWithoutState(t *testing.T) {
	_, h1, _, _ := testutil.MakeChain(t)
	tx := doubleInputTx(t, testutil.H1CoinbaseKey(t, h1).TxID, []int64{1000000, 500000})
	bad := h2Block(t, &h1.Header, []consensus.Transaction{tx}, 1000000)
	res := validation.ValidateBlock(&bad, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if res.Valid {
		t.Fatalf("same-tx double-spend must fail without state")
	}
	if !strings.Contains(res.Reason, "intra-block double-spend") ||
		!strings.Contains(res.Reason, "twice in the same transaction") {
		t.Errorf("reason must name same-transaction double-spend: %s", res.Reason)
	}
}

// --- rejection 3: two txs spend the same intra-block-created output ---

func TestDoubleSpendOfIntraBlockCreatedOutputRejected(t *testing.T) {
	_, h1, _, _ := testutil.MakeChain(t)
	h1Key := testutil.H1CoinbaseKey(t, h1)
	tx1, _ := testutil.MakeSpendTx(t, h1Key.TxID, 2000000, 1000000)
	body1, _ := consensus.SerializeTxBody(&tx1)
	tx1Txid, _ := consensus.ComputeTxid(body1, testutil.FP)
	var tx1ID [32]byte
	copy(tx1ID[:], tx1Txid)
	tx2, _ := testutil.MakeSpendTx(t, tx1ID, 500000, 400000)
	tx3, _ := testutil.MakeSpendTx(t, tx1ID, 600000, 300000)
	bad := h2Block(t, &h1.Header, []consensus.Transaction{tx1, tx2, tx3}, 1000000)
	res := validation.ValidateBlock(&bad, &h1.Header, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: h1View(t, h1)})
	if res.Valid {
		t.Fatalf("double-spend of intra-block-created output must fail")
	}
	if !strings.Contains(res.Reason, "intra-block double-spend") {
		t.Errorf("reason must mention intra-block double-spend: %s", res.Reason)
	}
	if !strings.Contains(res.Reason, "created by transaction 1 in this block") {
		t.Errorf("reason must name creator transaction 1: %s", res.Reason)
	}
	if !strings.Contains(res.Reason, "transaction 2 and transaction 3") {
		t.Errorf("reason must name transactions 2 and 3: %s", res.Reason)
	}
}

// --- positive: create-then-spend in the same block still passes ---

func TestCreateThenSpendSameBlockValidWithoutState(t *testing.T) {
	_, h1, _, _ := testutil.MakeChain(t)
	h1Key := testutil.H1CoinbaseKey(t, h1)
	tx1, _ := testutil.MakeSpendTx(t, h1Key.TxID, 2000000, 1000000)
	body1, _ := consensus.SerializeTxBody(&tx1)
	tx1Txid, _ := consensus.ComputeTxid(body1, testutil.FP)
	var tx1ID [32]byte
	copy(tx1ID[:], tx1Txid)
	tx2, _ := testutil.MakeSpendTx(t, tx1ID, 500000, 400000)
	blk := h2Block(t, &h1.Header, []consensus.Transaction{tx1, tx2}, 1000000)
	res := validation.ValidateBlock(&blk, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
	if !res.Valid {
		t.Fatalf("create-then-spend must pass without state: %s", res.Reason)
	}
}

func TestCreateThenSpendSameBlockValidWithState(t *testing.T) {
	// Same block, now with the pre-block view: the evolving view in
	// ValidateBlock lets tx2 spend tx1's fresh output (fee + digest
	// checked against the created output, not skipped).
	_, h1, _, _ := testutil.MakeChain(t)
	h1Key := testutil.H1CoinbaseKey(t, h1)
	tx1, _ := testutil.MakeSpendTx(t, h1Key.TxID, 2000000, 1000000)
	body1, _ := consensus.SerializeTxBody(&tx1)
	tx1Txid, _ := consensus.ComputeTxid(body1, testutil.FP)
	var tx1ID [32]byte
	copy(tx1ID[:], tx1Txid)
	tx2, _ := testutil.MakeSpendTx(t, tx1ID, 500000, 400000)
	blk := h2Block(t, &h1.Header, []consensus.Transaction{tx1, tx2}, 1000000)
	res := validation.ValidateBlock(&blk, &h1.Header, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: h1View(t, h1)})
	if !res.Valid {
		t.Fatalf("create-then-spend must pass with state: %s", res.Reason)
	}
	// Fee of tx2 is now really checked (not skipped): it spends
	// tx1 out0 (2,000,000) and pays 500,000 + 400,000.
	if strings.Contains(res.Reason, "fee-balance skipped") {
		t.Errorf("fee must be really checked with state: %s", res.Reason)
	}
}

// --- ordering pin: duplicate txid still reports "duplicate txid" ---

func TestDuplicateTxidPairStillReportsDuplicateTxid(t *testing.T) {
	// Two txs with the SAME tx_body (same inputs, different witness):
	// the F128 txid rule fires first — the reason must stay
	// "duplicate txid", not "intra-block double-spend".
	_, h1, _, _ := testutil.MakeChain(t)
	tx, _ := testutil.MakeSpendTx(t, testutil.H1CoinbaseKey(t, h1).TxID)
	body, _ := consensus.SerializeTxBody(&tx)
	pk, sk := testutil.MLKeys()
	msg := append(append(append([]byte{}, consensus.CtxTx...), 0x00), append(append([]byte{}, testutil.FP...), body...)...)
	sig2, err := crypto.Sign(crypto.AlgMLDSA65, sk, msg, crypto.CtxTx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if bytesEqual(sig2, tx.Inputs[0].Signatures[0]) {
		t.Fatalf("hedged re-sign must differ (sanity check)")
	}
	twin := consensus.Transaction{Version: 1,
		Inputs: []consensus.TxInput{{PrevTxID: testutil.H1CoinbaseKey(t, h1).TxID, PrevIndex: 0,
			AddrType: 0x01, Pubkeys: [][]byte{pk}, Signatures: [][]byte{sig2}}},
		Outputs: tx.Outputs}
	twinTxid, _ := consensus.ComputeTxid(body, testutil.FP)
	origTxid, _ := consensus.ComputeTxid(body, testutil.FP)
	if !bytesEqual(twinTxid, origTxid) {
		t.Fatalf("twin txid must equal original txid")
	}
	bad := h2Block(t, &h1.Header, []consensus.Transaction{tx, twin}, 1000000)
	res := validation.ValidateBlock(&bad, &h1.Header, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: h1View(t, h1)})
	if res.Valid {
		t.Fatalf("duplicate-txid block must fail")
	}
	if !strings.Contains(res.Reason, "duplicate txid") {
		t.Errorf("reason must say duplicate txid: %s", res.Reason)
	}
	if strings.Contains(res.Reason, "intra-block double-spend") {
		t.Errorf("reason must NOT say intra-block double-spend: %s", res.Reason)
	}
}
