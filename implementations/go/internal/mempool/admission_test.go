package mempool_test

import (
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/mempool"
	"qam-node-go/internal/utxo"
)

const (
	minFeeRate = 100
	maxTxSize  = 100_000
)

func txidByte(b byte) [32]byte {
	var id [32]byte
	for i := range id {
		id[i] = b
	}
	return id
}

// makeTx builds a 1-input, 1-payment-output transaction with a
// placeholder pubkey (admit does not verify signatures — see
// consensus.VerifyTransaction for signature checks).
func makeTx(txidB, prevByte byte, prevIndex uint32, payAmount int64) consensus.Transaction {
	return consensus.Transaction{
		Version: 1,
		Inputs: []consensus.TxInput{{
			PrevTxID: txidByte(prevByte), PrevIndex: prevIndex,
			Pubkeys: [][]byte{bytesOf(0x11)},
		}},
		Outputs: []consensus.TxOutput{{TypeByte: 0x01, AmountQunit: payAmount, Payload: bytesOf(0x22)}},
		TxID:    bytesOf(txidB),
	}
}

func bytesOf(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestAdmittedWithInputAmounts(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	// fee = 1,000,000 - 100,000 = 900,000; size fixed by serialization.
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{1_000_000},
	})
	if !res.Admitted {
		t.Fatalf("tx must be admitted, reason: %s", res.Reason)
	}
	if !res.FeeChecked {
		t.Fatal("fee must be checked when input amounts are given")
	}
	if res.DoubleSpendChecked {
		t.Fatal("double-spend check must be marked skipped when no utxo/pool is injected")
	}
	if !strings.Contains(res.Reason, "double-spend check skipped") {
		t.Fatalf("reason must say the double-spend check was skipped, got %q", res.Reason)
	}
	size, err := consensus.TxSizeBytes(&tx)
	if err != nil {
		t.Fatalf("tx size: %v", err)
	}
	if want := 900_000 / int64(size); res.FeeRateQunitPerByte != want {
		t.Fatalf("fee rate = %d, want %d (900,000 / %d bytes)", res.FeeRateQunitPerByte, want, size)
	}
}

func TestFeeRateBelowMinimumRejected(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	// fee = 100,100 - 100,000 = 100 qunit; size ~122 B -> rate 0.
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{100_100},
	})
	if res.Admitted {
		t.Fatal("a tx below the minimum fee rate must be rejected")
	}
	if !strings.Contains(res.Reason, "fee rate") {
		t.Fatalf("reason must mention the fee rate, got %q", res.Reason)
	}
}

func TestNegativeFeeRejected(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{50_000}, // outputs 100,000 > inputs 50,000
	})
	if res.Admitted {
		t.Fatal("a negative-fee tx must be rejected")
	}
	if !strings.Contains(res.Reason, "fee negative") {
		t.Fatalf("reason must say fee negative, got %q", res.Reason)
	}
}

func TestOversizeRejected(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: 10, // smaller than the real size
		InputAmounts: []int64{1_000_000},
	})
	if res.Admitted {
		t.Fatal("an oversize tx must be rejected")
	}
	if !strings.Contains(res.Reason, "size") {
		t.Fatalf("reason must mention size, got %q", res.Reason)
	}
}

func TestFeeCheckSkippedWithoutAmountsOrUtxo(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
	})
	if !res.Admitted {
		t.Fatalf("with no amounts the tx is admitted on size only, got: %s", res.Reason)
	}
	if res.FeeChecked {
		t.Fatal("fee must be marked unchecked when no amounts are given")
	}
}

func TestUtxoLookupFundsFeeAndExistence(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	set := utxo.NewUtxoSet()
	if err := set.Create(utxo.Utxo{TxID: txidByte(0xB1), Index: 0, AmountQunit: 1_000_000, TypeByte: 0x01, OwnerDigest: bytesOf(0x22)}); err != nil {
		t.Fatalf("create: %v", err)
	}
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize, UTXOSet: set,
	})
	if !res.Admitted {
		t.Fatalf("tx spending a funded UTXO must be admitted, got: %s", res.Reason)
	}
	if !res.FeeChecked || !res.DoubleSpendChecked {
		t.Fatalf("both checks must run with a UTXO set, got fee=%v ds=%v", res.FeeChecked, res.DoubleSpendChecked)
	}
}

func TestInputMissingFromUtxoRejected(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	set := utxo.NewUtxoSet() // empty: the input is not there
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize, UTXOSet: set,
	})
	if res.Admitted {
		t.Fatal("a tx spending a UTXO that is not in the set must be rejected")
	}
	if !strings.Contains(res.Reason, "not in UTXO set") {
		t.Fatalf("reason must say the input is not in the UTXO set, got %q", res.Reason)
	}
}

func TestPoolDoubleSpendFirstConfirmedWins(t *testing.T) {
	// Two different txs spending the same UTXO: the one already in the
	// pool wins (F220); the later one is rejected.
	txA := makeTx(0xA1, 0xB1, 0, 100_000)
	txB := makeTx(0xA2, 0xB1, 0, 90_000)
	pool := []consensus.Transaction{txA}
	res := mempool.Admit(&txB, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{1_000_000}, PoolTxs: pool,
	})
	if res.Admitted {
		t.Fatal("a second tx spending a pool tx's input must be rejected")
	}
	if !strings.Contains(res.Reason, "double-spend") {
		t.Fatalf("reason must mention the double-spend, got %q", res.Reason)
	}
	if !strings.Contains(res.Reason, "first-confirmed-wins") {
		t.Fatalf("reason must name the first-confirmed-wins rule (F220), got %q", res.Reason)
	}
	// Note: the pool check has no same-txid exemption (same as
	// Python): re-submitting the tx already in the pool is also
	// rejected, because its input is already spent by a pooled tx.
	res = mempool.Admit(&txA, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{1_000_000}, PoolTxs: pool,
	})
	if res.Admitted {
		t.Fatal("re-submitting a pooled tx is rejected too (its input is already spent by a pooled tx)")
	}
}

func TestPoolDifferentInputsAdmitted(t *testing.T) {
	txA := makeTx(0xA1, 0xB1, 0, 100_000)
	txB := makeTx(0xA2, 0xB2, 0, 100_000) // different input
	res := mempool.Admit(&txB, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{1_000_000}, PoolTxs: []consensus.Transaction{txA},
	})
	if !res.Admitted {
		t.Fatalf("a tx with different inputs must be admitted, got: %s", res.Reason)
	}
}

func TestCoinbaseNotAdmitted(t *testing.T) {
	// Coinbase shape: one input with zero prev_txid and index
	// 0xFFFFFFFF.
	cb := consensus.Transaction{
		Version: 1,
		Inputs: []consensus.TxInput{{
			PrevTxID: [32]byte{}, PrevIndex: 0xFFFFFFFF,
			Pubkeys: [][]byte{bytesOf(0x11)},
		}},
		Outputs: []consensus.TxOutput{{TypeByte: 0x01, AmountQunit: 250_000_000, Payload: bytesOf(0x22)}},
		TxID:    bytesOf(0xA1),
	}
	res := mempool.Admit(&cb, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{1_000_000},
	})
	if res.Admitted {
		t.Fatal("a coinbase (no inputs) must never be admitted to the mempool")
	}
	if !strings.Contains(res.Reason, "coinbase") {
		t.Fatalf("reason must say coinbase, got %q", res.Reason)
	}
}

func TestInputAmountsLengthMismatchRejected(t *testing.T) {
	tx := makeTx(0xA1, 0xB1, 0, 100_000)
	res := mempool.Admit(&tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: minFeeRate, MaxTxSizeBytes: maxTxSize,
		InputAmounts: []int64{1_000_000, 500_000}, // 2 amounts, 1 input
	})
	if res.Admitted {
		t.Fatal("a mismatch between input count and amounts must be rejected")
	}
}
