package mempool_test

import (
	"bytes"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/mempool"
	"qam-node-go/internal/testutil"
)

func sizeOf(t *testing.T, tx consensus.Transaction) int64 {
	t.Helper()
	n, err := consensus.TxSizeBytes(&tx)
	if err != nil {
		t.Fatalf("tx size: %v", err)
	}
	return int64(n)
}

func txidsOf(txs []consensus.Transaction) []string {
	out := make([]string, len(txs))
	for i, tx := range txs {
		out[i] = string(tx.TxID[:])
	}
	return out
}

func rateMap(rates map[string]int64) func(tx *consensus.Transaction) int64 {
	return func(tx *consensus.Transaction) int64 { return rates[string(tx.TxID[:])] }
}

func TestEvictLowestRateFirst(t *testing.T) {
	txs := []consensus.Transaction{makeTx(0x10, 0xB1, 0, 100_000), makeTx(0x20, 0xB2, 0, 100_000), makeTx(0x30, 0xB3, 0, 100_000)}
	rates := map[string]int64{string(txs[0].TxID[:]): 300, string(txs[1].TxID[:]): 100, string(txs[2].TxID[:]): 200}
	total := sizeOf(t, txs[0]) + sizeOf(t, txs[1]) + sizeOf(t, txs[2])
	// Limit fits only two: evict the lowest-rate txs[1].
	limit := total - sizeOf(t, txs[1])
	kept, evicted, err := mempool.Evict(txs, limit, rateMap(rates), testutil.FP)
	if err != nil {
		t.Fatalf("evict: %v", err)
	}
	if len(evicted) != 1 || string(evicted[0].TxID[:]) != string(txs[1].TxID[:]) {
		t.Fatalf("evicted = %v, want [txs[1]]", txidsOf(evicted))
	}
	if len(kept) != 2 || string(kept[0].TxID[:]) != string(txs[0].TxID[:]) || string(kept[1].TxID[:]) != string(txs[2].TxID[:]) {
		t.Fatalf("kept = %v, want [txs[0] txs[2]]", txidsOf(kept))
	}
}

func TestEvictTieBrokenByTxidAscending(t *testing.T) {
	txs := []consensus.Transaction{makeTx(0x30, 0xB1, 0, 100_000), makeTx(0x10, 0xB2, 0, 100_000), makeTx(0x20, 0xB3, 0, 100_000)}
	// Three txs at the same rate: evict the smallest txid (0x10..).
	total := sizeOf(t, txs[0]) + sizeOf(t, txs[1]) + sizeOf(t, txs[2])
	limit := total - sizeOf(t, txs[0])
	kept, evicted, err := mempool.Evict(txs, limit, func(tx *consensus.Transaction) int64 { return 100 }, testutil.FP)
	if err != nil {
		t.Fatalf("evict: %v", err)
	}
	if len(evicted) != 1 || evicted[0].TxID[0] != 0x10 {
		t.Fatalf("evicted = %v, want the 0x10 tx", txidsOf(evicted))
	}
	for _, k := range kept {
		if k.TxID[0] == 0x10 {
			t.Fatal("the evicted tx must not remain in the kept pool")
		}
	}
}

func TestEvictUntilWithinLimitEvictsSeveral(t *testing.T) {
	txs := []consensus.Transaction{makeTx(0x10, 0xB1, 0, 100_000), makeTx(0x20, 0xB2, 0, 100_000), makeTx(0x30, 0xB3, 0, 100_000)}
	rates := map[string]int64{string(txs[0].TxID[:]): 100, string(txs[1].TxID[:]): 200, string(txs[2].TxID[:]): 300}
	// Limit fits only one: evict 100 and 200, keep 300.
	limit := sizeOf(t, txs[2])
	kept, evicted, err := mempool.Evict(txs, limit, rateMap(rates), testutil.FP)
	if err != nil {
		t.Fatalf("evict: %v", err)
	}
	if len(evicted) != 2 || evicted[0].TxID[0] != 0x10 || evicted[1].TxID[0] != 0x20 {
		t.Fatalf("evicted = %v, want [0x10 0x20]", txidsOf(evicted))
	}
	if len(kept) != 1 || kept[0].TxID[0] != 0x30 {
		t.Fatalf("kept = %v, want [0x30]", txidsOf(kept))
	}
}

func TestNoEvictionWhenWithinLimit(t *testing.T) {
	txs := []consensus.Transaction{makeTx(0x10, 0xB1, 0, 100_000), makeTx(0x20, 0xB2, 0, 100_000)}
	total := sizeOf(t, txs[0]) + sizeOf(t, txs[1])
	kept, evicted, err := mempool.Evict(txs, total, nil, testutil.FP)
	if err != nil || len(evicted) != 0 || len(kept) != 2 {
		t.Fatalf("at exactly the limit nothing must be evicted: kept=%d evicted=%d err=%v", len(kept), len(evicted), err)
	}
	kept, evicted, err = mempool.Evict(txs, total+1, nil, testutil.FP)
	if err != nil || len(evicted) != 0 || len(kept) != 2 {
		t.Fatalf("above the limit nothing must be evicted: kept=%d evicted=%d err=%v", len(kept), len(evicted), err)
	}
}

func TestEvictSingleTxLargerThanLimit(t *testing.T) {
	tx := makeTx(0x10, 0xB1, 0, 100_000)
	kept, evicted, err := mempool.Evict([]consensus.Transaction{tx}, sizeOf(t, tx)-1, nil, testutil.FP)
	if err != nil {
		t.Fatalf("evict: %v", err)
	}
	if len(evicted) != 1 || len(kept) != 0 {
		t.Fatalf("a single tx larger than the limit must be evicted: kept=%d evicted=%d", len(kept), len(evicted))
	}
}

func TestEvictDefaultRateUsesMinimumFeeRate(t *testing.T) {
	// Without a fee_rate_of callback the fallback is the consensus
	// minimum fee rate (100 + 100,000/size): smaller txs get a higher
	// fallback rate and are evicted later. This test only asserts the
	// fallback path works and is deterministic — it does not claim
	// the fallback value is the real fee rate.
	txs := []consensus.Transaction{makeTx(0x10, 0xB1, 0, 100_000), makeTx(0x20, 0xB2, 0, 100_000)}
	total := sizeOf(t, txs[0]) + sizeOf(t, txs[1])
	limit := total - sizeOf(t, txs[0])
	kept, evicted, err := mempool.Evict(txs, limit, nil, testutil.FP)
	if err != nil {
		t.Fatalf("evict: %v", err)
	}
	if len(evicted) != 1 || len(kept) != 1 {
		t.Fatalf("exactly one tx must be evicted: kept=%d evicted=%d", len(kept), len(evicted))
	}
	// Both txs have the same size, so the fallback rates tie and the
	// smaller txid (0x10) is evicted first.
	if evicted[0].TxID[0] != 0x10 {
		t.Fatalf("evicted txid = %x, want 0x10 (tie -> smallest txid first)", evicted[0].TxID[0])
	}
}

func TestEvictNegativeLimitRejected(t *testing.T) {
	txs := []consensus.Transaction{makeTx(0x10, 0xB1, 0, 100_000)}
	if _, _, err := mempool.Evict(txs, -1, nil, testutil.FP); err == nil {
		t.Fatal("a negative pool limit must be rejected")
	}
}

func TestEvictDoesNotMutateInput(t *testing.T) {
	txs := []consensus.Transaction{makeTx(0x10, 0xB1, 0, 100_000), makeTx(0x20, 0xB2, 0, 100_000)}
	orig := make([]consensus.Transaction, len(txs))
	copy(orig, txs)
	if _, _, err := mempool.Evict(txs, sizeOf(t, txs[0]), nil, testutil.FP); err != nil {
		t.Fatalf("evict: %v", err)
	}
	for i := range txs {
		if !bytes.Equal(txs[i].TxID, orig[i].TxID) {
			t.Fatal("Evict must not mutate the caller's pool slice")
		}
	}
}
