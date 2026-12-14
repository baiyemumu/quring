// Eviction policy (draft v7.16/v7.17 D-1 module ③, mempool eviction
// policy).
// Python counterpart: qam_node/mempool/eviction.py — ported rule by
// rule.
//
// Policy: when the pool's total bytes exceed the cap, evict from the
// lowest fee rate upward until it is within the cap. Equal fee rates
// sort by txid ascending, deterministically — **this is local policy,
// not consensus**: the draft does not fix the eviction tie-break, so
// two nodes may evict same-rate transactions in different orders
// without forking (mempool contents are not consensus state).
//
// This function returns (kept, evicted): kept is the pool after
// eviction, evicted is the evicted transactions in eviction order
// (fee rate ascending, same rate txid ascending). The caller's pool
// slice is not mutated. When the pool is already within the cap it
// returns the pool unchanged and no evictions. A single transaction
// larger than the cap is itself evicted (the pool ends up empty).
//
// Fee-rate source: the caller should inject feeRateOf (tx -> the
// actual qunit/byte fee rate, usually computed from the UTXO input
// amounts); when not injected it falls back to the consensus minimum
// fee rate RequiredFeeQunit(tx) // TxSizeBytes(tx) (= 100 +
// 100000/size, monotonically decreasing in size) for ordering — the
// fallback is "the minimum fee rate this transaction must pay", not
// its actual fee rate, and callers must distinguish the two in
// reports / logs; the fallback ordering must not be described as
// ordering by actual fee rate.
package mempool

import (
	"bytes"
	"fmt"
	"sort"

	"qam-node-go/internal/consensus"
)

func defaultFeeRate(tx *consensus.Transaction) (int64, error) {
	// Fallback fee rate: the consensus minimum fee rate (see package
	// docstring), NOT the actual fee rate.
	req, err := consensus.RequiredFeeQunit(tx)
	if err != nil {
		return 0, err
	}
	size, err := consensus.TxSizeBytes(tx)
	if err != nil {
		return 0, err
	}
	return req / int64(size), nil
}

func txidOf(tx *consensus.Transaction, chainFingerprint []byte) ([]byte, error) {
	if len(tx.TxID) == 32 {
		return tx.TxID, nil
	}
	body, err := consensus.SerializeTxBody(tx)
	if err != nil {
		return nil, err
	}
	return consensus.ComputeTxid(body, chainFingerprint)
}

// Evict evicts from the pool while it is over maxPoolBytes: lowest fee
// rate first until the pool is within the cap.
//
// It returns (kept, evicted, err): kept is the pool after eviction,
// evicted is the evicted transactions in eviction order (fee rate
// ascending, same rate txid ascending). maxPoolBytes < 0 is an error.
func Evict(pool []consensus.Transaction, maxPoolBytes int64, feeRateOf func(tx *consensus.Transaction) int64, chainFingerprint []byte) (kept, evicted []consensus.Transaction, err error) {
	if maxPoolBytes < 0 {
		return nil, nil, fmt.Errorf("mempool: max_pool_bytes must be >= 0")
	}
	if chainFingerprint == nil {
		chainFingerprint = consensus.ChainFingerprintMainnet
	}
	rateOf := feeRateOf
	if rateOf == nil {
		rateOf = func(tx *consensus.Transaction) int64 {
			r, err := defaultFeeRate(tx)
			if err != nil {
				return 0
			}
			return r
		}
	}
	total := int64(0)
	for i := range pool {
		size, err := consensus.TxSizeBytes(&pool[i])
		if err != nil {
			return nil, nil, err
		}
		total += int64(size)
	}
	if total <= maxPoolBytes {
		return append([]consensus.Transaction(nil), pool...), nil, nil
	}
	type rated struct {
		tx   consensus.Transaction
		rate int64
		txid []byte
		size int64
		idx  int
	}
	ordered := make([]rated, 0, len(pool))
	for i := range pool {
		size, err := consensus.TxSizeBytes(&pool[i])
		if err != nil {
			return nil, nil, err
		}
		txid, err := txidOf(&pool[i], chainFingerprint)
		if err != nil {
			return nil, nil, err
		}
		ordered = append(ordered, rated{tx: pool[i], rate: rateOf(&pool[i]), txid: txid, size: int64(size), idx: i})
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].rate != ordered[j].rate {
			return ordered[i].rate < ordered[j].rate
		}
		return bytes.Compare(ordered[i].txid, ordered[j].txid) < 0
	})
	evictedIdx := make(map[int]struct{})
	for _, r := range ordered {
		if total <= maxPoolBytes {
			break
		}
		evicted = append(evicted, r.tx)
		evictedIdx[r.idx] = struct{}{}
		total -= r.size
	}
	// Rebuild kept in original pool order, minus evicted entries
	// (tracked by pool index, so a duplicated txid evicts exactly one
	// entry, like Python's list.remove).
	for i := range pool {
		if _, ok := evictedIdx[i]; !ok {
			kept = append(kept, pool[i])
		}
	}
	return kept, evicted, nil
}
