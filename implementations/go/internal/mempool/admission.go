// Transaction admission (draft v7.16/v7.17 §2.1, fees and transaction
// structure; D-3 ④, mempool admission rules identical: fee rate,
// size, double-sign format — a dual-client对照 item; §15.2, the
// rotation mempool window protocol cannot close, first-confirmed
// wins, F220).
// Python counterpart: qam_node/mempool/admission.py — ported rule by
// rule.
//
// Check order: fee (fee rate >= minimum) -> size (<= cap) ->
// double-spend check (against the UTXO set / pooled transactions).
// This function does NOT verify signatures — signatures belong to
// consensus transaction validation
// (consensus.VerifyTransaction); admission only handles mempool policy
// (fee rate / size / double-spend).
//
// Honest labeling: the fee and double-spend checks depend on external
// state (input amounts, UTXO set, pooled transactions), injected by
// the caller through the AdmitOptions; when not injected the
// corresponding check is NOT done, and the result's FeeChecked /
// DoubleSpendChecked stays false with Reason naming what was not
// done — a check that was not done is never written as passed.
// Callers on the production path must inject all three, or they are
// admitting transactions whose fees were never verified.
package mempool

import (
	"fmt"
	"strings"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/utxo"
)

// AdmissionResult is an admission verdict. On rejection Reason names
// the violated admission rule.
//
// FeeChecked / DoubleSpendChecked false means the corresponding check
// was NOT done for lack of injected data (see package docstring); in
// that case Reason names the undone item, and callers must not read
// the result as "both checks passed".
type AdmissionResult struct {
	Admitted            bool
	Reason              string
	FeeRateQunitPerByte int64
	FeeChecked          bool
	DoubleSpendChecked  bool
}

// AdmitOptions tunes Admit.
type AdmitOptions struct {
	// MinFeeRateQunitPerByte is the minimum fee rate (qunit/byte).
	MinFeeRateQunitPerByte int64
	// MaxTxSizeBytes is the maximum transaction size in bytes.
	MaxTxSizeBytes int
	// UTXOSet is the UTXO set (optional). When injected it supplies
	// input amounts (for the real fee) and input existence; when not
	// injected the fee and UTXO-side double-spend checks are marked
	// undone.
	UTXOSet *utxo.UtxoSet
	// PoolTxs are the already-pooled transactions (optional). When
	// injected, the pool double-spend check runs: first-confirmed
	// wins (F220) — a later transaction spending an input already
	// spent by a pooled transaction is rejected.
	PoolTxs []consensus.Transaction
	// InputAmounts, when non-nil, supplies the amounts aligned with
	// the inputs (used for the fee instead of the UTXO lookup);
	// when both InputAmounts and UTXOSet are injected, the fee still
	// uses InputAmounts but UTXO existence is still checked.
	InputAmounts []int64
}

func paymentOutputSum(tx *consensus.Transaction) int64 {
	var sum int64
	for _, o := range tx.Outputs {
		if consensus.IsPaymentType(o.TypeByte) {
			sum += o.AmountQunit
		}
	}
	return sum
}

// Admit admits a transaction: fee (fee rate >= minimum) -> size (<=
// cap) -> double-spend check.
//
// A coinbase-shaped transaction (zero prev_txid + 0xFFFFFFFF input)
// is rejected directly — coinbase transactions do not enter the
// mempool. The transaction's own structural validity (signatures,
// output sum type) is not checked here; that is
// consensus.VerifyTransaction's job.
func Admit(tx *consensus.Transaction, opts AdmitOptions) AdmissionResult {
	reject := func(reason string, feeRate int64, feeChecked bool) AdmissionResult {
		return AdmissionResult{Admitted: false, Reason: reason, FeeRateQunitPerByte: feeRate, FeeChecked: feeChecked}
	}

	// --- Structural pre-check: coinbase does not enter the mempool;
	//     serialization failure means rejection -----------------------
	if len(tx.Inputs) > 0 && tx.Inputs[0].PrevTxID == [32]byte{} && tx.Inputs[0].PrevIndex == 0xFFFFFFFF {
		return reject("coinbase transaction not admitted to mempool", 0, false)
	}
	size, err := consensus.TxSizeBytes(tx)
	if err != nil {
		return reject(fmt.Sprintf("transaction serialization failed: %v", err), 0, false)
	}
	if size <= 0 {
		return reject("transaction size must be > 0", 0, false)
	}

	// --- ① Fee: fee rate = (input amount sum - payment output sum) // size ---
	var notes []string
	feeChecked := false
	var feeRate int64
	var amounts []int64
	if opts.InputAmounts != nil {
		if len(opts.InputAmounts) != len(tx.Inputs) {
			return reject(fmt.Sprintf("input_amounts length %d != input count %d",
				len(opts.InputAmounts), len(tx.Inputs)), 0, false)
		}
		amounts = opts.InputAmounts
	} else if opts.UTXOSet != nil {
		lookedUp := make([]int64, 0, len(tx.Inputs))
		for _, inp := range tx.Inputs {
			u := opts.UTXOSet.Lookup(inp.PrevTxID, inp.PrevIndex)
			if u == nil {
				return reject(fmt.Sprintf("input (%x.., %d) not in UTXO set",
					inp.PrevTxID[:8], inp.PrevIndex), 0, false)
			}
			lookedUp = append(lookedUp, u.AmountQunit)
		}
		amounts = lookedUp
	}
	if amounts != nil {
		var inSum int64
		for _, a := range amounts {
			inSum += a
		}
		outSum := paymentOutputSum(tx)
		fee := inSum - outSum
		if fee < 0 {
			return reject(fmt.Sprintf("fee negative: inputs %d < payment outputs %d", inSum, outSum), 0, false)
		}
		feeRate = fee / int64(size)
		feeChecked = true
		if feeRate < opts.MinFeeRateQunitPerByte {
			return reject(fmt.Sprintf("fee rate %d qunit/B < minimum %d qunit/B (fee %d qunit, size %d B)",
				feeRate, opts.MinFeeRateQunitPerByte, fee, size), feeRate, true)
		}
	} else {
		notes = append(notes, "fee check skipped (no input_amounts / no UTXO set injected)")
	}

	// --- ② Size ------------------------------------------------------
	if size > opts.MaxTxSizeBytes {
		return reject(fmt.Sprintf("transaction size %d B > maximum %d B", size, opts.MaxTxSizeBytes),
			feeRate, feeChecked)
	}

	// --- ③ Double-spend check ----------------------------------------
	// UTXO side: inputs must exist (already checked in the fee step
	// when the fee used the UTXO lookup — not re-reported).
	utxoChecked := false
	if opts.UTXOSet != nil {
		utxoChecked = true
		if amounts == nil || opts.InputAmounts != nil {
			// Amounts came from InputAmounts: existence not yet
			// checked, check it here.
			for _, inp := range tx.Inputs {
				if opts.UTXOSet.Lookup(inp.PrevTxID, inp.PrevIndex) == nil {
					return reject(fmt.Sprintf("input (%x.., %d) not in UTXO set",
						inp.PrevTxID[:8], inp.PrevIndex), feeRate, feeChecked)
				}
			}
		}
	}
	// Pool side: first-confirmed-wins (F220) — an input already spent
	// by a pooled transaction rejects the newcomer.
	poolChecked := false
	if opts.PoolTxs != nil {
		poolChecked = true
		spent := make(map[consensus.UTXOKey][]byte)
		for i := range opts.PoolTxs {
			pooled := &opts.PoolTxs[i]
			for _, pin := range pooled.Inputs {
				key := consensus.UTXOKey{TxID: pin.PrevTxID, Index: pin.PrevIndex}
				if _, ok := spent[key]; !ok {
					spent[key] = pooled.TxID
				}
			}
		}
		for _, inp := range tx.Inputs {
			key := consensus.UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex}
			if pooledTxid, ok := spent[key]; ok {
				return reject(fmt.Sprintf("double-spend: input (%x.., %d) already spent by pooled tx %x.. (first-confirmed-wins, F220)",
					inp.PrevTxID[:8], inp.PrevIndex, pooledTxid[:8]), feeRate, feeChecked)
			}
		}
	}
	doubleSpendChecked := utxoChecked || poolChecked
	if !utxoChecked {
		notes = append(notes, "UTXO double-spend check skipped (no utxo_set)")
	}
	if !poolChecked {
		notes = append(notes, "pool double-spend check skipped (no pool_txs)")
	}

	return AdmissionResult{
		Admitted:            true,
		Reason:              strings.Join(notes, "; "),
		FeeRateQunitPerByte: feeRate,
		FeeChecked:          feeChecked,
		DoubleSpendChecked:  doubleSpendChecked,
	}
}
