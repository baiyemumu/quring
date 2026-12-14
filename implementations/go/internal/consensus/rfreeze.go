// R-FREEZE enforcement (draft v7.16 §15.2; F43/F63/F176).
// Python counterpart: qam_node/consensus/rfreeze.py.
//
// Rule: at height >= h_end, any transaction containing a 0x01 input
// OR a 0x01 output is invalid as a whole (atomicity, §15.2/F63).
// Coinbase is EXEMPT: its input tag is 0x00, it spends no UTXO, and
// it stays valid after H_end; its signature algorithm switches to SLH
// per the coinbase matrix (§2.1/§3.2, F122). Callers must NOT pass a
// coinbase transaction to EnforceRFreeze expecting a freeze — use
// internal/validation for coinbase (which also enforces F63 item ②:
// no 0x01 coinbase payout at/after H_end).
//
// Boundary (corrected skeleton typo, per draft §15.2 + C3 vector):
// the freeze activates when height >= h_end, NOT height > h_end.
// h_end is frozen by the L2 pure function and never extended (F176);
// this package only compares, it never computes h_end.
package consensus

import (
	"fmt"
)

// RFreezeViolation is returned when a transaction violates R-FREEZE:
// a 0x01 input or output at or after H_end.
type RFreezeViolation struct {
	Reason string
}

func (e *RFreezeViolation) Error() string {
	return e.Reason
}

// IsRFreezeActive reports whether R-FREEZE is active: true iff
// height >= h_end. NOTE: >=, not > — see the package note (draft
// §15.2 + C3 vector at h == H_end).
func IsRFreezeActive(height, hEnd int64) bool {
	return height >= hEnd
}

// EnforceRFreeze enforces R-FREEZE on a NON-coinbase transaction. It
// returns a *RFreezeViolation if the freeze is active at height and
// the transaction contains a 0x01 input or a 0x01 output; it returns
// nil when the transaction passes. Coinbase-shaped transactions
// (single 0x00-tagged input with zero prev_txid) are exempt by
// construction — the exemption lives here so a caller cannot
// accidentally freeze a coinbase (F63 item ②, coinbase paying 0x01
// at/after H_end, is enforced separately in internal/validation).
func EnforceRFreeze(tx *Transaction, height, hEnd int64) error {
	if !IsRFreezeActive(height, hEnd) {
		return nil
	}
	if tx == nil {
		return fmt.Errorf("consensus: nil transaction")
	}
	if len(tx.Inputs) == 1 && tx.Inputs[0].AddrType == AddrCoinbaseTag &&
		tx.Inputs[0].PrevTxID == [32]byte{} {
		return nil // coinbase exempt (spends no UTXO; §2.1/§3.2, F122)
	}
	for _, inp := range tx.Inputs {
		if inp.AddrType == AddrML {
			return &RFreezeViolation{Reason: fmt.Sprintf(
				"R-FREEZE: 0x01 input invalid at height %d >= H_end %d", height, hEnd)}
		}
	}
	for _, out := range tx.Outputs {
		if out.TypeByte == AddrML {
			return &RFreezeViolation{Reason: fmt.Sprintf(
				"R-FREEZE: 0x01 output invalid at height %d >= H_end %d (whole transaction invalid)",
				height, hEnd)}
		}
	}
	return nil
}
