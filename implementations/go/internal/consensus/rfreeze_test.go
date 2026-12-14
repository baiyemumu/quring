// R-FREEZE tests (Stage 2 lane 1).
//
// The skeleton said “height > h_end“; draft §15.2 + the C3 vector
// (h == H_end, ML coinbase REJECTED) say “height >= h_end“. The
// implementation follows the draft; these tests pin “>=“.
//
// Python counterpart: qam-node/tests/test_rfreeze.py.
package consensus_test

import (
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
)

func TestIsRFreezeActiveBoundaryIsGeNotGt(t *testing.T) {
	h := int64(crypto.HEnd)
	if consensus.IsRFreezeActive(h-1, h) {
		t.Errorf("H_end-1 must be inactive")
	}
	if !consensus.IsRFreezeActive(h, h) {
		t.Errorf("H_end must be active (the corrected boundary)")
	}
	if !consensus.IsRFreezeActive(h+1, h) {
		t.Errorf("H_end+1 must be active")
	}
}

func tx0x01In(t *testing.T) consensus.Transaction {
	t.Helper()
	prev := hash32(bytesRepeat(0xaa, 32))
	tx, _ := testutil.MakeTx0x01(t, prev, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn}})
	return tx
}

func tx0x01Out(t *testing.T) consensus.Transaction {
	t.Helper()
	// 0x04 input (valid sig not needed: EnforceRFreeze only reads types).
	prev := hash32(bytesRepeat(0xbb, 32))
	tx, _ := testutil.MakeTx0x04(t, prev, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn}})
	return tx
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestEnforceBeforeHEndPasses(t *testing.T) {
	h := int64(crypto.HEnd)
	txIn := tx0x01In(t)
	if err := consensus.EnforceRFreeze(&txIn, h-1, h); err != nil {
		t.Errorf("0x01 input before H_end must pass: %v", err)
	}
	txOut := tx0x01Out(t)
	if err := consensus.EnforceRFreeze(&txOut, h-1, h); err != nil {
		t.Errorf("0x01 output before H_end must pass: %v", err)
	}
}

func TestEnforceAtHEndInputInvalid(t *testing.T) {
	h := int64(crypto.HEnd)
	tx := tx0x01In(t)
	if err := consensus.EnforceRFreeze(&tx, h, h); err == nil {
		t.Errorf("0x01 input at H_end must fail")
	} else if _, ok := err.(*consensus.RFreezeViolation); !ok {
		t.Errorf("error must be *RFreezeViolation, got %T", err)
	}
}

func TestEnforceAtHEndOutputInvalidWholeTx(t *testing.T) {
	h := int64(crypto.HEnd)
	tx := tx0x01Out(t)
	if err := consensus.EnforceRFreeze(&tx, h, h); err == nil {
		t.Errorf("0x01 output at H_end must fail (whole tx invalid)")
	}
}

func TestEnforce0x04UnaffectedAfterHEnd(t *testing.T) {
	h := int64(crypto.HEnd)
	prev := hash32(bytesRepeat(0xbb, 32))
	tx, _ := testutil.MakeTx0x04(t, prev, []consensus.TxOutput{
		{TypeByte: 0x04, AmountQunit: 1000000, Payload: testutil.DualDigestSyn}})
	if err := consensus.EnforceRFreeze(&tx, h, h); err != nil {
		t.Errorf("0x04 tx at H_end must pass: %v", err)
	}
	if err := consensus.EnforceRFreeze(&tx, h+1000, h); err != nil {
		t.Errorf("0x04 tx after H_end must pass: %v", err)
	}
}

func TestEnforceCoinbaseExemptAtHEnd(t *testing.T) {
	h := int64(crypto.HEnd)
	// Genesis coinbase has no 0x01 input/output anyway; a non-genesis
	// coinbase paying 0x01 is exempt from EnforceRFreeze itself (F63
	// item ② rejects it in ValidateCoinbaseDetailed instead).
	cb := consensus.Transaction{Version: 1,
		Inputs: []consensus.TxInput{{PrevTxID: [32]byte{}, PrevIndex: 0xFFFFFFFF, AddrType: 0x00,
			Pubkeys: [][]byte{bytesRepeat('x', 48)}}},
		Outputs: []consensus.TxOutput{
			{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
			{TypeByte: 0xC1, AmountQunit: 0, Payload: make([]byte, 32)}}}
	if err := consensus.EnforceRFreeze(&cb, h, h); err != nil {
		t.Errorf("coinbase must be exempt at H_end: %v", err)
	}
}

func TestHStartHEndConstants(t *testing.T) {
	if crypto.HStart != 126720 {
		t.Errorf("HStart = %d, want 126720", crypto.HStart)
	}
	if crypto.HEnd != 645120 {
		t.Errorf("HEnd = %d, want 645120", crypto.HEnd)
	}
}
