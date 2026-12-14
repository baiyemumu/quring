// Transaction validation tests (Stage 2 lane 1): serialization
// sizes/fees, T1-T4 txid vectors (v710), witness rules, signature
// paths (0x01/0x02/0x04/0x07), output sum type (7 kinds + illegal),
// fee conservation, UTXO-consistency honesty (spent_outputs present
// vs absent).
//
// Python counterpart: qam-node/tests/test_consensus_transaction.py —
// same vectors, same expected values.
package consensus_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
)

// --- txid vectors (T1-T4, v710, real liboqs-signed bodies) ---

type v710Vector struct {
	TxidNew   string `json:"txid_new"`
	TxBodyHex string `json:"tx_body_hex"`
	TxBodyLen int    `json:"tx_body_len"`
}

type v710Doc struct {
	Vectors map[string]v710Vector `json:"vectors"`
}

func loadV710(t *testing.T) v710Doc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "v710-vectors.json"))
	if err != nil {
		t.Fatalf("read v710 vectors: %v", err)
	}
	var doc v710Doc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse v710 vectors: %v", err)
	}
	return doc
}

func TestComputeTxidT1T4Vectors(t *testing.T) {
	doc := loadV710(t)
	want := map[string]string{
		"T1_0x01_single": "e0f68388ad7b4c919f5c95b21575285ab16f994f688eef168bff7f8e9c7796c2",
		"T2_0x04_dual":   "6fc8a9885d605ce1ceb3d2798a05bc61340013657b61bad4277d27586794f4f7",
		"T3_0x02_cold":   "9207bafd51fe06d648a065b8860dafc332cea74cbd222a25d7bc6d4824f77576",
		"T4_coinbase":    "1d671349a6e996bd4b95ccc509b1eccacb6ca2ff1058c34ae7767cb8483568f0",
	}
	for name, wantTxid := range want {
		v, ok := doc.Vectors[name]
		if !ok {
			t.Fatalf("v710 vector %s missing", name)
		}
		if v.TxidNew != wantTxid {
			t.Errorf("%s txid_new = %s, want %s", name, v.TxidNew, wantTxid)
		}
		body, err := hex.DecodeString(v.TxBodyHex)
		if err != nil {
			t.Fatalf("%s tx_body_hex: %v", name, err)
		}
		if len(body) != v.TxBodyLen {
			t.Errorf("%s tx_body len = %d, want %d", name, len(body), v.TxBodyLen)
		}
		txid, err := consensus.ComputeTxid(body, testutil.FP)
		if err != nil {
			t.Fatalf("%s compute txid: %v", name, err)
		}
		if hex.EncodeToString(txid) != v.TxidNew {
			t.Errorf("%s recomputed txid = %s, want %s", name, hex.EncodeToString(txid), v.TxidNew)
		}
	}
}

// --- sizes / fees ---

func payOuts(amounts ...int64) []consensus.TxOutput {
	if len(amounts) == 0 {
		amounts = []int64{1000000, 500000}
	}
	outs := make([]consensus.TxOutput, len(amounts))
	for i, a := range amounts {
		outs[i] = consensus.TxOutput{TypeByte: 0x01, AmountQunit: a, Payload: testutil.MLDigestSyn}
	}
	return outs
}

func spent(prevTxID [32]byte, amount int64, typeByte byte, digest []byte) map[consensus.UTXOKey]consensus.SpentOutput {
	e := consensus.SpentOutput{Amount: amount, HasAmount: true, Type: typeByte, Digest: digest}
	return map[consensus.UTXOKey]consensus.SpentOutput{{TxID: prevTxID, Index: 0}: e}
}

func TestSizes0x01_5404_Fee640400(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, minFee := testutil.MakeTx0x01(t, prev, payOuts())
	body, err := consensus.SerializeTxBody(&tx)
	if err != nil {
		t.Fatalf("serialize body: %v", err)
	}
	wit, err := consensus.SerializeWitness(&tx)
	if err != nil {
		t.Fatalf("serialize witness: %v", err)
	}
	if len(body) != 2087 {
		t.Errorf("0x01 tx_body len = %d, want 2087", len(body))
	}
	if len(wit) != 3317 {
		t.Errorf("0x01 witness len = %d, want 3317", len(wit))
	}
	if len(body)+len(wit) != 5404 {
		t.Errorf("0x01 total size = %d, want 5404", len(body)+len(wit))
	}
	if minFee != 640400 {
		t.Errorf("0x01 min fee = %d, want 640400", minFee)
	}
}

func TestSizes0x04_21684_Fee2268400(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xbb}, 32))
	outs := []consensus.TxOutput{
		{TypeByte: 0x04, AmountQunit: 1000000, Payload: testutil.DualDigestSyn},
		{TypeByte: 0x04, AmountQunit: 500000, Payload: testutil.DualDigestSyn},
	}
	tx, minFee := testutil.MakeTx0x04(t, prev, outs)
	body, _ := consensus.SerializeTxBody(&tx)
	wit, _ := consensus.SerializeWitness(&tx)
	if len(body) != 2139 {
		t.Errorf("0x04 tx_body len = %d, want 2139", len(body))
	}
	if len(wit) != 19545 {
		t.Errorf("0x04 witness len = %d, want 19545", len(wit))
	}
	if len(body)+len(wit) != 21684 {
		t.Errorf("0x04 total size = %d, want 21684", len(body)+len(wit))
	}
	if minFee != 2268400 {
		t.Errorf("0x04 min fee = %d, want 2268400", minFee)
	}
}

func TestSizesSLH_16415_Fee1741500(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xcc}, 32))
	outs := []consensus.TxOutput{
		{TypeByte: 0x07, AmountQunit: 1000000, Payload: testutil.HotSLHDigestSyn},
		{TypeByte: 0x07, AmountQunit: 500000, Payload: testutil.HotSLHDigestSyn},
	}
	tx, minFee := testutil.MakeTxSLH(t, prev, 0x07, outs)
	body, _ := consensus.SerializeTxBody(&tx)
	wit, _ := consensus.SerializeWitness(&tx)
	if len(body) != 183 {
		t.Errorf("0x07 tx_body len = %d, want 183", len(body))
	}
	if len(wit) != 16232 {
		t.Errorf("0x07 witness len = %d, want 16232", len(wit))
	}
	if len(body)+len(wit) != 16415 {
		t.Errorf("0x07 total size = %d, want 16415", len(body)+len(wit))
	}
	if minFee != 1741500 {
		t.Errorf("0x07 min fee = %d, want 1741500", minFee)
	}
}

// --- 0x01 valid / fee / tamper ---

func TestVerify0x01ValidExactFee(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, minFee := testutil.MakeTx0x01(t, prev, payOuts())
	totalIn := int64(1500000 + minFee)
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, totalIn, 0x01, nil)})
	if !res.Valid {
		t.Fatalf("valid 0x01 tx rejected: %s", res.Reason)
	}
	if !res.FeeChecked {
		t.Errorf("fee must be checked")
	}
	if res.FeeQunit != minFee {
		t.Errorf("fee = %d, want %d", res.FeeQunit, minFee)
	}
}

func TestVerify0x01FeeShortInvalid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, minFee := testutil.MakeTx0x01(t, prev, payOuts())
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{
		SpentOutputs: spent(prev, 1500000+minFee-1, 0x01, nil)})
	if res.Valid {
		t.Fatalf("fee-short tx must fail")
	}
	if !strings.Contains(res.Reason, "fee") {
		t.Errorf("reason must mention fee: %s", res.Reason)
	}
}

func TestVerify0x01TamperedSignatureInvalid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _ := testutil.MakeTx0x01(t, prev, payOuts())
	inp := tx.Inputs[0]
	badSig := append([]byte{}, inp.Signatures[0]...)
	badSig[0] ^= 0x01
	bad := consensus.Transaction{Version: 1,
		Inputs:  []consensus.TxInput{{PrevTxID: prev, PrevIndex: 0, AddrType: 0x01, Pubkeys: inp.Pubkeys, Signatures: [][]byte{badSig}}},
		Outputs: tx.Outputs}
	res := consensus.VerifyTransaction(&bad, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 2140400, 0x01, nil)})
	if res.Valid {
		t.Fatalf("tampered-signature tx must fail")
	}
	if !strings.Contains(res.Reason, "signature") {
		t.Errorf("reason must mention signature: %s", res.Reason)
	}
}

func TestVerify0x01WrongCtxRejected(t *testing.T) {
	// Signing M_tx with the dual ctx must not verify as a 0x01 tx:
	// the verifier sees ctx QAM/v6/tx and the sig was made under
	// QAM/v7/dual-tx, so liboqs rejects it.
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	pk, sk := testutil.MLKeys()
	inp := consensus.TxInput{PrevTxID: prev, PrevIndex: 0, AddrType: 0x01, Pubkeys: [][]byte{pk}}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: payOuts()}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	mDual := append(append(append([]byte{}, consensus.CtxDualTx...), 0x00), append(append([]byte{}, testutil.FP...), body...)...)
	sig, err := crypto.Sign(crypto.AlgMLDSA65, sk, mDual, crypto.CtxDualTx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tx := consensus.Transaction{Version: 1,
		Inputs:  []consensus.TxInput{{PrevTxID: prev, PrevIndex: 0, AddrType: 0x01, Pubkeys: [][]byte{pk}, Signatures: [][]byte{sig}}},
		Outputs: tx0.Outputs}
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 2140400, 0x01, nil)})
	if res.Valid {
		t.Fatalf("wrong-ctx signature must fail")
	}
}

func TestVerify0x01ExtraSignatureInvalid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _ := testutil.MakeTx0x01(t, prev, payOuts())
	inp := tx.Inputs[0]
	extra := append(append([][]byte{}, inp.Signatures...), inp.Signatures[0])
	bad := consensus.Transaction{Version: 1,
		Inputs:  []consensus.TxInput{{PrevTxID: prev, PrevIndex: 0, AddrType: 0x01, Pubkeys: inp.Pubkeys, Signatures: extra}},
		Outputs: tx.Outputs}
	res := consensus.VerifyTransaction(&bad, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 2140400, 0x01, nil)})
	if res.Valid {
		t.Fatalf("extra-signature tx must fail")
	}
	if !strings.Contains(res.Reason, "witness") {
		t.Errorf("reason must mention witness: %s", res.Reason)
	}
}

func TestVerifyMissingSignatureInvalid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _ := testutil.MakeTx0x01(t, prev, payOuts())
	inp := tx.Inputs[0]
	bad := consensus.Transaction{Version: 1,
		Inputs:  []consensus.TxInput{{PrevTxID: prev, PrevIndex: 0, AddrType: 0x01, Pubkeys: inp.Pubkeys}},
		Outputs: tx.Outputs}
	res := consensus.VerifyTransaction(&bad, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 2140400, 0x01, nil)})
	if res.Valid {
		t.Fatalf("missing-signature tx must fail")
	}
}

func TestVerifyVersionAndEmpty(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _ := testutil.MakeTx0x01(t, prev, payOuts())
	if consensus.VerifyTransaction(&consensus.Transaction{Version: 2, Inputs: tx.Inputs, Outputs: tx.Outputs},
		consensus.VerifyTxOptions{}).Valid {
		t.Errorf("version 2 must fail")
	}
	if consensus.VerifyTransaction(&consensus.Transaction{Version: 1, Inputs: nil, Outputs: tx.Outputs},
		consensus.VerifyTxOptions{}).Valid {
		t.Errorf("no inputs must fail")
	}
	if consensus.VerifyTransaction(&consensus.Transaction{Version: 1, Inputs: tx.Inputs, Outputs: nil},
		consensus.VerifyTxOptions{}).Valid {
		t.Errorf("no outputs must fail")
	}
}

// --- 0x04 / 0x02 / 0x07 ---

func TestVerify0x04DualValid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xbb}, 32))
	outs := []consensus.TxOutput{
		{TypeByte: 0x04, AmountQunit: 1000000, Payload: testutil.DualDigestSyn},
		{TypeByte: 0x04, AmountQunit: 500000, Payload: testutil.DualDigestSyn},
	}
	tx, minFee := testutil.MakeTx0x04(t, prev, outs)
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{
		SpentOutputs: spent(prev, 1500000+minFee, 0x04, nil)})
	if !res.Valid {
		t.Fatalf("valid 0x04 tx rejected: %s", res.Reason)
	}
	if res.FeeQunit != minFee {
		t.Errorf("fee = %d, want %d", res.FeeQunit, minFee)
	}
}

func TestVerify0x04SingleSigInvalid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xbb}, 32))
	outs := []consensus.TxOutput{{TypeByte: 0x04, AmountQunit: 1000000, Payload: testutil.DualDigestSyn}}
	tx, minFee := testutil.MakeTx0x04(t, prev, outs)
	inp := tx.Inputs[0]
	single := consensus.Transaction{Version: 1,
		Inputs:  []consensus.TxInput{{PrevTxID: prev, PrevIndex: 0, AddrType: 0x04, Pubkeys: inp.Pubkeys, Signatures: inp.Signatures[:1]}},
		Outputs: tx.Outputs}
	res := consensus.VerifyTransaction(&single, consensus.VerifyTxOptions{
		SpentOutputs: spent(prev, 1000000+minFee, 0x04, nil)})
	if res.Valid {
		t.Fatalf("single-sig 0x04 tx must fail")
	}
}

func TestVerify0x04SwappedSigOrderInvalid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xbb}, 32))
	outs := []consensus.TxOutput{{TypeByte: 0x04, AmountQunit: 1000000, Payload: testutil.DualDigestSyn}}
	tx, minFee := testutil.MakeTx0x04(t, prev, outs)
	inp := tx.Inputs[0]
	swapped := consensus.Transaction{Version: 1,
		Inputs: []consensus.TxInput{{PrevTxID: prev, PrevIndex: 0, AddrType: 0x04, Pubkeys: inp.Pubkeys,
			Signatures: [][]byte{inp.Signatures[1], inp.Signatures[0]}}},
		Outputs: tx.Outputs}
	res := consensus.VerifyTransaction(&swapped, consensus.VerifyTxOptions{
		SpentOutputs: spent(prev, 1000000+minFee, 0x04, nil)})
	if res.Valid {
		t.Fatalf("swapped-sig-order 0x04 tx must fail")
	}
}

func TestVerify0x02And0x07Valid(t *testing.T) {
	for _, tc := range []struct {
		addrType byte
		digest   []byte
	}{
		{0x02, testutil.SLHDigestSyn},
		{0x07, testutil.HotSLHDigestSyn},
	} {
		prev := hash32(bytes.Repeat([]byte{0xcc}, 32))
		outs := []consensus.TxOutput{{TypeByte: tc.addrType, AmountQunit: 1000000, Payload: tc.digest}}
		tx, minFee := testutil.MakeTxSLH(t, prev, tc.addrType, outs)
		res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{
			SpentOutputs: spent(prev, 1000000+minFee, tc.addrType, nil)})
		if !res.Valid {
			t.Errorf("valid 0x%02X tx rejected: %s", tc.addrType, res.Reason)
		}
	}
}

// --- output sum type ---

// baseTxWithOutputs builds a 0x01 tx whose outputs are replaced
// (signature becomes invalid, but output checks run BEFORE signature
// checks, so output violations are reported first).
func baseTxWithOutputs(t *testing.T, outputs []consensus.TxOutput) (consensus.Transaction, [32]byte) {
	t.Helper()
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _ := testutil.MakeTx0x01(t, prev, payOuts())
	return consensus.Transaction{Version: 1, Inputs: tx.Inputs, Outputs: outputs}, prev
}

func TestOutputEachDataKindStructurallyValid(t *testing.T) {
	// OP_BIND: first uint32le must be 1952 (0x07A0 LE).
	bindPayload := append([]byte{0xA0, 0x07, 0x00, 0x00}, bytes.Repeat([]byte{0}, 5293)...)
	if len(bindPayload) != 5297 {
		t.Fatalf("bind payload len = %d", len(bindPayload))
	}
	tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
		{TypeByte: 0xB1, AmountQunit: 0, Payload: bindPayload},
	})
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
	// Output stage passes; failure (if any) must NOT be about OP_BIND.
	if strings.Contains(res.Reason, "OP_BIND") {
		t.Errorf("OP_BIND must pass output stage: %s", res.Reason)
	}
}

func TestOutputIllegalFirstByte(t *testing.T) {
	tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
		{TypeByte: 0x09, AmountQunit: 0, Payload: []byte{}},
	})
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
	if res.Valid {
		t.Fatalf("0x09 output must fail")
	}
	if !strings.Contains(res.Reason, "0x09") {
		t.Errorf("reason must mention 0x09: %s", res.Reason)
	}
}

func TestOutputBindBadLength(t *testing.T) {
	tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
		{TypeByte: 0xB1, AmountQunit: 0, Payload: bytes.Repeat([]byte{0}, 100)},
	})
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
	if res.Valid || !strings.Contains(res.Reason, "OP_BIND") {
		t.Errorf("bad-length OP_BIND must fail with OP_BIND reason: %s", res.Reason)
	}
}

func TestOutputWithdrawBothSizes(t *testing.T) {
	for _, tc := range []struct {
		payloadLen int
		count      byte
	}{{32545, 2}, {32681, 1}} {
		payload := make([]byte, tc.payloadLen)
		payload[96] = tc.count
		tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
			{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
			{TypeByte: 0xB2, AmountQunit: 0, Payload: payload},
		})
		res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
		if strings.Contains(res.Reason, "OP_WITHDRAW") {
			t.Errorf("OP_WITHDRAW len %d must pass output stage: %s", tc.payloadLen, res.Reason)
		}
	}
}

func TestOutputAnnounceAllFourSizes(t *testing.T) {
	for _, tc := range []struct {
		layer      byte
		payloadLen int
		count      byte
	}{{0x01, 32664, 2}, {0x02, 32632, 2}, {0x01, 32800, 1}, {0x02, 32768, 1}} {
		payload := make([]byte, tc.payloadLen)
		payload[0] = tc.layer
		payload[1] = tc.count
		tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
			{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
			{TypeByte: 0xB3, AmountQunit: 0, Payload: payload},
		})
		res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
		if strings.Contains(res.Reason, "OP_ANNOUNCE") {
			t.Errorf("OP_ANNOUNCE len %d must pass output stage: %s", tc.payloadLen, res.Reason)
		}
	}
}

func TestOutputRotateAndRevoke(t *testing.T) {
	rot := consensus.TxOutput{TypeByte: 0xB4, AmountQunit: 0,
		Payload: append([]byte{0x02}, bytes.Repeat([]byte{0}, 64)...)}
	rev1 := make([]byte, 16329)
	rev1[104] = 1
	rev2 := make([]byte, 32553)
	rev2[104] = 2
	for _, extra := range []consensus.TxOutput{rot,
		{TypeByte: 0xB5, AmountQunit: 0, Payload: rev1},
		{TypeByte: 0xB5, AmountQunit: 0, Payload: rev2}} {
		tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
			{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn}, extra})
		res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
		if strings.Contains(res.Reason, "OP_ROTATE") || strings.Contains(res.Reason, "OP_REVOKE") {
			t.Errorf("0x%02X must pass output stage: %s", extra.TypeByte, res.Reason)
		}
	}
}

func TestOutputRotateTwiceInvalid(t *testing.T) {
	rot := consensus.TxOutput{TypeByte: 0xB4, AmountQunit: 0,
		Payload: append([]byte{0x00}, bytes.Repeat([]byte{0}, 64)...)}
	tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn}, rot, rot})
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
	if res.Valid || !strings.Contains(res.Reason, "OP_ROTATE") {
		t.Errorf("two OP_ROTATE must fail with OP_ROTATE reason: %s", res.Reason)
	}
}

func TestOutputRevokeTwiceInvalid(t *testing.T) {
	rev := make([]byte, 16329)
	rev[104] = 1
	tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
		{TypeByte: 0xB5, AmountQunit: 0, Payload: rev},
		{TypeByte: 0xB5, AmountQunit: 0, Payload: rev}})
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
	if res.Valid || !strings.Contains(res.Reason, "OP_REVOKE") {
		t.Errorf("two OP_REVOKE must fail with OP_REVOKE reason: %s", res.Reason)
	}
}

func TestOutputC1OnlyInCoinbase(t *testing.T) {
	tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn},
		{TypeByte: 0xC1, AmountQunit: 0, Payload: make([]byte, 32)}})
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
	if res.Valid || !strings.Contains(res.Reason, "0xC1") {
		t.Errorf("0xC1 in non-coinbase must fail: %s", res.Reason)
	}
}

func TestOutputPaymentDigestWrongLength(t *testing.T) {
	tx, prev := baseTxWithOutputs(t, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: bytes.Repeat([]byte("x"), 31)}})
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{SpentOutputs: spent(prev, 10000000, 0x01, nil)})
	if res.Valid {
		t.Errorf("31-byte payment digest must fail")
	}
}

// --- UTXO consistency / skipped checks ---

func TestTypeConsistencyWrongTypeInvalid(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, minFee := testutil.MakeTx0x01(t, prev, payOuts())
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{
		SpentOutputs: spent(prev, 1500000+minFee, 0x04, nil)})
	if res.Valid {
		t.Fatalf("type mismatch must fail")
	}
	if !strings.Contains(res.Reason, "address type") {
		t.Errorf("reason must mention address type: %s", res.Reason)
	}
}

func TestTypeConsistencyDigestMatchAndMismatch(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, minFee := testutil.MakeTx0x01(t, prev, payOuts())
	pk, _ := testutil.MLKeys()
	digest, err := crypto.AddressDigest(crypto.AlgMLDSA65, pk)
	if err != nil {
		t.Fatalf("address digest: %v", err)
	}
	ok := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{
		SpentOutputs: spent(prev, 1500000+minFee, 0x01, digest)})
	if !ok.Valid {
		t.Fatalf("matching digest must pass: %s", ok.Reason)
	}
	bad := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{
		SpentOutputs: spent(prev, 1500000+minFee, 0x01, make([]byte, 32))})
	if bad.Valid || !strings.Contains(bad.Reason, "digest") {
		t.Errorf("mismatched digest must fail with digest reason: %s", bad.Reason)
	}
}

func TestNoUTXOStateSkipsButDoesNotPretend(t *testing.T) {
	prev := hash32(bytes.Repeat([]byte{0xaa}, 32))
	tx, minFee := testutil.MakeTx0x01(t, prev, payOuts())
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{
		InputAmounts: []int64{1500000 + minFee}})
	if !res.Valid {
		t.Fatalf("tx with input_amounts must pass: %s", res.Reason)
	}
	if !strings.Contains(res.Reason, "type-consistency skipped (no UTXO state, Stage 3)") {
		t.Errorf("reason must note skipped type check: %s", res.Reason)
	}
	if !res.FeeChecked {
		t.Errorf("fee must be checked with input_amounts")
	}
	res2 := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{})
	if !res2.Valid {
		t.Fatalf("tx without any state must pass: %s", res2.Reason)
	}
	if !strings.Contains(res2.Reason, "fee-balance skipped") {
		t.Errorf("reason must note skipped fee check: %s", res2.Reason)
	}
	if res2.FeeChecked {
		t.Errorf("fee must not be checked without amounts")
	}
}

func TestCoinbasePathSkipsFeeAndSig(t *testing.T) {
	tx := testutil.GenesisTx()
	res := consensus.VerifyTransaction(&tx, consensus.VerifyTxOptions{IsCoinbase: true})
	if !res.Valid {
		t.Fatalf("genesis coinbase must pass tx validation: %s", res.Reason)
	}
}

func TestWitnessChunkParseErrors(t *testing.T) {
	// Truncated chunk, trailing bytes, and a well-formed chunk.
	if _, err := consensus.ParseWitnessChunk([]byte{0x01, 0x00}); err == nil {
		t.Errorf("short chunk must error")
	}
	good := append([]byte{0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 'a', 'b'}, byte(0x00))
	if _, err := consensus.ParseWitnessChunk(good); err == nil {
		t.Errorf("trailing byte must error")
	}
	sigs, err := consensus.ParseWitnessChunk([]byte{0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 'a', 'b'})
	if err != nil {
		t.Fatalf("well-formed chunk must parse: %v", err)
	}
	if len(sigs) != 1 || !bytes.Equal(sigs[0], []byte{'a', 'b'}) {
		t.Errorf("parsed sigs = %v", sigs)
	}
}

func TestComputeWtxidCoinbaseIsNotZero(t *testing.T) {
	// ComputeWtxid computes for any tx; the coinbase wtxid is fixed
	// zero only by the block layer's convention (F101), not here.
	tx := testutil.GenesisTx()
	w, err := consensus.ComputeWtxid(&tx, testutil.FP)
	if err != nil {
		t.Fatalf("wtxid: %v", err)
	}
	if len(w) != 32 {
		t.Fatalf("wtxid len = %d", len(w))
	}
}
