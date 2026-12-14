// Coinbase validation tests (Stage 2 lane 1).
//
// C1–C5 reuse the Stage-1 vector file (same JSON, same md5) — no new
// vectors invented here. Each vector's tx_body is parsed into a real
// Transaction (pubkey + outputs) and the recorded signature is verified
// through ValidateCoinbaseDetailed (matrix reused from crypto).
//
// Python counterpart: qam-node/tests/test_validation_coinbase.py +
// test_coinbase_c1_c5.py (vector-level checks).
package validation_test

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

type exp3Vector struct {
	Height            int64  `json:"height"`
	Algorithm         string `json:"algorithm"`
	Expected          string `json:"expected"`
	MatrixAccept      bool   `json:"matrix_accept"`
	Ctx               string `json:"ctx"`
	TxBodyHex         string `json:"tx_body_hex"`
	TxBodyLen         int    `json:"tx_body_len"`
	WitnessLen        int    `json:"witness_len"`
	MHex              string `json:"M_hex"`
	SigHex            string `json:"sig_hex"`
	SigLen            int    `json:"sig_len"`
	Txid              string `json:"txid"`
	VerifyCorrectCtx  bool   `json:"verify_correct_ctx"`
	VerifyWrongCtxRej bool   `json:"verify_wrong_ctx_rejected"`
}

type exp3Doc struct {
	HStart             int64                 `json:"H_START"`
	HEnd               int64                 `json:"H_END"`
	WtxidLeafMatchesA5 bool                  `json:"wtxid_leaf_matches_draft_A5"`
	WtxidLeafHex       string                `json:"wtxid_leaf_hex"`
	MinerMLPKHex       string                `json:"miner_ml_pk_hex"`
	MinerSLHPKHex      string                `json:"miner_slh_pk_hex"`
	Vectors            map[string]exp3Vector `json:"vectors"`
}

func loadExp3(t *testing.T) exp3Doc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "exp3-coinbase-vectors.json"))
	if err != nil {
		t.Fatalf("read exp3 vectors: %v", err)
	}
	sum := md5.Sum(raw)
	if got := hex.EncodeToString(sum[:]); got != "f1e65f41fe76f5d2169ab0b861d01abe" {
		t.Fatalf("exp3 vectors md5 = %s, want f1e65f41fe76f5d2169ab0b861d01abe", got)
	}
	var doc exp3Doc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse exp3 vectors: %v", err)
	}
	if doc.HStart != 126720 || doc.HEnd != 645120 {
		t.Fatalf("exp3 H_START/H_END = %d/%d, want 126720/645120", doc.HStart, doc.HEnd)
	}
	if !doc.WtxidLeafMatchesA5 {
		t.Fatalf("exp3 wtxid_leaf_matches_draft_A5 must be true")
	}
	if doc.WtxidLeafHex != "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736" {
		t.Fatalf("exp3 wtxid_leaf_hex = %s", doc.WtxidLeafHex)
	}
	return doc
}

func pubkeyFor(doc exp3Doc, v exp3Vector) ([]byte, byte) {
	if v.Algorithm == "ML-DSA-65" {
		pk, _ := hex.DecodeString(doc.MinerMLPKHex)
		return pk, crypto.AlgMLDSA65
	}
	pk, _ := hex.DecodeString(doc.MinerSLHPKHex)
	return pk, crypto.AlgSLHDSA
}

func wrongCtxFor(alg string) []byte {
	if alg == "ML-DSA-65" {
		return crypto.CtxCoinbaseSLH // SLH ctx for an ML sig
	}
	return crypto.CtxCoinbase // ML ctx for an SLH sig
}

// txFromVector parses a C-vector tx_body into a Transaction with the
// recorded sig (mirrors Python's _tx_from_vector).
func txFromVector(t *testing.T, v exp3Vector) (consensus.Transaction, []byte) {
	t.Helper()
	body, err := hex.DecodeString(v.TxBodyHex)
	if err != nil {
		t.Fatalf("tx_body_hex: %v", err)
	}
	if len(body) != v.TxBodyLen {
		t.Fatalf("tx_body len = %d, want %d", len(body), v.TxBodyLen)
	}
	off := 0
	ver := binary.LittleEndian.Uint32(body[off:])
	off += 4
	if ver != 1 {
		t.Fatalf("version = %d, want 1", ver)
	}
	nIn := binary.LittleEndian.Uint32(body[off:])
	off += 4
	if nIn != 1 {
		t.Fatalf("n_in = %d, want 1", nIn)
	}
	prevTxid := body[off : off+32]
	off += 32
	prevIdx := binary.LittleEndian.Uint32(body[off:])
	off += 4
	tag := body[off]
	off++
	if tag != 0x00 {
		t.Fatalf("coinbase tag = 0x%02X, want 0x00", tag)
	}
	pkLen := binary.LittleEndian.Uint32(body[off:])
	off += 4
	pk := body[off : off+int(pkLen)]
	off += int(pkLen)
	cbHeight := binary.LittleEndian.Uint64(body[off:]) // F313
	off += 8
	nOut := binary.LittleEndian.Uint32(body[off:])
	off += 4
	var outs []consensus.TxOutput
	for i := uint32(0); i < nOut; i++ {
		typ := body[off]
		off++
		switch typ {
		case 0x01, 0x02, 0x04, 0x07:
			digest := body[off : off+32]
			off += 32
			amount := binary.LittleEndian.Uint64(body[off:])
			off += 8
			outs = append(outs, consensus.TxOutput{TypeByte: typ, AmountQunit: int64(amount), Payload: append([]byte{}, digest...)})
		case 0xC1:
			root := body[off : off+32]
			off += 32
			outs = append(outs, consensus.TxOutput{TypeByte: typ, AmountQunit: 0, Payload: append([]byte{}, root...)})
		default:
			t.Fatalf("unexpected output type 0x%02X", typ)
		}
	}
	if off != len(body) {
		t.Fatalf("parse consumed %d of %d tx_body bytes", off, len(body))
	}
	sig, err := hex.DecodeString(v.SigHex)
	if err != nil {
		t.Fatalf("sig_hex: %v", err)
	}
	var prevID [32]byte
	copy(prevID[:], prevTxid)
	inp := consensus.TxInput{PrevTxID: prevID, PrevIndex: prevIdx, AddrType: 0x00,
		Pubkeys: [][]byte{pk}, Signatures: [][]byte{sig}, CoinbaseHeight: cbHeight}
	tx := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
	return tx, outs[len(outs)-1].Payload
}

// checkVector runs the four independent checks of
// test_coinbase_c1_c5.py: (1) M recompute, (2) txid recompute (F142),
// (3) liboqs verify correct ctx True / wrong ctx False, (4) matrix
// matches the recorded verdict.
func checkVector(t *testing.T, doc exp3Doc, v exp3Vector) {
	t.Helper()
	pk, algID := pubkeyFor(doc, v)
	txBody, _ := hex.DecodeString(v.TxBodyHex)
	msg, _ := hex.DecodeString(v.MHex)
	sig, _ := hex.DecodeString(v.SigHex)
	ctx := []byte(v.Ctx)

	// 1. M recompute: ctx || 0x00 || fingerprint || tx_body.
	wantMsg := append(append(append([]byte{}, ctx...), 0x00), append(append([]byte{}, testutil.FP...), txBody...)...)
	if !bytes.Equal(msg, wantMsg) {
		t.Errorf("M recompute mismatch")
	}
	// 2. txid recompute (F142 unified rule).
	txid, err := consensus.ComputeTxid(txBody, testutil.FP)
	if err != nil {
		t.Fatalf("txid: %v", err)
	}
	if hex.EncodeToString(txid) != v.Txid {
		t.Errorf("txid = %s, want %s", hex.EncodeToString(txid), v.Txid)
	}
	// 3. liboqs verify: correct ctx True, wrong ctx False.
	ok, err := crypto.Verify(algID, pk, msg, sig, ctx)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Errorf("correct-ctx verify must be true")
	}
	if !v.VerifyCorrectCtx {
		t.Errorf("recorded verify_correct_ctx must be true")
	}
	wrongCtx := wrongCtxFor(v.Algorithm)
	okWrong, err := crypto.Verify(algID, pk, msg, sig, wrongCtx)
	if err != nil {
		t.Fatalf("verify wrong ctx: %v", err)
	}
	if okWrong {
		t.Errorf("wrong-ctx verify must be false")
	}
	if !v.VerifyWrongCtxRej {
		t.Errorf("recorded verify_wrong_ctx_rejected must be true")
	}
	// 4. Matrix matches the recorded verdict.
	matrix, err := crypto.CoinbaseMatrixAccept(v.Height, algID)
	if err != nil {
		t.Fatalf("matrix: %v", err)
	}
	if matrix != v.MatrixAccept {
		t.Errorf("matrix = %v, want %v", matrix, v.MatrixAccept)
	}
	if (v.Expected == "PASS") != v.MatrixAccept {
		t.Errorf("expected %s vs matrix_accept %v inconsistent", v.Expected, v.MatrixAccept)
	}
	// Sizes.
	if len(txBody) != v.TxBodyLen {
		t.Errorf("tx_body len = %d, want %d", len(txBody), v.TxBodyLen)
	}
	if len(sig) != v.SigLen || len(sig) != crypto.SignatureLen[algID] {
		t.Errorf("sig len = %d, want %d", len(sig), v.SigLen)
	}
	if v.WitnessLen != v.SigLen+8 {
		t.Errorf("witness_len = %d, want sig_len+8 = %d", v.WitnessLen, v.SigLen+8)
	}
	if algID == crypto.AlgMLDSA65 {
		if v.TxBodyLen != 2087 || v.WitnessLen != 3317 {
			t.Errorf("ML sizes: body %d / witness %d, want 2087/3317 (total 5404, F313)", v.TxBodyLen, v.WitnessLen)
		}
	} else {
		if v.TxBodyLen != 183 || v.WitnessLen != 16232 {
			t.Errorf("SLH sizes: body %d / witness %d, want 183/16232 (total 16415, F313)", v.TxBodyLen, v.WitnessLen)
		}
	}
}

func TestGenesisCoinbaseValid(t *testing.T) {
	tx := testutil.GenesisTx()
	res := validation.ValidateCoinbaseDetailed(&tx, 0, crypto.HEnd, nil, nil)
	if !res.Valid {
		t.Fatalf("genesis coinbase invalid: %s", res.Reason)
	}
	if !validation.ValidateCoinbase(&tx, 0, crypto.HEnd, nil, nil) {
		t.Fatalf("genesis coinbase bool form must be true")
	}
}

func TestGenesisCoinbaseWrongTxidRejected(t *testing.T) {
	tx := testutil.GenesisTx()
	badRoot := consensus.TxOutput{TypeByte: 0xC1, AmountQunit: 0, Payload: make([]byte, 32)}
	bad := consensus.Transaction{Version: 1, Inputs: tx.Inputs, Outputs: []consensus.TxOutput{badRoot}}
	if validation.ValidateCoinbase(&bad, 0, crypto.HEnd, nil, nil) {
		t.Errorf("genesis coinbase with wrong root must fail")
	}
}

func TestC1TransitionMLAccepted(t *testing.T) {
	doc := loadExp3(t)
	v := doc.Vectors["C1"]
	if v.Height != 645119 || v.Algorithm != "ML-DSA-65" {
		t.Fatalf("C1 meta = %d/%s", v.Height, v.Algorithm)
	}
	if v.Expected != "PASS" || !v.MatrixAccept {
		t.Fatalf("C1 expected/matrix = %s/%v", v.Expected, v.MatrixAccept)
	}
	checkVector(t, doc, v)
	tx, root := txFromVector(t, v)
	res := validation.ValidateCoinbaseDetailed(&tx, 645119, crypto.HEnd, nil, root)
	if !res.Valid {
		t.Fatalf("C1 coinbase invalid: %s", res.Reason)
	}
	if res.AlgID == nil || *res.AlgID != crypto.AlgMLDSA65 {
		t.Errorf("C1 alg_id = %v, want 0x01", res.AlgID)
	}
	if res.MatrixAccept == nil || !*res.MatrixAccept || res.SigValid == nil || !*res.SigValid {
		t.Errorf("C1 matrix/sig = %v/%v, want true/true", res.MatrixAccept, res.SigValid)
	}
}

func TestC2HEndSLHAccepted(t *testing.T) {
	doc := loadExp3(t)
	v := doc.Vectors["C2"]
	if v.Height != 645120 || v.Algorithm != "SLH_DSA_PURE_SHAKE_192S" {
		t.Fatalf("C2 meta = %d/%s", v.Height, v.Algorithm)
	}
	if v.Expected != "PASS" || !v.MatrixAccept {
		t.Fatalf("C2 expected/matrix = %s/%v", v.Expected, v.MatrixAccept)
	}
	checkVector(t, doc, v)
	tx, root := txFromVector(t, v)
	res := validation.ValidateCoinbaseDetailed(&tx, 645120, crypto.HEnd, nil, root)
	if !res.Valid {
		t.Fatalf("C2 coinbase invalid: %s", res.Reason)
	}
	if res.AlgID == nil || *res.AlgID != crypto.AlgSLHDSA {
		t.Errorf("C2 alg_id = %v, want 0x02", res.AlgID)
	}
}

func TestC3HEndMLSignatureValidButMatrixRejects(t *testing.T) {
	// The R-FREEZE proof: the signature itself verifies (correct ctx),
	// but the matrix rejects an ML-DSA coinbase at/after H_END.
	doc := loadExp3(t)
	v := doc.Vectors["C3"]
	if v.Height != 645120 || v.Algorithm != "ML-DSA-65" {
		t.Fatalf("C3 meta = %d/%s", v.Height, v.Algorithm)
	}
	if v.Expected != "REJECT" || v.MatrixAccept {
		t.Fatalf("C3 expected/matrix = %s/%v", v.Expected, v.MatrixAccept)
	}
	pk, algID := pubkeyFor(doc, v)
	msg, _ := hex.DecodeString(v.MHex)
	sig, _ := hex.DecodeString(v.SigHex)
	ok, err := crypto.Verify(algID, pk, msg, sig, []byte(v.Ctx))
	if err != nil || !ok {
		t.Fatalf("C3 signature itself must verify (err=%v ok=%v)", err, ok)
	}
	if !v.VerifyCorrectCtx {
		t.Fatalf("C3 recorded verify_correct_ctx must be true")
	}
	matrix, _ := crypto.CoinbaseMatrixAccept(v.Height, algID)
	if matrix {
		t.Fatalf("C3 matrix must reject")
	}
	checkVector(t, doc, v)
	tx, root := txFromVector(t, v)
	res := validation.ValidateCoinbaseDetailed(&tx, 645120, crypto.HEnd, nil, root)
	if res.Valid {
		t.Fatalf("C3 coinbase must be rejected by the matrix")
	}
	if res.MatrixAccept == nil || *res.MatrixAccept {
		t.Errorf("C3 matrix_accept must be false")
	}
	if !strings.Contains(res.Reason, "matrix") {
		t.Errorf("C3 reason must mention matrix: %s", res.Reason)
	}
}

func TestC4HStartSLHAccepted(t *testing.T) {
	doc := loadExp3(t)
	v := doc.Vectors["C4"]
	if v.Height != 126720 || v.Algorithm != "SLH_DSA_PURE_SHAKE_192S" {
		t.Fatalf("C4 meta = %d/%s", v.Height, v.Algorithm)
	}
	if v.Expected != "PASS" || !v.MatrixAccept {
		t.Fatalf("C4 expected/matrix = %s/%v", v.Expected, v.MatrixAccept)
	}
	checkVector(t, doc, v)
	tx, root := txFromVector(t, v)
	res := validation.ValidateCoinbaseDetailed(&tx, 126720, crypto.HEnd, nil, root)
	if !res.Valid {
		t.Fatalf("C4 coinbase invalid: %s", res.Reason)
	}
}

func TestC5TransitionSLHAccepted(t *testing.T) {
	doc := loadExp3(t)
	v := doc.Vectors["C5"]
	if v.Height != 645119 || v.Algorithm != "SLH_DSA_PURE_SHAKE_192S" {
		t.Fatalf("C5 meta = %d/%s", v.Height, v.Algorithm)
	}
	if v.Expected != "PASS" || !v.MatrixAccept {
		t.Fatalf("C5 expected/matrix = %s/%v", v.Expected, v.MatrixAccept)
	}
	checkVector(t, doc, v)
	tx, root := txFromVector(t, v)
	res := validation.ValidateCoinbaseDetailed(&tx, 645119, crypto.HEnd, nil, root)
	if !res.Valid {
		t.Fatalf("C5 coinbase invalid: %s", res.Reason)
	}
}

func TestCoinbaseWrongWtxidRootRejected(t *testing.T) {
	doc := loadExp3(t)
	tx, _ := txFromVector(t, doc.Vectors["C1"])
	res := validation.ValidateCoinbaseDetailed(&tx, 645119, crypto.HEnd, nil, make([]byte, 32))
	if res.Valid {
		t.Fatalf("wrong wtxid root must fail")
	}
	if !strings.Contains(res.Reason, "wtxid root") {
		t.Errorf("reason must mention wtxid root: %s", res.Reason)
	}
}

func TestCoinbaseWith0xB5Rejected(t *testing.T) {
	root, _ := hex.DecodeString("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
	rev := make([]byte, 16329)
	rev[104] = 1
	cb := testutil.MakeCoinbase(t, 1, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn}}, root, "ml")
	bad := consensus.Transaction{Version: 1, Inputs: cb.Inputs,
		Outputs: append(append([]consensus.TxOutput{}, cb.Outputs...),
			consensus.TxOutput{TypeByte: 0xB5, AmountQunit: 0, Payload: rev})}
	// 0xC1 must be last; appending 0xB5 after it also breaks that rule.
	if validation.ValidateCoinbase(&bad, 1, crypto.HEnd, nil, nil) {
		t.Errorf("coinbase with 0xB5 must fail")
	}
}

func TestCoinbasePaying0x01AtHEndRejectedF63(t *testing.T) {
	root, _ := hex.DecodeString("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
	cb := testutil.MakeCoinbase(t, crypto.HEnd, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn}}, root, "slh")
	res := validation.ValidateCoinbaseDetailed(&cb, crypto.HEnd, crypto.HEnd, nil, nil)
	if res.Valid {
		t.Fatalf("SLH coinbase paying 0x01 at H_end must fail (F63)")
	}
	if !strings.Contains(res.Reason, "0x01") {
		t.Errorf("reason must mention 0x01: %s", res.Reason)
	}
}

func TestCoinbaseC1NotLastRejected(t *testing.T) {
	root, _ := hex.DecodeString("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
	cb := testutil.MakeCoinbase(t, 1, []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: testutil.MLDigestSyn}}, root, "ml")
	reordered := consensus.Transaction{Version: 1, Inputs: cb.Inputs,
		Outputs: []consensus.TxOutput{cb.Outputs[len(cb.Outputs)-1], cb.Outputs[0]}}
	if validation.ValidateCoinbase(&reordered, 1, crypto.HEnd, nil, nil) {
		t.Errorf("coinbase with 0xC1 not last must fail")
	}
}
