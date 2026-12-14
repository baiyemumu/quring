// Package testutil holds shared builders for the Stage 2 lane 1
// tests only. It mirrors the Python test helpers
// (qam-node/tests/lane1_helpers.py + stage4_lane1_helpers.py).
//
// Key material: fresh liboqs keypairs generated once per test process
// (sync.Once). ML-DSA-65 keygen/sign is fast; SLH-DSA keygen/sign
// costs ~seconds each, so the SLH keypair is generated once and reused
// across tests in the same process — signatures are per-message, so
// each distinct tx_body still pays one SLH sign.
//
// Synthetic public keys / digests are the draft Appendix A.5 values
// (ML pk byte i = (7i+1) mod 256; SLH pk byte i = (13i+5) mod 256).
package testutil

import (
	"encoding/hex"
	"math/big"
	"sync"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/validation"
)

// FP is the mainnet chain fingerprint.
var FP = consensus.ChainFingerprintMainnet

// T0 is the genesis example timestamp (1798761600).
const T0 = consensus.GenesisTimestampExample

// Synthetic digests (draft A.5, lane1_helpers.py).
var (
	MLDigestSyn     = mustHex("b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d")
	SLHDigestSyn    = mustHex("94018b9eb741a01323f28c8b6feafc5e7dcf11d817d7045ffc268c4ddb0cc383")
	DualDigestSyn   = mustHex("6c10231ec30be14c18fd19cf5e1f7993756f5104869c707a52206ab3eaf8b766")
	HotSLHDigestSyn = mustHex("6b9d7b520ed68955fa00da91a809a947071b48b3361a33c001d010d0f28fab52")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Synthetic public keys (draft A.5).
func MLPublicKeySyn() []byte {
	out := make([]byte, 1952)
	for i := range out {
		out[i] = byte((7*i + 1) % 256)
	}
	return out
}

func SLHPublicKeySyn() []byte {
	out := make([]byte, 48)
	for i := range out {
		out[i] = byte((13*i + 5) % 256)
	}
	return out
}

var (
	mlKeysOnce   sync.Once
	mlPK, mlSK   []byte
	slhKeysOnce  sync.Once
	slhPK, slhSK []byte
)

// MLKeys returns a fresh ML-DSA-65 keypair, generated once per test process.
func MLKeys() (pk, sk []byte) {
	mlKeysOnce.Do(func() {
		var err error
		mlPK, mlSK, err = crypto.GenerateKeypair(crypto.AlgMLDSA65)
		if err != nil {
			panic(err)
		}
	})
	return mlPK, mlSK
}

// SLHKeys returns a fresh SLH-DSA-SHAKE-192s keypair, generated once per test process.
func SLHKeys() (pk, sk []byte) {
	slhKeysOnce.Do(func() {
		var err error
		slhPK, slhSK, err = crypto.GenerateKeypair(crypto.AlgSLHDSA)
		if err != nil {
			panic(err)
		}
	})
	return slhPK, slhSK
}

// MLPKDigest is the address digest of the test ML public key.
func MLPKDigest() []byte {
	pk, _ := MLKeys()
	d, err := crypto.AddressDigest(crypto.AlgMLDSA65, pk)
	if err != nil {
		panic(err)
	}
	return d
}

// SLHPKDigest is the address digest of the test SLH public key (0x02).
func SLHPKDigest() []byte {
	pk, _ := SLHKeys()
	d, err := crypto.AddressDigest(crypto.AlgSLHDSA, pk)
	if err != nil {
		panic(err)
	}
	return d
}

// DualPKDigest is the 0x04 address digest of the test keypairs.
func DualPKDigest() []byte {
	mlPK, _ := MLKeys()
	slhPK, _ := SLHKeys()
	d, err := crypto.AddressDigest04(mlPK, slhPK)
	if err != nil {
		panic(err)
	}
	return d
}

// HotSLHPKDigest is the 0x07 address digest of the test SLH public key.
func HotSLHPKDigest() []byte {
	pk, _ := SLHKeys()
	d, err := crypto.AddressDigest(crypto.AlgHotSLH, pk)
	if err != nil {
		panic(err)
	}
	return d
}

func mustSign(t *testing.T, algID byte, sk, msg, ctx []byte) []byte {
	t.Helper()
	sig, err := crypto.Sign(algID, sk, msg, ctx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return sig
}

func minFee(t *testing.T, tx *consensus.Transaction) int64 {
	t.Helper()
	size, err := consensus.TxSizeBytes(tx)
	if err != nil {
		t.Fatalf("tx size: %v", err)
	}
	return consensus.FeeBaseQunit + int64(size)*consensus.FeePerByteQunit
}

// PayOut builds a payment TxOutput.
func PayOut(typeByte byte, digest []byte, amount int64) consensus.TxOutput {
	return consensus.TxOutput{TypeByte: typeByte, AmountQunit: amount, Payload: digest}
}

// MakeTx0x01 builds a valid 0x01 tx with a real ML-DSA signature.
// It returns (tx, min_fee).
func MakeTx0x01(t *testing.T, prevTxID [32]byte, outputs []consensus.TxOutput) (consensus.Transaction, int64) {
	t.Helper()
	pk, sk := MLKeys()
	inp := consensus.TxInput{PrevTxID: prevTxID, PrevIndex: 0, AddrType: 0x01, Pubkeys: [][]byte{pk}}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outputs}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		t.Fatalf("serialize tx body: %v", err)
	}
	msg := append(append(append([]byte{}, consensus.CtxTx...), 0x00), append(append([]byte{}, FP...), body...)...)
	sig := mustSign(t, crypto.AlgMLDSA65, sk, msg, crypto.CtxTx)
	inp.Signatures = [][]byte{sig}
	tx := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outputs}
	return tx, minFee(t, &tx)
}

// MakeTx0x04 builds a valid 0x04 dual tx with real ML+SLH signatures
// (one SLH sign). It returns (tx, min_fee).
func MakeTx0x04(t *testing.T, prevTxID [32]byte, outputs []consensus.TxOutput) (consensus.Transaction, int64) {
	t.Helper()
	mlPK, mlSK := MLKeys()
	slhPK, slhSK := SLHKeys()
	inp := consensus.TxInput{PrevTxID: prevTxID, PrevIndex: 0, AddrType: 0x04,
		Pubkeys: [][]byte{mlPK, slhPK}}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outputs}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		t.Fatalf("serialize tx body: %v", err)
	}
	mDual := crypto.DualMessage(FP, body)
	mlSig := mustSign(t, crypto.AlgMLDSA65, mlSK, mDual, crypto.CtxDualTx)
	slhSig := mustSign(t, crypto.AlgSLHDSA, slhSK, mDual, crypto.CtxDualTx)
	inp.Signatures = [][]byte{mlSig, slhSig}
	tx := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outputs}
	return tx, minFee(t, &tx)
}

// MakeTxSLH builds a valid single-sig SLH tx (0x02 cold or 0x07 hot).
// It returns (tx, min_fee).
func MakeTxSLH(t *testing.T, prevTxID [32]byte, addrType byte, outputs []consensus.TxOutput) (consensus.Transaction, int64) {
	t.Helper()
	pk, sk := SLHKeys()
	var ctx []byte
	if addrType == 0x02 {
		ctx = crypto.CtxColdTx
	} else {
		ctx = crypto.CtxHotSLHTx
	}
	inp := consensus.TxInput{PrevTxID: prevTxID, PrevIndex: 0, AddrType: addrType, Pubkeys: [][]byte{pk}}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outputs}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		t.Fatalf("serialize tx body: %v", err)
	}
	msg := append(append([]byte{}, FP...), body...)
	sig := mustSign(t, crypto.AlgSLHDSA, sk, msg, ctx)
	inp.Signatures = [][]byte{sig}
	tx := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outputs}
	return tx, minFee(t, &tx)
}

// MakeCoinbase builds a coinbase tx with a real signature at height
// (ML or SLH). payOutputs are the payment outputs; the 0xC1 output is
// appended. alg is "ml" or "slh".
func MakeCoinbase(t *testing.T, height int64, payOutputs []consensus.TxOutput, wtxidRoot []byte, alg string) consensus.Transaction {
	t.Helper()
	var pk, sk []byte
	var ctx []byte
	var algID byte
	if alg == "ml" {
		pk, sk = MLKeys()
		ctx = crypto.CtxCoinbase
		algID = crypto.AlgMLDSA65
	} else {
		pk, sk = SLHKeys()
		ctx = crypto.CtxCoinbaseSLH
		algID = crypto.AlgSLHDSA
	}
	outs := append(append([]consensus.TxOutput{}, payOutputs...),
		consensus.TxOutput{TypeByte: 0xC1, AmountQunit: 0, Payload: wtxidRoot})
	inp := consensus.TxInput{PrevTxID: [32]byte{}, PrevIndex: 0xFFFFFFFF, AddrType: 0x00, Pubkeys: [][]byte{pk}, CoinbaseHeight: uint64(height)}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		t.Fatalf("serialize coinbase body: %v", err)
	}
	msg := append(append(append([]byte{}, ctx...), 0x00), append(append([]byte{}, FP...), body...)...)
	sig := mustSign(t, algID, sk, msg, ctx)
	inp.Signatures = [][]byte{sig}
	return consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
}

// GenesisTx returns the fixed genesis coinbase (draft §1.2/A.5):
// 86 B body, 4 B witness, txid 262af474....
func GenesisTx() consensus.Transaction {
	root := mustHex(validation.GenesisWtxidRootHex)
	inp := consensus.TxInput{PrevTxID: [32]byte{}, PrevIndex: 0xFFFFFFFF, AddrType: 0x00,
		Pubkeys: [][]byte{{}}}
	return consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp},
		Outputs: []consensus.TxOutput{{TypeByte: 0xC1, AmountQunit: 0, Payload: root}}}
}

// GenesisHeader returns the genesis header (h=0, T0, target 2**224,
// tx_root = genesis tx_root).
func GenesisHeader(t *testing.T) consensus.BlockHeader {
	t.Helper()
	tx := GenesisTx()
	body, err := consensus.SerializeTxBody(&tx)
	if err != nil {
		t.Fatalf("serialize genesis tx: %v", err)
	}
	txid, err := consensus.ComputeTxid(body, FP)
	if err != nil {
		t.Fatalf("genesis txid: %v", err)
	}
	root, err := validation.ComputeTxRoot([][]byte{txid}, FP)
	if err != nil {
		t.Fatalf("genesis tx root: %v", err)
	}
	var merkle [32]byte
	copy(merkle[:], root)
	return consensus.BlockHeader{Height: 0, PrevHash: [32]byte{}, Timestamp: T0,
		Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: merkle, ExtraData: []byte{}}
}

// HeaderForChild builds a child header pointing at parent.
func HeaderForChild(t *testing.T, parent *consensus.BlockHeader, height uint64, timestamp uint64, target *big.Int, merkleRoot [32]byte, nonce uint64, extra []byte) consensus.BlockHeader {
	t.Helper()
	prev, err := consensus.HeaderHash(parent, FP)
	if err != nil {
		t.Fatalf("parent header hash: %v", err)
	}
	var prevHash [32]byte
	copy(prevHash[:], prev)
	return consensus.BlockHeader{Height: height, PrevHash: prevHash, Timestamp: timestamp,
		Target: target, Nonce: nonce, MerkleRoot: merkleRoot, ExtraData: extra}
}

// WtxidRootFor returns the wtxid root for extraTxs (coinbase wtxid
// fixed zero first).
func WtxidRootFor(t *testing.T, extraTxs []consensus.Transaction) []byte {
	t.Helper()
	wtxids := [][]byte{make([]byte, 32)}
	for i := range extraTxs {
		w, err := consensus.ComputeWtxid(&extraTxs[i], FP)
		if err != nil {
			t.Fatalf("wtxid: %v", err)
		}
		wtxids = append(wtxids, w)
	}
	root, err := validation.ComputeWtxidRoot(wtxids, FP)
	if err != nil {
		t.Fatalf("wtxid root: %v", err)
	}
	return root
}

// BuildBlock builds a block at height with the given extra
// transactions and a coinbase paying coinbasePay to
// (coinbasePayType, coinbasePayDigest) with coinbaseAlg ("ml"/"slh").
// It mirrors Python tests/test_validation_block.py::_build_block. The
// block is returned without a validity assertion; callers assert.
func BuildBlock(t *testing.T, height int64, parent *consensus.BlockHeader, timestamp uint64, extraTxs []consensus.Transaction, coinbasePay int64, coinbaseAlg string, coinbasePayType byte, coinbasePayDigest []byte) validation.Block {
	t.Helper()
	root := WtxidRootFor(t, extraTxs)
	cb := MakeCoinbase(t, height, []consensus.TxOutput{{TypeByte: coinbasePayType, AmountQunit: coinbasePay, Payload: coinbasePayDigest}}, root, coinbaseAlg)
	txs := append([]consensus.Transaction{cb}, extraTxs...)
	txids := make([][]byte, len(txs))
	for i := range txs {
		body, err := consensus.SerializeTxBody(&txs[i])
		if err != nil {
			t.Fatalf("serialize tx: %v", err)
		}
		txid, err := consensus.ComputeTxid(body, FP)
		if err != nil {
			t.Fatalf("txid: %v", err)
		}
		txids[i] = txid
	}
	txRoot, err := validation.ComputeTxRoot(txids, FP)
	if err != nil {
		t.Fatalf("tx root: %v", err)
	}
	var merkle [32]byte
	copy(merkle[:], txRoot)
	var prev [32]byte
	if parent != nil {
		ph, err := consensus.HeaderHash(parent, FP)
		if err != nil {
			t.Fatalf("parent header hash: %v", err)
		}
		copy(prev[:], ph)
	}
	header := consensus.BlockHeader{Height: uint64(height), PrevHash: prev, Timestamp: timestamp,
		Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: merkle, ExtraData: []byte{}}
	return validation.Block{Header: header, Transactions: txs}
}

// --- Stage 4 lane 1 chain helpers (make_chain) ---

// H1CoinbasePay is the h=1 coinbase payment (10,000,000 qunit).
const H1CoinbasePay = 10000000

// H2CoinbasePay is the h=2 coinbase payment (1,000,000 qunit).
const H2CoinbasePay = 1000000

// MakeSpendTx builds a 0x01 tx spending (prevTxID, 0); outputs
// default to (1,000,000, 500,000) paid to the real ML digest. It
// returns (tx, min_fee).
func MakeSpendTx(t *testing.T, prevTxID [32]byte, outputs ...int64) (consensus.Transaction, int64) {
	t.Helper()
	amounts := outputs
	if len(amounts) == 0 {
		amounts = []int64{1000000, 500000}
	}
	outs := make([]consensus.TxOutput, len(amounts))
	for i, a := range amounts {
		outs[i] = consensus.TxOutput{TypeByte: 0x01, AmountQunit: a, Payload: MLPKDigest()}
	}
	return MakeTx0x01(t, prevTxID, outs)
}

// H1CoinbaseKey returns the key of the h=1 coinbase payment output in
// the UTXO set.
func H1CoinbaseKey(t *testing.T, h1 validation.Block) consensus.UTXOKey {
	t.Helper()
	body, err := consensus.SerializeTxBody(&h1.Transactions[0])
	if err != nil {
		t.Fatalf("serialize h1 coinbase: %v", err)
	}
	txid, err := consensus.ComputeTxid(body, FP)
	if err != nil {
		t.Fatalf("h1 coinbase txid: %v", err)
	}
	var id [32]byte
	copy(id[:], txid)
	return consensus.UTXOKey{TxID: id, Index: 0}
}

// MakeChain builds the (genesis, h1, h2) chain of
// stage4_lane1_helpers.py: genesis (fixed tx), h1 (coinbase pays
// 10,000,000 to the real ML digest), h2 (coinbase pays 1,000,000 plus
// one spending tx that spends the h=1 coinbase output). All three
// blocks are validate_block-valid (with spent_outputs=nil, i.e.
// Stage 3 validation semantics). It returns
// (genesisBlock, h1Block, h2Block, genesisHeader).
func MakeChain(t *testing.T) (validation.Block, validation.Block, validation.Block, consensus.BlockHeader) {
	t.Helper()
	gh := GenesisHeader(t)
	genesisBlock := validation.Block{Header: gh, Transactions: []consensus.Transaction{GenesisTx()}}
	if res := validation.ValidateBlock(&genesisBlock, nil, consensus.TargetPow2(224), validation.ValidateBlockOptions{}); !res.Valid {
		t.Fatalf("helper genesis block invalid: %s", res.Reason)
	}
	h1 := BuildBlock(t, 1, &gh, T0+30, nil, H1CoinbasePay, "ml", 0x01, MLPKDigest())
	if res := validation.ValidateBlock(&h1, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{}); !res.Valid {
		t.Fatalf("helper h1 block invalid: %s", res.Reason)
	}
	h1Key := H1CoinbaseKey(t, h1)
	spendTx, _ := MakeSpendTx(t, h1Key.TxID)
	h2 := BuildBlock(t, 2, &h1.Header, T0+60, []consensus.Transaction{spendTx}, H2CoinbasePay, "ml", 0x01, MLPKDigest())
	if res := validation.ValidateBlock(&h2, &h1.Header, consensus.TargetPow2(224), validation.ValidateBlockOptions{}); !res.Valid {
		t.Fatalf("helper h2 block invalid: %s", res.Reason)
	}
	return genesisBlock, h1, h2, gh
}
