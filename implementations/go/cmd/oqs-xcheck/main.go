// Command oqs-xcheck is a diagnostic tool, not part of the node.
//
// Modes (Stage 5: extended from signatures to txid / block hash /
// gossip so the Python side can verify Go's computations independently):
//
//	--mode sig (default): generate one fresh keypair per algorithm
//	  with the Go liboqs binding, sign a fixed message under a fixed
//	  ctx, and print the keypair and signature as JSON.
//	  scripts/xcheck_python.py feeds that JSON to the Python node
//	  (qam_node.crypto.keys) and verifies it — the reverse
//	  cross-implementation direction (Go-made signature, Python
//	  verifier). Together with TestVerifyPythonSignatures (Python-made,
//	  Go verifier) this closes the interop loop for Stage 1.
//
//	--mode hash --fixture <d1-golden.json>: recompute (with Go code)
//	  the genesis / h1 / h2 txids, header hashes and tx/wtxid roots
//	  from the fixture's bodies and headers, and print them as JSON.
//	  scripts/xcheck_hash.py recomputes the same values with Python
//	  and compares — the txid / block-hash cross-check (D-1 item 2).
//
//	--mode gossip --fixture <d1-golden.json>: build one QAMGSP gossip
//	  envelope in Go for the fixture's h2 payment-tx payload (fresh
//	  ML-DSA-65 keypair, real signature) and print it as JSON.
//	  scripts/xcheck_gossip.py decodes the envelope with Python,
//	  verifies the signature and the payload — the reverse gossip
//	  direction (Go-made envelope, Python verifier; D-1 item 5).
//
// Usage: go run ./cmd/oqs-xcheck [--mode sig|hash|gossip]
//
//	(run via scripts/build.sh environment)
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/oqs"
	"qam-node-go/internal/p2p"
	"qam-node-go/internal/validation"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fatalf("hex decode: %v", err)
	}
	return b
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "oqs-xcheck: "+format+"\n", args...)
	os.Exit(1)
}

func emitJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fatalf("encode: %v", err)
	}
}

func modeSig() {
	out := map[string]map[string]string{}
	for _, tc := range []struct {
		name, alg, ctx string
	}{
		{"ml-dsa-65", oqs.AlgMLDSA65, "QAM/v6/tx"},
		{"slh-dsa-shake-192s", oqs.AlgSLHDSASHAKE192s, "QAM/v7/nodeid-v2"},
	} {
		msg := []byte("QAM-v6-test-message")
		pk, sk, err := oqs.GenerateKeypair(tc.alg)
		if err != nil {
			fatalf("keypair %s: %v", tc.alg, err)
		}
		sig, err := oqs.Sign(tc.alg, sk, msg, []byte(tc.ctx))
		if err != nil {
			fatalf("sign %s: %v", tc.alg, err)
		}
		out[tc.name] = map[string]string{
			"alg": tc.alg, "ctx": tc.ctx, "msg": string(msg),
			"pk": hex.EncodeToString(pk), "sk": hex.EncodeToString(sk),
			"sig": hex.EncodeToString(sig),
		}
	}
	emitJSON(out)
}

// --- fixture structs (minimal subset of d1-golden.json) ---

type hashFixture struct {
	Golden struct {
		Genesis struct {
			Tx struct {
				Body    string `json:"body"`
				Witness string `json:"witness"`
			} `json:"tx"`
			Header headerJSON `json:"header"`
		} `json:"genesis"`
		H1 struct {
			TxCoinbase struct {
				Body    string `json:"body"`
				Witness string `json:"witness"`
			} `json:"tx_coinbase"`
			Header headerJSON `json:"header"`
		} `json:"h1"`
		H2 struct {
			TxCoinbase struct {
				Body    string `json:"body"`
				Witness string `json:"witness"`
			} `json:"tx_coinbase"`
			TxPayment struct {
				Body    string `json:"body"`
				Witness string `json:"witness"`
			} `json:"tx_payment"`
			Header           headerJSON `json:"header"`
			TxPaymentPayload string     `json:"tx_payment_payload"`
		} `json:"h2"`
	} `json:"golden"`
}

type headerJSON struct {
	Height     uint64 `json:"height"`
	PrevHash   string `json:"prev_hash"`
	Timestamp  uint64 `json:"timestamp"`
	Target     string `json:"target"`
	Nonce      uint64 `json:"nonce"`
	MerkleRoot string `json:"merkle_root"`
	ExtraData  string `json:"extra_data"`
}

func loadFixture(path string) hashFixture {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatalf("read fixture %s: %v", path, err)
	}
	var f hashFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		fatalf("parse fixture %s: %v", path, err)
	}
	return f
}

func txPayload(bodyHex, witnessHex string) []byte {
	body := mustHex(bodyHex)
	wit := mustHex(witnessHex)
	out := make([]byte, 0, 8+len(body)+len(wit))
	var tmp [4]byte
	tmp[0] = byte(len(body))
	tmp[1] = byte(len(body) >> 8)
	tmp[2] = byte(len(body) >> 16)
	tmp[3] = byte(len(body) >> 24)
	out = append(out, tmp[:]...)
	out = append(out, body...)
	tmp[0] = byte(len(wit))
	tmp[1] = byte(len(wit) >> 8)
	tmp[2] = byte(len(wit) >> 16)
	tmp[3] = byte(len(wit) >> 24)
	out = append(out, tmp[:]...)
	out = append(out, wit...)
	return out
}

func headerFromJSON(h headerJSON) consensus.BlockHeader {
	target := mustBig(h.Target)
	return consensus.BlockHeader{
		Height:     h.Height,
		PrevHash:   mustHex32(h.PrevHash),
		Timestamp:  h.Timestamp,
		Target:     target,
		Nonce:      h.Nonce,
		MerkleRoot: mustHex32(h.MerkleRoot),
		ExtraData:  mustHex(h.ExtraData),
	}
}

func mustHex32(s string) [32]byte {
	b := mustHex(s)
	if len(b) != 32 {
		fatalf("expected 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func mustBig(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		fatalf("bad decimal big int %q", s)
	}
	return n
}

func modeHash(fixturePath string) {
	f := loadFixture(fixturePath)
	fp := consensus.ChainFingerprintMainnet
	out := map[string]string{}

	decode := func(bodyHex, witnessHex string) *consensus.Transaction {
		tx, err := p2p.DecodeTxPayload(txPayload(bodyHex, witnessHex), fp)
		if err != nil {
			fatalf("decode tx: %v", err)
		}
		return tx
	}
	hashTx := func(label, bodyHex, witnessHex string) []byte {
		tx := decode(bodyHex, witnessHex)
		body, err := consensus.SerializeTxBody(tx)
		if err != nil {
			fatalf("%s serialize: %v", label, err)
		}
		txid, err := consensus.ComputeTxid(body, fp)
		if err != nil {
			fatalf("%s txid: %v", label, err)
		}
		return txid
	}
	hashHeader := func(label string, h headerJSON) []byte {
		hdr := headerFromJSON(h)
		hh, err := consensus.HeaderHash(&hdr, fp)
		if err != nil {
			fatalf("%s header hash: %v", label, err)
		}
		return hh
	}

	genesisTxid := hashTx("genesis", f.Golden.Genesis.Tx.Body, f.Golden.Genesis.Tx.Witness)
	out["genesis_txid"] = hex.EncodeToString(genesisTxid)
	out["genesis_header_hash"] = hex.EncodeToString(hashHeader("genesis", f.Golden.Genesis.Header))
	h1Txid := hashTx("h1", f.Golden.H1.TxCoinbase.Body, f.Golden.H1.TxCoinbase.Witness)
	out["h1_coinbase_txid"] = hex.EncodeToString(h1Txid)
	out["h1_header_hash"] = hex.EncodeToString(hashHeader("h1", f.Golden.H1.Header))
	h2CbTxid := hashTx("h2-cb", f.Golden.H2.TxCoinbase.Body, f.Golden.H2.TxCoinbase.Witness)
	out["h2_coinbase_txid"] = hex.EncodeToString(h2CbTxid)
	h2PayTxid := hashTx("h2-pay", f.Golden.H2.TxPayment.Body, f.Golden.H2.TxPayment.Witness)
	out["h2_payment_txid"] = hex.EncodeToString(h2PayTxid)
	out["h2_header_hash"] = hex.EncodeToString(hashHeader("h2", f.Golden.H2.Header))
	root, err := validation.ComputeTxRoot([][]byte{h2CbTxid, h2PayTxid}, fp)
	if err != nil {
		fatalf("h2 tx_root: %v", err)
	}
	out["h2_tx_root"] = hex.EncodeToString(root)
	payTx := decode(f.Golden.H2.TxPayment.Body, f.Golden.H2.TxPayment.Witness)
	wtxid, err := consensus.ComputeWtxid(payTx, fp)
	if err != nil {
		fatalf("h2 wtxid: %v", err)
	}
	wroot, err := validation.ComputeWtxidRoot([][]byte{make([]byte, 32), wtxid}, fp)
	if err != nil {
		fatalf("h2 wtxid root: %v", err)
	}
	out["h2_wtxid_root"] = hex.EncodeToString(wroot)
	emitJSON(out)
}

func modeGossip(fixturePath string) {
	f := loadFixture(fixturePath)
	fp := consensus.ChainFingerprintMainnet
	payload := mustHex(f.Golden.H2.TxPaymentPayload)
	pk, sk, err := oqs.GenerateKeypair(oqs.AlgMLDSA65)
	if err != nil {
		fatalf("keypair: %v", err)
	}
	nodeID, err := p2p.NodeIDForPublicKey(pk)
	if err != nil {
		fatalf("node_id: %v", err)
	}
	const seq = int64(1)
	const timestamp = int64(1798761660) // T0 + 60, same as the fixture
	msg, err := p2p.BuildGossipMessage(fp, p2p.MsgTypeTx, nodeID, seq, timestamp, payload)
	if err != nil {
		fatalf("build gossip message: %v", err)
	}
	sig, err := oqs.Sign(oqs.AlgMLDSA65, sk, msg, []byte("QAM/v6/p2p"))
	if err != nil {
		fatalf("sign: %v", err)
	}
	env, err := p2p.EncodeGossipEnvelope(fp, p2p.MsgTypeTx, nodeID, seq, timestamp, payload, sig)
	if err != nil {
		fatalf("encode envelope: %v", err)
	}
	emitJSON(map[string]string{
		"alg": oqs.AlgMLDSA65, "ctx": "QAM/v6/p2p",
		"msg": hex.EncodeToString(msg),
		"pk":  hex.EncodeToString(pk), "sk": hex.EncodeToString(sk),
		"node_id":  hex.EncodeToString(nodeID),
		"payload":  hex.EncodeToString(payload),
		"envelope": hex.EncodeToString(env),
		"seq":      "1", "timestamp": "1798761660",
	})
}

func main() {
	mode := flag.String("mode", "sig", "sig | hash | gossip")
	fixturePath := flag.String("fixture", "internal/crosscheck/testdata/d1-golden.json", "path to d1-golden.json (hash/gossip modes)")
	flag.Parse()
	switch *mode {
	case "sig":
		modeSig()
	case "hash":
		modeHash(*fixturePath)
	case "gossip":
		modeGossip(*fixturePath)
	default:
		fatalf("unknown mode %q (want sig|hash|gossip)", *mode)
	}
}
