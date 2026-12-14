// v7.21 F312–F315 (draft qac-pow-gpu-design-v7.21-draft.md).
//
// F312 default P2P port 31415. F313 coinbase height commitment
// (uint64le after the miner pubkey, +8 B; minimum coinbase 5,404 B
// ML / 16,415 B SLH; genesis unchanged). F314 genesis validation
// recomputes from the network fingerprint (mainnet/testnet/regtest,
// one path). F315 IBD (d1) exemption is covered by the consensus
// D-2 vectors + sync tests (comments now cite F315).
package validation_test

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

func TestF312DefaultP2PPort(t *testing.T) {
	if consensus.DefaultP2PPort != 31415 {
		t.Fatalf("DefaultP2PPort = %d, want 31415", consensus.DefaultP2PPort)
	}
	if hex.EncodeToString(consensus.ChainFingerprintRegtest[:4]) != "00e94446" {
		t.Fatalf("regtest chain_id = %x, want 00e94446",
			consensus.ChainFingerprintRegtest[:4])
	}
}

func TestF313ConsecutiveEmptyCoinbasesTxidDiffer(t *testing.T) {
	root, err := validation.ComputeWtxidRoot([][]byte{make([]byte, 32)}, testutil.FP)
	if err != nil {
		t.Fatal(err)
	}
	pay := []consensus.TxOutput{{TypeByte: 0x01, AmountQunit: 250_000_000,
		Payload: testutil.MLDigestSyn}}
	cb1 := testutil.MakeCoinbase(t, 1, pay, root, "ml")
	cb2 := testutil.MakeCoinbase(t, 2, pay, root, "ml")
	var txids [][]byte
	for i, cb := range []consensus.Transaction{cb1, cb2} {
		h := int64(i + 1)
		body, err := consensus.SerializeTxBody(&cb)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) != 2087 {
			t.Errorf("h=%d coinbase body = %d B, want 2087", h, len(body))
		}
		size, err := consensus.TxSizeBytes(&cb)
		if err != nil {
			t.Fatal(err)
		}
		if size != 5404 {
			t.Errorf("h=%d coinbase size = %d B, want 5404", h, size)
		}
		res := validation.ValidateCoinbaseDetailed(&cb, h, crypto.HEnd, nil, root)
		if !res.Valid {
			t.Errorf("h=%d coinbase invalid: %s", h, res.Reason)
		}
		txid, err := consensus.ComputeTxid(body, testutil.FP)
		if err != nil {
			t.Fatal(err)
		}
		txids = append(txids, txid)
	}
	if bytes.Equal(txids[0], txids[1]) {
		t.Fatal("consecutive empty-block coinbase txids must differ (F313)")
	}
	// Wrong height: rejected for F313 even though the sig verifies.
	res := validation.ValidateCoinbaseDetailed(&cb2, 3, crypto.HEnd, nil, root)
	if res.Valid || !strings.Contains(res.Reason, "F313") {
		t.Fatalf("wrong-height coinbase: valid=%v reason=%q, want F313 reject",
			res.Valid, res.Reason)
	}
}

func TestF314GenesisThreeNetworksSamePath(t *testing.T) {
	nets := []struct {
		name string
		fp   []byte
	}{
		{"mainnet", consensus.ChainFingerprintMainnet},
		{"testnet", consensus.ChainFingerprintTestnet},
		{"regtest", consensus.ChainFingerprintRegtest},
	}
	seen := map[string]string{}
	for _, n := range nets {
		root, err := validation.GenesisWtxidRoot(n.fp)
		if err != nil {
			t.Fatal(err)
		}
		tx := consensus.Transaction{Version: 1,
			Inputs: []consensus.TxInput{{PrevTxID: [32]byte{},
				PrevIndex: 0xFFFFFFFF, AddrType: 0x00,
				Pubkeys: [][]byte{{}}}},
			Outputs: []consensus.TxOutput{{TypeByte: 0xC1, Payload: root}}}
		res := validation.ValidateCoinbaseDetailed(&tx, 0, crypto.HEnd, n.fp, nil)
		if !res.Valid {
			t.Errorf("%s genesis coinbase invalid: %s", n.name, res.Reason)
		}
		body, err := consensus.SerializeTxBody(&tx)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) != 86 {
			t.Errorf("%s genesis body = %d B, want 86 (unchanged)", n.name, len(body))
		}
		txid, err := consensus.ComputeTxid(body, n.fp)
		if err != nil {
			t.Fatal(err)
		}
		seen[n.name] = hex.EncodeToString(txid)
		// Whole-block genesis validation, same path.
		txRoot, err := validation.ComputeTxRoot([][]byte{txid}, n.fp)
		if err != nil {
			t.Fatal(err)
		}
		var merkle [32]byte
		copy(merkle[:], txRoot)
		target := consensus.TargetPow2(224)
		opts := validation.ValidateBlockOptions{ChainFingerprint: n.fp}
		if n.name == "regtest" {
			target = consensus.TargetPow2(254)
			opts.RegtestTarget = consensus.TargetPow2(254)
		}
		header := consensus.BlockHeader{Height: 0,
			Timestamp:  consensus.GenesisTimestampExample,
			Target:     target,
			MerkleRoot: merkle}
		bres := validation.ValidateBlock(
			&validation.Block{Header: header,
				Transactions: []consensus.Transaction{tx}},
			nil, target, opts)
		if !bres.Valid {
			t.Errorf("%s genesis block invalid: %s", n.name, bres.Reason)
		}
	}
	if seen["mainnet"] == seen["testnet"] || seen["mainnet"] == seen["regtest"] ||
		seen["testnet"] == seen["regtest"] {
		t.Fatalf("genesis txids must differ per network: %v", seen)
	}
	if seen["mainnet"] != validation.GenesisTxidHex {
		t.Fatalf("mainnet genesis txid = %s, want A.5 anchor %s",
			seen["mainnet"], validation.GenesisTxidHex)
	}
	// A root from another network is rejected under this fingerprint.
	rootTN, _ := validation.GenesisWtxidRoot(consensus.ChainFingerprintTestnet)
	tx := consensus.Transaction{Version: 1,
		Inputs: []consensus.TxInput{{PrevTxID: [32]byte{},
			PrevIndex: 0xFFFFFFFF, AddrType: 0x00, Pubkeys: [][]byte{{}}}},
		Outputs: []consensus.TxOutput{{TypeByte: 0xC1, Payload: rootTN}}}
	res := validation.ValidateCoinbaseDetailed(&tx, 0, crypto.HEnd,
		consensus.ChainFingerprintMainnet, nil)
	if res.Valid || !strings.Contains(res.Reason, "F314") {
		t.Fatalf("cross-network genesis root: valid=%v reason=%q, want F314 reject",
			res.Valid, res.Reason)
	}
}
