package nodeapp

import (
	"fmt"
	"math/big"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/validation"
)

// SimpleTestnetGenesisTimestamp is the fixed past constant
// 1765411200 = 2025-12-11T00:00:00Z. Pinned: changing it changes
// the chain. It is NOT an official announcement timestamp.
//
// This is the LOCAL simple-testnet genesis, not an official public
// testnet genesis: when the public genesis is announced the chain
// must be reset (delete the datadir); this hash must never be cited
// as the public testnet genesis. Construction depends only on the
// network fingerprint and (regtest) regtest_target — never on local
// time, keys, or randomness — so every node on a network derives
// the same genesis hash, byte-identical to Python
// nodeapp/genesis.py.
const SimpleTestnetGenesisTimestamp = 1765411200

// GenesisBlock builds the deterministic genesis block for a network.
// testnet target = 2**224 (consensus frozen value); regtest target
// = regtestTarget (TEST-ONLY, required, must match across nodes or
// genesis hashes differ and nodes reject each other's chain).
func GenesisBlock(network string, regtestTarget *big.Int) (*validation.Block, error) {
	fingerprint, err := NetworkFingerprint(network)
	if err != nil {
		return nil, err
	}
	var target *big.Int
	if network == "testnet" {
		target = consensus.TargetPow2(224)
	} else {
		if regtestTarget == nil {
			return nil, fmt.Errorf("regtest genesis requires regtest_target")
		}
		target = new(big.Int).Set(regtestTarget)
	}
	// Coinbase: single 0xC1 output, no signature, zero payment.
	wtxidRoot, err := validation.ComputeWtxidRoot([][]byte{make([]byte, 32)}, fingerprint)
	if err != nil {
		return nil, err
	}
	coinbase := consensus.Transaction{
		Version: 1,
		Inputs: []consensus.TxInput{{
			PrevTxID:  [32]byte{},
			PrevIndex: 0xFFFFFFFF,
			AddrType:  0x00,
			Pubkeys:   [][]byte{{}},
		}},
		Outputs: []consensus.TxOutput{
			{TypeByte: 0xC1, AmountQunit: 0, Payload: wtxidRoot},
		},
	}
	body, err := consensus.SerializeTxBody(&coinbase)
	if err != nil {
		return nil, err
	}
	txid, err := consensus.ComputeTxid(body, fingerprint)
	if err != nil {
		return nil, err
	}
	coinbase.TxID = txid
	txRoot, err := validation.ComputeTxRoot([][]byte{txid}, fingerprint)
	if err != nil {
		return nil, err
	}
	var merkle [32]byte
	copy(merkle[:], txRoot)
	header := consensus.BlockHeader{
		Height:     0,
		PrevHash:   [32]byte{},
		Timestamp:  SimpleTestnetGenesisTimestamp,
		Target:     target,
		Nonce:      0,
		MerkleRoot: merkle,
		ExtraData:  []byte{},
	}
	return &validation.Block{Header: header, Transactions: []consensus.Transaction{coinbase}}, nil
}

// GenesisHash returns the genesis header hash for a network.
func GenesisHash(network string, regtestTarget *big.Int) ([]byte, error) {
	fingerprint, err := NetworkFingerprint(network)
	if err != nil {
		return nil, err
	}
	block, err := GenesisBlock(network, regtestTarget)
	if err != nil {
		return nil, err
	}
	return consensus.HeaderHash(&block.Header, fingerprint)
}
