// Ethash proof-of-work verification for headers (draft §3.2).
// Python counterpart: qam_node/consensus/header.py verify_header_pow
// (light mode) + qam_node/consensus/ethash.py.
//
// The Go Ethash reference implementation lives in internal/ethash
// (sibling Stage 2 lane; Go-native reference backend, same algorithm
// as the Python reference: original Keccak padding, 30,000-block
// epochs, prime-adjusted cache/DAG sizes). This file is only the
// adapter between consensus.ValidateHeader and that package: it
// builds the PoWVerifier functions ValidateHeader accepts.
//
// Default: light mode with the epoch cache built lazily and memoized
// by internal/ethash (first call ~1 s for epoch 0, same caveat as
// Python). Genesis (h = 0) is exempt (F161) and never reaches the
// verifier; target <= 0 never verifies.
package consensus

import (
	"qam-node-go/internal/ethash"
)

// DefaultEthashPoWVerifier returns the default PoWVerifier for
// ValidateHeader: Ethash light mode, epoch cache built lazily by
// internal/ethash (memoized per epoch). It verifies
// hashimoto(header_hash, nonce) result (big-endian) < header.Target.
func DefaultEthashPoWVerifier() PoWVerifier {
	return func(header *BlockHeader, headerHash []byte) bool {
		if header == nil || header.Target == nil || header.Target.Sign() <= 0 {
			return false
		}
		var hh [32]byte
		copy(hh[:], headerHash)
		ok, _, _ := ethash.VerifyPoW(hh, header.Nonce, header.Target, nil, nil, 0, int64(header.Height))
		return ok
	}
}

// EthashPoWVerifierWithDataset returns a PoWVerifier that runs
// Ethash in full mode over an in-memory dataset (fullSize fixes the
// page count; 0 = len(dataset)). This is the test hook that mirrors
// Python's verify_header_pow(dataset=..., full_size=...) with a
// synthetic dataset.
func EthashPoWVerifierWithDataset(dataset []byte, fullSize int64) PoWVerifier {
	return func(header *BlockHeader, headerHash []byte) bool {
		if header == nil || header.Target == nil || header.Target.Sign() <= 0 {
			return false
		}
		var hh [32]byte
		copy(hh[:], headerHash)
		ok, _, _ := ethash.VerifyPoW(hh, header.Nonce, header.Target, dataset, nil, fullSize, int64(header.Height))
		return ok
	}
}

// EthashPoWVerifierWithCache returns a PoWVerifier that runs Ethash
// in light mode over a prebuilt epoch cache (fullSize fixes the page
// count; 0 = the epoch's real DAG size).
func EthashPoWVerifierWithCache(cache [][64]byte, fullSize int64) PoWVerifier {
	return func(header *BlockHeader, headerHash []byte) bool {
		if header == nil || header.Target == nil || header.Target.Sign() <= 0 {
			return false
		}
		var hh [32]byte
		copy(hh[:], headerHash)
		ok, _, _ := ethash.VerifyPoW(hh, header.Nonce, header.Target, nil, cache, fullSize, int64(header.Height))
		return ok
	}
}
