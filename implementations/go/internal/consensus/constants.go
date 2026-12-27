// Consensus constants (draft v7.16 §1.4, §2.1, §3.2; F102/F124/F141).
// Python counterpart: qam_node/config.py (values only; this package
// must never import the Python code, the numbers are copied here and
// pinned by the vector tests).
package consensus

import (
	"bytes"
	"crypto/sha3"
	"math/big"

	"qam-node-go/internal/crypto"
)

// ChainFingerprintMainnet is SHA3-256("QAM/mainnet/v6") (32 B).
// Re-exported from internal/crypto so callers have one source of truth.
var ChainFingerprintMainnet = crypto.ChainFingerprintMainnet

// ChainFingerprintTestnet is SHA3-256("QAM/testnet/v6") (32 B).
var ChainFingerprintTestnet = crypto.ChainFingerprintTestnet

// ChainFingerprintRegtest is SHA3-256("QAM/regtest/v6") (32 B).
// TEST-ONLY: local regression chains only, never a public network
// (mirrors Python config.CHAIN_FINGERPRINT_REGTEST, chain_id
// 00e94446).
var ChainFingerprintRegtest = func() []byte {
	h := sha3.Sum256([]byte("QAM/regtest/v6"))
	return h[:]
}()

// DefaultP2PPort is 31415 (draft v7.21 F312): the default P2P listen
// port, a client constant (not a consensus parameter). Mirrors
// Python config.DEFAULT_P2P_PORT.
const DefaultP2PPort = 31415

// TargetPow2 returns 2**n as a fresh *big.Int (callers may mutate the
// result; package-level target values must never be mutated in place).
func TargetPow2(n uint) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), n)
}

// TargetInitial is target_initial = 2**224 (F141): h = 1..60 frozen.
var TargetInitial = TargetPow2(224)

// TargetMax is target_max = 2**228 (F124): target > 2**228 is invalid.
var TargetMax = TargetPow2(228)

// InitialWindowEndHeight is 60: h <= 60 frozen, h >= 61 LWMA (F141).
const InitialWindowEndHeight = 60

// MTPWindow is 11: the timestamp median window (draft §1.4).
const MTPWindow = 11

// TimestampFutureLimitSeconds is 1800 (draft v7.20 F310, rule (b)):
// a header timestamp may be at most local time + 1800 s (tightened
// from the former +2h). NOTE: (b) is NOT the S-C timestamp-attack
// fix; the past-lag cap (d1) below is.
const TimestampFutureLimitSeconds = 1800

// TimestampPastLagLimitSeconds is 900 (draft v7.20 F309, rule (d1),
// the S-C timestamp-attack fix): local time - header timestamp must
// be at most 900 s, except during IBD historical catch-up (draft
// v7.21 F315; see ValidateHeaderOptions.DisablePastLag).
const TimestampPastLagLimitSeconds = 900

// GenesisNonce is 0 (draft §5).
const GenesisNonce = 0

// GenesisTimestampExample is T0 = 1798761600 (2027-01-01T00:00:00Z),
// the example timestamp used by the A.5 vectors (draft §1.2).
const GenesisTimestampExample = 1798761600

// ChainworkNumerator is 2**256 (F102).
var ChainworkNumerator = TargetPow2(256)

// F328 testnet minimum-difficulty rescue (testnet ONLY). At height
// >= F328TestnetMinDiffActivationHeight, a testnet block whose
// timestamp is at least F328TestnetMinDiffGapSeconds after its
// parent's may carry target == TargetMax (2**228) instead of the
// LWMA expected target. This is a testnet liveness rule only: it
// must never apply on mainnet or regtest (regtest keeps its
// TEST-ONLY RegtestTarget hook), so eligibility is keyed on the
// exact testnet chain fingerprint (chain_id 3466b0fe, the first
// four bytes of ChainFingerprintTestnet), never on a network name
// string alone. State separation: such a block's LWMA *state*
// target remains its LWMA expected target (see nodeapp
// ExpectedTarget); only its header target -- and therefore its
// chainwork, floor(2**256 / 2**228) = 2**28 -- is the minimum.
const (
	// F328TestnetMinDiffActivationHeight is H_act = 4409.
	F328TestnetMinDiffActivationHeight = 4409
	// F328TestnetMinDiffGapSeconds is the 3600 s parent gap.
	F328TestnetMinDiffGapSeconds = 3600
)

// TestnetMinDiffTarget is the F328 minimum-difficulty header
// target, 2**228 (== TargetMax, kept as a distinct value so call
// sites name the F328 rule; never mutate it in place).
var TestnetMinDiffTarget = TargetPow2(228)

// IsTestnetFingerprint reports whether fp is exactly the testnet
// chain fingerprint (chain_id 3466b0fe). nil, mainnet, regtest
// and any other bytes are false -- F328 fails closed.
func IsTestnetFingerprint(fp []byte) bool {
	return bytes.Equal(fp, ChainFingerprintTestnet)
}
