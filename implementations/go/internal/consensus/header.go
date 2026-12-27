// Block-header validation (draft v7.16 §2.1, §1.4, §3.2; F102/F124/F141/F161).
// Python counterpart: qam_node/consensus/header.py — ported rule by rule.
//
// NOTE on PoW (Ethash): verification is done by the Go-native
// Ethash reference in internal/ethash (sibling Stage 2 lane; same
// algorithm as the Python reference: original Keccak padding,
// 30,000-block epochs, prime-adjusted cache/DAG sizes). ValidateHeader
// uses DefaultEthashPoWVerifier (light mode, epoch cache built lazily
// and memoized) unless the caller injects a different PoWVerifier
// (e.g. a synthetic dataset for tests). Genesis (h = 0) is PoW-exempt
// (F161) and never reaches the verifier. The reference backend is
// correctness verification, not production verification —
// internal/ethash.RequireProductionBackend says the same; see
// LANE2-1-REPORT.md.
//
// NOTE on serialization (draft §3.2, F117): nonce (uint64le) and
// mix_hash (32 B) do NOT enter block_header — they are Ethash
// attempt input/output, not header-hash preimage. SerializeHeader is
// therefore 116 B + len(extra_data) and does not cover Nonce; the
// header hash binds height, parent hash, tx_root, target, timestamp
// and extra_data. Block transfer form is header || nonce || mix_hash ||
// transactions.
package consensus

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
	"time"
)

// BlockHeader is a block header (draft §3.2 serialization; field order
// = wire order). Target is the integer target value (not a difficulty
// bit count); Height is the Ethash / Yellow Paper number field
// (uint64le), genesis h = 0. MerkleRoot is the tx_root; every block
// contains at least the coinbase, so there is no empty tree.
// Target is treated as immutable after construction (callers must not
// mutate the *big.Int in place; use TargetPow2 for fresh values).
type BlockHeader struct {
	Height     uint64
	PrevHash   [32]byte // parent header hash; genesis = 32 zero bytes
	Timestamp  uint64   // Unix seconds; genesis example T0 = 1798761600
	Target     *big.Int // this block's target; h <= 60 must == 2**224 (F141)
	Nonce      uint64   // NOT serialized (see package note); Ethash input
	MerkleRoot [32]byte // tx_root
	ExtraData  []byte   // genesis fixed empty (0 bytes, F142); <= 32 B
}

// HeaderValidationResult is the result of ValidateHeader. Valid=false
// means Reason names the violated draft rule. PoWChecked reports
// whether the PoW step actually ran (false when no PoWVerifier was
// supplied, or for genesis which is PoW-exempt).
type HeaderValidationResult struct {
	Valid          bool
	Reason         string
	ChainworkDelta *big.Int // this block's work = floor(2**256 / target); nil when invalid
	HeaderHash     []byte   // recomputed header hash (32 B when checked)
	PoWChecked     bool
}

// Chainwork returns one block's work = floor(2**256 / target) (draft
// §2.1, F102). Arbitrary-precision integer division, rounded DOWN. No
// floats, no rounding, no fixed-point approximation. target <= 0 (or
// nil) is an error: target = 0 is never valid (TARGET-CHECK).
func Chainwork(target *big.Int) (*big.Int, error) {
	if target == nil || target.Sign() <= 0 {
		return nil, fmt.Errorf("consensus: chainwork undefined for target <= 0")
	}
	return new(big.Int).Quo(ChainworkNumerator, target), nil
}

// SerializeHeader returns the canonical header serialization (draft
// §3.2): parent_hash (32 B) || tx_root (32 B) || target (32 B
// big-endian) || h (uint64le) || timestamp (uint64le) || extra_data
// (uint32le length + bytes, <= 32 B) — 116 B + len(extra_data).
// It returns an error on malformed fields (extra_data > 32 B, target
// nil/negative/>= 2**256). Nonce is NOT serialized (see package note).
func SerializeHeader(header *BlockHeader) ([]byte, error) {
	if header == nil {
		return nil, fmt.Errorf("consensus: nil header")
	}
	if len(header.ExtraData) > 32 {
		return nil, fmt.Errorf("consensus: extra_data must be <= 32 bytes")
	}
	if header.Target == nil || header.Target.Sign() < 0 || header.Target.BitLen() > 256 {
		return nil, fmt.Errorf("consensus: target must fit in 32 bytes")
	}
	out := make([]byte, 0, 116+len(header.ExtraData))
	out = append(out, header.PrevHash[:]...)
	out = append(out, header.MerkleRoot[:]...)
	targetBytes := make([]byte, 32)
	header.Target.FillBytes(targetBytes)
	out = append(out, targetBytes...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], header.Height)
	out = append(out, tmp[:]...)
	binary.LittleEndian.PutUint64(tmp[:], header.Timestamp)
	out = append(out, tmp[:]...)
	var tmp4 [4]byte
	binary.LittleEndian.PutUint32(tmp4[:], uint32(len(header.ExtraData)))
	out = append(out, tmp4[:]...)
	out = append(out, header.ExtraData...)
	return out, nil
}

// HeaderHash returns SHA3-256("QAM/v6/block" || 0x00 ||
// chain_fingerprint || block_header) (draft §2.1/§3.2; FIPS SHA3, not
// Keccak).
func HeaderHash(header *BlockHeader, chainFingerprint []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("consensus: chain_fingerprint must be 32 bytes")
	}
	raw, err := SerializeHeader(header)
	if err != nil {
		return nil, err
	}
	h := sha3.New256()
	_, _ = h.Write([]byte("QAM/v6/block"))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chainFingerprint)
	_, _ = h.Write(raw)
	return h.Sum(nil), nil
}

// F328MinDiffEligible reports whether header may use the F328
// testnet minimum-difficulty target (2**228) instead of the LWMA
// expected target: exact testnet fingerprint (chain_id 3466b0fe),
// height >= 4409, header is parent's child, and
// header.Timestamp - parent.Timestamp >= 3600 s. Mainnet, regtest,
// a nil fingerprint, pre-activation heights and shorter gaps are
// all ineligible -- the rule fails closed. Eligibility alone does
// not check the header target value; see VerifyHeaderTargetF328.
func F328MinDiffEligible(header, parent *BlockHeader, chainFingerprint []byte) bool {
	if header == nil || parent == nil {
		return false
	}
	if !IsTestnetFingerprint(chainFingerprint) {
		return false
	}
	if header.Height < F328TestnetMinDiffActivationHeight {
		return false
	}
	if header.Height != parent.Height+1 {
		return false
	}
	if header.Timestamp < parent.Timestamp {
		return false
	}
	return header.Timestamp-parent.Timestamp >= F328TestnetMinDiffGapSeconds
}

// IsF328MinDiffBlock reports whether header actually is an F328
// minimum-difficulty block: eligible (above) and carrying
// target == 2**228. Its LWMA state target is its LWMA expected
// target, not 2**228 (state separation, nodeapp ExpectedTarget);
// its chainwork still uses the header target (2**28).
func IsF328MinDiffBlock(header, parent *BlockHeader, chainFingerprint []byte) bool {
	return header != nil && header.Target != nil &&
		header.Target.Cmp(TestnetMinDiffTarget) == 0 &&
		F328MinDiffEligible(header, parent, chainFingerprint)
}

// VerifyHeaderTarget implements TARGET-CHECK (draft §2.1, F124/F141)
// without F328 context (no parent / fingerprint): the F328 testnet
// minimum-difficulty alternative can never pass through this entry
// point. Callers validating a real block must use
// VerifyHeaderTargetF328 with the parent header and the chain
// fingerprint. It also enforces 1 <= target <= 2**228 (target = 0
// invalid, target > 2**228 invalid). h <= 60: only
// header.Target == 2**224 is checked (expectedTarget is ignored
// there — the frozen value is the rule). h >= 61:
// header.Target == expectedTarget; expectedTarget == nil fails
// closed.
func VerifyHeaderTarget(header *BlockHeader, expectedTarget *big.Int) bool {
	return VerifyHeaderTargetF328(header, nil, expectedTarget, nil)
}

// VerifyHeaderTargetF328 is TARGET-CHECK with F328: as
// VerifyHeaderTarget, plus -- testnet fingerprint only, height
// >= 4409, timestamp at least 3600 s after parent --
// header.Target == 2**228 is accepted instead of the LWMA
// expectedTarget. expectedTarget must still be non-nil for
// h >= 61 (fail closed: the caller must have computed the LWMA
// state expectation, which later blocks' state targets depend
// on). Mainnet and regtest never take the F328 branch.
func VerifyHeaderTargetF328(header, parent *BlockHeader, expectedTarget *big.Int, chainFingerprint []byte) bool {
	if header == nil || header.Target == nil {
		return false
	}
	if header.Target.Sign() < 1 || header.Target.Cmp(TargetMax) > 0 {
		return false
	}
	if header.Height <= InitialWindowEndHeight {
		return header.Target.Cmp(TargetInitial) == 0
	}
	if expectedTarget == nil {
		return false
	}
	if header.Target.Cmp(expectedTarget) == 0 {
		return true
	}
	return IsF328MinDiffBlock(header, parent, chainFingerprint)
}

// MedianUpper returns the median of values, upper median for even
// counts (sorted[n//2]). Draft gap (flagged, not silently resolved):
// §1.4 defines the MTP median over the previous 11 timestamps (odd
// count) and, for h < 11, over the existing h timestamps — which can
// be even. The draft never states the even-count convention. This
// implementation uses the upper median (F291: even h takes the
// h/2+1-th order statistic, i.e. sorted[n//2]; stricter than the
// lower median, so a block passing here also passes under the
// lower-median reading). Empty input returns 0.
func MedianUpper(values []uint64) uint64 {
	if len(values) == 0 {
		return 0
	}
	s := make([]uint64, len(values))
	copy(s, values)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// CheckHeaderTimestamp implements the v7.20 timestamp rules
// (draft §1.4; F309/F310). Checks run in the pinned order
// MTP -> FTL (b) -> LAG (d1); the first triggered rule is the
// rejection reason, which starts with its rule tag
// ("MTP" / "FTL" / "LAG"). Passing returns (true, "").
//
//   - MTP: header.Timestamp must be greater than the median of the
//     previous 11 block timestamps (for h < 11 the median of the
//     existing h timestamps — parent counts as 1, ancestorTimestamps
//     supplies the older ones, newest first, at most 10 used).
//   - FTL (b, F310): ts <= local time + 1800 s. NOTE: (b) is NOT
//     the S-C timestamp-attack fix; (d1) is.
//   - LAG (d1, F309, the S-C fix): local time - ts <= 900 s.
//     enforcePastLag=false skips only this check (IBD historical
//     sync; see ValidateHeaderOptions.DisablePastLag).
//
// Genesis (parent == nil) passes with no timestamp constraint.
// nowUnix is the injectable local wall-clock time
// (0 = time.Now().Unix()) so tests never depend on the real clock.
func CheckHeaderTimestamp(header, parent *BlockHeader, ancestorTimestamps []uint64, nowUnix int64, enforcePastLag bool) (bool, string) {
	if header == nil {
		return false, "MTP: nil header"
	}
	if parent == nil {
		return true, ""
	}
	window := make([]uint64, 0, MTPWindow)
	window = append(window, parent.Timestamp)
	n := len(ancestorTimestamps)
	if n > MTPWindow-1 {
		n = MTPWindow - 1
	}
	window = append(window, ancestorTimestamps[:n]...)
	if median := MedianUpper(window); header.Timestamp <= median {
		return false, fmt.Sprintf("MTP: timestamp %d <= median of previous %d timestamps %d (§1.4)",
			header.Timestamp, len(window), median)
	}
	now := nowUnix
	if now == 0 {
		now = time.Now().Unix()
	}
	// FTL (b): ts <= now + 1800. A ts beyond int64 range is
	// necessarily beyond any realistic local time + 1800.
	if header.Timestamp > 1<<63-1 || int64(header.Timestamp) > now+TimestampFutureLimitSeconds {
		return false, fmt.Sprintf("FTL: timestamp %d > local time %d + %d (F310 (b))",
			header.Timestamp, now, TimestampFutureLimitSeconds)
	}
	// LAG (d1): now - ts <= 900 (ts > now already bounded by FTL).
	if enforcePastLag && now-int64(header.Timestamp) > TimestampPastLagLimitSeconds {
		return false, fmt.Sprintf("LAG: local time %d - timestamp %d = %d > %d (F309 (d1))",
			now, header.Timestamp, now-int64(header.Timestamp), TimestampPastLagLimitSeconds)
	}
	return true, ""
}

// VerifyHeaderTimestamp is the bool wrapper around
// CheckHeaderTimestamp (same pinned MTP -> FTL -> LAG order).
func VerifyHeaderTimestamp(header, parent *BlockHeader, ancestorTimestamps []uint64, nowUnix int64, enforcePastLag bool) bool {
	ok, _ := CheckHeaderTimestamp(header, parent, ancestorTimestamps, nowUnix, enforcePastLag)
	return ok
}

// PoWVerifier verifies Ethash proof-of-work for a header: it receives
// the header and its recomputed header hash and reports whether the
// hashimoto result (big-endian) is < header.Target. Genesis is exempt
// and never reaches the verifier. When ValidateHeaderOptions
// leaves PoWVerifier nil, DefaultEthashPoWVerifier is used.
type PoWVerifier func(header *BlockHeader, headerHash []byte) bool

// ValidateHeaderOptions tunes ValidateHeader.
type ValidateHeaderOptions struct {
	// ExpectedTarget is the LWMA target for h >= 61; nil fails closed
	// there (ignored for h <= 60, where 2**224 is the rule). F328:
	// on the testnet fingerprint at h >= 4409 with a >= 3600 s
	// parent gap, header.Target == 2**228 is accepted instead of
	// ExpectedTarget (which must still be supplied; it remains the
	// block's LWMA state target).
	ExpectedTarget *big.Int
	// AncestorTimestamps are the timestamps of the ancestors older
	// than parent, newest first; at most 10 are used (MTP window).
	AncestorTimestamps []uint64
	// NowUnix is the local wall-clock time for the FTL (b) +1800 s
	// and LAG (d1) 900 s bounds; 0 = time.Now().Unix().
	NowUnix int64
	// DisablePastLag skips ONLY the LAG (d1) past-lag check
	// (F309); MTP and FTL (b) still run. Zero value false = (d1)
	// enforced (default strict). Only IBD historical sync may set
	// this true: historical blocks are necessarily far older than
	// now-900, so enforcing (d1) there would make sync impossible,
	// contradicting F311 (re-sync joins the existing IBD path).
	// Draft ruling: v7.21 F315 (IBD = historical catch-up while
	// the node knows it is behind the peer-advertised tip; once
	// caught up, new blocks are checked against (d1) again).
	DisablePastLag bool
	// RegtestTarget, when non-nil, replaces TARGET-CHECK with
	// header.Target == RegtestTarget, skipping the h <= 60 frozen
	// 2**224 rule and the 2**228 cap; the genesis target check is
	// likewise == RegtestTarget. TEST-ONLY (simple testnet /
	// regtest): this is NOT a consensus change — nil (the default)
	// is the consensus rule, and production must leave it nil.
	RegtestTarget *big.Int
	// ChainFingerprint is the 32-byte chain fingerprint;
	// nil = mainnet.
	ChainFingerprint []byte
	// PoWVerifier verifies Ethash PoW; nil = DefaultEthashPoWVerifier
	// (light mode, lazy epoch cache). Genesis never calls it (F161).
	PoWVerifier PoWVerifier
}

// ValidateHeader performs whole-header validation, in draft order
// (§2.1): H-HEIGHT -> target -> timestamp -> PoW.
//
// parent == nil is valid only for the genesis block (h = 0): genesis
// skips PoW and only checks fields + hash (F161) — prev_hash all zero,
// target == 2**224, extra_data empty, nonce == 0. A non-genesis header
// with parent == nil is INVALID here (unknown parent = orphan;
// orphan handling lives in internal/validation).
// For h >= 61, ExpectedTarget (LWMA value from the difficulty module)
// is required; nil fails closed.
func ValidateHeader(header, parent *BlockHeader, opts ValidateHeaderOptions) HeaderValidationResult {
	fail := func(reason string) HeaderValidationResult {
		return HeaderValidationResult{Valid: false, Reason: reason}
	}
	if header == nil {
		return fail("malformed header: nil header")
	}
	fp := opts.ChainFingerprint
	if fp == nil {
		fp = ChainFingerprintMainnet
	}
	if _, err := SerializeHeader(header); err != nil {
		return fail(fmt.Sprintf("malformed header: %v", err))
	}
	hh, err := HeaderHash(header, fp)
	if err != nil {
		return fail(fmt.Sprintf("malformed header: %v", err))
	}
	if parent == nil {
		if header.Height != 0 {
			return fail("H-HEIGHT: non-genesis header with unknown parent " +
				"(orphan; use validation.ValidateBlock)")
		}
		if header.PrevHash != [32]byte{} {
			return fail("genesis prev_hash must be 32 zero bytes")
		}
		// TEST-ONLY regtest hook: genesis target == RegtestTarget
		// instead of the frozen 2**224 (see RegtestTarget).
		genesisTarget := TargetInitial
		if opts.RegtestTarget != nil {
			genesisTarget = opts.RegtestTarget
		}
		if header.Target == nil || genesisTarget.Sign() < 1 || header.Target.Cmp(genesisTarget) != 0 {
			if opts.RegtestTarget != nil {
				return fail(fmt.Sprintf("genesis target must equal regtest target %v (TEST-ONLY)", opts.RegtestTarget))
			}
			return fail("genesis target must equal target_initial (2**224)")
		}
		if len(header.ExtraData) != 0 {
			return fail("genesis extra_data must be empty (F142)")
		}
		if header.Nonce != GenesisNonce {
			return fail("genesis nonce must be 0")
		}
		work, err := Chainwork(header.Target)
		if err != nil {
			return fail(fmt.Sprintf("malformed header: %v", err))
		}
		return HeaderValidationResult{Valid: true, ChainworkDelta: work, HeaderHash: hh}
	}
	// Non-genesis: H-HEIGHT.
	if header.Height != parent.Height+1 {
		return fail(fmt.Sprintf("H-HEIGHT: h=%d != parent.h+1=%d",
			header.Height, parent.Height+1))
	}
	parentHash, err := HeaderHash(parent, fp)
	if err != nil {
		return fail(fmt.Sprintf("malformed parent header: %v", err))
	}
	if header.PrevHash != [32]byte(parentHash) {
		return fail("prev_hash does not match parent header hash")
	}
	// TARGET-CHECK. TEST-ONLY regtest hook: when RegtestTarget is
	// set, the check is header.Target == RegtestTarget, skipping
	// the h <= 60 freeze and the 2**228 cap (NOT a consensus
	// change; nil = consensus rule).
	if opts.RegtestTarget != nil {
		if header.Target == nil || opts.RegtestTarget.Sign() < 1 || header.Target.Cmp(opts.RegtestTarget) != 0 {
			return fail(fmt.Sprintf("TARGET-CHECK: header.target %v != regtest target %v (TEST-ONLY)",
				header.Target, opts.RegtestTarget))
		}
	} else if !VerifyHeaderTargetF328(header, parent, opts.ExpectedTarget, fp) {
		var reason string
		switch {
		case header.Target == nil || header.Target.Sign() < 1 || header.Target.Cmp(TargetMax) > 0:
			reason = fmt.Sprintf("TARGET-CHECK: target out of range [1, 2**228]: %v", header.Target)
		case header.Height <= InitialWindowEndHeight:
			reason = fmt.Sprintf("TARGET-CHECK: h=%d <= 60 requires target == 2**224, got %v",
				header.Height, header.Target)
		default:
			reason = fmt.Sprintf("TARGET-CHECK: header.target %v != expected_target %v "+
				"(F328 testnet minimum 2**228 needs testnet fingerprint, h >= %d, "+
				"parent gap >= %d s)",
				header.Target, opts.ExpectedTarget,
				F328TestnetMinDiffActivationHeight, F328TestnetMinDiffGapSeconds)
		}
		return fail(reason)
	}
	// Timestamp: MTP -> FTL (b) -> LAG (d1), first triggered rule
	// is the reason (F309/F310).
	if ok, reason := CheckHeaderTimestamp(header, parent, opts.AncestorTimestamps, opts.NowUnix, !opts.DisablePastLag); !ok {
		return fail(reason)
	}
	// PoW (default: real Ethash light-mode verification).
	verifier := opts.PoWVerifier
	if verifier == nil {
		verifier = DefaultEthashPoWVerifier()
	}
	if !verifier(header, hh) {
		return HeaderValidationResult{Valid: false,
			Reason:     "PoW: hashimoto result >= target",
			HeaderHash: hh, PoWChecked: true}
	}
	work, err := Chainwork(header.Target)
	if err != nil {
		return fail(fmt.Sprintf("malformed header: %v", err))
	}
	return HeaderValidationResult{Valid: true, ChainworkDelta: work, HeaderHash: hh, PoWChecked: true}
}
