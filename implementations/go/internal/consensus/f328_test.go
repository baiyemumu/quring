// F328 testnet minimum-difficulty rescue tests: eligibility
// (testnet fingerprint only, h >= 4409, parent gap >= 3600 s),
// TARGET-CHECK acceptance, ValidateHeader integration, and
// chainwork of a minimum-difficulty block (2**28, from the header
// target -- state separation lives in nodeapp ExpectedTarget).
package consensus_test

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
)

const f328ParentTS = 1800000000

func f328Parent(height uint64) *consensus.BlockHeader {
	return &consensus.BlockHeader{
		Height: height, Timestamp: f328ParentTS,
		Target: consensus.TargetPow2(224),
	}
}

func f328Child(height uint64, gap uint64, target *big.Int) *consensus.BlockHeader {
	return &consensus.BlockHeader{
		Height: height, Timestamp: f328ParentTS + gap, Target: target,
	}
}

func TestF328TestnetFingerprintPin(t *testing.T) {
	if got := hex.EncodeToString(consensus.ChainFingerprintTestnet[:4]); got != "3466b0fe" {
		t.Errorf("testnet chain_id = %s, want 3466b0fe", got)
	}
	if !consensus.IsTestnetFingerprint(consensus.ChainFingerprintTestnet) {
		t.Errorf("testnet fingerprint must be recognised")
	}
	for name, fp := range map[string][]byte{
		"mainnet": consensus.ChainFingerprintMainnet,
		"regtest": consensus.ChainFingerprintRegtest,
		"nil":     nil,
		"short":   consensus.ChainFingerprintTestnet[:31],
	} {
		if consensus.IsTestnetFingerprint(fp) {
			t.Errorf("%s fingerprint must not be testnet", name)
		}
	}
}

func TestF328EligibilityBoundaries(t *testing.T) {
	testnet := consensus.ChainFingerprintTestnet
	cases := []struct {
		name   string
		header *consensus.BlockHeader
		parent *consensus.BlockHeader
		fp     []byte
		want   bool
	}{
		{"gap 3599", f328Child(4409, 3599, consensus.TargetPow2(228)), f328Parent(4408), testnet, false},
		{"gap 3600", f328Child(4409, 3600, consensus.TargetPow2(228)), f328Parent(4408), testnet, true},
		{"gap 3601", f328Child(4409, 3601, consensus.TargetPow2(228)), f328Parent(4408), testnet, true},
		{"pre-activation h=4408", f328Child(4408, 3600, consensus.TargetPow2(228)), f328Parent(4407), testnet, false},
		{"mainnet", f328Child(4409, 3600, consensus.TargetPow2(228)), f328Parent(4408),
			consensus.ChainFingerprintMainnet, false},
		{"regtest", f328Child(4409, 3600, consensus.TargetPow2(228)), f328Parent(4408),
			consensus.ChainFingerprintRegtest, false},
		{"nil fingerprint", f328Child(4409, 3600, consensus.TargetPow2(228)), f328Parent(4408), nil, false},
		{"nil parent", f328Child(4409, 3600, consensus.TargetPow2(228)), nil, testnet, false},
		{"not parent child", f328Child(4410, 3600, consensus.TargetPow2(228)), f328Parent(4408), testnet, false},
		{"timestamp before parent", &consensus.BlockHeader{
			Height: 4409, Timestamp: f328ParentTS - 1, Target: consensus.TargetPow2(228),
		}, f328Parent(4408), testnet, false},
	}
	for _, tc := range cases {
		if got := consensus.F328MinDiffEligible(tc.header, tc.parent, tc.fp); got != tc.want {
			t.Errorf("%s: eligible = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestF328VerifyHeaderTarget(t *testing.T) {
	testnet := consensus.ChainFingerprintTestnet
	expected := consensus.TargetPow2(224)
	parent := f328Parent(4408)
	minBlock := f328Child(4409, 3600, consensus.TargetPow2(228))

	if !consensus.VerifyHeaderTargetF328(minBlock, parent, expected, testnet) {
		t.Errorf("testnet h=4409 gap=3600 target 2**228 must pass")
	}
	if consensus.VerifyHeaderTargetF328(
		f328Child(4409, 3599, consensus.TargetPow2(228)), parent, expected, testnet) {
		t.Errorf("gap 3599 must fail")
	}
	if consensus.VerifyHeaderTargetF328(minBlock, parent, expected,
		consensus.ChainFingerprintMainnet) {
		t.Errorf("mainnet minimum-difficulty block must fail")
	}
	if consensus.VerifyHeaderTargetF328(minBlock, parent, expected,
		consensus.ChainFingerprintRegtest) {
		t.Errorf("regtest minimum-difficulty block must fail")
	}
	if consensus.VerifyHeaderTargetF328(
		f328Child(4408, 3600, consensus.TargetPow2(228)), f328Parent(4407), expected, testnet) {
		t.Errorf("pre-activation h=4408 must fail")
	}
	// The legacy entry point has no F328 context and must not pass it.
	if consensus.VerifyHeaderTarget(minBlock, expected) {
		t.Errorf("legacy VerifyHeaderTarget must not accept F328 block")
	}
	// Fail closed: no LWMA expectation computed, no acceptance.
	if consensus.VerifyHeaderTargetF328(minBlock, parent, nil, testnet) {
		t.Errorf("expectedTarget nil must fail closed even when F328-eligible")
	}
	// Only exactly 2**228 substitutes for the expectation.
	if consensus.VerifyHeaderTargetF328(
		f328Child(4409, 3600, consensus.TargetPow2(227)), parent, expected, testnet) {
		t.Errorf("target 2**227 != expected must fail even when F328-eligible")
	}
	over := new(big.Int).Add(consensus.TargetPow2(228), big.NewInt(1))
	if consensus.VerifyHeaderTargetF328(
		f328Child(4409, 3600, over), parent, expected, testnet) {
		t.Errorf("target > 2**228 must fail")
	}
	// The ordinary LWMA target still passes at any gap.
	if !consensus.VerifyHeaderTargetF328(
		f328Child(4409, 30, consensus.TargetPow2(224)), parent, expected, testnet) {
		t.Errorf("target == expected must pass")
	}
}

func TestF328ValidateHeaderAndChainwork(t *testing.T) {
	parent := f328Parent(4408)
	child := f328Child(4409, 3600, consensus.TargetPow2(228))
	parentHash, err := consensus.HeaderHash(parent, consensus.ChainFingerprintTestnet)
	if err != nil {
		t.Fatalf("parent hash: %v", err)
	}
	copy(child.PrevHash[:], parentHash)
	opts := consensus.ValidateHeaderOptions{
		ExpectedTarget:   consensus.TargetPow2(224),
		NowUnix:          int64(child.Timestamp),
		ChainFingerprint: consensus.ChainFingerprintTestnet,
		PoWVerifier:      func(h *consensus.BlockHeader, hh []byte) bool { return true },
	}
	res := consensus.ValidateHeader(child, parent, opts)
	if !res.Valid {
		t.Fatalf("F328 block must validate: %s", res.Reason)
	}
	// Chainwork uses the header target: floor(2**256 / 2**228).
	if res.ChainworkDelta.Cmp(consensus.TargetPow2(28)) != 0 {
		t.Errorf("chainwork delta = %v, want 2**28", res.ChainworkDelta)
	}
	if work, err := consensus.Chainwork(consensus.TestnetMinDiffTarget); err != nil ||
		work.Cmp(consensus.TargetPow2(28)) != 0 {
		t.Errorf("Chainwork(2**228) = %v, %v; want 2**28", work, err)
	}

	// Same block under the mainnet fingerprint: parent hash is
	// fingerprint-bound, so rebuild linkage, then TARGET-CHECK
	// must reject (F328 is testnet-only).
	mainChild := *child
	mainHash, err := consensus.HeaderHash(parent, consensus.ChainFingerprintMainnet)
	if err != nil {
		t.Fatalf("mainnet parent hash: %v", err)
	}
	copy(mainChild.PrevHash[:], mainHash)
	mainOpts := opts
	mainOpts.ChainFingerprint = consensus.ChainFingerprintMainnet
	if res := consensus.ValidateHeader(&mainChild, parent, mainOpts); res.Valid ||
		!strings.Contains(res.Reason, "TARGET-CHECK") {
		t.Errorf("mainnet F328 block must fail TARGET-CHECK, got valid=%v reason=%q",
			res.Valid, res.Reason)
	}

	// Gap 3599 on testnet must fail TARGET-CHECK.
	early := *child
	early.Timestamp = f328ParentTS + 3599
	earlyOpts := opts
	earlyOpts.NowUnix = int64(early.Timestamp)
	if res := consensus.ValidateHeader(&early, parent, earlyOpts); res.Valid ||
		!strings.Contains(res.Reason, "TARGET-CHECK") {
		t.Errorf("gap 3599 must fail TARGET-CHECK, got valid=%v reason=%q",
			res.Valid, res.Reason)
	}

	// The TEST-ONLY regtest hook pre-empts F328 even on the
	// testnet fingerprint.
	regOpts := opts
	regOpts.RegtestTarget = consensus.TargetPow2(224)
	if res := consensus.ValidateHeader(child, parent, regOpts); res.Valid ||
		!strings.Contains(res.Reason, "regtest") {
		t.Errorf("regtest hook must pre-empt F328, got valid=%v reason=%q",
			res.Valid, res.Reason)
	}
}
