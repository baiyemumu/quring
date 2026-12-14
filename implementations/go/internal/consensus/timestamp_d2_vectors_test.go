// D-2 shared timestamp vectors (v7.20 F309 (d1) / F310 (b) / F311):
// the Python and Go implementations must produce identical verdicts
// on every case in testdata/d2-timestamp-vectors-20261211.json.
// That file is frozen: do not edit it to make a test
// pass; report discrepancies as review findings.
package consensus_test

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/testutil"
)

type d2VectorFile struct {
	Cases []struct {
		Name               string   `json:"name"`
		ParentTS           *uint64  `json:"parent_ts"`
		AncestorTimestamps []uint64 `json:"ancestor_timestamps"`
		TS                 uint64   `json:"ts"`
		Now                int64    `json:"now"`
		EnforcePastLag     bool     `json:"enforce_past_lag"`
		ExpectValid        bool     `json:"expect_valid"`
		ExpectRule         string   `json:"expect_rule"`
	} `json:"cases"`
}

func TestTimestampD2SharedVectors(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	path := filepath.Join(filepath.Dir(thisFile), "testdata",
		"d2-timestamp-vectors-20261211.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read shared D-2 vectors %s: %v", path, err)
	}
	var vf d2VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse shared D-2 vectors: %v", err)
	}
	if len(vf.Cases) != 20 {
		t.Fatalf("D-2 vector count = %d, want 20", len(vf.Cases))
	}
	for _, tc := range vf.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			header := &consensus.BlockHeader{Height: 11, Timestamp: tc.TS,
				Target: targetPow2(224)}
			var parent *consensus.BlockHeader
			if tc.ParentTS != nil {
				parent = &consensus.BlockHeader{Height: 10,
					Timestamp: *tc.ParentTS, Target: targetPow2(224)}
			}
			valid, reason := consensus.CheckHeaderTimestamp(
				header, parent, tc.AncestorTimestamps, tc.Now, tc.EnforcePastLag)
			if valid != tc.ExpectValid {
				t.Errorf("valid = %v, want %v (reason %q)", valid, tc.ExpectValid, reason)
			}
			if tc.ExpectValid {
				if reason != "" {
					t.Errorf("valid case must have empty reason, got %q", reason)
				}
			} else if !strings.HasPrefix(reason, tc.ExpectRule) {
				t.Errorf("reason %q must start with rule tag %q", reason, tc.ExpectRule)
			}
			// Bool wrapper must agree.
			if got := consensus.VerifyHeaderTimestamp(
				header, parent, tc.AncestorTimestamps, tc.Now, tc.EnforcePastLag); got != tc.ExpectValid {
				t.Errorf("VerifyHeaderTimestamp = %v, want %v", got, tc.ExpectValid)
			}
		})
	}
}

func TestTimestampConstantsF309F310(t *testing.T) {
	if consensus.TimestampFutureLimitSeconds != 1800 {
		t.Errorf("TimestampFutureLimitSeconds = %d, want 1800 (F310 (b))",
			consensus.TimestampFutureLimitSeconds)
	}
	if consensus.TimestampPastLagLimitSeconds != 900 {
		t.Errorf("TimestampPastLagLimitSeconds = %d, want 900 (F309 (d1))",
			consensus.TimestampPastLagLimitSeconds)
	}
}

// ValidateHeader default (DisablePastLag=false) is strict on (d1);
// DisablePastLag=true exempts only LAG, MTP/FTL still reject, and the
// failure reason carries the rule tag.
func TestValidateHeaderDisablePastLag(t *testing.T) {
	parent := testutil.GenesisHeader(t)
	child := testutil.HeaderForChild(t, &parent, 1, testutil.T0+30,
		targetPow2(224), parent.MerkleRoot, 0, nil)
	passPoW := func(h *consensus.BlockHeader, hh []byte) bool { return true }
	// now far after child ts: lag = 100000-30 > 900.
	now := int64(testutil.T0 + 100000)

	res := consensus.ValidateHeader(&child, &parent, consensus.ValidateHeaderOptions{
		NowUnix: now, PoWVerifier: passPoW})
	if res.Valid || !strings.HasPrefix(res.Reason, "LAG") {
		t.Errorf("strict default must LAG-reject old header, got valid=%v reason=%q",
			res.Valid, res.Reason)
	}
	res = consensus.ValidateHeader(&child, &parent, consensus.ValidateHeaderOptions{
		NowUnix: now, PoWVerifier: passPoW, DisablePastLag: true})
	if !res.Valid {
		t.Errorf("DisablePastLag=true must accept historical header: %s", res.Reason)
	}
	// FTL still enforced under DisablePastLag.
	future := testutil.HeaderForChild(t, &parent, 1, testutil.T0+100000+1801,
		targetPow2(224), parent.MerkleRoot, 0, nil)
	res = consensus.ValidateHeader(&future, &parent, consensus.ValidateHeaderOptions{
		NowUnix: now, PoWVerifier: passPoW, DisablePastLag: true})
	if res.Valid || !strings.HasPrefix(res.Reason, "FTL") {
		t.Errorf("DisablePastLag must not exempt FTL, got valid=%v reason=%q",
			res.Valid, res.Reason)
	}
	// MTP still enforced under DisablePastLag (ts == parent ts).
	mtp := testutil.HeaderForChild(t, &parent, 1, testutil.T0,
		targetPow2(224), parent.MerkleRoot, 0, nil)
	res = consensus.ValidateHeader(&mtp, &parent, consensus.ValidateHeaderOptions{
		NowUnix: now, PoWVerifier: passPoW, DisablePastLag: true})
	if res.Valid || !strings.HasPrefix(res.Reason, "MTP") {
		t.Errorf("DisablePastLag must not exempt MTP, got valid=%v reason=%q",
			res.Valid, res.Reason)
	}
}

// RegtestTarget (TEST-ONLY): TARGET-CHECK becomes == RegtestTarget,
// skipping the h<=60 freeze and the 2**228 cap; genesis likewise.
// Nil keeps the consensus rule.
func TestValidateHeaderRegtestTarget(t *testing.T) {
	easy := targetPow2(240) // > 2**228 cap, != frozen 2**224
	passPoW := func(h *consensus.BlockHeader, hh []byte) bool { return true }

	// Genesis with regtest target.
	gh := testutil.GenesisHeader(t)
	gh.Target = new(big.Int).Set(easy)
	if res := consensus.ValidateHeader(&gh, nil, consensus.ValidateHeaderOptions{
		RegtestTarget: easy}); !res.Valid {
		t.Errorf("regtest genesis must pass: %s", res.Reason)
	}
	if res := consensus.ValidateHeader(&gh, nil, consensus.ValidateHeaderOptions{}); res.Valid {
		t.Errorf("consensus genesis with target 2**240 must fail (nil RegtestTarget)")
	}
	if res := consensus.ValidateHeader(&gh, nil, consensus.ValidateHeaderOptions{
		RegtestTarget: targetPow2(239)}); res.Valid {
		t.Errorf("genesis target != RegtestTarget must fail")
	}

	// h=1 (inside the frozen window) with regtest target.
	parent := testutil.GenesisHeader(t)
	parent.Target = new(big.Int).Set(easy)
	child := testutil.HeaderForChild(t, &parent, 1, testutil.T0+30,
		new(big.Int).Set(easy), parent.MerkleRoot, 0, nil)
	if res := consensus.ValidateHeader(&child, &parent, consensus.ValidateHeaderOptions{
		NowUnix: int64(testutil.T0 + 100), PoWVerifier: passPoW,
		RegtestTarget: easy}); !res.Valid {
		t.Errorf("regtest h=1 must pass (freeze+cap skipped): %s", res.Reason)
	}
	if res := consensus.ValidateHeader(&child, &parent, consensus.ValidateHeaderOptions{
		NowUnix: int64(testutil.T0 + 100), PoWVerifier: passPoW}); res.Valid {
		t.Errorf("consensus h=1 with target 2**240 must fail (nil RegtestTarget)")
	}
	badChild := testutil.HeaderForChild(t, &parent, 1, testutil.T0+30,
		targetPow2(224), parent.MerkleRoot, 0, nil)
	if res := consensus.ValidateHeader(&badChild, &parent, consensus.ValidateHeaderOptions{
		NowUnix: int64(testutil.T0 + 100), PoWVerifier: passPoW,
		RegtestTarget: easy}); res.Valid {
		t.Errorf("header target != RegtestTarget must fail even if it is 2**224")
	}
}
