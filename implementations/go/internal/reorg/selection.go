package reorg

// Chain-selection pure functions aligned with the Python nodeapp
// reorg implementation (qam_node/nodeapp/chain.py, 2026-12-11):
// CHAINWORK selection (draft §2.1 F77/F102), §14.4 alert threshold,
// F316 (d1) branch-eligibility gate. The stateful switch that uses
// them (side-chain retention, UTXO rollback, tip persistence) is
// internal/nodeapp (2026-12-12 Go alignment); shared vectors are
// in selection_test.go.

import (
	"fmt"
	"math/big"

	"qam-node-go/internal/consensus"
)

// TimestampPastLagLimitSeconds is the (d1) past-lag cap, 900 s
// (draft F309; (b) is not the S-C fix, (d1) is).
const TimestampPastLagLimitSeconds = 900

// ShouldSwitch reports whether a candidate branch replaces the
// current chain: strictly greater cumulative chainwork only.
// Equal work keeps the first-seen (current) chain (F102/F114).
func ShouldSwitch(oldChainwork, newChainwork *big.Int) bool {
	if oldChainwork == nil || newChainwork == nil {
		return false
	}
	return newChainwork.Cmp(oldChainwork) > 0
}

// CumulativeChainwork sums floor(2**256/target) over a chain's
// block targets, genesis included, orphans excluded (caller passes
// exactly the chain's targets in height order).
func CumulativeChainwork(targets []*big.Int) (*big.Int, error) {
	total := new(big.Int)
	for i, target := range targets {
		work, err := consensus.Chainwork(target)
		if err != nil {
			return nil, fmt.Errorf("reorg: block %d: %w", i, err)
		}
		total.Add(total, work)
	}
	return total, nil
}

// ReorgNeedsAlert reports the §14.4 alert decision: depth strictly
// greater than the threshold alerts (120 does not, 121 does, per
// the S8 two-tier drill); alerting never blocks the switch. Note
// ReorgEvent.NeedsAlert uses >= 120 (pre-existing detector
// semantics); the Python nodeapp switch path uses this > rule per
// the draft text.
func ReorgNeedsAlert(depth, threshold int64) bool {
	return depth > threshold
}

// LagEligible is the F316 branch-switch eligibility gate: a side
// branch may take over only if its tip was exempt via F315 IBD
// catch-up (or local replay), or its timestamp lag at first
// receipt was <= 900 s. A withheld old branch solicited via the
// fork-ancestry segment exemption alone is not eligible until a
// fresh extension arrives.
func LagEligible(firstSeenUnix float64, timestamp int64, exempt bool) bool {
	if exempt {
		return true
	}
	return firstSeenUnix-float64(timestamp) <= TimestampPastLagLimitSeconds
}

// OrphanTargetWithinCap is the target-cap half of the F110/F136
// orphan minimum-PoW admission check: 1 <= target <= 2**228, or
// <= regtestTarget under the TEST-ONLY regtest hook (regtest
// target 2**254 must not be rejected by the consensus cap). The
// PoW-result half (Ethash result < self-reported target, F316
// clarification) is validation.CheckOrphanMinPoW, used by both
// ValidateBlock's orphan path and the nodeapp orphan cache.
func OrphanTargetWithinCap(target, regtestTarget *big.Int) bool {
	if target == nil || target.Sign() <= 0 {
		return false
	}
	cap := consensus.TargetMax
	if regtestTarget != nil {
		cap = regtestTarget
	}
	return target.Cmp(cap) <= 0
}
