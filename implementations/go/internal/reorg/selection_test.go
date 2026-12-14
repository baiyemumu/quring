package reorg

import (
	"math/big"
	"testing"

	"qam-node-go/internal/consensus"
)

// Shared vectors with Python tests/test_nodeapp_reorg.py
// test_pure_chain_selection_vectors.
func TestSelectionSharedVectors(t *testing.T) {
	// F128 floor discriminator: B (1 block @ target 3) beats
	// A (2 blocks @ target 6) by exactly 1 under floor.
	a, err := CumulativeChainwork([]*big.Int{big.NewInt(6), big.NewInt(6)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := CumulativeChainwork([]*big.Int{big.NewInt(3)})
	if err != nil {
		t.Fatal(err)
	}
	if new(big.Int).Sub(b, a).Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("B-A = %v, want 1", new(big.Int).Sub(b, a))
	}
	if !ShouldSwitch(a, b) || ShouldSwitch(b, a) || ShouldSwitch(a, a) {
		t.Fatal("ShouldSwitch must be strict-greater only (equal: first-seen wins)")
	}
	// F102 competing chains: 100 @ 2**224 beats 101 @ 2**225.
	targetsA := make([]*big.Int, 100)
	for i := range targetsA {
		targetsA[i] = consensus.TargetPow2(224)
	}
	targetsB := make([]*big.Int, 101)
	for i := range targetsB {
		targetsB[i] = consensus.TargetPow2(225)
	}
	workA, _ := CumulativeChainwork(targetsA)
	workB, _ := CumulativeChainwork(targetsB)
	if workA.String() != "429496729600" || workB.String() != "216895848448" {
		t.Fatalf("chainwork A=%v B=%v", workA, workB)
	}
	if !ShouldSwitch(workB, workA) {
		t.Fatal("100 blocks @2**224 must beat 101 @2**225")
	}
	// §14.4 S8 tiers: 120 no alert, 121 alert.
	if ReorgNeedsAlert(120, 120) || !ReorgNeedsAlert(121, 120) {
		t.Fatal("alert threshold must be depth > threshold")
	}
	// F316 lag gate boundaries.
	if !LagEligible(10000, 10000-900, false) ||
		LagEligible(10000, 10000-901, false) ||
		!LagEligible(10000, 0, true) {
		t.Fatal("LagEligible boundaries wrong")
	}
	// Orphan target cap: consensus 2**228; regtest hook raises cap.
	if !OrphanTargetWithinCap(consensus.TargetPow2(228), nil) ||
		OrphanTargetWithinCap(consensus.TargetPow2(229), nil) ||
		OrphanTargetWithinCap(big.NewInt(0), nil) {
		t.Fatal("orphan consensus cap wrong")
	}
	regtest := consensus.TargetPow2(254)
	if !OrphanTargetWithinCap(regtest, regtest) ||
		OrphanTargetWithinCap(consensus.TargetPow2(255), regtest) {
		t.Fatal("orphan regtest cap wrong")
	}
}
