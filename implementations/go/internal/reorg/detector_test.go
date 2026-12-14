package reorg_test

import (
	"bytes"
	"math/big"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/reorg"
)

func tipHash(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestAlertDepthConstant(t *testing.T) {
	if reorg.ReorgAlertDepth != 120 {
		t.Fatalf("ReorgAlertDepth = %d, want 120", reorg.ReorgAlertDepth)
	}
}

func TestNeedsAlertBoundary119No120Yes(t *testing.T) {
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	ev119, err := reorg.DetectReorg(oldTip, newTip, 1000, 119, nil, nil)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if ev119 == nil || ev119.NeedsAlert() {
		t.Fatal("depth 119 must not alert")
	}
	ev120, err := reorg.DetectReorg(oldTip, newTip, 1000, 120, nil, nil)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if ev120 == nil || !ev120.NeedsAlert() {
		t.Fatal("depth 120 must alert")
	}
	ev0, err := reorg.DetectReorg(oldTip, newTip, 1000, 0, nil, nil)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if ev0 == nil || ev0.NeedsAlert() {
		t.Fatal("depth 0 must not alert")
	}
}

func TestDetectSameTipIsNone(t *testing.T) {
	ev, err := reorg.DetectReorg(tipHash(0x01), tipHash(0x01), 1000, 5, nil, nil)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if ev != nil {
		t.Fatal("identical tips must return nil (no reorg), whatever the depth")
	}
}

func TestDetectDifferentTipReturnsEventWithoutChainwork(t *testing.T) {
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	ev, err := reorg.DetectReorg(oldTip, newTip, 999, 3, nil, nil)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if ev == nil {
		t.Fatal("different tips must return an event when no chainwork is passed")
	}
	if !bytes.Equal(ev.OldTipHash, oldTip) || !bytes.Equal(ev.NewTipHash, newTip) {
		t.Fatal("event must carry both tip hashes")
	}
	if ev.ForkHeight != 999 || ev.Depth != 3 {
		t.Fatalf("event = fork %d depth %d, want 999/3", ev.ForkHeight, ev.Depth)
	}
}

func TestDetectChainworkNewMustExceedOld(t *testing.T) {
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	// New chainwork greater: switch.
	ev, err := reorg.DetectReorg(oldTip, newTip, 999, 3, big.NewInt(100), big.NewInt(101))
	if err != nil || ev == nil {
		t.Fatalf("new > old must return an event (err=%v ev=%v)", err, ev)
	}
	// Equal work: first-seen wins, old chain wins, no switch.
	ev, err = reorg.DetectReorg(oldTip, newTip, 999, 3, big.NewInt(100), big.NewInt(100))
	if err != nil || ev != nil {
		t.Fatalf("equal work must return nil (first-seen wins), got err=%v ev=%v", err, ev)
	}
	// New chainwork smaller: no switch.
	ev, err = reorg.DetectReorg(oldTip, newTip, 999, 3, big.NewInt(100), big.NewInt(99))
	if err != nil || ev != nil {
		t.Fatalf("new < old must return nil, got err=%v ev=%v", err, ev)
	}
}

func TestDetectChainworkF102Discriminator(t *testing.T) {
	// F102: one block's work = floor(2**256 / target). A chain of 61
	// blocks at the frozen target 2**224 has strictly more work than
	// a chain of 60 — the detector must follow the arithmetic, not the
	// height alone.
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	one, err := consensus.Chainwork(consensus.TargetPow2(224))
	if err != nil {
		t.Fatalf("chainwork: %v", err)
	}
	oldWork := new(big.Int).Mul(one, big.NewInt(60))
	newWork := new(big.Int).Mul(one, big.NewInt(61))
	ev, err := reorg.DetectReorg(oldTip, newTip, 0, 61, oldWork, newWork)
	if err != nil || ev == nil {
		t.Fatalf("61 blocks must beat 60 blocks on chainwork (err=%v ev=%v)", err, ev)
	}
	ev, err = reorg.DetectReorg(oldTip, newTip, 0, 60, oldWork, oldWork)
	if err != nil || ev != nil {
		t.Fatalf("equal chainwork must return nil, got err=%v ev=%v", err, ev)
	}
}

func TestDetectChainworkMustBePassedTogether(t *testing.T) {
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	if _, err := reorg.DetectReorg(oldTip, newTip, 999, 3, big.NewInt(100), nil); err == nil {
		t.Fatal("old chainwork without new must be rejected")
	}
	if _, err := reorg.DetectReorg(oldTip, newTip, 999, 3, nil, big.NewInt(100)); err == nil {
		t.Fatal("new chainwork without old must be rejected")
	}
	if _, err := reorg.DetectReorg(oldTip, newTip, 999, 3, big.NewInt(-1), big.NewInt(100)); err == nil {
		t.Fatal("negative chainwork must be rejected")
	}
}

func TestDetectInputValidation(t *testing.T) {
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	if _, err := reorg.DetectReorg(make([]byte, 31), newTip, 0, 0, nil, nil); err == nil {
		t.Fatal("31-byte old tip must be rejected")
	}
	if _, err := reorg.DetectReorg(oldTip, make([]byte, 33), 0, 0, nil, nil); err == nil {
		t.Fatal("33-byte new tip must be rejected")
	}
	if _, err := reorg.DetectReorg(oldTip, newTip, -1, 0, nil, nil); err == nil {
		t.Fatal("negative fork_height must be rejected")
	}
	if _, err := reorg.DetectReorg(oldTip, newTip, 0, -1, nil, nil); err == nil {
		t.Fatal("negative depth must be rejected")
	}
}

func TestAlertDoesNotBlockChainSwitch(t *testing.T) {
	// The 120-block threshold only decides NeedsAlert; the switch
	// decision is the caller's max-cumulative-work call. A deep reorg
	// with more work still returns an event (the detector never says
	// "do not switch").
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	ev, err := reorg.DetectReorg(oldTip, newTip, 0, 200, big.NewInt(1), big.NewInt(2))
	if err != nil || ev == nil {
		t.Fatalf("deep reorg with more work must return an event (err=%v ev=%v)", err, ev)
	}
	if !ev.NeedsAlert() {
		t.Fatal("depth 200 must alert")
	}
}
