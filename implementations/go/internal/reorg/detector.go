// Reorg detection and alerting (draft v7.16/v7.17 §14.4, 120-block
// alert threshold; §2.1, max-cumulative-work chain selection, F102;
// D-3 ⑥, alert content and format identical across both clients is a
// local-policy对照 item).
// Python counterpart: qam_node/reorg/detector.py — ported rule by rule.
//
// Rules summary:
//   - Chain selection is by max cumulative work only (chainwork sum,
//     genesis block counted, orphan blocks not counted).
//   - A reorg of depth >= 120 blocks only ALERTS, never blocks — the
//     alert threshold is not a consensus rule and must never be used to
//     block a chain switch.
//   - Alert content and format must match the second client (D-3 ⑥);
//     a mismatch is recorded as a local policy difference, not a
//     consensus difference.
//
// DetectReorg's chainwork wiring: the caller should pass the old and
// new chains' cumulative work (oldChainwork / newChainwork, integers,
// see consensus.Chainwork's per-block sum rule) — when passed, the
// max-cumulative-work rule decides: new chainwork <= old chainwork
// returns nil (on equal work the first-seen chain wins, i.e. the old
// chain wins, no switch); new chainwork > old chainwork returns a
// ReorgEvent. **When chainwork is not passed**: this function does not
// decide chain selection, it only detects "has the tip changed" — the
// caller must have compared chainwork elsewhere (stated in the
// docstring and the report); different tip hashes with depth >= 0
// return an event, identical hashes return nil. This function only
// detects, never switches — switching is the caller's job under the
// max-cumulative-work rule; the 120-block threshold only decides
// ReorgEvent.NeedsAlert, never blocks a switch (tests cover 119 no
// alert, 120 alert, alert does not block a chain switch).
package reorg

import (
	"bytes"
	"fmt"
	"math/big"
)

// ReorgAlertDepth is the reorg alert threshold, 120 blocks (§14.4).
const ReorgAlertDepth = 120

// ReorgEvent is one reorg event: old tip -> new tip, fork height and
// depth.
type ReorgEvent struct {
	OldTipHash []byte // 32 bytes
	NewTipHash []byte // 32 bytes
	ForkHeight int64
	Depth      int64 // reorg depth (blocks); >= 120 triggers an alert (§14.4)
}

// NeedsAlert reports whether the depth reaches the 120-block alert
// threshold (ReorgAlertDepth).
func (e *ReorgEvent) NeedsAlert() bool {
	return e.Depth >= ReorgAlertDepth
}

// DetectReorg detects a reorg: it returns a ReorgEvent when the new
// chain's cumulative work exceeds the old chain's and the fork points
// differ, else nil. It only detects, never switches — switching is the
// caller's job under the max-cumulative-work rule.
//
// Input validation: both tip hashes must be 32 bytes each,
// forkHeight >= 0, depth >= 0, else an error. Identical tip hashes
// return nil (no reorg, whatever the depth).
//
// Chainwork rule (when oldChainwork / newChainwork are passed, both
// must be passed together and both non-negative, else an error):
// newChainwork <= oldChainwork -> nil (on equal work first-seen wins,
// draft §2.1 F102/F114: the old chain wins); newChainwork >
// oldChainwork -> an event. **When chainwork is not passed**: this
// function does not decide chain selection — the caller must have
// compared by max cumulative work elsewhere; different tips return an
// event (the caller must only call it under the premise "the new chain
// has more work", otherwise the returned event does not mean "should
// switch").
func DetectReorg(oldTipHash, newTipHash []byte, forkHeight, depth int64, oldChainwork, newChainwork *big.Int) (*ReorgEvent, error) {
	if len(oldTipHash) != 32 || len(newTipHash) != 32 {
		return nil, fmt.Errorf("reorg: tip hashes must be 32 bytes each")
	}
	if forkHeight < 0 {
		return nil, fmt.Errorf("reorg: fork_height must be >= 0, got %d", forkHeight)
	}
	if depth < 0 {
		return nil, fmt.Errorf("reorg: depth must be >= 0, got %d", depth)
	}
	if bytes.Equal(oldTipHash, newTipHash) {
		return nil, nil
	}
	if (oldChainwork == nil) != (newChainwork == nil) {
		return nil, fmt.Errorf("reorg: old_chainwork and new_chainwork must be passed together or not at all")
	}
	if oldChainwork != nil {
		if oldChainwork.Sign() < 0 || newChainwork.Sign() < 0 {
			return nil, fmt.Errorf("reorg: chainwork values must be >= 0")
		}
		if newChainwork.Cmp(oldChainwork) <= 0 {
			// Equal work: first-seen wins (draft §2.1, F102/F114):
			// the old chain wins, no switch.
			return nil, nil
		}
	}
	return &ReorgEvent{
		OldTipHash: append([]byte(nil), oldTipHash...),
		NewTipHash: append([]byte(nil), newTipHash...),
		ForkHeight: forkHeight,
		Depth:      depth,
	}, nil
}
