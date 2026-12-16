// LWMA difficulty calculation (F233 ⑧, draft v7.25 §1.4, F141/F31/F292/F322).
//
// Python counterpart: qam_node/difficulty/lwma.py (integer-only) and
// qam_node/difficulty/initial_window.py. The two implementations must agree
// value-for-value on every input; see lwma_test.go for the cross-check
// table (A.5 vectors, S-C vector, F292 climb, clamp boundaries).
//
// Rules (consensus rules, integer arithmetic throughout, floor everywhere):
//   - window N = 60 blocks (the 60 blocks before height h, i.e. h-60..h-1);
//   - solve_times in time order: solve_times[0] is the oldest block's
//     solve interval s_1 (weight 1), solve_times[59] the newest s_60
//     (weight 60); weight sum W = 1,830;
//   - s_i is clamped to [1, 180] seconds before use;
//   - avg_target = floor(sum(target_i) / 60) over the window blocks
//     (F322 mean-target base, hypothesis-next issue #2);
//   - target_new_raw = floor(avg_target * sum(i * s_i) / (1,830 * 30))
//     (single floor, t_avg is not floored first, F322);
//   - target_new = clamp(raw, max(1, floor(target_prev/2)), target_prev*2);
//   - target_new = min(target_new, 2^228).
//
// No floating-point arithmetic is used anywhere in this file to compute
// difficulty (draft §1.4: float rounding differences would fork consensus).
// The simulation side (montecarlo.go) uses float64 for solve times exactly
// as Python's simulate.py does — that is simulation, not consensus, and
// its integer window values are cross-checked against this file in tests.
package difficulty

import (
	"errors"
	"math/big"
)

// Frozen consensus constants (draft v7.16 §1.4; values copied from the
// draft, never to be changed without a draft amendment).
const (
	// Window is the LWMA window N = 60 blocks.
	Window = 60
	// WeightSum is 1+...+60 = 1,830.
	WeightSum = 1830
	// ClampMinSeconds / ClampMaxSeconds bound s_i to [1, 180] (F31).
	ClampMinSeconds = 1
	// ClampMaxSeconds is the upper s_i clamp (F31).
	ClampMaxSeconds = 180
	// BlockTimeTargetSeconds is T_target = 30 s.
	BlockTimeTargetSeconds = 30
	// InitialWindowEndHeight is the last frozen height: h <= 60 target is
	// frozen at TargetInitial (F141).
	InitialWindowEndHeight = 60
)

// TargetInitial is 2^224, the frozen target for h = 1..60 (F141).
// TargetMax is 2^228, the target cap (lowest difficulty).
var (
	TargetInitial = new(big.Int).Lsh(big.NewInt(1), 224)
	TargetMax     = new(big.Int).Lsh(big.NewInt(1), 228)
)

// two256 is 2^256, the chainwork / expected-time numerator (F102).
var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

func copyBig(x *big.Int) *big.Int { return new(big.Int).Set(x) }

// ClampSolveTime clamps one solve interval to [1, 180] seconds (F31):
// s <= 0 counts as 1 s, s > 180 counts as 180 s.
func ClampSolveTime(s int64) int64 {
	if s < ClampMinSeconds {
		return ClampMinSeconds
	}
	if s > ClampMaxSeconds {
		return ClampMaxSeconds
	}
	return s
}

// TAvg returns the consensus t_avg = floor(sum(i*s_i)/1830) for a window
// of exactly 60 solve times (oldest first, newest last). Each s_i is
// clamped to [1, 180] first. It mirrors the integer path of Python's
// lwma_target; the simulation's float t_avg must agree with it on every
// integer window (see TestSimulationStepAgreesWithImplementation).
func TAvg(solveTimes []int64) (int64, error) {
	if len(solveTimes) != Window {
		return 0, errors.New("difficulty: LWMA window must be 60 solve times")
	}
	var total int64
	for i, s := range solveTimes {
		total += int64(i+1) * ClampSolveTime(s)
	}
	return total / WeightSum, nil
}

// stepFromWindow applies target_new = clamp(
// floor(avg_target*sum(i*s_i)/(1830*30)), max(1, prev//2), prev*2),
// then min(target_new, 2^228) (F322). prevTarget is never mutated;
// the returned value is freshly allocated.
func stepFromWindow(weightedSum int64, avgTarget, prevTarget *big.Int) *big.Int {
	raw := new(big.Int).Mul(avgTarget, big.NewInt(weightedSum))
	raw.Quo(raw, big.NewInt(WeightSum*BlockTimeTargetSeconds))
	lo := new(big.Int).Quo(prevTarget, big.NewInt(2))
	if lo.Sign() < 1 {
		lo.SetInt64(1)
	}
	hi := new(big.Int).Mul(prevTarget, big.NewInt(2))
	n := raw
	if n.Cmp(lo) < 0 {
		n = lo
	} else if n.Cmp(hi) > 0 {
		n = hi
	}
	if n.Cmp(TargetMax) > 0 {
		n = copyBig(TargetMax)
	}
	return n
}

// LWMATarget computes the LWMA target for the next block from the previous
// 60 solve times (oldest first) and the previous block's target, assuming
// every window block's target equals prevTarget. That assumption is exact
// for the frozen window (h = 61) and unit vectors; consensus callers with
// a varying window must use LWMATargetWindow with the real window targets
// (F322).
func LWMATarget(solveTimes []int64, prevTarget *big.Int) (*big.Int, error) {
	if prevTarget == nil {
		return nil, errors.New("difficulty: prevTarget must not be nil")
	}
	windowTargets := make([]*big.Int, Window)
	for i := range windowTargets {
		windowTargets[i] = prevTarget
	}
	return LWMATargetWindow(solveTimes, windowTargets, prevTarget)
}

// LWMATargetWindow is the F322 consensus form: windowTargets holds the 60
// window blocks' targets (h-60..h-1, oldest first), prevTarget is the
// previous block's target (clamp base).
//
// Precondition: h >= 61. For h <= 60 call TargetForHeight instead
// (F141: LWMA is not computed there). It returns an error when
// len(solveTimes) != 60, len(windowTargets) != 60, or any target is nil
// or < 1 (target = 0 headers are invalid, TARGET-CHECK).
func LWMATargetWindow(solveTimes []int64, windowTargets []*big.Int, prevTarget *big.Int) (*big.Int, error) {
	if prevTarget == nil {
		return nil, errors.New("difficulty: prevTarget must not be nil")
	}
	if prevTarget.Sign() < 1 {
		return nil, errors.New("difficulty: prevTarget must be >= 1")
	}
	if len(solveTimes) != Window {
		return nil, errors.New("difficulty: LWMA window must be 60 solve times")
	}
	if len(windowTargets) != Window {
		return nil, errors.New("difficulty: LWMA window must be 60 targets")
	}
	sum := new(big.Int)
	for _, t := range windowTargets {
		if t == nil || t.Sign() < 1 {
			return nil, errors.New("difficulty: windowTargets must be >= 1")
		}
		sum.Add(sum, t)
	}
	avgTarget := sum.Quo(sum, big.NewInt(Window))
	var weightedSum int64
	for i, s := range solveTimes {
		weightedSum += int64(i+1) * ClampSolveTime(s)
	}
	return stepFromWindow(weightedSum, avgTarget, prevTarget), nil
}

// TargetForHeight returns the target for height: h <= 60 returns 2^224
// (frozen, F141; solveTimes is ignored); h >= 61 returns the LWMA value
// computed from the previous 60 solve times with prev target 2^224.
//
// h >= 61 requires solveTimes (length 60), otherwise an error — the
// same signature contract as Python's target_for_height(height,
// solve_times=None). h = 0 (genesis) is an error: the genesis target is
// fixed by draft §1.2 and does not go through this function.
//
// Caveat, stated not hidden (same as Python's docstring): the 2^224 prev
// target is exact only for h = 61 (the previous block is the last frozen
// block). For h > 61 the real previous target must come from the parent
// block on-chain; callers must then call LWMATarget directly with the
// real prevTarget. This function's h > 61 return value is only valid
// under the assumption that the previous block's target is still 2^224.
func TargetForHeight(height int64, solveTimes []int64) (*big.Int, error) {
	if height < 1 {
		return nil, errors.New("difficulty: height must be >= 1 (genesis h=0 does not use this function)")
	}
	if height <= InitialWindowEndHeight {
		return copyBig(TargetInitial), nil
	}
	if solveTimes == nil {
		return nil, errors.New("difficulty: solveTimes is required for height >= 61 (LWMA needs the previous 60 solve times)")
	}
	return LWMATarget(solveTimes, TargetInitial)
}

// WorkOfTarget returns single-block work = floor(2^256 / target)
// (draft §2.1, F102). target <= 0 returns 0 (never a valid target;
// callers must not feed it into chainwork sums).
func WorkOfTarget(target *big.Int) *big.Int {
	if target == nil || target.Sign() < 1 {
		return big.NewInt(0)
	}
	return new(big.Int).Quo(copyBig(two256), target)
}
