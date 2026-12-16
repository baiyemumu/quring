// LWMA tests — port of qam-node/tests/test_lwma.py and
// test_initial_window.py (draft v7.16 §1.4, A.5; F31/F141/F292).
//
// Vectors: draft appendix A.5 (h=61 t_avg=15, target=2^223), §1.4
// steady-state / clamp cases, §14.3 S-C (59x30 s + 1x180 s -> t_avg=34),
// and the F292 climb (t_avg 34/39/44/49/53/58/62, target to cap 2^228
// at block 7, per-block work values from §1.4 ③).
package difficulty

import (
	"math/big"
	"os"
	"strings"
	"testing"
)

var (
	tInit = new(big.Int).Lsh(big.NewInt(1), 224)
	tMax  = new(big.Int).Lsh(big.NewInt(1), 228)
)

func repeatInt64(v int64, n int) []int64 {
	out := make([]int64, n)
	for i := range out {
		out[i] = v
	}
	return out
}

func assertBigEqual(t *testing.T, got, want *big.Int, what string) {
	t.Helper()
	if got.Cmp(want) != 0 {
		t.Fatalf("%s: got %s, want %s", what, got.String(), want.String())
	}
}

func TestA5VectorH61_15s(t *testing.T) {
	// A.5: blocks 1..60 one per 15 s -> h=61 t_avg=15, target=2^223.
	got, err := LWMATarget(repeatInt64(15, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, new(big.Int).Lsh(big.NewInt(1), 223), "h=61 15s")
	tAvg, err := TAvg(repeatInt64(15, 60))
	if err != nil {
		t.Fatal(err)
	}
	if tAvg != 15 {
		t.Fatalf("t_avg: got %d, want 15", tAvg)
	}
}

func TestSteadyState30sUnchanged(t *testing.T) {
	got, err := LWMATarget(repeatInt64(30, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, tInit, "steady 30s")
}

func TestAll180sDoublesWithClamp(t *testing.T) {
	// All 180 s -> raw would be 6x prev; clamp takes prev*2 = 2^225.
	got, err := LWMATarget(repeatInt64(180, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, new(big.Int).Lsh(big.NewInt(1), 225), "all 180s")
	// Unclamped raw, for the record.
	raw := new(big.Int).Mul(tInit, big.NewInt(180))
	raw.Quo(raw, big.NewInt(30))
	if raw.Cmp(new(big.Int).Mul(tInit, big.NewInt(6))) != 0 {
		t.Fatalf("unclamped raw: got %s, want 6*2^224", raw.String())
	}
}

func TestAll1sHalvesWithClamp(t *testing.T) {
	got, err := LWMATarget(repeatInt64(1, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, new(big.Int).Lsh(big.NewInt(1), 223), "all 1s")
}

func TestSCSingleBlockClampedTo180GivesTAvg34(t *testing.T) {
	// S-C (§14.3): 59x30 s + newest 180 s -> t_avg=34.
	// (1770*30 + 60*180)//1830 = 63900//1830 = 34.
	solve := append(repeatInt64(30, 59), 180)
	tAvg, err := TAvg(solve)
	if err != nil {
		t.Fatal(err)
	}
	if tAvg != 34 {
		t.Fatalf("t_avg: got %d, want 34", tAvg)
	}
	got, err := LWMATarget(solve, tInit)
	if err != nil {
		t.Fatal(err)
	}
	// F322 single floor: floor(avg_target*63900/(1830*30)), avg = tInit.
	want := new(big.Int).Mul(tInit, big.NewInt(63900))
	want.Quo(want, big.NewInt(1830*30))
	assertBigEqual(t, got, want, "S-C target")
	if got.Cmp(new(big.Int).Lsh(big.NewInt(1), 223)) <= 0 || got.Cmp(new(big.Int).Lsh(big.NewInt(1), 225)) >= 0 {
		t.Fatalf("S-C target %s outside (2^223, 2^225)", got.String())
	}
}

func TestOrderOldestFirstNewestLast(t *testing.T) {
	// 180 s oldest (weight 1): sum(i*s_i) = 55050, F322 single floor
	// gives floor(tInit*55050/(1830*30)), no longer exactly tInit.
	got, err := LWMATarget(append([]int64{180}, repeatInt64(30, 59)...), tInit)
	if err != nil {
		t.Fatal(err)
	}
	wantOldest := new(big.Int).Mul(tInit, big.NewInt(55050))
	wantOldest.Quo(wantOldest, big.NewInt(1830*30))
	assertBigEqual(t, got, wantOldest, "180s oldest")
	// 180 s newest (weight 60): t_avg=34, target moves.
	got2, err := LWMATarget(append(repeatInt64(30, 59), 180), tInit)
	if err != nil {
		t.Fatal(err)
	}
	if got2.Cmp(tInit) == 0 {
		t.Fatal("180s newest: target unchanged, want it to move")
	}
}

func TestMeanTargetDivergenceFromPrevScaling(t *testing.T) {
	// F322 divergence point: window targets all 2^224, prev 2^225,
	// solve times all 30 s -> raw = avg_target = 2^224 (old rule: 2^225).
	windowTargets := make([]*big.Int, 60)
	for i := range windowTargets {
		windowTargets[i] = tInit
	}
	prev := new(big.Int).Lsh(big.NewInt(1), 225)
	got, err := LWMATargetWindow(repeatInt64(30, 60), windowTargets, prev)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, tInit, "F322 divergence")
}

func TestClampBounds(t *testing.T) {
	got, err := LWMATarget(repeatInt64(180, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, new(big.Int).Mul(tInit, big.NewInt(2)), "upper clamp")
	got, err = LWMATarget(repeatInt64(1, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, new(big.Int).Quo(tInit, big.NewInt(2)), "lower clamp")
}

func TestPrevTarget1LowerBoundIs1Not0(t *testing.T) {
	// prev=1: lower bound is max(1, floor(1/2)) = 1, never 0.
	got, err := LWMATarget(repeatInt64(1, 60), big.NewInt(1))
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, big.NewInt(1), "prev=1 all-1s")
	got, err = LWMATarget(repeatInt64(30, 60), big.NewInt(1))
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, big.NewInt(1), "prev=1 steady")
}

func TestTargetMaxCap(t *testing.T) {
	got, err := LWMATarget(repeatInt64(180, 60), tMax)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, tMax, "prev=2^228 all-180s")
	got, err = LWMATarget(repeatInt64(180, 60), new(big.Int).Lsh(big.NewInt(1), 227))
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, tMax, "prev=2^227 all-180s doubles to cap")
	got, err = LWMATarget(repeatInt64(30, 60), tMax)
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, tMax, "prev=2^228 steady")
}

func TestSolveTimeClamping(t *testing.T) {
	base1, err := LWMATarget(repeatInt64(1, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	base180, err := LWMATarget(repeatInt64(180, 60), tInit)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []int64{0, -5} {
		got, err := LWMATarget(repeatInt64(v, 60), tInit)
		if err != nil {
			t.Fatal(err)
		}
		assertBigEqual(t, got, base1, "clamp low")
	}
	for _, v := range []int64{10000, 7200} {
		got, err := LWMATarget(repeatInt64(v, 60), tInit)
		if err != nil {
			t.Fatal(err)
		}
		assertBigEqual(t, got, base180, "clamp high")
	}
}

func TestSolveTimesLengthMustBe60(t *testing.T) {
	for _, n := range []int{0, 59, 61, 120} {
		if _, err := LWMATarget(repeatInt64(30, n), tInit); err == nil {
			t.Fatalf("length %d: want error, got nil", n)
		}
	}
}

func TestInvalidInputsRejected(t *testing.T) {
	if _, err := LWMATarget(repeatInt64(30, 60), big.NewInt(0)); err == nil {
		t.Fatal("prev=0: want error")
	}
	if _, err := LWMATarget(repeatInt64(30, 60), new(big.Int).Neg(tInit)); err == nil {
		t.Fatal("prev<0: want error")
	}
	if _, err := LWMATarget(repeatInt64(30, 60), nil); err == nil {
		t.Fatal("prev=nil: want error")
	}
}

// TestF292ClimbToCap reproduces the PRE-F322 simulation climb
// (draft v7.16 §1.4 F292, simulation-side step; F322 consensus climb
// reaches cap at update 32, see Python D2-15):
// claimed +180 s per block on a window starting at all-30 s gives
// t_avg 34/39/44/49/53/58/62, ratios t_avg/30 = 1.13/1.30/1.47/1.63/
// 1.77/1.93, the 7th block ratio 2.07 hits the x2 clamp and the target
// reaches the 2^228 cap. Per-block work (work of the target in force
// during that block) is the §1.4 ③ sequence; its sum is 15,249,354,441.
func TestF292ClimbToCap(t *testing.T) {
	wantTAvg := []int64{34, 39, 44, 49, 53, 58, 62}
	wantWork := []int64{
		4294967296, 3789677025, 2915136173, 1987592845,
		1216893579, 688807686, 356279837,
	}
	window := make([]float64, 60)
	for i := range window {
		window[i] = 30.0
	}
	target := new(big.Int).Set(tInit)
	var workSum int64
	for k := 0; k < 7; k++ {
		// Work of the target in force during this block.
		w := WorkOfTarget(target)
		if !w.IsInt64() {
			t.Fatalf("block %d: work %s does not fit int64", k+1, w.String())
		}
		if w.Int64() != wantWork[k] {
			t.Fatalf("block %d: work got %d, want %d", k+1, w.Int64(), wantWork[k])
		}
		workSum += w.Int64()
		window = append(window, 180.0)
		window = window[1:]
		tAvg := lwmaTAvgFloat(window)
		if tAvg != wantTAvg[k] {
			t.Fatalf("block %d: t_avg got %d, want %d", k+1, tAvg, wantTAvg[k])
		}
		target = lwmaStepFromTAvg(tAvg, target)
	}
	if workSum != 15249354441 {
		t.Fatalf("climb work sum: got %d, want 15249354441", workSum)
	}
	if target.Cmp(tMax) != 0 {
		t.Fatalf("after block 7: target got %s, want 2^228", target.String())
	}
}

// TestNoFloatingPointInLWMA mirrors Python's AST check (test_lwma.py):
// lwma.go must contain no float type or float literal used in consensus
// arithmetic. It greps the file (comments excluded by inspection — the
// check asserts no "float" token at all outside this test's own text).
func TestNoFloatingPointInLWMA(t *testing.T) {
	src, err := os.ReadFile("lwma.go")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(src), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.Contains(line, "float") {
			t.Fatalf("lwma.go:%d contains float token: %s", i+1, trimmed)
		}
	}
}

func TestFrozenConstantsMatchDraft(t *testing.T) {
	if Window != 60 || WeightSum != 1830 {
		t.Fatalf("window/weight: got %d/%d, want 60/1830", Window, WeightSum)
	}
	if ClampMinSeconds != 1 || ClampMaxSeconds != 180 {
		t.Fatalf("clamp: got [%d, %d], want [1, 180]", ClampMinSeconds, ClampMaxSeconds)
	}
	if BlockTimeTargetSeconds != 30 {
		t.Fatalf("T_target: got %d, want 30", BlockTimeTargetSeconds)
	}
	if TargetInitial.Cmp(new(big.Int).Lsh(big.NewInt(1), 224)) != 0 {
		t.Fatal("TargetInitial != 2^224")
	}
	if TargetMax.Cmp(new(big.Int).Lsh(big.NewInt(1), 228)) != 0 {
		t.Fatal("TargetMax != 2^228")
	}
	if InitialWindowEndHeight != 60 {
		t.Fatalf("InitialWindowEndHeight: got %d, want 60", InitialWindowEndHeight)
	}
}

// --- initial window (port of test_initial_window.py) ---

func TestFrozenWindowHeights(t *testing.T) {
	for _, h := range []int64{1, 2, 59, 60} {
		got, err := TargetForHeight(h, nil)
		if err != nil {
			t.Fatal(err)
		}
		assertBigEqual(t, got, tInit, "frozen height")
	}
}

func TestFrozenWindowIgnoresSolveTimes(t *testing.T) {
	got, err := TargetForHeight(60, repeatInt64(15, 60))
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, tInit, "h=60 ignores solve times")
	got, err = TargetForHeight(1, repeatInt64(180, 60))
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, tInit, "h=1 ignores solve times")
}

func TestH61LWMAValue(t *testing.T) {
	got, err := TargetForHeight(61, repeatInt64(15, 60))
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, new(big.Int).Lsh(big.NewInt(1), 223), "h=61")
}

func TestH61WithoutSolveTimesRaises(t *testing.T) {
	if _, err := TargetForHeight(61, nil); err == nil {
		t.Fatal("h=61 without solveTimes: want error")
	}
	if _, err := TargetForHeight(100, nil); err == nil {
		t.Fatal("h=100 without solveTimes: want error")
	}
}

func TestH61WrongLengthSolveTimesRaises(t *testing.T) {
	if _, err := TargetForHeight(61, repeatInt64(15, 59)); err == nil {
		t.Fatal("h=61 len 59: want error")
	}
	if _, err := TargetForHeight(61, repeatInt64(15, 61)); err == nil {
		t.Fatal("h=61 len 61: want error")
	}
}

func TestH0Raises(t *testing.T) {
	for _, h := range []int64{0, -1} {
		if _, err := TargetForHeight(h, nil); err == nil {
			t.Fatalf("h=%d: want error", h)
		}
	}
}

func TestH62UsesTargetInitialAsPrev(t *testing.T) {
	// h > 61 caveat pinned: this function uses 2^224 as prev target,
	// exact only for h=61; the value is pinned so the convention cannot
	// drift silently.
	got, err := TargetForHeight(62, repeatInt64(15, 60))
	if err != nil {
		t.Fatal(err)
	}
	assertBigEqual(t, got, new(big.Int).Lsh(big.NewInt(1), 223), "h=62")
}
