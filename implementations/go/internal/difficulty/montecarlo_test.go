// Monte Carlo tests — port of qam-node/tests/test_monte_carlo.py plus
// the stream-equality check against CPython and the S-A long-window
// comparison (sa_long_window_results.json).
//
// Python reference values embedded below are copied verbatim from
//
//	qam_node/difficulty/monte_carlo/monte_carlo_results.json
//	qam_node/difficulty/monte_carlo/sa_long_window_results.json
//
// (seed 20261208, 1,000 trials/scenario) and from a direct CPython run
// for the first random()/expovariate() draws. If the Go engine, the seed,
// or the parameters change, these tests loud-fail — update the reference
// values only from a fresh Python run, never by hand.
package difficulty

import (
	"math"
	"math/big"
	"testing"
)

// relClose reports whether got is within relTol (relative) of want.
func relClose(got, want, relTol float64) bool {
	if got == want {
		return true
	}
	return math.Abs(got-want) <= relTol*math.Max(1.0, math.Abs(want))
}

func checkSummary(t *testing.T, what string, got Summary, wantMean, wantMedian, wantSD, wantMin, wantMax float64, relTol float64) {
	t.Helper()
	if got.N != Trials {
		t.Fatalf("%s: n got %d, want %d", what, got.N, Trials)
	}
	for name, pair := range map[string][2]float64{
		"mean":   {got.Mean, wantMean},
		"median": {got.Median, wantMedian},
		"sd":     {got.SD, wantSD},
		"min":    {got.Min, wantMin},
		"max":    {got.Max, wantMax},
	} {
		if !relClose(pair[0], pair[1], relTol) {
			t.Fatalf("%s %s: got %.15g, want %.15g (relTol %g)", what, name, pair[0], pair[1], relTol)
		}
	}
}

// TestPythonRandomStreamMatchesCPython asserts the MT19937 stream is
// bit-identical to CPython's random.Random for the seeds the engine uses.
// Expected values were printed by CPython (random.Random(seed).random()
// x3 and .expovariate(1/30) x3) — see LANE2-2-REPORT.md §Monte Carlo.
func TestPythonRandomStreamMatchesCPython(t *testing.T) {
	cases := []struct {
		seed     int64
		randoms  [3]float64
		expovars [3]float64
	}{
		{20261208,
			[3]float64{0.5110326719817413, 0.6730981620511889, 0.5357006105553501},
			[3]float64{21.46378816824008, 33.54286028729508, 23.0167709687687}},
		{20261209,
			[3]float64{0.28773508793264024, 0.76846793073409, 0.37455141855952057},
			[3]float64{10.179161077793296, 43.8911066071052, 14.078584691585606}},
		{20261210,
			[3]float64{0.8320966031697659, 0.30079583439352653, 0.4706057850127875},
			[3]float64{53.53099451499853, 10.734374909501879, 19.080657502141534}},
		{20261211,
			[3]float64{0.4834357064003013, 0.10362795210928588, 0.2916053364191392},
			[3]float64{19.81666556368491, 3.2819916051383657, 10.342617184831049}},
		{20261213,
			[3]float64{0.2837332140993495, 0.2860376155265343, 0.5249057924894922},
			[3]float64{10.011077262461267, 10.107750025218383, 22.32726489034616}},
	}
	for _, c := range cases {
		r := NewPythonRandom(c.seed)
		for i, want := range c.randoms {
			if got := r.Float64(); got != want {
				t.Fatalf("seed %d random()[%d]: got %.17g, want %.17g (bit-exact)", c.seed, i, got, want)
			}
		}
		r2 := NewPythonRandom(c.seed)
		for i, want := range c.expovars {
			got := r2.Expovariate(1.0 / 30.0)
			// expovariate goes through math.Log; Go's pure-Go log and
			// CPython's C-library log may differ by 1 ulp, so compare
			// with a 1e-12 relative tolerance instead of bit equality.
			if !relClose(got, want, 1e-12) {
				t.Fatalf("seed %d expovariate()[%d]: got %.17g, want %.17g", c.seed, i, got, want)
			}
		}
	}
}

// TestSimulationStepAgreesWithImplementation mirrors
// test_lwma.py::test_simulation_step_agrees_with_implementation: the
// simulation's float t_avg + integer step must equal the consensus
// LWMATarget on 200 deterministic pseudo-random integer windows.
func TestSimulationStepAgreesWithImplementation(t *testing.T) {
	rng := NewPythonRandom(20261208)
	for i := 0; i < 200; i++ {
		windowInt := make([]int64, 60)
		windowFloat := make([]float64, 60)
		for j := range windowInt {
			v := int64(rng.Float64() * 251) // 0..250, deterministic
			windowInt[j] = v
			windowFloat[j] = float64(v)
		}
		var prev *big.Int
		switch i % 6 {
		case 0:
			prev = big.NewInt(1)
		case 1:
			prev = big.NewInt(2)
		case 2:
			prev = big.NewInt(100)
		case 3:
			prev = new(big.Int).Set(tInit)
		case 4:
			prev = new(big.Int).Lsh(big.NewInt(1), 227)
		default:
			prev = new(big.Int).Set(tMax)
		}
		tAvg := lwmaTAvgFloat(windowFloat)
		gotImpl, err := LWMATarget(windowInt, prev)
		if err != nil {
			t.Fatal(err)
		}
		gotSim := lwmaStepFromTAvg(tAvg, prev)
		if gotImpl.Cmp(gotSim) != 0 {
			t.Fatalf("window %d: impl %s != sim %s (t_avg %d)", i, gotImpl.String(), gotSim.String(), tAvg)
		}
		// And the float t_avg must equal the integer t_avg.
		tAvgInt, err := TAvg(windowInt)
		if err != nil {
			t.Fatal(err)
		}
		if tAvg != tAvgInt {
			t.Fatalf("window %d: float t_avg %d != int t_avg %d", i, tAvg, tAvgInt)
		}
	}
}

func TestSCDeterministicIs34(t *testing.T) {
	if got := SCDeterministic(); got != 34 {
		t.Fatalf("SC deterministic: got %d, want 34", got)
	}
}

// TestRunAllMatchesPython runs the full Monte Carlo (1,000 trials per
// scenario, seed 20261208) and compares every key number against the
// Python results JSON. Integer medians/counts must match exactly;
// continuous summaries within 1e-9 relative (the engines consume the
// identical MT stream; remaining differences are at most 1-ulp log
// effects and sd rounding).
func TestRunAllMatchesPython(t *testing.T) {
	res := RunAll(Seed, Trials)
	t.Logf("S-A blocks_to_expected median=%.0f mean=%.3f max=%.0f; stability median=%.4f",
		res.SA.BlocksToExpectedInRange.Median, res.SA.BlocksToExpectedInRange.Mean,
		res.SA.BlocksToExpectedInRange.Max, res.SA.StabilityNext30FractionInRange.Median)
	t.Logf("S-B wall median=%.3f mean=%.3f; F156-60 ratio median=%.6f; F156-40 ratio median=%.6f",
		res.SB.WallToRecoveryS.Median, res.SB.WallToRecoveryS.Mean,
		res.F156["f156_attacker_60pct"].Ratio.Median, res.F156["f156_attacker_40pct"].Ratio.Median)

	// S-A.
	sa := res.SA
	if !sa.Pass {
		t.Fatal("S-A pass: got false, want true")
	}
	if sa.BlocksToTAvgInRange.Median != 1.0 || sa.BlocksToTAvgInRange.Max != 1.0 {
		t.Fatalf("S-A t_avg pull-back: median %.0f max %.0f, want 1/1",
			sa.BlocksToTAvgInRange.Median, sa.BlocksToTAvgInRange.Max)
	}
	checkSummary(t, "S-A blocks_to_expected", sa.BlocksToExpectedInRange,
		12.479, 12.0, 3.932118894438468, 5.0, 26.0, 1e-9)
	checkSummary(t, "S-A wall_to_expected", sa.WallToExpectedInRangeS,
		42.94233696154518, 39.30683368859718, 19.461650023402417, 6.0310297191823405, 155.1766646898054, 1e-9)
	if !relClose(sa.WallToTAvgInRangeS.Median, 0.7470324683388458, 1e-9) {
		t.Fatalf("S-A wall_to_tavg median: got %.15g, want 0.7470324683388458", sa.WallToTAvgInRangeS.Median)
	}
	checkSummary(t, "S-A stability_next30", sa.StabilityNext30FractionInRange,
		0.2563666666666667, 0.23333333333333334, 0.12915760828452102, 0.1, 1.0, 1e-9)
	checkSummary(t, "S-A end_target_ratio", sa.EndTargetRatioAtRecovery,
		0.06064044594779964, 0.06048511604938272, 0.007615103859640151, 0.04281481481481481, 0.07487420681481481, 1e-9)
	checkSummary(t, "S-A end_target_ratio_after_stability", sa.EndTargetRatioAfterStability30,
		1.4828679393064932, 0.5203039030362357, 2.5249307635278204, 0.025773560326924384, 16.0, 1e-9)
	if sa.FracBlocksToExpectedGt60 != 0.0 || sa.FracWallToExpectedGt1800s != 0.0 {
		t.Fatalf("S-A fracs: gt60 %g gt1800s %g, want 0/0", sa.FracBlocksToExpectedGt60, sa.FracWallToExpectedGt1800s)
	}

	// S-B.
	sb := res.SB
	if !sb.Pass {
		t.Fatal("S-B pass: got false, want true")
	}
	checkSummary(t, "S-B blocks_to_recovery", sb.BlocksToRecovery,
		9.645, 10.0, 1.093149120660123, 7.0, 14.0, 1e-9)
	checkSummary(t, "S-B wall_to_recovery", sb.WallToRecoveryS,
		4100.398787910991, 3747.389779890973, 1747.592835540542, 1319.2470297907532, 15619.63796337292, 1e-9)
	if sb.FracWallGt24h != 0.0 {
		t.Fatalf("S-B frac>24h: got %g, want 0", sb.FracWallGt24h)
	}
	if !relClose(sb.FracWallGt1h, 0.543, 1e-12) {
		t.Fatalf("S-B frac>1h: got %g, want 0.543", sb.FracWallGt1h)
	}

	// S-C.
	sc := res.SC
	if !sc.Pass {
		t.Fatal("S-C pass: got false, want true")
	}
	checkSummary(t, "S-C t_avg", sc.TAvg,
		34.446, 34.0, 4.195364584872213, 21.0, 49.0, 1e-9)
	if sc.DeterministicTAvg != 34 {
		t.Fatalf("S-C deterministic: got %d, want 34", sc.DeterministicTAvg)
	}
	if !relClose(sc.MeanDeviationFrom34, 0.01311764705882347, 1e-9) {
		t.Fatalf("S-C mean deviation: got %.15g, want 0.01311764705882347", sc.MeanDeviationFrom34)
	}
	if !relClose(sc.FracDeviationGt10pct, 0.423, 1e-12) {
		t.Fatalf("S-C frac_dev: got %g, want 0.423", sc.FracDeviationGt10pct)
	}
	if !relClose(sc.FracTAvgEq34, 0.088, 1e-12) {
		t.Fatalf("S-C frac_eq_34: got %g, want 0.088", sc.FracTAvgEq34)
	}

	// F156-60.
	f60 := res.F156["f156_attacker_60pct"]
	if !f60.Pass {
		t.Fatal("F156-60 pass: got false, want true")
	}
	checkSummary(t, "F156-60 ratio", f60.Ratio,
		1.523738179367724, 1.4997625035302602, 0.22892927303074706, 1.0091495076090153, 2.5058505669934674, 1e-9)
	if f60.EndOvertakeTrials != 1000 || f60.LeadChangeReovertakeTrials != 650 {
		t.Fatalf("F156-60 overtake: end %d re %d, want 1000/650", f60.EndOvertakeTrials, f60.LeadChangeReovertakeTrials)
	}
	checkSummary(t, "F156-60 attacker_blocks", f60.AttackerBlocks,
		1099.934, 1101.0, 40.90248945968937, 932.0, 1243.0, 1e-9)
	checkSummary(t, "F156-60 honest_blocks", f60.HonestBlocks,
		48.118, 48.0, 6.701050365427796, 30.0, 67.0, 1e-9)
	if f60.ClimbToCapBlock == nil {
		t.Fatal("F156-60 climb_to_cap: got nil summary, want all-7.0")
	}
	checkSummary(t, "F156-60 climb_to_cap", *f60.ClimbToCapBlock,
		7.0, 7.0, 0.0, 7.0, 7.0, 1e-12)
	if f60.ClimbToCapMissingTrials != 0 {
		t.Fatalf("F156-60 climb missing: got %d, want 0", f60.ClimbToCapMissingTrials)
	}
	checkSummary(t, "F156-60 max_ratio", f60.MaxRatio,
		3.605480632913206, 3.023858493892476, 2.128664110851128, 1.0206517728758187, 15.050517009804025, 1e-9)

	// F156-40.
	f40 := res.F156["f156_attacker_40pct"]
	if !f40.Pass {
		t.Fatal("F156-40 pass: got false, want true")
	}
	checkSummary(t, "F156-40 ratio", f40.Ratio,
		0.676188855287783, 0.6666416773986656, 0.09003053417753747, 0.46476682866480024, 1.084385771037584, 1e-9)
	if f40.EndOvertakeTrials != 2 || f40.LeadChangeReovertakeTrials != 528 {
		t.Fatalf("F156-40 overtake: end %d re %d, want 2/528", f40.EndOvertakeTrials, f40.LeadChangeReovertakeTrials)
	}
	checkSummary(t, "F156-40 attacker_blocks", f40.AttackerBlocks,
		718.0, 718.5, 37.244516374897394, 597.0, 823.0, 1e-9)
	checkSummary(t, "F156-40 honest_blocks", f40.HonestBlocks,
		72.008, 72.0, 8.515746356016013, 47.0, 105.0, 1e-9)
	if f40.ClimbToCapBlock == nil {
		t.Fatal("F156-40 climb_to_cap: got nil summary, want all-7.0")
	}
	if f40.ClimbToCapBlock.Median != 7.0 || f40.ClimbToCapBlock.Mean != 7.0 {
		t.Fatalf("F156-40 climb: median %.0f mean %.3f, want 7/7",
			f40.ClimbToCapBlock.Median, f40.ClimbToCapBlock.Mean)
	}
	if f40.ClimbToCapMissingTrials != 0 {
		t.Fatalf("F156-40 climb missing: got %d, want 0", f40.ClimbToCapMissingTrials)
	}

	// F156-40 control (no manipulation).
	f40c := res.F156["f156_attacker_40pct_no_manipulation_control"]
	checkSummary(t, "F156-40-control ratio", f40c.Ratio,
		0.6819595569294319, 0.6714285714285714, 0.13858138559884076, 0.3384615384615385, 1.3541666666666667, 1e-9)
	if f40c.EndOvertakeTrials != 15 {
		t.Fatalf("F156-40-control end overtake: got %d, want 15", f40c.EndOvertakeTrials)
	}
	if f40c.Manipulated {
		t.Fatal("F156-40-control manipulated: got true, want false")
	}
	if f40c.ClimbToCapBlock != nil {
		t.Fatalf("F156-40-control climb: got summary, want nil (0/1000 reached cap)")
	}
	if f40c.ClimbToCapMissingTrials != 1000 {
		t.Fatalf("F156-40-control climb missing: got %d, want 1000", f40c.ClimbToCapMissingTrials)
	}
}

// TestRunSALongWindowMatchesPython runs the S-A long-window simulation
// (1,000 trials, 300 blocks, seed 20261208 offset 5) and compares the key
// numbers against sa_long_window_results.json.
func TestRunSALongWindowMatchesPython(t *testing.T) {
	res := RunSALongWindow(Seed, Trials, LongWindowBlocks)
	t.Logf("long-window: frac300 median=%.4f mean=%.4f; to30 achieved=%d/1000 median=%.0f; longest median=%.0f",
		res.FractionInRange300.Median, res.FractionInRange300.Mean,
		res.BlocksTo30ConsecutiveAchieved, res.BlocksTo30Consecutive.Median,
		res.LongestRunInRange300.Median)
	checkSummary(t, "LW blocks_to_expected", res.BlocksToExpectedInRange,
		12.477, 12.0, 4.002183279161513, 5.0, 26.0, 1e-9)
	checkSummary(t, "LW fraction_in_range_30", res.FractionInRange30,
		0.25526666666666664, 0.23333333333333334, 0.12213397015845619, 0.1, 1.0, 1e-9)
	checkSummary(t, "LW fraction_in_range_60", res.FractionInRange60,
		0.29433333333333334, 0.26666666666666666, 0.15949259822602707, 0.06666666666666667, 0.9833333333333333, 1e-9)
	checkSummary(t, "LW fraction_in_range_120", res.FractionInRange120,
		0.3571, 0.3333333333333333, 0.1697113759036533, 0.06666666666666667, 0.9166666666666666, 1e-9)
	checkSummary(t, "LW fraction_in_range_300", res.FractionInRange300,
		0.41468, 0.41333333333333333, 0.13358795621029781, 0.07666666666666666, 0.88, 1e-9)
	checkSummary(t, "LW longest_run", res.LongestRunInRange300,
		40.173, 36.0, 24.930003429602653, 3.0, 195.0, 1e-9)
	if res.BlocksTo30ConsecutiveAchieved != 631 || res.NeverWithin300Trials != 369 {
		t.Fatalf("LW to30: achieved %d never %d, want 631/369",
			res.BlocksTo30ConsecutiveAchieved, res.NeverWithin300Trials)
	}
	if res.BlocksTo30Consecutive.N != 631 {
		t.Fatalf("LW to30 summary n: got %d, want 631", res.BlocksTo30Consecutive.N)
	}
	if !relClose(res.BlocksTo30Consecutive.Median, 150.0, 1e-12) ||
		!relClose(res.BlocksTo30Consecutive.Mean, 159.15372424722662, 1e-9) ||
		!relClose(res.BlocksTo30Consecutive.P90, 264.0, 1e-12) {
		t.Fatalf("LW to30: median %.4f mean %.6f p90 %.4f, want 150/159.15372424722662/264",
			res.BlocksTo30Consecutive.Median, res.BlocksTo30Consecutive.Mean, res.BlocksTo30Consecutive.P90)
	}
	if !relClose(res.FracLongestRunGe30, 0.631, 1e-12) ||
		!relClose(res.FracLongestRunGe60, 0.179, 1e-12) ||
		!relClose(res.FracLongestRunGe120, 0.009, 1e-12) {
		t.Fatalf("LW frac longest: ge30 %g ge60 %g ge120 %g, want 0.631/0.179/0.009",
			res.FracLongestRunGe30, res.FracLongestRunGe60, res.FracLongestRunGe120)
	}
	checkSummary(t, "LW reversals_300", res.TargetDirectionReversals300,
		17.418, 17.0, 2.7815959447770267, 11.0, 31.0, 1e-9)
	checkSummary(t, "LW crossings_300", res.ETRangeCrossings300,
		25.491, 26.0, 3.7852237714565833, 10.0, 35.0, 1e-9)
	checkSummary(t, "LW target_max_min_ratio_300", res.TargetMaxMinRatio300,
		1442.2433546790992, 250.91239895449513, 3657.3861541122637, 10.376904563870568, 44677.20563771214, 1e-9)
	// Segments: fraction + target max/min ratio medians.
	segWant := [3][2]float64{
		{0.31, 119.34186575645754},
		{0.44, 43.512259434852936},
		{0.44, 40.73343093643834},
	}
	for i, w := range segWant {
		if !relClose(res.Segments[i].FractionInRange.Median, w[0], 1e-9) {
			t.Fatalf("LW segment %d fraction median: got %.15g, want %.15g", i+1, res.Segments[i].FractionInRange.Median, w[0])
		}
		if !relClose(res.Segments[i].TargetMaxMinRatio.Median, w[1], 1e-9) {
			t.Fatalf("LW segment %d max/min median: got %.15g, want %.15g", i+1, res.Segments[i].TargetMaxMinRatio.Median, w[1])
		}
		if res.Segments[i].Blocks != [2]int{i*100 + 1, (i + 1) * 100} {
			t.Fatalf("LW segment %d blocks: got %v", i+1, res.Segments[i].Blocks)
		}
	}
}
