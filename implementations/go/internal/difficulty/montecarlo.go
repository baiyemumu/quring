// LWMA Monte Carlo simulation engine (F246, draft v7.16 §14.3 S-A–S-D,
// §15.7 15-9 ⑪).
//
// Python counterpart: qam_node/difficulty/monte_carlo/simulate.py
// (+ run_monte_carlo.py / run_sa_long_window.py). This file is a faithful
// port: same draw order, same per-scenario seed offsets, same LWMA
// recurrence, same summary statistics. Results are "simulation results,
// not mainnet measurements" — the same caveat as the Python side.
//
// Randomness — CPython Mersenne Twister, reproduced bit-for-bit:
//
// Python's random.Random(seed) is MT19937 seeded via init_by_array with
// the seed's little-endian 32-bit words, and random() is
// (genrand_uint32()>>5)*2^26 + (genrand_uint32()>>6), all over 2^53.
// expovariate(lambd) is -log(1.0 - random())/lambd. This file implements
// exactly that (mt19937 + PythonRandom), verified against CPython output
// for seeds 20261208..20261213 in montecarlo_test.go. Consequence: with
// the same seed (20261208) and the same draw order, the Go engine consumes
// the identical uniform stream as the Python engine, so per-trial results
// agree up to at most 1-ulp differences in math.Log (Go's pure-Go log vs
// the C library log CPython uses); a 1-ulp difference can only flip an
// integer t_avg floor when the weighted sum sits within ~1e-11 of an
// integer boundary, which did not occur in the 1,000-trial runs
// (see the comparison table in LANE2-2-REPORT.md).
//
// Go's math/rand was NOT used: its stream is not MT19937 and cannot
// reproduce CPython's draws. Seeds are the same values as Python
// (SEED = 20261208, per-scenario offsets 0..5); no separate seed system
// was introduced.
//
// The LWMA step used here is the same integer step as lwma.go
// (pre-F322 step, see lwmaStepFromTAvg); only the t_avg input is float64
// solve times, exactly as Python's simulate.lwma_tavg does. Chain time
// is float64 seconds; on-chain timestamps are whole seconds, so each
// block differs by < 1 s — no effect on distribution conclusions
// (Python README §model).
package difficulty

import (
	"math"
	"math/big"
	"sort"
)

// ---------------------------------------------------------------------------
// Fixed parameters (written into the Python results JSON; changing any
// value changes the simulation calibre — keep in sync with simulate.py).
// ---------------------------------------------------------------------------

const (
	// Seed is the fixed Monte Carlo seed (F246).
	Seed = 20261208
	// Trials is the F246 minimum: >= 1,000 trials per scenario.
	Trials = 1000
	// TargetTimeSeconds is T_target = 30 s.
	TargetTimeSeconds = 30.0
	// HashrateFounder is the founder's 4x V100 measured mean (draft §3.6).
	HashrateFounder = 143_433_000.0
	// HashrateE9Pro is one E9 Pro, 3.68 GH/s.
	HashrateE9Pro = 3_680_000_000.0
	// HashrateTotalSA is founder + E9 (S-A post-step total).
	HashrateTotalSA = HashrateFounder + HashrateE9Pro
	// HashrateTotalF156 is 2^32/30: total hashrate giving 30 s/block (v79).
	HashrateTotalF156 = 4294967296.0 / 30.0
	// F156WindowSeconds is the F156 comparison window T = 3600 s.
	F156WindowSeconds = 3600.0
	// LongWindowBlocks is the S-A long-window length (F294/T10).
	LongWindowBlocks = 300

	// Seed offsets: one independent stream per scenario.
	seedOffsetSASB          = 0
	seedOffsetSC            = 1
	seedOffsetF15660        = 2
	seedOffsetF15640        = 3
	seedOffsetF15640Control = 4
	seedOffsetSALongWindow  = 5
)

// ---------------------------------------------------------------------------
// MT19937, byte-compatible with CPython's random.Random.
// ---------------------------------------------------------------------------

const (
	mtN         = 624
	mtM         = 397
	mtMatrixA   = 0x9908b0df
	mtUpperMask = 0x80000000
	mtLowerMask = 0x7fffffff
)

type mt19937 struct {
	mt  [mtN]uint32
	idx int // next word to output; >= mtN means twist first
}

func (m *mt19937) initGenrand(s uint32) {
	m.mt[0] = s
	for i := 1; i < mtN; i++ {
		m.mt[i] = 1812433253*(m.mt[i-1]^(m.mt[i-1]>>30)) + uint32(i)
	}
	m.idx = mtN
}

// initByArray is the reference MT19937 init_by_array, as used by CPython's
// _randommodule.c (init_by_array(init_key, key_length)). Arithmetic is
// mod 2^32 throughout (Go uint32 wraps).
func (m *mt19937) initByArray(key []uint32) {
	m.initGenrand(19650218)
	i, j := 1, 0
	k := mtN
	if len(key) > k {
		k = len(key)
	}
	for ; k > 0; k-- {
		m.mt[i] = (m.mt[i] ^ ((m.mt[i-1] ^ (m.mt[i-1] >> 30)) * 1664525)) + key[j] + uint32(j)
		i++
		j++
		if i >= mtN {
			m.mt[0] = m.mt[mtN-1]
			i = 1
		}
		if len(key) > 0 && j >= len(key) {
			j = 0
		}
	}
	for k := mtN - 1; k > 0; k-- {
		m.mt[i] = (m.mt[i] ^ ((m.mt[i-1] ^ (m.mt[i-1] >> 30)) * 1566083941)) - uint32(i)
		i++
		if i >= mtN {
			m.mt[0] = m.mt[mtN-1]
			i = 1
		}
	}
	m.mt[0] = 0x80000000
}

func (m *mt19937) twist() {
	for i := 0; i < mtN; i++ {
		y := (m.mt[i] & mtUpperMask) | (m.mt[(i+1)%mtN] & mtLowerMask)
		m.mt[i] = m.mt[(i+mtM)%mtN] ^ (y >> 1)
		if y&1 != 0 {
			m.mt[i] ^= mtMatrixA
		}
	}
	m.idx = 0
}

// uint32 returns one tempered MT19937 output word (genrand_uint32).
func (m *mt19937) uint32() uint32 {
	if m.idx >= mtN {
		m.twist()
	}
	y := m.mt[m.idx]
	m.idx++
	y ^= y >> 11
	y ^= (y << 7) & 0x9d2c5680
	y ^= (y << 15) & 0xefc60000
	y ^= y >> 18
	return y
}

// ---------------------------------------------------------------------------
// PythonRandom: CPython random.Random surface used by simulate.py.
// ---------------------------------------------------------------------------

// PythonRandom reproduces CPython random.Random for the methods the
// simulation uses: random() and expovariate(). Seeding follows CPython
// version-2 int seeding: the seed's little-endian bytes grouped into
// uint32 words (for seeds < 2^32 this is a single word equal to the seed).
type PythonRandom struct {
	mt *mt19937
}

// NewPythonRandom returns a stream seeded exactly like
// random.Random(seed) in CPython.
func NewPythonRandom(seed int64) *PythonRandom {
	var key []uint32
	if seed == 0 {
		key = []uint32{0}
	} else {
		u := uint64(seed)
		for u > 0 {
			key = append(key, uint32(u&0xffffffff))
			u >>= 32
		}
	}
	m := &mt19937{}
	m.initByArray(key)
	return &PythonRandom{mt: m}
}

// Float64 reproduces CPython random(): (a*2^26 + b) / 2^53 where
// a = genrand_uint32()>>5, b = genrand_uint32()>>6. In [0, 1).
func (r *PythonRandom) Float64() float64 {
	a := r.mt.uint32() >> 5
	b := r.mt.uint32() >> 6
	return (float64(a)*67108864.0 + float64(b)) / 9007199254740992.0
}

// Expovariate reproduces CPython random.expovariate(lambd):
// -log(1.0 - random()) / lambd.
func (r *PythonRandom) Expovariate(lambd float64) float64 {
	return -math.Log(1.0-r.Float64()) / lambd
}

// ---------------------------------------------------------------------------
// LWMA recurrence, simulation side (float solve times, integer step).
// ---------------------------------------------------------------------------

func clampFloatSolveTime(s float64) float64 {
	if s < ClampMinSeconds {
		return ClampMinSeconds
	}
	if s > ClampMaxSeconds {
		return ClampMaxSeconds
	}
	return s
}

// lwmaTAvgFloat is simulate.lwma_tavg: t_avg = floor(sum(i*s_i)/1830)
// over continuous solve times, i = 1 oldest .. 60 newest.
func lwmaTAvgFloat(solveTimes []float64) int64 {
	if len(solveTimes) != Window {
		panic("difficulty: LWMA window must be 60 solve times")
	}
	total := 0.0
	for i, s := range solveTimes {
		total += float64(i+1) * clampFloatSolveTime(s)
	}
	return int64(math.Floor(total / WeightSum))
}

// lwmaStepFromTAvg is simulate.lwma_step_from_tavg — the PRE-F322
// consensus step (scale prev target by floored t_avg), kept simulation-
// only so the recorded Monte Carlo results stay reproducible. Consensus
// moved to the F322 mean-target single-floor form (lwma.go); S-A/S-B/S-C
// Monte Carlo must be re-run under the new rule before these simulation
// numbers are cited again (draft v7.25 F322 todo).
func lwmaStepFromTAvg(tAvg int64, prevTarget *big.Int) *big.Int {
	raw := new(big.Int).Mul(prevTarget, big.NewInt(tAvg))
	raw.Quo(raw, big.NewInt(BlockTimeTargetSeconds))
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

// intDivToFloat64 returns float64(num/den) correctly rounded: the exact
// integer quotient is computed at 256-bit precision and then rounded once
// to float64, matching CPython's long_true_divide.
func intDivToFloat64(num, den *big.Int) float64 {
	if den == nil || den.Sign() == 0 {
		return 0
	}
	q := new(big.Float).SetPrec(256).SetInt(num)
	d := new(big.Float).SetPrec(256).SetInt(den)
	q.Quo(q, d)
	f, _ := q.Float64()
	return f
}

// ExpectedBlockTime returns the expected solve time in seconds for a
// target at hashrate H: (2^256/target)/H. Simulation helper, NOT consensus
// arithmetic: the quotient 2^256/target is a correctly-rounded float64
// division of the exact integers (see intDivToFloat64), and the final
// division by H is one correctly-rounded float64 division, as in Python's
// simulate.expected_block_time. It lives in this file (not lwma.go) so
// that lwma.go stays integer-only.
func ExpectedBlockTime(target *big.Int, hashrate float64) float64 {
	q := intDivToFloat64(two256, target)
	return q / hashrate
}

// workOfTargetFloat returns float64 chainwork of one block, as Python's
// int/int true division (correctly rounded), for ratio computation.
func chainworkRatio(att, hon *big.Int) float64 {
	return intDivToFloat64(att, hon)
}

// ---------------------------------------------------------------------------
// Summary statistics (mirroring simulate.summarize / percentile).
// ---------------------------------------------------------------------------

// Summary is simulate.summarize output: n / mean / median / sd
// (population) / min / max / p5 / p90 / p95. Empty input yields N = 0 and
// zero values (Python would emit nulls for the numeric fields; Go tests
// only summarize non-empty columns, except the F156 climb column, which
// is handled with a *Summary pointer in F156Stats).
type Summary struct {
	N      int
	Mean   float64
	Median float64
	SD     float64
	Min    float64
	Max    float64
	P5     float64
	P90    float64
	P95    float64
}

// Summarize computes a Summary over values. Mean is computed exactly
// (big.Rat sum of the exact float64 values, as Python's statistics.mean
// does with Fractions); SD is the population standard deviation.
func Summarize(values []float64) Summary {
	if len(values) == 0 {
		return Summary{N: 0}
	}
	s := sort.Float64Slice(append([]float64(nil), values...))
	sort.Sort(s)
	// Exact mean.
	sum := new(big.Rat)
	for _, v := range values {
		sum.Add(sum, new(big.Rat).SetFloat64(v))
	}
	meanRat := new(big.Rat).Quo(sum, big.NewRat(int64(len(values)), 1))
	mean, _ := meanRat.Float64()
	// Population SD (two-pass, float64; agrees with Python to ~1e-12 rel).
	var ss float64
	for _, v := range values {
		d := v - mean
		ss += d * d
	}
	sd := math.Sqrt(ss / float64(len(values)))
	median := percentileOf(s, 0.5)
	return Summary{
		N:      len(values),
		Mean:   mean,
		Median: median,
		SD:     sd,
		Min:    s[0],
		Max:    s[len(s)-1],
		P5:     percentileOf(s, 0.05),
		P90:    percentileOf(s, 0.90),
		P95:    percentileOf(s, 0.95),
	}
}

// percentileOf is simulate.percentile: linear interpolation on sorted
// values; input must already be sorted.
func percentileOf(sortedValues []float64, q float64) float64 {
	if len(sortedValues) == 0 {
		return 0
	}
	if len(sortedValues) == 1 {
		return sortedValues[0]
	}
	pos := float64(len(sortedValues)-1) * q
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sortedValues[lo]
	}
	frac := pos - float64(lo)
	return sortedValues[lo]*(1.0-frac) + sortedValues[hi]*frac
}

// medianOf is statistics.median on a slice (does not mutate the input).
func medianOf(values []float64) float64 {
	if len(values) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	return percentileOf(s, 0.5)
}

// ---------------------------------------------------------------------------
// S-A / S-B (chained: S-B starts at each S-A trial's E[T] pull-back point).
// ---------------------------------------------------------------------------

// SAResult is one simulate_sa_sb trial (S-A fields + chained S-B fields).
type SAResult struct {
	BlocksToTAvgInRange            int
	WallToTAvgInRangeS             float64
	BlocksToExpectedInRange        int
	WallToExpectedInRangeS         float64
	RealizedTrailing10MeanAtRecovS float64
	StabilityNext30InRange         int
	StabilityNext30Total           int
	EndTarget                      *big.Int
	EndTargetAfterStability        *big.Int
	SBBlocksToRecovery             int
	SBWallToRecoveryS              float64
	SBRecovered                    bool
}

// SimulateSASB runs one S-A + S-B chained trial on rng, consuming draws in
// exactly the order simulate.simulate_sa_sb does: 60 frozen-window draws,
// then one draw per S-A block until E[T] pull-back, then 30 stability
// draws on copies, then S-B draws from the pull-back snapshot.
func SimulateSASB(rng *PythonRandom) SAResult {
	window := make([]float64, 0, Window)
	for i := 0; i < Window; i++ {
		window = append(window, rng.Expovariate(1.0/TargetTimeSeconds))
	}
	target := copyBig(TargetInitial)
	wall := 0.0
	var blocksTAvg, blocksExp *int
	var wallTAvg, wallExp *float64
	var realized10 *float64
	stabilityInRange, stabilityTotal := 0, 0
	var snapshotWindow []float64
	var snapshotTarget, endAfterStability *big.Int
	trailing10 := make([]float64, 0, 10)
	for block := 1; block <= 300; block++ {
		mean := ExpectedBlockTime(target, HashrateTotalSA)
		dt := rng.Expovariate(1.0 / mean)
		wall += dt
		window = append(window, dt)
		window = window[1:]
		trailing10 = append(trailing10, dt)
		if len(trailing10) > 10 {
			trailing10 = trailing10[1:]
		}
		tAvg := lwmaTAvgFloat(window)
		target = lwmaStepFromTAvg(tAvg, target)
		meanNext := ExpectedBlockTime(target, HashrateTotalSA)
		if blocksTAvg == nil && tAvg >= 15 && tAvg <= 60 {
			b, w := block, wall
			blocksTAvg, wallTAvg = &b, &w
		}
		if blocksExp == nil && meanNext >= 15 && meanNext <= 60 {
			b, w := block, wall
			blocksExp, wallExp = &b, &w
			sum := 0.0
			for _, d := range trailing10 {
				sum += d
			}
			m := sum / float64(len(trailing10))
			realized10 = &m
			snapshotWindow = append([]float64(nil), window...)
			snapshotTarget = copyBig(target)
			// Stability observation on copies (30 blocks, same stream).
			wCopy := append([]float64(nil), window...)
			tCopy := copyBig(target)
			for i := 0; i < 30; i++ {
				m2 := ExpectedBlockTime(tCopy, HashrateTotalSA)
				d2 := rng.Expovariate(1.0 / m2)
				wCopy = append(wCopy, d2)
				wCopy = wCopy[1:]
				t2 := lwmaTAvgFloat(wCopy)
				tCopy = lwmaStepFromTAvg(t2, tCopy)
				m2Next := ExpectedBlockTime(tCopy, HashrateTotalSA)
				stabilityTotal++
				if m2Next >= 15 && m2Next <= 60 {
					stabilityInRange++
				}
			}
			endAfterStability = tCopy
			break
		}
	}
	if snapshotWindow == nil || snapshotTarget == nil {
		panic("difficulty: S-A did not pull back within 300 blocks")
	}
	res := SAResult{
		BlocksToTAvgInRange:            derefInt(blocksTAvg),
		WallToTAvgInRangeS:             derefFloat(wallTAvg),
		BlocksToExpectedInRange:        derefInt(blocksExp),
		WallToExpectedInRangeS:         derefFloat(wallExp),
		RealizedTrailing10MeanAtRecovS: derefFloat(realized10),
		StabilityNext30InRange:         stabilityInRange,
		StabilityNext30Total:           stabilityTotal,
		EndTarget:                      snapshotTarget,
		EndTargetAfterStability:        endAfterStability,
	}
	// S-B: from the S-A pull-back snapshot, ASIC leaves, founder only.
	window = append([]float64(nil), snapshotWindow...)
	target = copyBig(snapshotTarget)
	wallB := 0.0
	for block := 1; block <= 300; block++ {
		mean := ExpectedBlockTime(target, HashrateFounder)
		dt := rng.Expovariate(1.0 / mean)
		wallB += dt
		window = append(window, dt)
		window = window[1:]
		tAvg := lwmaTAvgFloat(window)
		target = lwmaStepFromTAvg(tAvg, target)
		meanNext := ExpectedBlockTime(target, HashrateFounder)
		if meanNext >= 15 && meanNext <= 60 {
			res.SBBlocksToRecovery = block
			res.SBWallToRecoveryS = wallB
			res.SBRecovered = true
			break
		}
	}
	if !res.SBRecovered {
		res.SBWallToRecoveryS = 0
	}
	return res
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func derefFloat(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

// ---------------------------------------------------------------------------
// S-C: one block's timestamp pushed to the +180 s clamp (newest, weight 60).
// ---------------------------------------------------------------------------

// SimulateSC runs one S-C trial, returning the consensus t_avg (int seconds).
func SimulateSC(rng *PythonRandom) int64 {
	solveTimes := make([]float64, 0, Window)
	for i := 0; i < 59; i++ {
		solveTimes = append(solveTimes, rng.Expovariate(1.0/TargetTimeSeconds))
	}
	solveTimes = append(solveTimes, 180.0)
	return lwmaTAvgFloat(solveTimes)
}

// SCDeterministic is the S-C deterministic check: 59 blocks at exactly
// 30 s + 1 block at 180 s -> t_avg = 34 s (draft §14.3).
func SCDeterministic() int64 {
	solveTimes := make([]float64, Window)
	for i := 0; i < 59; i++ {
		solveTimes[i] = 30.0
	}
	solveTimes[59] = 180.0
	return lwmaTAvgFloat(solveTimes)
}

// ---------------------------------------------------------------------------
// F156: timestamp-manipulation chainwork-rate check.
// ---------------------------------------------------------------------------

type chainEvent struct {
	t  float64
	cw *big.Int
}

type chainSim struct {
	events     []chainEvent
	nBlocks    int
	climbToCap *int // block ordinal when target first hit 2^228, nil if never
}

func chainEvents(rng *PythonRandom, hashrate, claimedPerBlock, windowSeconds float64) chainSim {
	window := make([]float64, Window)
	for i := range window {
		window[i] = 30.0
	}
	target := copyBig(TargetInitial)
	t := 0.0
	cw := big.NewInt(0)
	var events []chainEvent
	nBlocks := 0
	var climb *int
	for {
		mean := ExpectedBlockTime(target, hashrate)
		dt := rng.Expovariate(1.0 / mean)
		if t+dt > windowSeconds {
			break
		}
		t += dt
		nBlocks++
		cw = new(big.Int).Add(cw, WorkOfTarget(target))
		events = append(events, chainEvent{t: t, cw: copyBig(cw)})
		window = append(window, claimedPerBlock)
		window = window[1:]
		tAvg := lwmaTAvgFloat(window)
		target = lwmaStepFromTAvg(tAvg, target)
		if climb == nil && target.Cmp(TargetMax) == 0 {
			c := nBlocks
			climb = &c
		}
	}
	return chainSim{events: events, nBlocks: nBlocks, climbToCap: climb}
}

// F156Result is one simulate_f156 trial.
type F156Result struct {
	ChainworkAttacker    *big.Int
	ChainworkHonest      *big.Int
	Ratio                float64
	EndOvertake          bool
	FirstReovertakeTimeS *float64
	MaxRatio             float64
	MaxRatioTimeS        *float64
	AttackerBlocks       int
	HonestBlocks         int
	ClimbToCapBlock      *int
}

// SimulateF156 runs one F156 trial. The attacker chain is simulated
// first, then the honest chain, on the same rng — the same draw order as
// Python's simulate_f156.
func SimulateF156(rng *PythonRandom, attackerShare float64, manipulated bool) F156Result {
	hAtt := attackerShare * HashrateTotalF156
	hHon := (1.0 - attackerShare) * HashrateTotalF156
	claimedAtt := 30.0
	if manipulated {
		claimedAtt = 180.0
	}
	att := chainEvents(rng, hAtt, claimedAtt, F156WindowSeconds)
	hon := chainEvents(rng, hHon, 30.0, F156WindowSeconds)
	cwAtt := big.NewInt(0)
	if len(att.events) > 0 {
		cwAtt = att.events[len(att.events)-1].cw
	}
	cwHon := big.NewInt(0)
	if len(hon.events) > 0 {
		cwHon = hon.events[len(hon.events)-1].cw
	}
	ratio := math.NaN()
	if cwHon.Sign() != 0 {
		ratio = chainworkRatio(cwAtt, cwHon)
	}
	// Merged timeline: honest-led flag, first re-overtake, max ratio.
	type mergedEvent struct {
		t    float64
		side byte // 'a' or 'h'
		cw   *big.Int
	}
	merged := make([]mergedEvent, 0, len(att.events)+len(hon.events))
	for _, e := range att.events {
		merged = append(merged, mergedEvent{t: e.t, side: 'a', cw: e.cw})
	}
	for _, e := range hon.events {
		merged = append(merged, mergedEvent{t: e.t, side: 'h', cw: e.cw})
	}
	// Python sorts by (t, side, cw) tuples; 'a' < 'h' on ties. sort.SliceStable
	// on t alone preserves insertion order (attacker events first), which
	// matches tuple order for equal timestamps.
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].t < merged[j].t })
	curAtt := big.NewInt(0)
	curHon := big.NewInt(0)
	honestHasLed := false
	var firstReovertake *float64
	maxRatio := 0.0
	var maxRatioTime *float64
	for _, e := range merged {
		if e.side == 'a' {
			curAtt = e.cw
		} else {
			curHon = e.cw
		}
		if curHon.Sign() > 0 {
			r := chainworkRatio(curAtt, curHon)
			if r > maxRatio {
				maxRatio = r
				mt := e.t
				maxRatioTime = &mt
			}
		}
		if curHon.Cmp(curAtt) > 0 {
			honestHasLed = true
		} else if honestHasLed && curAtt.Cmp(curHon) > 0 && firstReovertake == nil {
			ft := e.t
			firstReovertake = &ft
		}
	}
	return F156Result{
		ChainworkAttacker:    cwAtt,
		ChainworkHonest:      cwHon,
		Ratio:                ratio,
		EndOvertake:          cwAtt.Cmp(cwHon) > 0,
		FirstReovertakeTimeS: firstReovertake,
		MaxRatio:             maxRatio,
		MaxRatioTimeS:        maxRatioTime,
		AttackerBlocks:       att.nBlocks,
		HonestBlocks:         hon.nBlocks,
		ClimbToCapBlock:      att.climbToCap,
	}
}

// ---------------------------------------------------------------------------
// Full runs (port of simulate.run_all).
// ---------------------------------------------------------------------------

// SAStats is the S-A scenario summary (see run_monte_carlo.py build_results).
type SAStats struct {
	Trials                            int
	BlocksToTAvgInRange               Summary
	WallToTAvgInRangeS                Summary
	BlocksToExpectedInRange           Summary
	WallToExpectedInRangeS            Summary
	RealizedTrailing10MeanAtRecoveryS Summary
	StabilityNext30FractionInRange    Summary
	EndTargetRatioAtRecovery          Summary
	EndTargetRatioAfterStability30    Summary
	FracBlocksToExpectedGt60          float64
	FracWallToExpectedGt1800s         float64
	Pass                              bool
}

// SBStats is the S-B scenario summary.
type SBStats struct {
	Trials           int
	BlocksToRecovery Summary
	WallToRecoveryS  Summary
	FracWallGt24h    float64
	FracWallGt1h     float64
	Pass             bool
}

// SCStats is the S-C scenario summary.
type SCStats struct {
	Trials                int
	TAvg                  Summary
	DeterministicTAvg     int64
	ExpectedTAvg          int64
	MeanDeviationFrom34   float64
	MedianDeviationFrom34 float64
	FracDeviationGt10pct  float64
	FracTAvgEq34          float64
	Pass                  bool
}

// F156Stats is one F156 scenario summary.
type F156Stats struct {
	Trials                       int
	AttackerShare                float64
	Manipulated                  bool
	WindowSeconds                float64
	Ratio                        Summary
	ExpectedRatio                float64
	MedianDeviationFromExpected  float64
	FracRatioDeviationGt10pct    float64
	EndOvertakeTrials            int
	EndOvertakeFraction          float64
	LeadChangeReovertakeTrials   int
	LeadChangeReovertakeFraction float64
	FirstReovertakeTimeS         *Summary // nil when no trial re-overtook
	MaxRatio                     Summary
	AttackerBlocks               Summary
	HonestBlocks                 Summary
	ClimbToCapBlock              *Summary // nil when no trial reached the cap
	ClimbToCapMissingTrials      int
	Pass                         bool
}

// AllResults is simulate.run_all output.
type AllResults struct {
	SA   SAStats
	SB   SBStats
	SC   SCStats
	F156 map[string]F156Stats
}

// RunAll runs every scenario (seed 20261208, 1000 trials per scenario by
// default) and returns the summaries. Draw order and per-scenario streams
// match simulate.run_all exactly.
func RunAll(seed int64, trials int) AllResults {
	// S-A / S-B (chained).
	rngSA := NewPythonRandom(seed + seedOffsetSASB)
	saBTavg, saWTavg, saBExp, saWExp, saReal10, saStab := []float64{}, []float64{}, []float64{}, []float64{}, []float64{}, []float64{}
	sbB, sbW := []float64{}, []float64{}
	saEndTargets, saEndAfter := []float64{}, []float64{}
	maxBExp := 0
	maxSBW := 0.0
	for i := 0; i < trials; i++ {
		r := SimulateSASB(rngSA)
		saBTavg = append(saBTavg, float64(r.BlocksToTAvgInRange))
		saWTavg = append(saWTavg, r.WallToTAvgInRangeS)
		saBExp = append(saBExp, float64(r.BlocksToExpectedInRange))
		saWExp = append(saWExp, r.WallToExpectedInRangeS)
		saReal10 = append(saReal10, r.RealizedTrailing10MeanAtRecovS)
		frac := 0.0
		if r.StabilityNext30Total > 0 {
			frac = float64(r.StabilityNext30InRange) / float64(r.StabilityNext30Total)
		}
		saStab = append(saStab, frac)
		sbB = append(sbB, float64(r.SBBlocksToRecovery))
		sbW = append(sbW, r.SBWallToRecoveryS)
		saEndTargets = append(saEndTargets, bigRatioToFloat(r.EndTarget, TargetInitial))
		saEndAfter = append(saEndAfter, bigRatioToFloat(r.EndTargetAfterStability, TargetInitial))
		if r.BlocksToExpectedInRange > maxBExp {
			maxBExp = r.BlocksToExpectedInRange
		}
		if r.SBWallToRecoveryS > maxSBW {
			maxSBW = r.SBWallToRecoveryS
		}
	}
	fracGt60 := 0.0
	for _, x := range saBExp {
		if x > 60 {
			fracGt60++
		}
	}
	fracGt60 /= float64(trials)
	fracWgt1800 := 0.0
	for _, x := range saWExp {
		if x > 1800.0 {
			fracWgt1800++
		}
	}
	fracWgt1800 /= float64(trials)
	sa := SAStats{
		Trials:                            trials,
		BlocksToTAvgInRange:               Summarize(saBTavg),
		WallToTAvgInRangeS:                Summarize(saWTavg),
		BlocksToExpectedInRange:           Summarize(saBExp),
		WallToExpectedInRangeS:            Summarize(saWExp),
		RealizedTrailing10MeanAtRecoveryS: Summarize(saReal10),
		StabilityNext30FractionInRange:    Summarize(saStab),
		EndTargetRatioAtRecovery:          Summarize(saEndTargets),
		EndTargetRatioAfterStability30:    Summarize(saEndAfter),
		FracBlocksToExpectedGt60:          fracGt60,
		FracWallToExpectedGt1800s:         fracWgt1800,
		Pass:                              maxBExp <= 60,
	}
	fracGt24h, fracGt1h := 0.0, 0.0
	for _, x := range sbW {
		if x > 86400.0 {
			fracGt24h++
		}
		if x > 3600.0 {
			fracGt1h++
		}
	}
	sb := SBStats{
		Trials:           trials,
		BlocksToRecovery: Summarize(sbB),
		WallToRecoveryS:  Summarize(sbW),
		FracWallGt24h:    fracGt24h / float64(trials),
		FracWallGt1h:     fracGt1h / float64(trials),
		Pass:             maxSBW < 86400.0,
	}
	// S-C.
	rngSC := NewPythonRandom(seed + seedOffsetSC)
	scVals := []float64{}
	for i := 0; i < trials; i++ {
		scVals = append(scVals, float64(SimulateSC(rngSC)))
	}
	scDet := SCDeterministic()
	scMean := Summarize(scVals).Mean
	scMed := Summarize(scVals).Median
	fracDev := 0.0
	fracEq := 0.0
	for _, x := range scVals {
		if math.Abs(x-34)/34 > 0.1 {
			fracDev++
		}
		if x == 34 {
			fracEq++
		}
	}
	sc := SCStats{
		Trials:                trials,
		TAvg:                  Summarize(scVals),
		DeterministicTAvg:     scDet,
		ExpectedTAvg:          34,
		MeanDeviationFrom34:   (scMean - 34) / 34,
		MedianDeviationFrom34: (scMed - 34) / 34,
		FracDeviationGt10pct:  fracDev / float64(trials),
		FracTAvgEq34:          fracEq / float64(trials),
		Pass:                  math.Abs(scMean-34)/34 <= 0.10 && math.Abs(scMed-34)/34 <= 0.10,
	}
	// F156.
	f156 := map[string]F156Stats{}
	for _, cfg := range []struct {
		label string
		share float64
		off   int64
		man   bool
	}{
		{"f156_attacker_60pct", 0.6, seedOffsetF15660, true},
		{"f156_attacker_40pct", 0.4, seedOffsetF15640, true},
		{"f156_attacker_40pct_no_manipulation_control", 0.4, seedOffsetF15640Control, false},
	} {
		rngF := NewPythonRandom(seed + cfg.off)
		ratios, climbs, reTimes, maxRatios := []float64{}, []float64{}, []float64{}, []float64{}
		endOver, reCount := 0, 0
		nAtt, nHon := []float64{}, []float64{}
		climbMissing := 0
		for i := 0; i < trials; i++ {
			r := SimulateF156(rngF, cfg.share, cfg.man)
			ratios = append(ratios, r.Ratio)
			if r.ClimbToCapBlock != nil {
				climbs = append(climbs, float64(*r.ClimbToCapBlock))
			} else {
				climbMissing++
			}
			nAtt = append(nAtt, float64(r.AttackerBlocks))
			nHon = append(nHon, float64(r.HonestBlocks))
			if r.EndOvertake {
				endOver++
			}
			if r.FirstReovertakeTimeS != nil {
				reCount++
				reTimes = append(reTimes, *r.FirstReovertakeTimeS)
			}
			maxRatios = append(maxRatios, r.MaxRatio)
		}
		expected := cfg.share / (1.0 - cfg.share)
		med := medianOf(ratios)
		fracDev10 := 0.0
		for _, x := range ratios {
			if math.Abs(x-expected)/expected > 0.1 {
				fracDev10++
			}
		}
		entry := F156Stats{
			Trials:                       trials,
			AttackerShare:                cfg.share,
			Manipulated:                  cfg.man,
			WindowSeconds:                F156WindowSeconds,
			Ratio:                        Summarize(ratios),
			ExpectedRatio:                expected,
			MedianDeviationFromExpected:  (med - expected) / expected,
			FracRatioDeviationGt10pct:    fracDev10 / float64(trials),
			EndOvertakeTrials:            endOver,
			EndOvertakeFraction:          float64(endOver) / float64(trials),
			LeadChangeReovertakeTrials:   reCount,
			LeadChangeReovertakeFraction: float64(reCount) / float64(trials),
			MaxRatio:                     Summarize(maxRatios),
			AttackerBlocks:               Summarize(nAtt),
			HonestBlocks:                 Summarize(nHon),
			ClimbToCapMissingTrials:      climbMissing,
			Pass:                         math.Abs(med-expected)/expected <= 0.10,
		}
		if len(reTimes) > 0 {
			s := Summarize(reTimes)
			entry.FirstReovertakeTimeS = &s
		}
		if len(climbs) > 0 {
			s := Summarize(climbs)
			entry.ClimbToCapBlock = &s
		}
		f156[cfg.label] = entry
	}
	return AllResults{SA: sa, SB: sb, SC: sc, F156: f156}
}

// bigRatioToFloat returns float64(a/b), correctly rounded via 256-bit
// big.Float division (matches CPython int/int true division).
func bigRatioToFloat(a, b *big.Int) float64 {
	return intDivToFloat64(a, b)
}

// ---------------------------------------------------------------------------
// S-A long window (F294/T10, v7.14 §1.4; port of simulate_sa_long_window /
// run_sa_long_window). Read-only extension: same prefix, same LWMA rules,
// same hashrate, same stream — 300 further blocks from the pull-back point.
// "Steady" is still the draft definition (first 30 consecutive blocks
// with E[T] in [15, 60] s after pull-back); this code only measures it.
// ---------------------------------------------------------------------------

func longestRun(flags []bool) int {
	best, cur := 0, 0
	for _, f := range flags {
		if f {
			cur++
		} else {
			cur = 0
		}
		if cur > best {
			best = cur
		}
	}
	return best
}

func blocksToRun(flags []bool, runLen int) *int {
	cur := 0
	for i, f := range flags {
		if f {
			cur++
		} else {
			cur = 0
		}
		if cur >= runLen {
			b := i + 1
			return &b
		}
	}
	return nil
}

func directionReversals(values []*big.Int) int {
	prevSign := 0
	reversals := 0
	for i := 0; i+1 < len(values); i++ {
		d := new(big.Int).Sub(values[i+1], values[i])
		s := d.Sign()
		if s == 0 {
			continue
		}
		if prevSign != 0 && s != prevSign {
			reversals++
		}
		prevSign = s
	}
	return reversals
}

// LongWindowSegment is one 100-block segment summary (blocks are 1-based
// inclusive [start, end]).
type LongWindowSegment struct {
	Blocks                   [2]int
	FractionInRange          float64
	TargetMinRatio           float64
	TargetMaxRatio           float64
	TargetMaxMinRatio        float64
	ETMinS                   float64
	ETMaxS                   float64
	TargetDirectionReversals int
	ETRangeCrossings         int
}

func segmentStats(inRange []bool, targets []*big.Int, ets []float64, start, end int) LongWindowSegment {
	segFlags := inRange[start:end]
	segTargets := targets[start:end]
	segETs := ets[start:end]
	tMin := segTargets[0]
	tMax := segTargets[0]
	for _, t := range segTargets[1:] {
		if t.Cmp(tMin) < 0 {
			tMin = t
		}
		if t.Cmp(tMax) > 0 {
			tMax = t
		}
	}
	inCount := 0
	for _, f := range segFlags {
		if f {
			inCount++
		}
	}
	etMin, etMax := segETs[0], segETs[0]
	for _, e := range segETs[1:] {
		if e < etMin {
			etMin = e
		}
		if e > etMax {
			etMax = e
		}
	}
	crossings := 0
	for i := 0; i+1 < len(segFlags); i++ {
		if segFlags[i] != segFlags[i+1] {
			crossings++
		}
	}
	return LongWindowSegment{
		Blocks:                   [2]int{start + 1, end},
		FractionInRange:          float64(inCount) / float64(len(segFlags)),
		TargetMinRatio:           bigRatioToFloat(tMin, TargetInitial),
		TargetMaxRatio:           bigRatioToFloat(tMax, TargetInitial),
		TargetMaxMinRatio:        bigRatioToFloat(tMax, tMin),
		ETMinS:                   etMin,
		ETMaxS:                   etMax,
		TargetDirectionReversals: directionReversals(segTargets),
		ETRangeCrossings:         crossings,
	}
}

// SALongWindowTrial is one simulate_sa_long_window trial.
type SALongWindowTrial struct {
	BlocksToExpectedInRange     int
	WallToExpectedInRangeS      float64
	TargetRatioAtRecovery       float64
	FractionInRange30           float64
	FractionInRange60           float64
	FractionInRange120          float64
	FractionInRange300          float64
	LongestRunInRange300        int
	BlocksTo30Consecutive       *int
	TargetDirectionReversals300 int
	ETRangeCrossings300         int
	TargetMinRatio300           float64
	TargetMaxRatio300           float64
	TargetMaxMinRatio300        float64
	ETMinS300                   float64
	ETMaxS300                   float64
	EndTargetRatio              float64
	Segments                    [3]LongWindowSegment
}

// SimulateSALongWindow runs one S-A long-window trial on rng (blocks = 300
// by default). The S-A prefix consumes draws exactly as the first half of
// SimulateSASB (60 frozen draws + one per block until E[T] pull-back);
// the long window continues on the same stream.
func SimulateSALongWindow(rng *PythonRandom, blocks int) SALongWindowTrial {
	window := make([]float64, 0, Window)
	for i := 0; i < Window; i++ {
		window = append(window, rng.Expovariate(1.0/TargetTimeSeconds))
	}
	target := copyBig(TargetInitial)
	wall := 0.0
	var blocksExp *int
	var wallExp *float64
	for block := 1; block <= 300; block++ {
		mean := ExpectedBlockTime(target, HashrateTotalSA)
		dt := rng.Expovariate(1.0 / mean)
		wall += dt
		window = append(window, dt)
		window = window[1:]
		tAvg := lwmaTAvgFloat(window)
		target = lwmaStepFromTAvg(tAvg, target)
		meanNext := ExpectedBlockTime(target, HashrateTotalSA)
		if meanNext >= 15 && meanNext <= 60 {
			b, w := block, wall
			blocksExp, wallExp = &b, &w
			break
		}
	}
	if blocksExp == nil {
		panic("difficulty: S-A long-window prefix did not pull back within 300 blocks")
	}
	targetAtRecovery := copyBig(target)
	inRange := make([]bool, 0, blocks)
	targets := []*big.Int{copyBig(targetAtRecovery)}
	ets := make([]float64, 0, blocks)
	for i := 0; i < blocks; i++ {
		m := ExpectedBlockTime(target, HashrateTotalSA)
		d := rng.Expovariate(1.0 / m)
		window = append(window, d)
		window = window[1:]
		tAvg := lwmaTAvgFloat(window)
		target = lwmaStepFromTAvg(tAvg, target)
		mNext := ExpectedBlockTime(target, HashrateTotalSA)
		inRange = append(inRange, mNext >= 15 && mNext <= 60)
		targets = append(targets, copyBig(target))
		ets = append(ets, mNext)
	}
	n := len(inRange)
	frac := func(w int) float64 {
		c := 0
		for _, f := range inRange[:w] {
			if f {
				c++
			}
		}
		return float64(c) / float64(w)
	}
	longest := longestRun(inRange)
	to30 := blocksToRun(inRange, 30)
	status := append([]bool{true}, inRange...)
	crossings := 0
	for i := 0; i+1 < len(status); i++ {
		if status[i] != status[i+1] {
			crossings++
		}
	}
	tMin, tMax := targets[0], targets[0]
	for _, t := range targets[1:] {
		if t.Cmp(tMin) < 0 {
			tMin = t
		}
		if t.Cmp(tMax) > 0 {
			tMax = t
		}
	}
	etMin, etMax := ets[0], ets[0]
	for _, e := range ets[1:] {
		if e < etMin {
			etMin = e
		}
		if e > etMax {
			etMax = e
		}
	}
	third := blocks / 3
	segments := [3]LongWindowSegment{
		segmentStats(inRange, targets[1:], ets, 0, third),
		segmentStats(inRange, targets[1:], ets, third, 2*third),
		segmentStats(inRange, targets[1:], ets, 2*third, blocks),
	}
	return SALongWindowTrial{
		BlocksToExpectedInRange:     derefInt(blocksExp),
		WallToExpectedInRangeS:      derefFloat(wallExp),
		TargetRatioAtRecovery:       bigRatioToFloat(targetAtRecovery, TargetInitial),
		FractionInRange30:           frac(30),
		FractionInRange60:           frac(60),
		FractionInRange120:          frac(120),
		FractionInRange300:          frac(n),
		LongestRunInRange300:        longest,
		BlocksTo30Consecutive:       to30,
		TargetDirectionReversals300: directionReversals(targets),
		ETRangeCrossings300:         crossings,
		TargetMinRatio300:           bigRatioToFloat(tMin, TargetInitial),
		TargetMaxRatio300:           bigRatioToFloat(tMax, TargetInitial),
		TargetMaxMinRatio300:        bigRatioToFloat(tMax, tMin),
		ETMinS300:                   etMin,
		ETMaxS300:                   etMax,
		EndTargetRatio:              bigRatioToFloat(targets[len(targets)-1], TargetInitial),
		Segments:                    segments,
	}
}

// SALongWindowSegmentSummary is one segment's distribution summary.
type SALongWindowSegmentSummary struct {
	Blocks                   [2]int
	FractionInRange          Summary
	TargetMaxMinRatio        Summary
	TargetDirectionReversals Summary
	ETRangeCrossings         Summary
	ETMinS                   Summary
	ETMaxS                   Summary
}

// SALongWindowResults is run_sa_long_window output.
type SALongWindowResults struct {
	Trials                        int
	WindowBlocks                  int
	BlocksToExpectedInRange       Summary
	WallToExpectedInRangeS        Summary
	FractionInRange30             Summary
	FractionInRange60             Summary
	FractionInRange120            Summary
	FractionInRange300            Summary
	LongestRunInRange300          Summary
	BlocksTo30Consecutive         Summary // only achieved trials (n=631 in Python)
	BlocksTo30ConsecutiveAchieved int
	NeverWithin300Trials          int
	NeverWithin300Fraction        float64
	FracLongestRunGe30            float64
	FracLongestRunGe60            float64
	FracLongestRunGe120           float64
	TargetDirectionReversals300   Summary
	ETRangeCrossings300           Summary
	TargetMaxMinRatio300          Summary
	ETMinS300                     Summary
	ETMaxS300                     Summary
	EndTargetRatio                Summary
	Segments                      [3]SALongWindowSegmentSummary
}

// RunSALongWindow runs the S-A long-window simulation (seed + offset 5).
func RunSALongWindow(seed int64, trials, blocks int) SALongWindowResults {
	rng := NewPythonRandom(seed + seedOffsetSALongWindow)
	rows := make([]SALongWindowTrial, 0, trials)
	for i := 0; i < trials; i++ {
		rows = append(rows, SimulateSALongWindow(rng, blocks))
	}
	collect := func(f func(SALongWindowTrial) float64) []float64 {
		out := make([]float64, 0, len(rows))
		for _, r := range rows {
			out = append(out, f(r))
		}
		return out
	}
	achieved := []float64{}
	never := 0
	for _, r := range rows {
		if r.BlocksTo30Consecutive != nil {
			achieved = append(achieved, float64(*r.BlocksTo30Consecutive))
		} else {
			never++
		}
	}
	ge := func(n int) float64 {
		c := 0
		for _, r := range rows {
			if r.LongestRunInRange300 >= n {
				c++
			}
		}
		return float64(c) / float64(trials)
	}
	segSummary := func(si int) SALongWindowSegmentSummary {
		return SALongWindowSegmentSummary{
			Blocks:                   rows[0].Segments[si].Blocks,
			FractionInRange:          Summarize(collect(func(r SALongWindowTrial) float64 { return r.Segments[si].FractionInRange })),
			TargetMaxMinRatio:        Summarize(collect(func(r SALongWindowTrial) float64 { return r.Segments[si].TargetMaxMinRatio })),
			TargetDirectionReversals: Summarize(collect(func(r SALongWindowTrial) float64 { return float64(r.Segments[si].TargetDirectionReversals) })),
			ETRangeCrossings:         Summarize(collect(func(r SALongWindowTrial) float64 { return float64(r.Segments[si].ETRangeCrossings) })),
			ETMinS:                   Summarize(collect(func(r SALongWindowTrial) float64 { return r.Segments[si].ETMinS })),
			ETMaxS:                   Summarize(collect(func(r SALongWindowTrial) float64 { return r.Segments[si].ETMaxS })),
		}
	}
	return SALongWindowResults{
		Trials:                        trials,
		WindowBlocks:                  blocks,
		BlocksToExpectedInRange:       Summarize(collect(func(r SALongWindowTrial) float64 { return float64(r.BlocksToExpectedInRange) })),
		WallToExpectedInRangeS:        Summarize(collect(func(r SALongWindowTrial) float64 { return r.WallToExpectedInRangeS })),
		FractionInRange30:             Summarize(collect(func(r SALongWindowTrial) float64 { return r.FractionInRange30 })),
		FractionInRange60:             Summarize(collect(func(r SALongWindowTrial) float64 { return r.FractionInRange60 })),
		FractionInRange120:            Summarize(collect(func(r SALongWindowTrial) float64 { return r.FractionInRange120 })),
		FractionInRange300:            Summarize(collect(func(r SALongWindowTrial) float64 { return r.FractionInRange300 })),
		LongestRunInRange300:          Summarize(collect(func(r SALongWindowTrial) float64 { return float64(r.LongestRunInRange300) })),
		BlocksTo30Consecutive:         Summarize(achieved),
		BlocksTo30ConsecutiveAchieved: len(achieved),
		NeverWithin300Trials:          never,
		NeverWithin300Fraction:        float64(never) / float64(trials),
		FracLongestRunGe30:            ge(30),
		FracLongestRunGe60:            ge(60),
		FracLongestRunGe120:           ge(120),
		TargetDirectionReversals300:   Summarize(collect(func(r SALongWindowTrial) float64 { return float64(r.TargetDirectionReversals300) })),
		ETRangeCrossings300:           Summarize(collect(func(r SALongWindowTrial) float64 { return float64(r.ETRangeCrossings300) })),
		TargetMaxMinRatio300:          Summarize(collect(func(r SALongWindowTrial) float64 { return r.TargetMaxMinRatio300 })),
		ETMinS300:                     Summarize(collect(func(r SALongWindowTrial) float64 { return r.ETMinS300 })),
		ETMaxS300:                     Summarize(collect(func(r SALongWindowTrial) float64 { return r.ETMaxS300 })),
		EndTargetRatio:                Summarize(collect(func(r SALongWindowTrial) float64 { return r.EndTargetRatio })),
		Segments: [3]SALongWindowSegmentSummary{
			segSummary(0), segSummary(1), segSummary(2),
		},
	}
}
