package nodeapp

// F328 state-separation tests for the ExpectedTarget solver:
// window/prev-anchor use state targets; an F328
// minimum-difficulty block's state target is its LWMA expected
// target (recursive + cached), never its 2**228 header target.
//
// Synthetic ancestry: steady 30 s blocks at target 2**224, so the
// LWMA expectation is 2**224 until a stall gap enters the window.
// Expected values below are exact integer vectors (F322 formula:
// avg state target, weighted solve times clamped to [1,180],
// single floor, clamp [prev_state/2, prev_state*2], cap 2**228).

import (
	"encoding/binary"
	"math/big"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/validation"
)

const f328BaseTS = 1800000000

// f328Ancestry builds records[0..tip] at 30 s spacing, target
// 2**224, linked by synthetic unique hashes (the solver walks
// PrevHash links through ChainState.records; real hashes come
// from accepted blocks).
func f328Ancestry(tip int64) []*chainRecord {
	records := make([]*chainRecord, tip+1)
	for h := int64(0); h <= tip; h++ {
		var hash [32]byte
		binary.LittleEndian.PutUint64(hash[:8], uint64(h)+1)
		header := consensus.BlockHeader{
			Height:    uint64(h),
			Timestamp: f328BaseTS + uint64(h)*30,
			Target:    consensus.TargetPow2(224),
		}
		if h > 0 {
			header.PrevHash = records[h-1].hash
		}
		records[h] = &chainRecord{
			block: &validation.Block{Header: header}, hash: hash,
		}
	}
	return records
}

func f328Solver(fp []byte, records []*chainRecord) (*ChainState, *f328TargetSolver) {
	chain := &ChainState{Fingerprint: fp, records: map[[32]byte]*chainRecord{}}
	for _, rec := range records {
		chain.records[rec.hash] = rec
	}
	return chain, chain.newF328TargetSolver()
}

func f328WantHex(t *testing.T, got *big.Int, wantHex, what string) {
	t.Helper()
	want, ok := new(big.Int).SetString(wantHex, 16)
	if !ok {
		t.Fatalf("bad hex vector %s", wantHex)
	}
	if got.Cmp(want) != 0 {
		t.Errorf("%s = %x, want %s", what, got, wantHex)
	}
}

// One stall, then recovery: h=4409 is F328 minimum-difficulty
// after a 3600 s gap; h=4410 returns to the LWMA expectation.
func TestF328StateSeparationRecovery(t *testing.T) {
	records := f328Ancestry(4410)
	records[4409].block.Header.Timestamp = records[4408].block.Header.Timestamp + 3600
	records[4409].block.Header.Target = consensus.TargetPow2(228)
	records[4410].block.Header.Timestamp = records[4409].block.Header.Timestamp + 30
	// h=4410 header target is set to its expectation below; the
	// solver's expectedForChild(records[4409]) must not depend on it.
	_, solver := f328Solver(consensus.ChainFingerprintTestnet, records)

	// The stall block's own expectation is the steady-state value
	// (its 3600 s interval is not in its own window yet), and
	// that -- not 2**228 -- is its state target.
	expected4409, err := solver.expectedForChild(records[4408])
	if err != nil {
		t.Fatal(err)
	}
	if expected4409.Cmp(consensus.TargetPow2(224)) != 0 {
		t.Errorf("expected(4409) = %v, want 2**224", expected4409)
	}
	state4409, err := solver.stateOf(records[4409])
	if err != nil {
		t.Fatal(err)
	}
	if state4409.Cmp(consensus.TargetPow2(224)) != 0 {
		t.Errorf("state(4409) = %v, want LWMA expected 2**224, not header 2**228", state4409)
	}

	// Recovery expectation: window state targets are all 2**224
	// (state separation), solve times 59x30 + 3600 clamped to
	// 180 at weight 60: weighted sum 63900, so
	// floor(2**224 * 63900 / 54900) = floor(2**224 * 71 / 61).
	// Had the header target leaked into window/anchor, the
	// prev-anchor clamp floor would force 2**227 instead.
	expected4410, err := solver.expectedForChild(records[4409])
	if err != nil {
		t.Fatal(err)
	}
	f328WantHex(t, expected4410,
		"129f79b47582192e29f79b47582192e29f79b47582192e29f79b47582",
		"expected(4410)")
	if expected4410.Cmp(consensus.TargetPow2(227)) >= 0 {
		t.Errorf("expected(4410) hit the header-target clamp 2**227: state separation broken")
	}

	// Next recovery step, with h=4410 carrying its expectation:
	// weighted sum 63750 over avg state target
	// floor((59*2**224 + expected(4410)) / 60).
	records[4410].block.Header.Target = expected4410
	_, solver2 := f328Solver(consensus.ChainFingerprintTestnet, records)
	expected4411, err := solver2.expectedForChild(records[4410])
	if err != nil {
		t.Fatal(err)
	}
	f328WantHex(t, expected4411,
		"12a1478b02f9400561afc0085126e2f594b076072b9c5950e64eb8944",
		"expected(4411)")
}

// Two consecutive minimum-difficulty blocks: each state target is
// its own recursively computed expectation.
func TestF328ConsecutiveMinDiffBlocks(t *testing.T) {
	records := f328Ancestry(4411)
	records[4409].block.Header.Timestamp = records[4408].block.Header.Timestamp + 3600
	records[4409].block.Header.Target = consensus.TargetPow2(228)
	records[4410].block.Header.Timestamp = records[4409].block.Header.Timestamp + 3600
	records[4410].block.Header.Target = consensus.TargetPow2(228)
	records[4411].block.Header.Timestamp = records[4410].block.Header.Timestamp + 30
	chain, solver := f328Solver(consensus.ChainFingerprintTestnet, records)

	state4410, err := solver.stateOf(records[4410])
	if err != nil {
		t.Fatal(err)
	}
	// Same value as the single-stall recovery expectation:
	// floor(2**224 * 71 / 61), not 2**228.
	f328WantHex(t, state4410,
		"129f79b47582192e29f79b47582192e29f79b47582192e29f79b47582",
		"state(4410)")

	// expected(4411): solve times 58x30 + 3600 + 3600 (clamped
	// 180, weights 59/60), weighted sum 72750; window states
	// 59x2**224 + state(4410).
	expected4411, err := solver.expectedForChild(records[4410])
	if err != nil {
		t.Fatal(err)
	}
	f328WantHex(t, expected4411,
		"154296e9ee4fa369879259a317568a87afb44a749b2de76e642fab7c0",
		"expected(4411)")

	// h=4411 back on expectation; one more step of accounting.
	records[4411].block.Header.Target = expected4411
	solver2 := chain.newF328TargetSolver()
	expected4412, err := solver2.expectedForChild(records[4411])
	if err != nil {
		t.Fatal(err)
	}
	f328WantHex(t, expected4412,
		"1549c371701462bfc4eb49b03e1d7746385e6c761c6989886c0e5c6c3",
		"expected(4412)")

	// Cache: a fresh solver on the same ChainState reuses the
	// hash-keyed state cache, and mutating a returned value does
	// not poison it.
	if len(chain.stateTargetCache) == 0 || len(chain.expectedTargetCache) == 0 {
		t.Fatalf("F328 caches not populated: state=%d expected=%d",
			len(chain.stateTargetCache), len(chain.expectedTargetCache))
	}
	again, err := solver2.stateOf(records[4410])
	if err != nil {
		t.Fatal(err)
	}
	again.SetInt64(1)
	third, err := solver2.stateOf(records[4410])
	if err != nil {
		t.Fatal(err)
	}
	f328WantHex(t, third,
		"129f79b47582192e29f79b47582192e29f79b47582192e29f79b47582",
		"state(4410) after caller mutation")
}

// Mainnet fingerprint: no F328 anywhere -- a 2**228 header target
// is its own state target, and the next expectation is clamped
// by the 2**227 prev-anchor floor (the pre-F328 arithmetic).
func TestF328MainnetNoStateSeparation(t *testing.T) {
	records := f328Ancestry(4409)
	records[4409].block.Header.Timestamp = records[4408].block.Header.Timestamp + 3600
	records[4409].block.Header.Target = consensus.TargetPow2(228)
	_, solver := f328Solver(consensus.ChainFingerprintMainnet, records)

	state, err := solver.stateOf(records[4409])
	if err != nil {
		t.Fatal(err)
	}
	if state.Cmp(consensus.TargetPow2(228)) != 0 {
		t.Errorf("mainnet state(4409) = %v, want header target 2**228", state)
	}
	expected, err := solver.expectedForChild(records[4409])
	if err != nil {
		t.Fatal(err)
	}
	if expected.Cmp(consensus.TargetPow2(227)) != 0 {
		t.Errorf("mainnet expected(4410) = %v, want clamp floor 2**227", expected)
	}
}

// f328MiningChain builds a ChainState whose main chain is the
// synthetic steady ancestry up to tip (30 s blocks, target
// 2**224, so the LWMA expectation for the next block is 2**224),
// keyed so the public ExpectedTarget/MinDiffStatus path finds the
// tip record by its real header hash.
func f328MiningChain(t *testing.T, tip int64, network string, fp []byte,
	regtestTarget *big.Int) (*ChainState, int64) {
	t.Helper()
	records := f328Ancestry(tip)
	chain := &ChainState{
		Network: network, Fingerprint: fp, regtestTarget: regtestTarget,
		records: map[[32]byte]*chainRecord{},
	}
	for _, rec := range records {
		chain.records[rec.hash] = rec
		chain.blocks = append(chain.blocks, rec.block)
	}
	tipHash, err := consensus.HeaderHash(&records[tip].block.Header, fp)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], tipHash)
	chain.records[key] = records[tip]
	return chain, int64(records[tip].block.Header.Timestamp)
}

// Template selection (Python mining_target/min_diff_status
// parity): the next template carries 2**228 iff the consensus
// F328 predicate holds for it; ExpectedTarget stays the LWMA
// expectation either way (state separation untouched).
func TestF328MiningTargetSelection(t *testing.T) {
	testnet := consensus.ChainFingerprintTestnet
	cases := []struct {
		name          string
		tip           int64
		network       string
		fp            []byte
		regtestTarget *big.Int
		gap           int64 // now - parent timestamp
		wantEligible  bool
		wantSeconds   *int64 // nil = never eligible for this height
		wantMiningPow uint
		wantExpectPow uint
	}{
		{"testnet gap 3600 selects minimum", 4408, "testnet", testnet,
			nil, 3600, true, ptrInt64(0), 228, 224},
		{"testnet gap 3601 selects minimum", 4408, "testnet", testnet,
			nil, 3601, true, ptrInt64(0), 228, 224},
		{"testnet gap 3599 keeps LWMA", 4408, "testnet", testnet,
			nil, 3599, false, ptrInt64(1), 224, 224},
		{"mainnet gap 3600 never", 4408, "mainnet",
			consensus.ChainFingerprintMainnet, nil, 3600,
			false, nil, 224, 224},
		{"regtest gap 3600 keeps regtest target", 4408, "regtest",
			consensus.ChainFingerprintRegtest, consensus.TargetPow2(254),
			3600, false, nil, 254, 254},
		{"pre-activation next h=4408 never", 4407, "testnet", testnet,
			nil, 3600, false, nil, 224, 224},
		{"pre-activation long stall never", 4407, "testnet", testnet,
			nil, 100000, false, nil, 224, 224},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain, parentTS := f328MiningChain(t, tc.tip, tc.network,
				tc.fp, tc.regtestTarget)
			now := float64(parentTS + tc.gap)
			status, err := chain.MinDiffStatusAt(now)
			if err != nil {
				t.Fatal(err)
			}
			if status.NextHeight != tc.tip+1 {
				t.Errorf("NextHeight = %d, want %d", status.NextHeight, tc.tip+1)
			}
			if status.ParentTimestamp == nil || *status.ParentTimestamp != parentTS {
				t.Errorf("ParentTimestamp = %v, want %d", status.ParentTimestamp, parentTS)
			}
			if status.Eligible != tc.wantEligible {
				t.Errorf("Eligible = %v, want %v", status.Eligible, tc.wantEligible)
			}
			switch {
			case tc.wantSeconds == nil && status.SecondsUntil != nil:
				t.Errorf("SecondsUntil = %d, want nil (never)", *status.SecondsUntil)
			case tc.wantSeconds != nil && status.SecondsUntil == nil:
				t.Errorf("SecondsUntil = nil, want %d", *tc.wantSeconds)
			case tc.wantSeconds != nil && *status.SecondsUntil != *tc.wantSeconds:
				t.Errorf("SecondsUntil = %d, want %d",
					*status.SecondsUntil, *tc.wantSeconds)
			}
			if want := consensus.TargetPow2(tc.wantMiningPow); status.MiningTarget.Cmp(want) != 0 {
				t.Errorf("MiningTarget = %v, want 2**%d",
					status.MiningTarget, tc.wantMiningPow)
			}
			if want := consensus.TargetPow2(tc.wantExpectPow); status.ExpectedTarget.Cmp(want) != 0 {
				t.Errorf("ExpectedTarget = %v, want 2**%d (state separation)",
					status.ExpectedTarget, tc.wantExpectPow)
			}
			mining, err := chain.MiningTargetAt(now)
			if err != nil {
				t.Fatal(err)
			}
			if mining.Cmp(status.MiningTarget) != 0 {
				t.Errorf("MiningTargetAt = %v, want status mining target %v",
					mining, status.MiningTarget)
			}
		})
	}
}

// Returned targets are copies: mutating one must not poison the
// package-level minimum or later calls.
func TestF328MiningTargetReturnsCopies(t *testing.T) {
	chain, parentTS := f328MiningChain(t, 4408, "testnet",
		consensus.ChainFingerprintTestnet, nil)
	now := float64(parentTS + 3600)
	first, err := chain.MiningTargetAt(now)
	if err != nil {
		t.Fatal(err)
	}
	first.SetInt64(1)
	second, err := chain.MiningTargetAt(now)
	if err != nil {
		t.Fatal(err)
	}
	if second.Cmp(consensus.TargetPow2(228)) != 0 {
		t.Errorf("MiningTargetAt after caller mutation = %v, want 2**228", second)
	}
	if consensus.TestnetMinDiffTarget.Cmp(consensus.TargetPow2(228)) != 0 {
		t.Errorf("TestnetMinDiffTarget mutated: %v", consensus.TestnetMinDiffTarget)
	}
}

func ptrInt64(v int64) *int64 { return &v }

// Pre-activation: an h=4408 minimum-target block (invalid under
// TARGET-CHECK unless its expectation was 2**228) is not an F328
// block, so its state target is its header target.
func TestF328PreActivationStateIsHeaderTarget(t *testing.T) {
	records := f328Ancestry(4408)
	records[4408].block.Header.Timestamp = records[4407].block.Header.Timestamp + 3600
	records[4408].block.Header.Target = consensus.TargetPow2(228)
	_, solver := f328Solver(consensus.ChainFingerprintTestnet, records)

	state, err := solver.stateOf(records[4408])
	if err != nil {
		t.Fatal(err)
	}
	if state.Cmp(consensus.TargetPow2(228)) != 0 {
		t.Errorf("pre-activation state(4408) = %v, want header target 2**228", state)
	}
}
