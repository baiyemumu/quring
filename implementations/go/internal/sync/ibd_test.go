package sync_test

import (
	"errors"
	"math/big"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/sync"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

// childHeader builds a child header on parent (merkle root copied from
// the parent — ValidateHeader does not check the root).
func childHeader(t *testing.T, parent *consensus.BlockHeader, height uint64, timestamp uint64, target *big.Int) consensus.BlockHeader {
	t.Helper()
	return testutil.HeaderForChild(t, parent, height, timestamp, target, parent.MerkleRoot, 0, nil)
}

// h1Block builds a validate_block-valid h=1 block (PoW is not checked
// by ValidateBlock).
func h1Block(t *testing.T) (consensus.BlockHeader, validation.Block) {
	t.Helper()
	gh := testutil.GenesisHeader(t)
	blk := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil, 1_000_000, "ml", 0x01, testutil.MLPKDigest())
	return gh, blk
}

// --- sync_headers ------------------------------------------------------------

func TestSyncHeadersGenesisFromEmptyChain(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	accepted := sync.SyncHeaders([]consensus.BlockHeader{gh}, nil, sync.SyncHeadersOptions{NowUnix: testutil.T0 + 100})
	if len(accepted) != 1 {
		t.Fatalf("accepted %d headers, want 1 (genesis)", len(accepted))
	}
}

func TestSyncHeadersEmptyInput(t *testing.T) {
	if got := sync.SyncHeaders(nil, nil, sync.SyncHeadersOptions{}); len(got) != 0 {
		t.Fatalf("empty input must sync nothing, got %d", len(got))
	}
	gh := testutil.GenesisHeader(t)
	if got := sync.SyncHeaders(nil, &gh, sync.SyncHeadersOptions{}); len(got) != 0 {
		t.Fatalf("empty input must sync nothing, got %d", len(got))
	}
}

func TestSyncHeadersStopsAtBadHeightPrefixKept(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	bad := testutil.HeaderForChild(t, &gh, 5, testutil.T0+30, consensus.TargetPow2(224), gh.MerkleRoot, 0, nil)
	accepted := sync.SyncHeaders([]consensus.BlockHeader{gh, bad}, nil, sync.SyncHeadersOptions{NowUnix: testutil.T0 + 100})
	if len(accepted) != 1 {
		t.Fatalf("accepted %d headers, want 1 (prefix kept; caller MUST check the length)", len(accepted))
	}
}

func TestSyncHeadersRejectsBadTarget(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	bad := childHeader(t, &gh, 1, testutil.T0+30, consensus.TargetPow2(225))
	if got := sync.SyncHeaders([]consensus.BlockHeader{bad}, &gh, sync.SyncHeadersOptions{NowUnix: testutil.T0 + 100}); len(got) != 0 {
		t.Fatalf("bad target must sync nothing, got %d", len(got))
	}
}

func TestSyncHeadersRejectsBadPrevHash(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	bad := consensus.BlockHeader{Height: 1, PrevHash: [32]byte{}, Timestamp: testutil.T0 + 30,
		Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: gh.MerkleRoot, ExtraData: []byte{}}
	if got := sync.SyncHeaders([]consensus.BlockHeader{bad}, &gh, sync.SyncHeadersOptions{NowUnix: testutil.T0 + 100}); len(got) != 0 {
		t.Fatalf("bad prev_hash must sync nothing, got %d", len(got))
	}
}

func TestSyncHeadersRejectsPoWFailureWithInjectedVerifier(t *testing.T) {
	// Real ValidateHeader PoW path with an injected verifier that
	// fails (the Go equivalent of Python's synthetic dataset).
	gh := testutil.GenesisHeader(t)
	child := childHeader(t, &gh, 1, testutil.T0+30, consensus.TargetPow2(224))
	accepted := sync.SyncHeaders([]consensus.BlockHeader{child}, &gh, sync.SyncHeadersOptions{
		NowUnix:     testutil.T0 + 100,
		PoWVerifier: func(header *consensus.BlockHeader, headerHash []byte) bool { return false },
	})
	if len(accepted) != 0 {
		t.Fatalf("PoW failure must sync nothing, got %d", len(accepted))
	}
}

func TestSyncHeadersAcceptsH1WithPassingVerifierPlumbingOnly(t *testing.T) {
	// Plumbing test ONLY: the injected verifier returns true, so the
	// header passes. This exercises the SyncHeaders -> ValidateHeader
	// call path, NOT real Ethash PoW — mining a real h=1 header at the
	// frozen target needs ~2**32 attempts and is not verified in this
	// test (same limitation as the Python port; real Ethash is covered
	// by internal/ethash, Stage 2, 8/8 vectors).
	gh := testutil.GenesisHeader(t)
	child := childHeader(t, &gh, 1, testutil.T0+30, consensus.TargetPow2(224))
	accepted := sync.SyncHeaders([]consensus.BlockHeader{child}, &gh, sync.SyncHeadersOptions{
		NowUnix:     testutil.T0 + 100,
		PoWVerifier: func(header *consensus.BlockHeader, headerHash []byte) bool { return true },
	})
	if len(accepted) != 1 {
		t.Fatalf("h=1 with a passing injected verifier must sync, got %d", len(accepted))
	}
}

func TestSyncHeadersH61WithoutTargetFailsClosed(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	h61 := testutil.HeaderForChild(t, &gh, 61, testutil.T0+30, consensus.TargetPow2(224), gh.MerkleRoot, 0, nil)
	// No expected_target and no target_for_height: h>=61 must fail
	// (here H-HEIGHT also fails first — the chain below tests the
	// genuine target fail-closed path).
	if got := sync.SyncHeaders([]consensus.BlockHeader{h61}, &gh, sync.SyncHeadersOptions{NowUnix: testutil.T0 + 100}); len(got) != 0 {
		t.Fatalf("h=61 without a target must sync nothing, got %d", len(got))
	}
	if got := sync.SyncHeaders([]consensus.BlockHeader{h61}, &gh, sync.SyncHeadersOptions{
		NowUnix:         testutil.T0 + 100,
		TargetForHeight: func(height uint64) *big.Int { return nil },
	}); len(got) != 0 {
		t.Fatalf("h=61 with a nil target_for_height must sync nothing, got %d", len(got))
	}
}

func TestSyncHeadersH61TargetFailClosedOnRealChain(t *testing.T) {
	// Genuine fail-closed test: a 61-deep chain (genesis + h1..h61),
	// PoW injected true, TargetForHeight returning nil at h=61.
	// Sync must stop after h=60 (61 headers accepted: genesis..h60).
	gh := testutil.GenesisHeader(t)
	headers := []consensus.BlockHeader{gh}
	parent := &gh
	for h := uint64(1); h <= 61; h++ {
		child := testutil.HeaderForChild(t, parent, h, testutil.T0+30*h, consensus.TargetPow2(224), gh.MerkleRoot, 0, nil)
		headers = append(headers, child)
		c := child
		parent = &c
	}
	accepted := sync.SyncHeaders(headers, nil, sync.SyncHeadersOptions{
		NowUnix:     testutil.T0 + 61*30 + 100,
		PoWVerifier: func(header *consensus.BlockHeader, headerHash []byte) bool { return true },
		TargetForHeight: func(height uint64) *big.Int {
			if height >= 61 {
				return nil
			}
			return consensus.TargetPow2(224)
		},
	})
	if len(accepted) != 61 {
		t.Fatalf("accepted %d headers, want 61 (genesis..h60; h=61 must fail closed on its target)", len(accepted))
	}
	// With a target supplied at h=61, the full chain syncs.
	accepted = sync.SyncHeaders(headers, nil, sync.SyncHeadersOptions{
		NowUnix:     testutil.T0 + 61*30 + 100,
		PoWVerifier: func(header *consensus.BlockHeader, headerHash []byte) bool { return true },
		TargetForHeight: func(height uint64) *big.Int {
			return consensus.TargetPow2(224)
		},
	})
	if len(accepted) != 62 {
		t.Fatalf("accepted %d headers, want 62 (full chain with a target at h=61)", len(accepted))
	}
}

func TestSyncHeadersGenesisWithBadFieldsRejected(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	bad := gh
	bad.Nonce = 1
	if got := sync.SyncHeaders([]consensus.BlockHeader{bad}, nil, sync.SyncHeadersOptions{}); len(got) != 0 {
		t.Fatalf("genesis with nonce=1 must sync nothing, got %d", len(got))
	}
}

// --- sync_bodies ---------------------------------------------------------------

func TestSyncBodiesGenesis(t *testing.T) {
	gh, _ := h1Block(t)
	genesisBlock := validation.Block{Header: gh, Transactions: []consensus.Transaction{testutil.GenesisTx()}}
	synced, err := sync.SyncBodies([]consensus.BlockHeader{gh}, sync.SyncBodiesOptions{
		FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
			return &genesisBlock, nil
		},
	})
	if err != nil {
		t.Fatalf("sync_bodies: %v", err)
	}
	if len(synced) != 1 {
		t.Fatalf("synced %d blocks, want 1 (genesis)", len(synced))
	}
}

func TestSyncBodiesH1WithApplyFn(t *testing.T) {
	gh, h1 := h1Block(t)
	applied := 0
	synced, err := sync.SyncBodies([]consensus.BlockHeader{h1.Header}, sync.SyncBodiesOptions{
		FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
			return &h1, nil
		},
		Parent: &gh,
		ApplyFn: func(block *validation.Block) error {
			applied++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("sync_bodies: %v", err)
	}
	if len(synced) != 1 || applied != 1 {
		t.Fatalf("synced=%d applied=%d, want 1/1", len(synced), applied)
	}
}

func TestSyncBodiesNoFetchFnRaises(t *testing.T) {
	gh, _ := h1Block(t)
	if _, err := sync.SyncBodies([]consensus.BlockHeader{gh}, sync.SyncBodiesOptions{}); err == nil {
		t.Fatal("SyncBodies without FetchFn must return an error")
	}
}

func TestSyncBodiesFetchNoneStopsWithPrefix(t *testing.T) {
	gh, h1 := h1Block(t)
	synced, err := sync.SyncBodies([]consensus.BlockHeader{gh, h1.Header}, sync.SyncBodiesOptions{
		FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
			if header.Height == 0 {
				return &validation.Block{Header: gh, Transactions: []consensus.Transaction{testutil.GenesisTx()}}, nil
			}
			return nil, nil // peer has no h=1 body
		},
	})
	if err != nil {
		t.Fatalf("sync_bodies: %v", err)
	}
	if len(synced) != 1 {
		t.Fatalf("synced %d blocks, want 1 (prefix; caller MUST check the length)", len(synced))
	}
}

func TestSyncBodiesHeaderMismatchRaises(t *testing.T) {
	gh, h1 := h1Block(t)
	other := h1
	other.Header.Timestamp++
	if _, err := sync.SyncBodies([]consensus.BlockHeader{h1.Header}, sync.SyncBodiesOptions{
		FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
			return &other, nil
		},
		Parent: &gh,
	}); err == nil {
		t.Fatal("a body for a different header must return an error")
	}
}

func TestSyncBodiesInvalidBodyRaises(t *testing.T) {
	gh, h1 := h1Block(t)
	bad := h1
	// Break the merkle root: whole-block validation must reject it.
	bad.Header.MerkleRoot = [32]byte{0xFF}
	if _, err := sync.SyncBodies([]consensus.BlockHeader{bad.Header}, sync.SyncBodiesOptions{
		FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
			return &bad, nil
		},
		Parent: &gh,
	}); err == nil {
		t.Fatal("an invalid body must return an error")
	}
}

func TestSyncBodiesDefaultNoApplyMeansValidateOnly(t *testing.T) {
	gh, h1 := h1Block(t)
	synced, err := sync.SyncBodies([]consensus.BlockHeader{h1.Header}, sync.SyncBodiesOptions{
		FetchFn: func(header consensus.BlockHeader) (*validation.Block, error) {
			return &h1, nil
		},
		Parent: &gh,
		// ApplyFn nil: validate-only, no apply.
	})
	if err != nil {
		t.Fatalf("sync_bodies: %v", err)
	}
	if len(synced) != 1 {
		t.Fatalf("synced %d blocks, want 1", len(synced))
	}
}

// --- verify_state ------------------------------------------------------------

func TestVerifyStateGenesisStructuralOK(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	ok, err := sync.VerifyState(&gh, nil)
	if err != nil {
		t.Fatalf("verify_state: %v", err)
	}
	if !ok {
		t.Fatal("genesis tip must pass the structural check")
	}
}

func TestVerifyStateBadTargetRejected(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	gh.Target = consensus.TargetPow2(229) // > 2**228
	ok, err := sync.VerifyState(&gh, nil)
	if err != nil {
		t.Fatalf("verify_state: %v", err)
	}
	if ok {
		t.Fatal("a tip with target > 2**228 must fail the structural check")
	}
}

func TestVerifyStateBadGenesisFieldsRejected(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	gh.Nonce = 1
	ok, err := sync.VerifyState(&gh, nil)
	if err != nil {
		t.Fatalf("verify_state: %v", err)
	}
	if ok {
		t.Fatal("a genesis tip with nonce != 0 must fail the structural check")
	}
	if ok, err := sync.VerifyState(nil, nil); err != nil || ok {
		t.Fatalf("nil tip must fail (ok=%v err=%v)", ok, err)
	}
}

func TestVerifyStateRootComparisonNotImplemented(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	_, err := sync.VerifyState(&gh, make([]byte, 32))
	if !errors.Is(err, sync.ErrStateRootNotImplemented) {
		t.Fatalf("expected-state-root must return ErrStateRootNotImplemented, got: %v", err)
	}
}

// IBD header sync is exempt from LAG (d1) only (historical blocks
// are far older than now-900; F311 re-sync joins IBD — draft
// ruling v7.21 F315). MTP and FTL (b)
// still reject. RegtestTarget passes through (TEST-ONLY).
func TestSyncHeadersIBDLagExemptMTPFTLStillEnforced(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	child := childHeader(t, &gh, 1, testutil.T0+30, consensus.TargetPow2(224))
	passPoW := func(header *consensus.BlockHeader, headerHash []byte) bool { return true }
	// now is 100000 s after the child: LAG would reject outside IBD.
	accepted := sync.SyncHeaders([]consensus.BlockHeader{child}, &gh, sync.SyncHeadersOptions{
		NowUnix:     testutil.T0 + 100000,
		PoWVerifier: passPoW,
	})
	if len(accepted) != 1 {
		t.Fatalf("IBD must accept historical header (LAG exempt), accepted %d", len(accepted))
	}
	// FTL still enforced in IBD: ts = now+1801.
	future := childHeader(t, &gh, 1, testutil.T0+100000+1801, consensus.TargetPow2(224))
	if got := sync.SyncHeaders([]consensus.BlockHeader{future}, &gh, sync.SyncHeadersOptions{
		NowUnix: testutil.T0 + 100000, PoWVerifier: passPoW}); len(got) != 0 {
		t.Errorf("IBD must still FTL-reject future header, accepted %d", len(got))
	}
	// MTP still enforced in IBD: ts == parent ts.
	mtp := childHeader(t, &gh, 1, testutil.T0, consensus.TargetPow2(224))
	if got := sync.SyncHeaders([]consensus.BlockHeader{mtp}, &gh, sync.SyncHeadersOptions{
		NowUnix: testutil.T0 + 100000, PoWVerifier: passPoW}); len(got) != 0 {
		t.Errorf("IBD must still MTP-reject header, accepted %d", len(got))
	}
	// RegtestTarget passthrough: easy target > 2**228 cap.
	easy := consensus.TargetPow2(240)
	rgh := gh
	rgh.Target = easy
	rchild := childHeader(t, &rgh, 1, testutil.T0+30, easy)
	accepted = sync.SyncHeaders([]consensus.BlockHeader{rgh, rchild}, nil, sync.SyncHeadersOptions{
		NowUnix: testutil.T0 + 100000, PoWVerifier: passPoW, RegtestTarget: easy})
	if len(accepted) != 2 {
		t.Errorf("regtest IBD sync must accept genesis+h1, accepted %d", len(accepted))
	}
	if got := sync.SyncHeaders([]consensus.BlockHeader{rgh, rchild}, nil, sync.SyncHeadersOptions{
		NowUnix: testutil.T0 + 100000, PoWVerifier: passPoW}); len(got) != 0 {
		t.Errorf("consensus IBD sync must reject regtest genesis, accepted %d", len(got))
	}
}
