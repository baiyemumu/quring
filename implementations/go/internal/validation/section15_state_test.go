package validation_test

// §15 chain-state derivation tests (2026-12-12 migration drill):
// compressed TEST-ONLY params, real SLH-DSA release signatures,
// fake block lists (no mining).  Mirror of the Python
// tests/test_section15_state.py cases.

import (
	"bytes"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/validation"
)

func s15Params() validation.Section15Params {
	return validation.Section15Params{
		NoticeBlocks:       map[int]int64{1: 6, 2: 3},
		UpgradeBlocks:      map[int]int64{1: 4, 2: 2},
		NoticeBlocksSingle: map[int]int64{1: 12, 2: 6},
		HEndSpan:           14,
		HCutWindow:         3,
		FreshnessWindow:    5,
		FreezeBlocks:       map[int]int64{1: 3, 2: 2},
	}
}

type s15Fixture struct {
	fp              []byte
	mainPK, mainSK  []byte
	backPK, backSK  []byte
	anchor          []byte
	params          validation.Section15Params
}

func newS15Fixture(t *testing.T) *s15Fixture {
	t.Helper()
	mainPK, mainSK, err := crypto.GenerateKeypair(crypto.AlgSLHDSA)
	if err != nil {
		t.Fatal(err)
	}
	backPK, backSK, err := crypto.GenerateKeypair(crypto.AlgSLHDSA)
	if err != nil {
		t.Fatal(err)
	}
	return &s15Fixture{
		fp: consensus.ChainFingerprintRegtest,
		mainPK: mainPK, mainSK: mainSK,
		backPK: backPK, backSK: backSK,
		anchor: bytes.Repeat([]byte{0x11}, 32),
		params: s15Params(),
	}
}

func (f *s15Fixture) sign(t *testing.T, sk, msg, ctx []byte) []byte {
	t.Helper()
	sig, err := crypto.Sign(crypto.AlgSLHDSA, sk, msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (f *s15Fixture) announce(t *testing.T, seq, hL2 int64) ([]byte, []byte) {
	t.Helper()
	heights, err := validation.AnnouncementHeightsWithParams(
		1, hL2, false, f.params)
	if err != nil {
		t.Fatal(err)
	}
	ann, err := validation.BuildCanonicalAnnouncement(
		validation.CanonicalAnnouncementOptions{
			Version: 2, Level: 1, Seq: seq, HL2: hL2,
			AnchorHash: f.anchor, HStart: heights.HStart,
			HEnd: heights.HEnd, NoticeBlocks: heights.NoticeBlocks,
			UpgradeBlocks: heights.UpgradeBlocks,
		})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := validation.BuildMReleaseAnn(f.fp, ann)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{0x01, 2}
	payload = append(payload, ann...)
	payload = append(payload, f.sign(t, f.mainSK, msg, validation.CtxAnnounce)...)
	payload = append(payload, f.sign(t, f.backSK, msg, validation.CtxAnnounce)...)
	annID, err := validation.ComputeAnnID(f.fp, ann)
	if err != nil {
		t.Fatal(err)
	}
	return payload, annID
}

func (f *s15Fixture) withdraw(t *testing.T, annID []byte) []byte {
	t.Helper()
	m, err := validation.BuildMWithdraw(f.fp, 1, annID, 1_700_000_000)
	if err != nil {
		t.Fatal(err)
	}
	payload := append([]byte{}, m...)
	payload = append(payload, 2)
	payload = append(payload, f.sign(t, f.mainSK, m, validation.CtxKeyMgmt)...)
	payload = append(payload, f.sign(t, f.backSK, m, validation.CtxKeyMgmt)...)
	return payload
}

// blocks builds a fake chain; events maps height -> outputs.  The
// anchor hash sits at h=1 and h=5.
func (f *s15Fixture) derive(events map[int64][]consensus.TxOutput,
	withKeys bool) *validation.Section15State {
	var tip int64
	for h := range events {
		if h > tip {
			tip = h
		}
	}
	blocks := make([]validation.Block, 0, tip+1)
	hashes := make([][]byte, 0, tip+1)
	for h := int64(0); h <= tip; h++ {
		b := validation.Block{Header: consensus.BlockHeader{
			Height: uint64(h)}}
		if outs, ok := events[h]; ok {
			b.Transactions = []consensus.Transaction{{Outputs: outs}}
		}
		blocks = append(blocks, b)
		if h == 1 || h == 5 {
			hashes = append(hashes, f.anchor)
		} else {
			hashes = append(hashes, bytes.Repeat([]byte{byte(h)}, 32))
		}
	}
	mainPK, backPK := f.mainPK, f.backPK
	if !withKeys {
		mainPK = nil
	}
	return validation.DeriveSection15State(blocks, hashes, f.fp,
		mainPK, backPK, f.params)
}

func out(typeByte byte, payload []byte) consensus.TxOutput {
	return consensus.TxOutput{TypeByte: typeByte, Payload: payload}
}

func TestS15ConsensusParamsAndCompressedHeights(t *testing.T) {
	if !validation.ConsensusSection15Params().IsConsensus() {
		t.Fatal("consensus params must report IsConsensus")
	}
	if s15Params().IsConsensus() {
		t.Fatal("compressed params must not report IsConsensus")
	}
	h, err := validation.AnnouncementHeights(1, 1000, false)
	if err != nil {
		t.Fatal(err)
	}
	if h.HStart != 127720 || h.HEnd != 646120 {
		t.Fatalf("consensus heights %d/%d", h.HStart, h.HEnd)
	}
	h, err = validation.AnnouncementHeightsWithParams(1, 5, false, s15Params())
	if err != nil {
		t.Fatal(err)
	}
	if h.HStart != 15 || h.HEnd != 29 || h.HCut != 12 {
		t.Fatalf("compressed heights %d/%d/%d", h.HStart, h.HEnd, h.HCut)
	}
}

func TestS15AnnounceWithdrawReannounce(t *testing.T) {
	f := newS15Fixture(t)
	p1, ann1 := f.announce(t, 1, 1)
	st := f.derive(map[int64][]consensus.TxOutput{
		2: {out(consensus.TagAnnounce, p1)}}, true)
	if st.Winner == nil || !bytes.Equal(st.Winner.AnnID, ann1) {
		t.Fatalf("winner %+v rejected %+v", st.Winner, st.Rejected)
	}
	if st.HStart() != 11 || st.HEnd() != 25 {
		t.Fatalf("heights %d/%d", st.HStart(), st.HEnd())
	}
	if st.Phase(2) != "announced" || st.Phase(11) != "transition" ||
		st.Phase(25) != "frozen" {
		t.Fatalf("phases %s %s %s", st.Phase(2), st.Phase(11), st.Phase(25))
	}

	wd := f.withdraw(t, ann1)
	st = f.derive(map[int64][]consensus.TxOutput{
		2: {out(consensus.TagAnnounce, p1)},
		3: {out(consensus.TagWithdraw, wd)}}, true)
	if st.Winner != nil || st.Phase(30) != "pre-announcement" {
		t.Fatalf("after withdraw winner %+v phase %s", st.Winner, st.Phase(30))
	}
	if hs, he := st.ValidationHeights(); hs != validation.NoMigrationHeight ||
		he != validation.NoMigrationHeight {
		t.Fatalf("no-announcement heights %d/%d", hs, he)
	}

	p2, ann2 := f.announce(t, 2, 5)
	st = f.derive(map[int64][]consensus.TxOutput{
		2: {out(consensus.TagAnnounce, p1)},
		3: {out(consensus.TagWithdraw, wd)},
		6: {out(consensus.TagAnnounce, p2)}}, true)
	if st.Winner == nil || !bytes.Equal(st.Winner.AnnID, ann2) ||
		st.Winner.Seq != 2 || st.HStart() != 15 || st.HEnd() != 29 {
		t.Fatalf("re-announce winner %+v rejected %+v", st.Winner, st.Rejected)
	}
}

func TestS15LateWithdrawAndMissingKeys(t *testing.T) {
	f := newS15Fixture(t)
	p1, ann1 := f.announce(t, 1, 1)
	wd := f.withdraw(t, ann1)
	// H_cut = 8; withdrawal at h=9 is too late.
	st := f.derive(map[int64][]consensus.TxOutput{
		2: {out(consensus.TagAnnounce, p1)},
		9: {out(consensus.TagWithdraw, wd)}}, true)
	if st.Winner == nil || len(st.Rejected) == 0 {
		t.Fatalf("late withdraw: winner %+v rejected %+v", st.Winner, st.Rejected)
	}
	st = f.derive(map[int64][]consensus.TxOutput{
		2: {out(consensus.TagAnnounce, p1)}}, false)
	if st.Winner != nil || len(st.Rejected) == 0 {
		t.Fatalf("missing keys must fail closed: %+v", st)
	}
}

func TestS15CoinbaseMatrixAtDerivedHeights(t *testing.T) {
	// No announcement: ML only even past the H_L2=0 offsets.
	ok, err := crypto.CoinbaseMatrixAcceptAt(700_000, crypto.AlgMLDSA65,
		validation.NoMigrationHeight, validation.NoMigrationHeight)
	if err != nil || !ok {
		t.Fatalf("no-announcement ML coinbase: ok=%v err=%v", ok, err)
	}
	// Compressed drill heights: SLH only at/after H_end=29.
	ok, _ = crypto.CoinbaseMatrixAcceptAt(29, crypto.AlgMLDSA65, 15, 29)
	if ok {
		t.Fatal("ML coinbase at H_end must be rejected")
	}
	ok, _ = crypto.CoinbaseMatrixAcceptAt(29, crypto.AlgSLHDSA, 15, 29)
	if !ok {
		t.Fatal("SLH coinbase at H_end must be accepted")
	}
}
