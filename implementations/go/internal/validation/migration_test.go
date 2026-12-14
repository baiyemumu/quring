// Stage 4 lane ① — §15 migration wiring tests.
//
// Mirrors Python tests/test_stage4_migration.py: four points, each
// with a positive and a rejection case, plus the conflict /
// replacement / withdrawal / active-window rules that tie them
// together.
//
// (a) Revocation permission (§15.6/F284): backup may revoke main,
//
//	main may NOT revoke backup, either may revoke itself.
//
// (b) Announcement effective-height rules (§15.4/§15.5): H_start/
//
//	H_end/H_cut/freeze as pure functions of (level, H_L2, single-sig).
//
// (c) L2 announcement injection: on-chain OP_ANNOUNCE (0xB3)
//
//	signature + freshness + anchor + pure-function heights.
//
// (d) verify_transaction 0x08 path: registry activation gating
//
//	(F223/F225) via caller-injected L2 activation heights.
//
// The full end-to-end migration drill (§15.7 15-9) is NOT covered
// here — it is still 0%.
package validation

import (
	"bytes"
	"crypto/sha3"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

var testFP = bytes.Repeat([]byte{0xAA}, 32)

func testSLHKeypairs(t *testing.T) (mainPK, mainSK, backupPK, backupSK []byte) {
	t.Helper()
	var err error
	mainPK, mainSK, err = crypto.GenerateKeypair(crypto.AlgSLHDSA)
	if err != nil {
		t.Fatalf("generate main SLH keypair: %v", err)
	}
	backupPK, backupSK, err = crypto.GenerateKeypair(crypto.AlgSLHDSA)
	if err != nil {
		t.Fatalf("generate backup SLH keypair: %v", err)
	}
	return
}

// ---------------------------------------------------------------- (a)

func TestMigrationRevokePermissionBackupRevokesMainAndSelf(t *testing.T) {
	mainPK, _, backupPK, _ := testSLHKeypairs(t)
	mainFP := PublicKeyFingerprint(mainPK)
	backupFP := PublicKeyFingerprint(backupPK)

	ok, reason := CheckRevokePermission(mainFP, backupFP, mainFP, backupFP)
	if !ok || reason != "" {
		t.Fatalf("backup revoking main: ok=%v reason=%q", ok, reason)
	}
	for _, fp := range [][]byte{mainFP, backupFP} {
		ok, _ := CheckRevokePermission(fp, fp, mainFP, backupFP)
		if !ok {
			t.Fatalf("self-revocation refused for fp %x", fp[:4])
		}
	}
}

func TestMigrationRevokePermissionMainCannotRevokeBackup(t *testing.T) {
	mainPK, _, backupPK, _ := testSLHKeypairs(t)
	mainFP := PublicKeyFingerprint(mainPK)
	backupFP := PublicKeyFingerprint(backupPK)

	ok, reason := CheckRevokePermission(backupFP, mainFP, mainFP, backupFP)
	if ok {
		t.Fatal("main revoking backup must be refused")
	}
	if !bytes.Contains([]byte(reason), []byte("may not revoke the backup")) {
		t.Fatalf("reason %q must mention the backup rule", reason)
	}
	stranger := sha3.Sum256([]byte("stranger"))
	ok, reason = CheckRevokePermission(mainFP, stranger[:], mainFP, backupFP)
	if ok {
		t.Fatal("unknown issuer must be refused")
	}
	if !bytes.Contains([]byte(reason), []byte("neither the main nor the backup")) {
		t.Fatalf("reason %q must mention the unknown issuer", reason)
	}
}

// ---------------------------------------------------------------- (b)

func TestMigrationAnnouncementHeightsFourCombinations(t *testing.T) {
	// L2 dual: H_L2+126,720 / +645,120; H_cut H_L2+106,560; freeze 20,160.
	h, err := AnnouncementHeights(1, 1_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if h.HStart != 127_720 || h.HEnd != 646_120 || h.HCut != 107_560 || h.FreezeBlocks != 20_160 {
		t.Fatalf("L2 dual: got %+v", h)
	}
	if h.NoticeBlocks != 86_400 || h.UpgradeBlocks != 40_320 {
		t.Fatalf("L2 dual notice/upgrade: got %d/%d", h.NoticeBlocks, h.UpgradeBlocks)
	}
	// L3 dual: H_L2+27,360 / +545,760; H_cut H_L2+20,160 (F200 fix:
	// NOT H_L2+7,200); freeze 7,200.
	h, err = AnnouncementHeights(2, 1_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if h.HStart != 28_360 || h.HEnd != 546_760 || h.HCut != 21_160 || h.FreezeBlocks != 7_200 {
		t.Fatalf("L3 dual: got %+v", h)
	}
	if h.NoticeBlocks != 20_160 || h.UpgradeBlocks != 7_200 {
		t.Fatalf("L3 dual notice/upgrade: got %d/%d", h.NoticeBlocks, h.UpgradeBlocks)
	}
	// L2 single-sig emergency: notice doubles -> H_L2+213,120.
	h, err = AnnouncementHeights(1, 1_000, true)
	if err != nil {
		t.Fatal(err)
	}
	if h.HStart != 214_120 || h.HEnd != 732_520 || h.HCut != 193_960 {
		t.Fatalf("L2 single: got %+v", h)
	}
	// L3 single-sig emergency: H_L2+47,520; H_cut H_L2+40,320.
	h, err = AnnouncementHeights(2, 1_000, true)
	if err != nil {
		t.Fatal(err)
	}
	if h.HStart != 48_520 || h.HEnd != 566_920 || h.HCut != 41_320 {
		t.Fatalf("L3 single: got %+v", h)
	}
}

func TestMigrationAnnouncementHeightsRejectsBadLevel(t *testing.T) {
	if _, err := AnnouncementHeights(3, 1_000, false); err == nil {
		t.Fatal("level 3 must be rejected")
	}
	if _, err := AnnouncementHeights(1, -5, false); err == nil {
		t.Fatal("negative H_L2 must be rejected")
	}
}

// ---------------------------------------------------------------- (c)

func testDualAnnouncePayload(t *testing.T, mainPK, mainSK, backupPK, backupSK []byte, hL2, hStart, hEnd, notice, upgrade int64, anchor []byte, seq int64, flags byte) ([]byte, []byte) {
	t.Helper()
	announcement, err := BuildCanonicalAnnouncement(CanonicalAnnouncementOptions{
		Version: 2, Level: 1, Seq: seq, HL2: hL2, AnchorHash: anchor,
		HStart: hStart, HEnd: hEnd, NoticeBlocks: notice,
		UpgradeBlocks: upgrade, Flags: flags,
	})
	if err != nil {
		t.Fatalf("build canonical announcement: %v", err)
	}
	msg, err := BuildMReleaseAnn(testFP, announcement)
	if err != nil {
		t.Fatalf("build m_release_ann: %v", err)
	}
	sig1, err := crypto.Sign(crypto.AlgSLHDSA, mainSK, msg, CtxAnnounce)
	if err != nil {
		t.Fatalf("sign main: %v", err)
	}
	sig2, err := crypto.Sign(crypto.AlgSLHDSA, backupSK, msg, CtxAnnounce)
	if err != nil {
		t.Fatalf("sign backup: %v", err)
	}
	payload := append([]byte{0x01, 2}, announcement...)
	payload = append(payload, sig1...)
	payload = append(payload, sig2...)
	return payload, announcement
}

func TestMigrationInjectAnnounceL2DualValid(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := testSLHKeypairs(t)
	anchor := make([]byte, 32)
	for i := range anchor {
		anchor[i] = byte(i)
	}
	payload, announcement := testDualAnnouncePayload(t, mainPK, mainSK, backupPK, backupSK,
		1_000, 127_720, 646_120, 86_400, 40_320, anchor, 1, 0)
	res, err := InjectAnnounce(payload, testFP, mainPK, backupPK, 1_500, anchor)
	if err != nil {
		t.Fatalf("inject: %v", err)
	}
	if !res.Valid {
		t.Fatalf("inject must be valid: %s", res.Reason)
	}
	r := res.Record
	wantAnnID, err := ComputeAnnID(testFP, announcement)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.AnnID, wantAnnID) {
		t.Fatalf("ann_id mismatch: got %x want %x", r.AnnID, wantAnnID)
	}
	if r.Level != 1 || r.Seq != 1 || r.HL2 != 1_000 || r.HStart != 127_720 || r.HEnd != 646_120 || r.HCut != 107_560 {
		t.Fatalf("record fields wrong: %+v", r)
	}
	if r.SingleSigEmergency {
		t.Fatal("dual announcement must not be single-sig emergency")
	}
	if r.HInc != 1_500 {
		t.Fatalf("h_inc: got %d want 1500", r.HInc)
	}
	if !AnnouncementActive(r, 200_000, false) {
		t.Fatal("must be active at 200,000")
	}
	if AnnouncementActive(r, 100_000, false) {
		t.Fatal("must not be active before H_start")
	}
	if AnnouncementActive(r, 646_120, false) {
		t.Fatal("must not be active at H_end (spent)")
	}
	if !WithdrawEffective(107_560, r.HCut) {
		t.Fatal("withdraw at H_cut must take effect")
	}
	if WithdrawEffective(107_561, r.HCut) {
		t.Fatal("withdraw after H_cut must not take effect")
	}
}

func TestMigrationInjectAnnounceRejectsStaleInclusion(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := testSLHKeypairs(t)
	anchor := make([]byte, 32)
	for i := range anchor {
		anchor[i] = byte(i)
	}
	payload, _ := testDualAnnouncePayload(t, mainPK, mainSK, backupPK, backupSK,
		1_000, 127_720, 646_120, 86_400, 40_320, anchor, 1, 0)
	// h_inc past the freshness window [H_L2, H_L2+2,880] = [1000, 3880].
	res, err := InjectAnnounce(payload, testFP, mainPK, backupPK, 5_000, anchor)
	if err != nil {
		t.Fatalf("inject: %v", err)
	}
	if res.Valid || !bytes.Contains([]byte(res.Reason), []byte("freshness window")) {
		t.Fatalf("stale inclusion must be rejected with freshness reason, got valid=%v reason=%q", res.Valid, res.Reason)
	}
	// Anchor mismatch is rejected too.
	res, err = InjectAnnounce(payload, testFP, mainPK, backupPK, 1_500, make([]byte, 32))
	if err != nil {
		t.Fatalf("inject: %v", err)
	}
	if res.Valid || !bytes.Contains([]byte(res.Reason), []byte("anchor_hash")) {
		t.Fatalf("anchor mismatch must be rejected, got valid=%v reason=%q", res.Valid, res.Reason)
	}
	// An announcement that writes its own heights is rejected even
	// though its signatures verify (heights are pure functions).
	payload2, _ := testDualAnnouncePayload(t, mainPK, mainSK, backupPK, backupSK,
		1_000, 127_721, 646_120, 86_400, 40_320, anchor, 1, 0)
	res, err = InjectAnnounce(payload2, testFP, mainPK, backupPK, 1_500, anchor)
	if err != nil {
		t.Fatalf("inject: %v", err)
	}
	if res.Valid || !bytes.Contains([]byte(res.Reason), []byte("h_start")) ||
		!bytes.Contains([]byte(res.Reason), []byte("pure-function")) {
		t.Fatalf("self-written heights must be rejected with h_start/pure-function reason, got valid=%v reason=%q", res.Valid, res.Reason)
	}
}

// ---------------------------------------------------------------- (d)

func testTx08(t *testing.T, height int64, activation map[uint16]int64, logicIn, logicOut uint16) consensus.TxValidationResult {
	t.Helper()
	mlPK, mlSK, err := crypto.GenerateKeypair(crypto.AlgMLDSA65)
	if err != nil {
		t.Fatalf("generate ML keypair: %v", err)
	}
	digest, err := AddressDigest08(LogicMLDSA, mlPK)
	if err != nil {
		t.Fatalf("address digest 08: %v", err)
	}
	prev := [32]byte{}
	spent := map[consensus.UTXOKey]consensus.SpentOutput{
		{TxID: prev, Index: 0}: {Amount: 10_000_000, HasAmount: true, Type: consensus.AddrVersioned, Digest: digest},
	}
	inp := consensus.TxInput{PrevTxID: prev, PrevIndex: 0, AddrType: consensus.AddrVersioned, Pubkeys: [][]byte{mlPK}}
	tx0 := &consensus.Transaction{
		Version: 1,
		Inputs:  []consensus.TxInput{inp},
		Outputs: []consensus.TxOutput{{TypeByte: consensus.AddrVersioned, AmountQunit: 1_000_000, Payload: digest}},
	}
	body, err := consensus.SerializeTxBody(tx0)
	if err != nil {
		t.Fatalf("serialize tx body: %v", err)
	}
	msg := append(append(append([]byte{}, consensus.CtxTx...), 0x00), append(append([]byte{}, testFP...), body...)...)
	sig, err := crypto.Sign(crypto.AlgMLDSA65, mlSK, msg, consensus.CtxTx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tx := &consensus.Transaction{
		Version: 1,
		Inputs: []consensus.TxInput{{
			PrevTxID: prev, PrevIndex: 0, AddrType: consensus.AddrVersioned,
			Pubkeys: [][]byte{mlPK}, Signatures: [][]byte{sig},
		}},
		Outputs: []consensus.TxOutput{{TypeByte: consensus.AddrVersioned, AmountQunit: 1_000_000, Payload: digest}},
	}
	h := height
	return consensus.VerifyTransaction(tx, consensus.VerifyTxOptions{
		SpentOutputs:     spent,
		ChainFingerprint: testFP,
		Versioned: consensus.VersionedOptions{
			Height:            &h,
			ActivationHeights: activation,
			VersionedInputs:   map[int]uint16{0: logicIn},
			VersionedOutputs:  map[int]uint16{0: logicOut},
			CheckLogic:        CheckVersionedLogic,
		},
	})
}

func TestMigrationVerifyTransaction08Activated(t *testing.T) {
	res := testTx08(t, 200_000, map[uint16]int64{0x0001: 126_720}, 0x0001, 0x0001)
	if !res.Valid {
		t.Fatalf("0x08 tx must be valid after activation: %s", res.Reason)
	}
}

func TestMigrationVerifyTransaction08RejectsBeforeActivation(t *testing.T) {
	// Height before the L2 activation height: registry refuses.
	res := testTx08(t, 100_000, map[uint16]int64{0x0001: 126_720}, 0x0001, 0x0001)
	if res.Valid {
		t.Fatal("0x08 tx before activation must be rejected")
	}
	if !bytes.Contains([]byte(res.Reason), []byte("activates at height 126720")) {
		t.Fatalf("reason %q must mention the activation height", res.Reason)
	}
	// No activation heights at all: fail closed (no default height).
	res = testTx08(t, 200_000, nil, 0x0001, 0x0001)
	if res.Valid {
		t.Fatal("0x08 tx with no activation heights must be rejected")
	}
	if !bytes.Contains([]byte(res.Reason), []byte("no L2 activation height")) {
		t.Fatalf("reason %q must mention the missing L2 activation height", res.Reason)
	}
	// Wrong logic for the key material (0x0002 wants 48 B, got 1,952 B).
	res = testTx08(t, 200_000, map[uint16]int64{0x0002: 126_720}, 0x0002, 0x0002)
	if res.Valid {
		t.Fatal("0x08 tx with wrong logic for the key material must be rejected")
	}
}

// ------------------------------------------------- conflict / replacement

func testAnnounceRecord(seq int64, single bool, annID byte) *AnnounceRecord {
	return &AnnounceRecord{
		AnnID: bytes.Repeat([]byte{annID}, 32), Layer: LayerTx, Level: 1,
		Seq: seq, HL2: 1_000, AnchorHash: make([]byte, 32),
		HStart: 127_720, HEnd: 646_120, HCut: 107_560,
		SingleSigEmergency: single, HInc: 1_500,
	}
}

func TestMigrationConflictAndReplacementRules(t *testing.T) {
	a := testAnnounceRecord(1, false, 0x02)
	b := testAnnounceRecord(2, false, 0x01)
	c := testAnnounceRecord(1, true, 0x00)
	if got := ResolveConflict([]*AnnounceRecord{a, b, c}); got != b {
		t.Fatal("largest seq must win")
	}
	if got := ResolveConflict([]*AnnounceRecord{a, c}); got != a {
		t.Fatal("same seq: dual must beat single")
	}
	if got := ResolveConflict(nil); got != nil {
		t.Fatal("empty set must resolve to nil")
	}
	// Replacement: seq increases, on-chain before current H_start, and
	// its own H_cut <= current H_start (F240).
	ok, reason := ReplacementValid(b, a)
	if !ok {
		t.Fatalf("replacement must be valid: %s", reason)
	}
	late := testAnnounceRecord(2, false, 0x03)
	late.HInc = 200_000
	ok, reason = ReplacementValid(late, a)
	if ok || !bytes.Contains([]byte(reason), []byte("before current H_start")) {
		t.Fatalf("late replacement must be rejected with H_start reason, got ok=%v reason=%q", ok, reason)
	}
}
