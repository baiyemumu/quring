package validation_test

import (
	"crypto/sha3"
	"strings"
	"sync"
	"testing"

	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

var (
	annMainPK, annMainSK     []byte
	annBackupPK, annBackupSK []byte
	annKeysOnce              sync.Once
)

func annKeys(t *testing.T) (mainPK, mainSK, backupPK, backupSK []byte) {
	t.Helper()
	annKeysOnce.Do(func() {
		var err error
		annMainPK, annMainSK, err = crypto.GenerateKeypair(crypto.AlgSLHDSA)
		if err != nil {
			panic(err)
		}
		annBackupPK, annBackupSK, err = crypto.GenerateKeypair(crypto.AlgSLHDSA)
		if err != nil {
			panic(err)
		}
	})
	return annMainPK, annMainSK, annBackupPK, annBackupSK
}

var annID = bytesRepeat(0xAA)

func bytesRepeat(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func signSLH(t *testing.T, sk, msg, ctx []byte) []byte {
	t.Helper()
	sig, err := crypto.Sign(crypto.AlgSLHDSA, sk, msg, ctx)
	if err != nil {
		t.Fatalf("SLH sign: %v", err)
	}
	return sig
}

func mRevoke(t *testing.T) []byte {
	t.Helper()
	mainFP := sha3.Sum256([]byte("main-public-key"))
	m, err := validation.BuildMRevoke(testutil.FP, 7, mainFP[:], 3, 1_700_000_000)
	if err != nil {
		t.Fatalf("build M_revoke: %v", err)
	}
	return m
}

// envelope builds the single-sig emergency envelope:
// revoke_ref || M_revoke || revocation_sig.
func envelope(t *testing.T, backupSK []byte, mRev []byte) ([]byte, []byte) {
	t.Helper()
	revokeRef := validation.ComputeRevokeRef(testutil.FP, mRev)
	revSig := signSLH(t, backupSK, mRev, validation.CtxKeyMgmt)
	env := append(append(append([]byte(nil), revokeRef...), mRev...), revSig...)
	return env, revokeRef
}

// --- 0xB2 ---

func TestWithdrawDualValid(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	m, err := validation.BuildMWithdraw(testutil.FP, 1, annID, 1_700_000_000)
	if err != nil {
		t.Fatalf("build M_withdraw: %v", err)
	}
	payload := append(append(append([]byte(nil), m...), 2),
		append(signSLH(t, mainSK, m, validation.CtxKeyMgmt), signSLH(t, backupSK, m, validation.CtxKeyMgmt)...)...)
	if len(payload) != 32_545 {
		t.Fatalf("withdraw dual payload length = %d, want 32545", len(payload))
	}
	res, err := validation.VerifyWithdraw(payload, testutil.FP, mainPK, backupPK)
	if err != nil {
		t.Fatalf("verify withdraw: %v", err)
	}
	if !res.Valid || res.SigCount != 2 {
		t.Fatalf("withdraw dual must verify, got %+v", res)
	}
	if res.SingleSigEmergency {
		t.Fatal("dual withdraw must not be flagged as single-sig emergency")
	}
}

func TestWithdrawDualTamperedSigRejected(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	m, err := validation.BuildMWithdraw(testutil.FP, 1, annID, 1_700_000_000)
	if err != nil {
		t.Fatalf("build M_withdraw: %v", err)
	}
	sig1 := signSLH(t, mainSK, m, validation.CtxKeyMgmt)
	sig1[len(sig1)-1] ^= 0x01 // tamper one byte
	payload := append(append(append([]byte(nil), m...), 2),
		append(sig1, signSLH(t, backupSK, m, validation.CtxKeyMgmt)...)...)
	res, err := validation.VerifyWithdraw(payload, testutil.FP, mainPK, backupPK)
	if err != nil {
		t.Fatalf("verify withdraw: %v", err)
	}
	if res.Valid {
		t.Fatal("a tampered withdraw signature must be rejected")
	}
	if !strings.Contains(res.Reason, "sig_1") {
		t.Fatalf("reason must name sig_1, got %q", res.Reason)
	}
}

func TestWithdrawDualMissingKeyRaises(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	m, err := validation.BuildMWithdraw(testutil.FP, 1, annID, 1_700_000_000)
	if err != nil {
		t.Fatalf("build M_withdraw: %v", err)
	}
	payload := append(append(append([]byte(nil), m...), 2),
		append(signSLH(t, mainSK, m, validation.CtxKeyMgmt), signSLH(t, backupSK, m, validation.CtxKeyMgmt)...)...)
	if _, err := validation.VerifyWithdraw(payload, testutil.FP, nil, backupPK); err == nil {
		t.Fatal("a missing main key must raise an error")
	} else if !strings.Contains(err.Error(), "missing main") {
		t.Fatalf("error must say missing main, got: %v", err)
	}
	if _, err := validation.VerifyWithdraw(payload, testutil.FP, mainPK, nil); err == nil {
		t.Fatal("a missing backup key must raise an error")
	} else if !strings.Contains(err.Error(), "missing backup") {
		t.Fatalf("error must say missing backup, got: %v", err)
	}
}

func TestWithdrawSingleEmergencyValid(t *testing.T) {
	_, _, backupPK, backupSK := annKeys(t)
	m, err := validation.BuildMWithdraw(testutil.FP, 2, annID, 1_700_000_001)
	if err != nil {
		t.Fatalf("build M_withdraw: %v", err)
	}
	env, _ := envelope(t, backupSK, mRevoke(t))
	payload := append(append(append([]byte(nil), m...), 1),
		append(signSLH(t, backupSK, m, validation.CtxKeyMgmt), env...)...)
	if len(payload) != 32_681 {
		t.Fatalf("withdraw single payload length = %d, want 32681", len(payload))
	}
	res, err := validation.VerifyWithdraw(payload, testutil.FP, nil, backupPK)
	if err != nil {
		t.Fatalf("verify withdraw: %v", err)
	}
	if !res.Valid || res.SigCount != 1 {
		t.Fatalf("withdraw single emergency must verify, got %+v", res)
	}
	if !res.SingleSigEmergency {
		t.Fatal("single withdraw must be flagged as single-sig emergency")
	}
}

func TestWithdrawSingleBadEnvelopeRejected(t *testing.T) {
	_, _, backupPK, backupSK := annKeys(t)
	m, err := validation.BuildMWithdraw(testutil.FP, 2, annID, 1_700_000_001)
	if err != nil {
		t.Fatalf("build M_withdraw: %v", err)
	}
	env, _ := envelope(t, backupSK, mRevoke(t))
	bad := append([]byte(nil), env...)
	bad[0] ^= 0x01 // tamper the revoke_ref
	payload := append(append(append([]byte(nil), m...), 1),
		append(signSLH(t, backupSK, m, validation.CtxKeyMgmt), bad...)...)
	res, err := validation.VerifyWithdraw(payload, testutil.FP, nil, backupPK)
	if err != nil {
		t.Fatalf("verify withdraw: %v", err)
	}
	if res.Valid {
		t.Fatal("a bad emergency envelope must be rejected")
	}
	if !strings.Contains(res.Reason, "envelope") {
		t.Fatalf("reason must mention the envelope, got %q", res.Reason)
	}
}

func TestWithdrawWrongChainFingerprintRejected(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	m, err := validation.BuildMWithdraw(testutil.FP, 1, annID, 1_700_000_000)
	if err != nil {
		t.Fatalf("build M_withdraw: %v", err)
	}
	payload := append(append(append([]byte(nil), m...), 2),
		append(signSLH(t, mainSK, m, validation.CtxKeyMgmt), signSLH(t, backupSK, m, validation.CtxKeyMgmt)...)...)
	wrongFP := bytesRepeat(0x99)
	res, err := validation.VerifyWithdraw(payload, wrongFP, mainPK, backupPK)
	if err != nil {
		t.Fatalf("verify withdraw: %v", err)
	}
	if res.Valid {
		t.Fatal("a wrong chain fingerprint must be rejected")
	}
	if !strings.Contains(res.Reason, "fingerprint") {
		t.Fatalf("reason must mention the fingerprint, got %q", res.Reason)
	}
}

// --- 0xB3 ---

func TestAnnounceTxDualValid(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	ann, err := validation.BuildCanonicalAnnouncement(validation.CanonicalAnnouncementOptions{Flags: 0})
	if err != nil {
		t.Fatalf("build canonical announcement: %v", err)
	}
	if len(validation.CtxAnnounce) != 15 {
		t.Fatalf("CtxAnnounce length = %d, want 15 (draft F237 says 14 B — a typo)", len(validation.CtxAnnounce))
	}
	msg, err := validation.BuildMReleaseAnn(testutil.FP, ann)
	if err != nil {
		t.Fatalf("build M_release_ann: %v", err)
	}
	payload := append(append(append([]byte(nil), 0x01, 2), ann...),
		append(signSLH(t, mainSK, msg, validation.CtxAnnounce), signSLH(t, backupSK, msg, validation.CtxAnnounce)...)...)
	if len(payload) != 32_664 {
		t.Fatalf("announce TX dual payload length = %d, want 32664", len(payload))
	}
	res, err := validation.VerifyAnnounce(payload, testutil.FP, mainPK, backupPK)
	if err != nil {
		t.Fatalf("verify announce: %v", err)
	}
	if !res.Valid || res.SigCount != 2 {
		t.Fatalf("announce TX dual must verify, got %+v", res)
	}
}

func TestAnnounceTxSingleEmergencyValid(t *testing.T) {
	_, _, backupPK, backupSK := annKeys(t)
	mRev := mRevoke(t)
	env, revokeRef := envelope(t, backupSK, mRev)
	ann, err := validation.BuildCanonicalAnnouncement(validation.CanonicalAnnouncementOptions{Flags: 1, RevokeRef: revokeRef})
	if err != nil {
		t.Fatalf("build canonical announcement: %v", err)
	}
	msg, err := validation.BuildMReleaseAnn(testutil.FP, ann)
	if err != nil {
		t.Fatalf("build M_release_ann: %v", err)
	}
	payload := append(append(append([]byte(nil), 0x01, 1), ann...),
		append(signSLH(t, backupSK, msg, validation.CtxAnnounce), env...)...)
	if len(payload) != 32_800 {
		t.Fatalf("announce TX single payload length = %d, want 32800", len(payload))
	}
	res, err := validation.VerifyAnnounce(payload, testutil.FP, nil, backupPK)
	if err != nil {
		t.Fatalf("verify announce: %v", err)
	}
	if !res.Valid || !res.SingleSigEmergency {
		t.Fatalf("announce TX single emergency must verify, got %+v", res)
	}
}

func TestAnnounceDualWithEmergencyFlagRejected(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	ann, err := validation.BuildCanonicalAnnouncement(validation.CanonicalAnnouncementOptions{Flags: 1}) // dual-signed but emergency bit set
	if err != nil {
		t.Fatalf("build canonical announcement: %v", err)
	}
	msg, err := validation.BuildMReleaseAnn(testutil.FP, ann)
	if err != nil {
		t.Fatalf("build M_release_ann: %v", err)
	}
	payload := append(append(append([]byte(nil), 0x01, 2), ann...),
		append(signSLH(t, mainSK, msg, validation.CtxAnnounce), signSLH(t, backupSK, msg, validation.CtxAnnounce)...)...)
	res, err := validation.VerifyAnnounce(payload, testutil.FP, mainPK, backupPK)
	if err != nil {
		t.Fatalf("verify announce: %v", err)
	}
	if res.Valid {
		t.Fatal("a dual-signed announcement with the emergency flag set must be rejected")
	}
	if !strings.Contains(res.Reason, "flags bit 0") {
		t.Fatalf("reason must mention flags bit 0, got %q", res.Reason)
	}
}

func TestAnnounceTLSDualValid(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	ann, err := validation.BuildTLSAnnouncement(validation.TLSAnnouncementOptions{Flags: 0})
	if err != nil {
		t.Fatalf("build TLS announcement: %v", err)
	}
	msg, err := validation.BuildMTLSAnn(testutil.FP, ann)
	if err != nil {
		t.Fatalf("build M_tls_ann: %v", err)
	}
	payload := append(append(append([]byte(nil), 0x02, 2), ann...),
		append(signSLH(t, mainSK, msg, validation.CtxTLSAnn), signSLH(t, backupSK, msg, validation.CtxTLSAnn)...)...)
	if len(payload) != 32_632 {
		t.Fatalf("announce TLS dual payload length = %d, want 32632", len(payload))
	}
	res, err := validation.VerifyAnnounce(payload, testutil.FP, mainPK, backupPK)
	if err != nil {
		t.Fatalf("verify announce: %v", err)
	}
	if !res.Valid {
		t.Fatalf("announce TLS dual must verify, got %+v", res)
	}
}

func TestAnnounceBadLayerRejected(t *testing.T) {
	mainPK, _, backupPK, _ := annKeys(t)
	ann, err := validation.BuildCanonicalAnnouncement(validation.CanonicalAnnouncementOptions{})
	if err != nil {
		t.Fatalf("build canonical announcement: %v", err)
	}
	payload := append(append([]byte(nil), 0x03, 2), ann...) // illegal layer
	res, err := validation.VerifyAnnounce(payload, testutil.FP, mainPK, backupPK)
	if err != nil {
		t.Fatalf("verify announce: %v", err)
	}
	if res.Valid {
		t.Fatal("an illegal layer must be rejected")
	}
	if !strings.Contains(res.Reason, "layer") {
		t.Fatalf("reason must mention the layer, got %q", res.Reason)
	}
}

func TestAnnounceMissingKeyRaises(t *testing.T) {
	mainPK, mainSK, _, backupSK := annKeys(t)
	ann, err := validation.BuildCanonicalAnnouncement(validation.CanonicalAnnouncementOptions{})
	if err != nil {
		t.Fatalf("build canonical announcement: %v", err)
	}
	msg, err := validation.BuildMReleaseAnn(testutil.FP, ann)
	if err != nil {
		t.Fatalf("build M_release_ann: %v", err)
	}
	payload := append(append(append([]byte(nil), 0x01, 2), ann...),
		append(signSLH(t, mainSK, msg, validation.CtxAnnounce), signSLH(t, backupSK, msg, validation.CtxAnnounce)...)...)
	if _, err := validation.VerifyAnnounce(payload, testutil.FP, mainPK, nil); err == nil {
		t.Fatal("a missing backup key must raise an error")
	} else if !strings.Contains(err.Error(), "missing backup") {
		t.Fatalf("error must say missing backup, got: %v", err)
	}
}

// --- 0xB5 ---

func TestRevokeSingleValid(t *testing.T) {
	_, _, backupPK, backupSK := annKeys(t)
	m := mRevoke(t)
	payload := append(append(append([]byte(nil), m...), 1), signSLH(t, backupSK, m, validation.CtxKeyMgmt)...)
	if len(payload) != 16_329 {
		t.Fatalf("revoke single payload length = %d, want 16329", len(payload))
	}
	res, err := validation.VerifyRevoke(payload, testutil.FP, backupPK, nil)
	if err != nil {
		t.Fatalf("verify revoke: %v", err)
	}
	if !res.Valid || res.SigCount != 1 {
		t.Fatalf("revoke single must verify, got %+v", res)
	}
}

func TestRevokeDualValid(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	m := mRevoke(t)
	payload := append(append(append([]byte(nil), m...), 2),
		append(signSLH(t, backupSK, m, validation.CtxKeyMgmt), signSLH(t, mainSK, m, validation.CtxKeyMgmt)...)...)
	if len(payload) != 32_553 {
		t.Fatalf("revoke dual payload length = %d, want 32553", len(payload))
	}
	res, err := validation.VerifyRevoke(payload, testutil.FP, backupPK, mainPK)
	if err != nil {
		t.Fatalf("verify revoke: %v", err)
	}
	if !res.Valid || res.SigCount != 2 {
		t.Fatalf("revoke dual must verify, got %+v", res)
	}
}

func TestRevokeTamperedRejectedAndMissingKeyRaises(t *testing.T) {
	_, _, backupPK, backupSK := annKeys(t)
	m := mRevoke(t)
	sig := signSLH(t, backupSK, m, validation.CtxKeyMgmt)
	sig[100] ^= 0xFF
	payload := append(append(append([]byte(nil), m...), 1), sig...)
	res, err := validation.VerifyRevoke(payload, testutil.FP, backupPK, nil)
	if err != nil {
		t.Fatalf("verify revoke: %v", err)
	}
	if res.Valid {
		t.Fatal("a tampered revoke signature must be rejected")
	}
	good := append(append(append([]byte(nil), m...), 1), signSLH(t, backupSK, m, validation.CtxKeyMgmt)...)
	if _, err := validation.VerifyRevoke(good, testutil.FP, nil, nil); err == nil {
		t.Fatal("a missing issuer key must raise an error")
	} else if !strings.Contains(err.Error(), "missing issuer") {
		t.Fatalf("error must say missing issuer, got: %v", err)
	}
}

func TestRevokeDualMissingCosignerRaises(t *testing.T) {
	mainPK, mainSK, backupPK, backupSK := annKeys(t)
	m := mRevoke(t)
	payload := append(append(append([]byte(nil), m...), 2),
		append(signSLH(t, backupSK, m, validation.CtxKeyMgmt), signSLH(t, mainSK, m, validation.CtxKeyMgmt)...)...)
	if _, err := validation.VerifyRevoke(payload, testutil.FP, backupPK, nil); err == nil {
		t.Fatal("a missing cosigner key must raise an error")
	} else if !strings.Contains(err.Error(), "missing cosigner") {
		t.Fatalf("error must say missing cosigner, got: %v", err)
	}
	_ = mainPK
}

func TestWrongPayloadLengthRejected(t *testing.T) {
	zero48 := make([]byte, 48) // SLH public keys are 48 B; the payload
	// length check fires before any key is used.
	res, err := validation.VerifyWithdraw(make([]byte, 100), testutil.FP, zero48, zero48)
	if err != nil {
		t.Fatalf("verify withdraw: %v", err)
	}
	if res.Valid {
		t.Fatal("a 100-byte withdraw payload must be rejected")
	}
	res, err = validation.VerifyRevoke(make([]byte, 100), testutil.FP, zero48, nil)
	if err != nil {
		t.Fatalf("verify revoke: %v", err)
	}
	if res.Valid {
		t.Fatal("a 100-byte revoke payload must be rejected")
	}
}
