// Data-output embedded-signature verification (draft v7.16/v7.17
// §2.1, output sum type: 0xB2/0xB3/0xB5 payload layouts; §2.2 item 2,
// ctx table; §15.6, on-chain announcement / withdrawal / revocation
// signature checks; F192, payload-embedded signatures, nodes verify
// only on on-chain data; F284, OP_REVOKE 0xB5).
// Python counterpart: qam_node/validation/announce.py — ported rule
// by rule.
//
// Signed messages (byte-exact, ctx always the literal string, never
// a misspelled length):
//   - Withdraw 0xB2: M_withdraw = "QAM/v7/keymgmt" (14 B) || 0x00 ||
//     fp (32 B) || kind 0x03 || seq uint64le || ann_id (32 B) ||
//     timestamp uint64le = 96 B (F256); signatures are SLH-DSA under
//     ctx "QAM/v7/keymgmt".
//   - Announce 0xB3: tx layer M_release_ann = "QAM/v7/announce" ||
//     0x00 || fp || canonical_announcement (214 B); TLS layer
//     M_tls_ann = "QAM/v7/tls-ann" || 0x00 || fp || tls_announcement
//     (182 B). **Note**: "QAM/v7/announce" is literally **15 B** (the
//     draft's F237 line saying "14 B" is a typo — Stage 1 already
//     found the same mislabeled length; code follows the literal
//     string, and this package asserts the length). The signature ctx
//     and the signed message's ctx prefix are the same literal.
//   - Revoke 0xB5: M_revoke = "QAM/v7/keymgmt" (14 B) || 0x00 || fp
//     (32 B) || kind 0x01 || seq uint64le || payload (40 B = revoked
//     public-key fingerprint 32 B || revoke_seq uint64le) || timestamp
//     uint64le = 104 B (F258); signatures likewise SLH-DSA under ctx
//     "QAM/v7/keymgmt".
//
// Payload layouts (excluding the 1-byte type byte and 4-byte length
// prefix, i.e. the TxOutput.Payload content):
//   - 0xB2: M_withdraw (96) || sig_count (1) || sig_1 (16,224) ||
//     [sig_2 (16,224)] || [emergency envelope (16,360), single-sig
//     only]; dual 32,545 B, single-emergency 32,681 B.
//   - 0xB3: layer (1) || sig_count (1) || announcement (214/182) ||
//     sig_1 || [sig_2] || [emergency envelope, single-sig only];
//     tx layer dual 32,664 B / single 32,800 B, TLS layer dual
//     32,632 B / single 32,768 B.
//   - 0xB5: M_revoke (104) || sig_count (1) || sig_1 || [sig_2];
//     single 16,329 B, dual 32,553 B (no emergency envelope — a
//     single-signed revocation is itself effective, F284 condition ②).
//
// Signature order is fixed: dual-signed sig_1 = main key, sig_2 =
// backup key; single-signed sig_1 = acting main (backup key) +
// emergency envelope (F195: revoke_ref || M_revoke ||
// revocation_sig, 16,360 B).
//
// **A missing announcement public key is an explicit error**:
// verification functions whose needed public key (main / backup /
// issuer) is nil return an error, never pretend to pass. Public keys
// come from the publication keys announced via the genesis
// announcement channel, injected by the caller — this package does
// not guess and has no built-in test keys. Tampered signatures /
// structural errors / flags-vs-revoke_ref mismatches return
// valid=false (not an error); only "cannot verify" (missing key) is
// an error.
package validation

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"

	"qam-node-go/internal/crypto"
)

// ctx literal strings (draft §2.2 item 2). QAM/v7/announce is really
// 15 B, see package docstring; the lengths are asserted in init.
var (
	// CtxKeyMgmt is "QAM/v7/keymgmt" (14 B).
	CtxKeyMgmt = []byte("QAM/v7/keymgmt")
	// CtxAnnounce is "QAM/v7/announce" (15 B).
	CtxAnnounce = []byte("QAM/v7/announce")
	// CtxTLSAnn is "QAM/v7/tls-ann" (14 B).
	CtxTLSAnn = []byte("QAM/v7/tls-ann")
)

func init() {
	if len(CtxKeyMgmt) != 14 || len(CtxAnnounce) != 15 || len(CtxTLSAnn) != 14 {
		panic("validation: announce ctx literal lengths are wrong")
	}
}

// SigLenSLH is the SLH-DSA-SHAKE-192s signature length, 16,224.
const SigLenSLH = crypto.SLHDSA192sSignatureLen

// Exact payload lengths (draft §2.1, excluding type byte and length
// prefix).
const (
	WithdrawPayloadDual      = 32545
	WithdrawPayloadSingle    = 32681
	AnnouncePayloadTxDual    = 32664
	AnnouncePayloadTLSDual   = 32632
	AnnouncePayloadTxSingle  = 32800
	AnnouncePayloadTLSSingle = 32768
	RevokePayloadSingle      = 16329
	RevokePayloadDual        = 32553

	MWithdrawLen       = 96
	MRevokeLen         = 104
	AnnouncementTxLen  = 214
	AnnouncementTLSLen = 182
	EnvelopeLen        = 16360 // revoke_ref 32 + M_revoke 104 + revocation_sig 16224

	// ANN_FLAGS_OFFSET / ANN_REVOKE_REF_OFFSET_TX /
	// ANN_REVOKE_REF_OFFSET_TLS: the flags and revoke_ref offsets in
	// canonical / TLS announcements (identical tail layout: flags at
	// 149, revoke_ref at 150..182 / 182..214).
	AnnFlagsOffset        = 149
	AnnRevokeRefOffsetTx  = 182
	AnnRevokeRefOffsetTLS = 150

	// LayerTx / LayerTLS are the 0xB3 layer bytes.
	LayerTx  = 0x01
	LayerTLS = 0x02

	// KindRevoke / KindWithdraw are the M kinds.
	KindRevoke   = 0x01
	KindWithdraw = 0x03
)

// DomainRevokeRef is the domain label (F212): revoke_ref =
// SHA3-256("QAM/v7/revoke-ref" || 0x00 || fp || M_revoke), M_revoke
// without signatures.
var DomainRevokeRef = []byte("QAM/v7/revoke-ref")

// AnnounceVerifyResult is a data-output verification result.
// valid=false means the signature / structure is invalid;
// singleSigEmergency true means the single-sig emergency path was
// taken (a valid emergency envelope must be attached). A missing key
// makes the function return an error, not this result.
type AnnounceVerifyResult struct {
	Valid              bool
	Reason             string
	Kind               string // "withdraw" | "announce" | "revoke"
	SigCount           int
	SingleSigEmergency bool
}

// ---------------------------------------------------------------------------
// signed-message construction
// ---------------------------------------------------------------------------

// BuildMWithdraw builds M_withdraw (96 B, F256).
func BuildMWithdraw(chainFingerprint []byte, seq int64, annID []byte, timestamp int64) ([]byte, error) {
	if len(chainFingerprint) != 32 || len(annID) != 32 {
		return nil, fmt.Errorf("validation: chain_fingerprint and ann_id must be 32 bytes")
	}
	out := make([]byte, 0, MWithdrawLen)
	out = append(out, CtxKeyMgmt...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, KindWithdraw)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], uint64(seq))
	out = append(out, tmp[:]...)
	out = append(out, annID...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(timestamp))
	out = append(out, tmp[:]...)
	return out, nil
}

// BuildMRevoke builds M_revoke (104 B, F258).
func BuildMRevoke(chainFingerprint []byte, seq int64, revokedFingerprint []byte, revokeSeq, timestamp int64) ([]byte, error) {
	if len(chainFingerprint) != 32 || len(revokedFingerprint) != 32 {
		return nil, fmt.Errorf("validation: chain_fingerprint and revoked_fingerprint must be 32 bytes")
	}
	payload := append(append([]byte(nil), revokedFingerprint...), make([]byte, 8)...)
	binary.LittleEndian.PutUint64(payload[32:], uint64(revokeSeq))
	out := make([]byte, 0, MRevokeLen)
	out = append(out, CtxKeyMgmt...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, KindRevoke)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], uint64(seq))
	out = append(out, tmp[:]...)
	out = append(out, payload...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(timestamp))
	out = append(out, tmp[:]...)
	return out, nil
}

// BuildMReleaseAnn builds M_release_ann = "QAM/v7/announce" || 0x00 ||
// fp || announcement (214 B).
func BuildMReleaseAnn(chainFingerprint, canonicalAnnouncement []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("validation: chain_fingerprint must be 32 bytes")
	}
	if len(canonicalAnnouncement) != AnnouncementTxLen {
		return nil, fmt.Errorf("validation: canonical_announcement must be %d B", AnnouncementTxLen)
	}
	out := make([]byte, 0, len(CtxAnnounce)+1+32+AnnouncementTxLen)
	out = append(out, CtxAnnounce...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, canonicalAnnouncement...)
	return out, nil
}

// BuildMTLSAnn builds M_tls_ann = "QAM/v7/tls-ann" || 0x00 || fp ||
// announcement (182 B).
func BuildMTLSAnn(chainFingerprint, tlsAnnouncement []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("validation: chain_fingerprint must be 32 bytes")
	}
	if len(tlsAnnouncement) != AnnouncementTLSLen {
		return nil, fmt.Errorf("validation: tls_announcement must be %d B", AnnouncementTLSLen)
	}
	out := make([]byte, 0, len(CtxTLSAnn)+1+32+AnnouncementTLSLen)
	out = append(out, CtxTLSAnn...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, tlsAnnouncement...)
	return out, nil
}

// CanonicalAnnouncementOptions tunes BuildCanonicalAnnouncement.
type CanonicalAnnouncementOptions struct {
	Version       uint32
	Level         byte
	Seq           int64
	HL2           int64
	AnchorHash    []byte
	HStart        int64
	HEnd          int64
	PkgHash       []byte
	EvidenceHash  []byte
	NoticeBlocks  int64
	UpgradeBlocks int64
	Flags         byte
	L3SignalHash  []byte
	RevokeRef     []byte
}

// BuildCanonicalAnnouncement builds a canonical_announcement (214 B,
// §15.4 L2 announcement details v2 layout).
//
// Field order: version uint32le || level uint8 || seq uint64le ||
// H_L2 uint64le || anchor_hash 32 B || H_start uint64le || H_end
// uint64le || pkg_hash 32 B || evidence_hash 32 B || notice_blocks
// uint64le || upgrade_blocks uint64le || flags uint8 ||
// l3_signal_hash 32 B || revoke_ref 32 B. For test / vector
// construction only; on-chain parsing does not depend on this
// function.
func BuildCanonicalAnnouncement(o CanonicalAnnouncementOptions) ([]byte, error) {
	for name, value := range map[string][]byte{
		"anchor_hash":    o.AnchorHash,
		"pkg_hash":       o.PkgHash,
		"evidence_hash":  o.EvidenceHash,
		"l3_signal_hash": o.L3SignalHash,
		"revoke_ref":     o.RevokeRef,
	} {
		if value != nil && len(value) != 32 {
			return nil, fmt.Errorf("validation: %s must be 32 bytes", name)
		}
	}
	zero := make([]byte, 32)
	orZero := func(b []byte) []byte {
		if b == nil {
			return zero
		}
		return b
	}
	out := make([]byte, 0, AnnouncementTxLen)
	var tmp4 [4]byte
	var tmp8 [8]byte
	binary.LittleEndian.PutUint32(tmp4[:], o.Version)
	out = append(out, tmp4[:]...)
	out = append(out, o.Level)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.Seq))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.HL2))
	out = append(out, tmp8[:]...)
	out = append(out, orZero(o.AnchorHash)...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.HStart))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.HEnd))
	out = append(out, tmp8[:]...)
	out = append(out, orZero(o.PkgHash)...)
	out = append(out, orZero(o.EvidenceHash)...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.NoticeBlocks))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.UpgradeBlocks))
	out = append(out, tmp8[:]...)
	out = append(out, o.Flags)
	out = append(out, orZero(o.L3SignalHash)...)
	out = append(out, orZero(o.RevokeRef)...)
	return out, nil
}

// TLSAnnouncementOptions tunes BuildTLSAnnouncement.
type TLSAnnouncementOptions struct {
	Version       uint32
	Level         byte
	Seq           int64
	HL2TLS        int64
	AnchorHashTLS []byte
	HStartTLS     int64
	HEndTLS       int64
	PkgHash       []byte
	EvidenceHash  []byte
	NoticeBlocks  int64
	UpgradeBlocks int64
	Flags         byte
	RevokeRef     []byte
}

// BuildTLSAnnouncement builds a tls_announcement (182 B, §15.6 TLS
// announcement layout), same field shape as the tx layer (without the
// l3_signal_hash segment).
func BuildTLSAnnouncement(o TLSAnnouncementOptions) ([]byte, error) {
	for name, value := range map[string][]byte{
		"anchor_hash_tls": o.AnchorHashTLS,
		"pkg_hash":        o.PkgHash,
		"evidence_hash":   o.EvidenceHash,
		"revoke_ref":      o.RevokeRef,
	} {
		if value != nil && len(value) != 32 {
			return nil, fmt.Errorf("validation: %s must be 32 bytes", name)
		}
	}
	zero := make([]byte, 32)
	orZero := func(b []byte) []byte {
		if b == nil {
			return zero
		}
		return b
	}
	out := make([]byte, 0, AnnouncementTLSLen)
	var tmp4 [4]byte
	var tmp8 [8]byte
	binary.LittleEndian.PutUint32(tmp4[:], o.Version)
	out = append(out, tmp4[:]...)
	out = append(out, o.Level)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.Seq))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.HL2TLS))
	out = append(out, tmp8[:]...)
	out = append(out, orZero(o.AnchorHashTLS)...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.HStartTLS))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.HEndTLS))
	out = append(out, tmp8[:]...)
	out = append(out, orZero(o.PkgHash)...)
	out = append(out, orZero(o.EvidenceHash)...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.NoticeBlocks))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(o.UpgradeBlocks))
	out = append(out, tmp8[:]...)
	out = append(out, o.Flags)
	out = append(out, orZero(o.RevokeRef)...)
	return out, nil
}

// ComputeRevokeRef computes revoke_ref = SHA3-256("QAM/v7/revoke-ref"
// || 0x00 || fp || M_revoke) (F212; M_revoke without signatures).
func ComputeRevokeRef(chainFingerprint, mRevoke []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(DomainRevokeRef)
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chainFingerprint)
	_, _ = h.Write(mRevoke)
	return h.Sum(nil)
}

// ---------------------------------------------------------------------------
// internals
// ---------------------------------------------------------------------------

func verifySLH(publicKey, message, signature, ctx []byte) bool {
	// One SLH-DSA verification; a length / structure error returns
	// false (not an error — callers already separated "missing key"
	// from "bad signature": missing key errors, bad signature returns
	// false).
	ok, err := crypto.Verify(crypto.AlgSLHDSA, publicKey, message, signature, ctx)
	if err != nil {
		return false
	}
	return ok
}

func checkMPrefix(message, chainFingerprint []byte, kind byte, ctx []byte, expectLen int) string {
	if len(message) != expectLen {
		return fmt.Sprintf("message length %d != %d", len(message), expectLen)
	}
	if !bytesEqual(message[:len(ctx)], ctx) {
		return "message ctx prefix mismatch"
	}
	if message[len(ctx)] != 0x00 {
		return "message separator must be 0x00"
	}
	if !bytesEqual(message[len(ctx)+1:len(ctx)+33], chainFingerprint) {
		return "message chain_fingerprint mismatch"
	}
	if message[len(ctx)+33] != kind {
		return fmt.Sprintf("message kind must be 0x%02X", kind)
	}
	return ""
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// parseSigs splits a "... || sig_count || sig_1 || [sig_2] ||
// [envelope]" structure.
//
// sigsOffset is the offset where sig_1 starts; the sig_count byte is
// by default at sigsOffset - 1 (the 0xB2/0xB5 "M || sig_count || sig"
// layout); for 0xB3 the sig_count is at payload offset 1 (before the
// announcement), in which case checkSigCountByte is false.
// envelopeExpected true means a single-sig payload must be followed
// by a 16,360 B emergency envelope (0xB2/0xB3); false means single-sig
// has no envelope (0xB5 — a single-signed revocation is itself
// effective, F284). It returns (sigs, envelopeOrNil, errorOrEmpty).
func parseSigs(payload []byte, sigsOffset, sigCount, singleLen, dualLen int, checkSigCountByte bool, sigCountOffset int, envelopeExpected bool) ([][]byte, []byte, string) {
	if len(payload) != singleLen && len(payload) != dualLen {
		return nil, nil, fmt.Sprintf("payload length %d not in (%d, %d)", len(payload), singleLen, dualLen)
	}
	if checkSigCountByte {
		off := sigsOffset - 1
		if sigCountOffset >= 0 {
			off = sigCountOffset
		}
		if payload[off] != byte(sigCount) {
			return nil, nil, fmt.Sprintf("sig_count byte %d inconsistent with payload length %d", payload[off], len(payload))
		}
	}
	off := sigsOffset
	sig1 := append([]byte(nil), payload[off:off+SigLenSLH]...)
	off += SigLenSLH
	if sigCount == 1 {
		if !envelopeExpected {
			if off != len(payload) {
				return nil, nil, "payload has trailing bytes after sig_1"
			}
			return [][]byte{sig1}, nil, ""
		}
		envelope := append([]byte(nil), payload[off:]...)
		if len(envelope) != EnvelopeLen {
			return nil, nil, fmt.Sprintf("single-sig envelope length %d != %d", len(envelope), EnvelopeLen)
		}
		return [][]byte{sig1}, envelope, ""
	}
	sig2 := append([]byte(nil), payload[off:off+SigLenSLH]...)
	off += SigLenSLH
	if off != len(payload) {
		return nil, nil, "payload has trailing bytes after sig_2"
	}
	return [][]byte{sig1, sig2}, nil, ""
}

func verifyEnvelope(envelope, chainFingerprint, backupPK []byte) (bool, string) {
	// Verify a single-sig emergency envelope (F195/F258): revoke_ref
	// must equal the domain-label hash of the M_revoke inside the
	// envelope; M_revoke must be a valid kind 0x01 revocation message;
	// revocation_sig must be a valid backup-key signature over
	// M_revoke under ctx "QAM/v7/keymgmt"; whether the revocation
	// targets the main key cannot be decided here (the main key
	// fingerprint is unknown) — the caller must separately check that
	// M_revoke's payload fingerprint equals the main key fingerprint.
	if len(envelope) != EnvelopeLen {
		return false, fmt.Sprintf("envelope length %d != %d", len(envelope), EnvelopeLen)
	}
	revokeRef, mRevoke := envelope[:32], envelope[32:32+MRevokeLen]
	revocationSig := envelope[32+MRevokeLen:]
	if !bytesEqual(ComputeRevokeRef(chainFingerprint, mRevoke), revokeRef) {
		return false, "envelope revoke_ref does not match M_revoke"
	}
	if err := checkMPrefix(mRevoke, chainFingerprint, KindRevoke, CtxKeyMgmt, MRevokeLen); err != "" {
		return false, "envelope M_revoke invalid: " + err
	}
	if !verifySLH(backupPK, mRevoke, revocationSig, CtxKeyMgmt) {
		return false, "envelope revocation_sig invalid"
	}
	return true, ""
}

func requireKey(publicKey []byte, role string) ([]byte, error) {
	// A missing key errors (fail closed), never pretends to pass.
	if publicKey == nil {
		return nil, fmt.Errorf("validation: missing %s public key: cannot verify data-output signature without the announced public key (fail closed)", role)
	}
	return publicKey, nil
}

// ---------------------------------------------------------------------------
// 0xB2 withdraw
// ---------------------------------------------------------------------------

// VerifyWithdraw verifies an OP_WITHDRAW (0xB2) payload's embedded
// signature.
//
// Dual-signed (sig_count=2): sig_1 = main key, sig_2 = backup key,
// both must verify; a missing public key returns an error.
// Single-signed emergency (sig_count=1): sig_1 = acting main (backup
// key) + a valid emergency envelope; a missing backupPK returns an
// error (mainPK is not needed).
func VerifyWithdraw(payload, chainFingerprint, mainPK, backupPK []byte) (AnnounceVerifyResult, error) {
	kind := "withdraw"
	if len(payload) != WithdrawPayloadDual && len(payload) != WithdrawPayloadSingle {
		return AnnounceVerifyResult{Valid: false,
			Reason: fmt.Sprintf("OP_WITHDRAW payload length %d not in (%d, %d)", len(payload), WithdrawPayloadDual, WithdrawPayloadSingle),
			Kind:   kind}, nil
	}
	sigCount := int(payload[MWithdrawLen])
	if sigCount != 1 && sigCount != 2 {
		return AnnounceVerifyResult{Valid: false,
			Reason: fmt.Sprintf("OP_WITHDRAW sig_count must be 1 or 2, got %d", sigCount), Kind: kind}, nil
	}
	mWithdraw := payload[:MWithdrawLen]
	if err := checkMPrefix(mWithdraw, chainFingerprint, KindWithdraw, CtxKeyMgmt, MWithdrawLen); err != "" {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_WITHDRAW M_withdraw invalid: " + err, Kind: kind}, nil
	}
	sigs, envelope, perr := parseSigs(payload, MWithdrawLen+1, sigCount, WithdrawPayloadSingle, WithdrawPayloadDual, true, -1, true)
	if perr != "" {
		return AnnounceVerifyResult{Valid: false, Reason: perr, Kind: kind, SigCount: sigCount}, nil
	}
	if sigCount == 2 {
		main, err := requireKey(mainPK, "main")
		if err != nil {
			return AnnounceVerifyResult{}, err
		}
		backup, err := requireKey(backupPK, "backup")
		if err != nil {
			return AnnounceVerifyResult{}, err
		}
		if !verifySLH(main, mWithdraw, sigs[0], CtxKeyMgmt) {
			return AnnounceVerifyResult{Valid: false, Reason: "OP_WITHDRAW sig_1 (main) invalid", Kind: kind, SigCount: 2}, nil
		}
		if !verifySLH(backup, mWithdraw, sigs[1], CtxKeyMgmt) {
			return AnnounceVerifyResult{Valid: false, Reason: "OP_WITHDRAW sig_2 (backup) invalid", Kind: kind, SigCount: 2}, nil
		}
		return AnnounceVerifyResult{Valid: true, Kind: kind, SigCount: 2}, nil
	}
	backup, err := requireKey(backupPK, "backup (acting main)")
	if err != nil {
		return AnnounceVerifyResult{}, err
	}
	if !verifySLH(backup, mWithdraw, sigs[0], CtxKeyMgmt) {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_WITHDRAW sig_1 (acting main) invalid", Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	if envelope == nil {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_WITHDRAW emergency envelope missing", Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	ok, envErr := verifyEnvelope(envelope, chainFingerprint, backup)
	if !ok {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_WITHDRAW emergency envelope invalid: " + envErr, Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	return AnnounceVerifyResult{Valid: true, Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
}

// ---------------------------------------------------------------------------
// 0xB3 announce
// ---------------------------------------------------------------------------

func announceTailOffsets(layer byte) (annLen, revokeOff int) {
	if layer == LayerTx {
		return AnnouncementTxLen, AnnRevokeRefOffsetTx
	}
	return AnnouncementTLSLen, AnnRevokeRefOffsetTLS
}

// VerifyAnnounce verifies an OP_ANNOUNCE (0xB3) payload's embedded
// signature.
//
// Layer 0x01 = tx layer (214 B announcement, M_release_ann, ctx
// "QAM/v7/announce"); 0x02 = TLS layer (182 B announcement,
// M_tls_ann, ctx "QAM/v7/tls-ann"). Dual / single-emergency key rules
// are the same as VerifyWithdraw; plus flags / revoke_ref
// consistency: dual-signed requires flags bit 0 = 0 and revoke_ref
// all zero; single-signed requires flags bit 0 = 1 and the
// announcement's revoke_ref equal to the emergency envelope's
// revoke_ref.
func VerifyAnnounce(payload, chainFingerprint, mainPK, backupPK []byte) (AnnounceVerifyResult, error) {
	kind := "announce"
	if len(payload) < 2 {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE payload shorter than layer+sig_count", Kind: kind}, nil
	}
	layer, sigCount := payload[0], int(payload[1])
	if layer != LayerTx && layer != LayerTLS {
		return AnnounceVerifyResult{Valid: false, Reason: fmt.Sprintf("OP_ANNOUNCE layer must be 0x01/0x02, got 0x%02X", layer), Kind: kind}, nil
	}
	if sigCount != 1 && sigCount != 2 {
		return AnnounceVerifyResult{Valid: false, Reason: fmt.Sprintf("OP_ANNOUNCE sig_count must be 1 or 2, got %d", sigCount), Kind: kind, SigCount: sigCount}, nil
	}
	annLen, revokeOff := announceTailOffsets(layer)
	var ctx []byte
	var singleLen, dualLen int
	if layer == LayerTx {
		ctx = CtxAnnounce
		singleLen, dualLen = AnnouncePayloadTxSingle, AnnouncePayloadTxDual
	} else {
		ctx = CtxTLSAnn
		singleLen, dualLen = AnnouncePayloadTLSSingle, AnnouncePayloadTLSDual
	}
	wantLen := dualLen
	if sigCount == 1 {
		wantLen = singleLen
	}
	if len(payload) != wantLen {
		return AnnounceVerifyResult{Valid: false,
			Reason: fmt.Sprintf("OP_ANNOUNCE payload length %d != %d (layer 0x%02X, sig_count %d)", len(payload), wantLen, layer, sigCount),
			Kind:   kind, SigCount: sigCount}, nil
	}
	announcement := payload[2 : 2+annLen]
	msg := append(append(append([]byte(nil), ctx...), 0x00), append(append([]byte(nil), chainFingerprint...), announcement...)...)
	sigs, envelope, perr := parseSigs(payload, 2+annLen, sigCount, singleLen, dualLen, false, -1, true)
	if perr != "" {
		return AnnounceVerifyResult{Valid: false, Reason: perr, Kind: kind, SigCount: sigCount}, nil
	}
	flags := announcement[AnnFlagsOffset]
	revokeRef := announcement[revokeOff : revokeOff+32]
	if sigCount == 2 {
		if flags&0x01 != 0 {
			return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE dual-signed but flags bit 0 (SINGLE_SIG_EMERGENCY) is set", Kind: kind, SigCount: 2}, nil
		}
		if !bytesEqual(revokeRef, make([]byte, 32)) {
			return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE dual-signed but revoke_ref is not 32 zero bytes", Kind: kind, SigCount: 2}, nil
		}
		main, err := requireKey(mainPK, "main")
		if err != nil {
			return AnnounceVerifyResult{}, err
		}
		backup, err := requireKey(backupPK, "backup")
		if err != nil {
			return AnnounceVerifyResult{}, err
		}
		if !verifySLH(main, msg, sigs[0], ctx) {
			return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE sig_1 (main) invalid", Kind: kind, SigCount: 2}, nil
		}
		if !verifySLH(backup, msg, sigs[1], ctx) {
			return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE sig_2 (backup) invalid", Kind: kind, SigCount: 2}, nil
		}
		return AnnounceVerifyResult{Valid: true, Kind: kind, SigCount: 2}, nil
	}
	if flags&0x01 == 0 {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE single-signed but flags bit 0 (SINGLE_SIG_EMERGENCY) is clear", Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	backup, err := requireKey(backupPK, "backup (acting main)")
	if err != nil {
		return AnnounceVerifyResult{}, err
	}
	if !verifySLH(backup, msg, sigs[0], ctx) {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE sig_1 (acting main) invalid", Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	if envelope == nil {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE emergency envelope missing", Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	if !bytesEqual(revokeRef, envelope[:32]) {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE revoke_ref != emergency envelope revoke_ref", Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	ok, envErr := verifyEnvelope(envelope, chainFingerprint, backup)
	if !ok {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_ANNOUNCE emergency envelope invalid: " + envErr, Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
	}
	return AnnounceVerifyResult{Valid: true, Kind: kind, SigCount: 1, SingleSigEmergency: true}, nil
}

// ---------------------------------------------------------------------------
// 0xB5 revoke
// ---------------------------------------------------------------------------

// VerifyRevoke verifies an OP_REVOKE (0xB5) payload's embedded
// signature (F284).
//
// sig_count=1: sig_1 must be a valid signature by the revocation
// issuer (the backup key; for a self-revocation by the main key, the
// issuer is the self-revoker); a single-signed revocation is itself
// effective. sig_count=2: sig_1 and sig_2 must be valid signatures by
// the main and backup publication keys respectively (dual signing is a
// strengthening, not an effectiveness requirement — but a payload that
// claims dual signing must have both signatures valid, or the payload
// is invalid). A missing issuerPK returns an error; dual-signed with
// a missing cosignerPK also returns an error. Issuer authority
// (backup may revoke main, main may not revoke backup, self-revoke)
// must be checked separately by the caller against M_revoke's payload
// fingerprint — this function only verifies the signatures
// themselves, not authority.
func VerifyRevoke(payload, chainFingerprint, issuerPK, cosignerPK []byte) (AnnounceVerifyResult, error) {
	kind := "revoke"
	if len(payload) != RevokePayloadSingle && len(payload) != RevokePayloadDual {
		return AnnounceVerifyResult{Valid: false,
			Reason: fmt.Sprintf("OP_REVOKE payload length %d not in (%d, %d)", len(payload), RevokePayloadSingle, RevokePayloadDual),
			Kind:   kind}, nil
	}
	sigCount := int(payload[MRevokeLen])
	if sigCount != 1 && sigCount != 2 {
		return AnnounceVerifyResult{Valid: false, Reason: fmt.Sprintf("OP_REVOKE sig_count must be 1 or 2, got %d", sigCount), Kind: kind}, nil
	}
	mRevoke := payload[:MRevokeLen]
	if err := checkMPrefix(mRevoke, chainFingerprint, KindRevoke, CtxKeyMgmt, MRevokeLen); err != "" {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_REVOKE M_revoke invalid: " + err, Kind: kind}, nil
	}
	sigs, _, perr := parseSigs(payload, MRevokeLen+1, sigCount, RevokePayloadSingle, RevokePayloadDual, true, -1, false)
	if perr != "" {
		return AnnounceVerifyResult{Valid: false, Reason: perr, Kind: kind, SigCount: sigCount}, nil
	}
	issuer, err := requireKey(issuerPK, "issuer")
	if err != nil {
		return AnnounceVerifyResult{}, err
	}
	if !verifySLH(issuer, mRevoke, sigs[0], CtxKeyMgmt) {
		return AnnounceVerifyResult{Valid: false, Reason: "OP_REVOKE sig_1 (issuer) invalid", Kind: kind, SigCount: sigCount}, nil
	}
	if sigCount == 2 {
		cosigner, err := requireKey(cosignerPK, "cosigner")
		if err != nil {
			return AnnounceVerifyResult{}, err
		}
		if !verifySLH(cosigner, mRevoke, sigs[1], CtxKeyMgmt) {
			return AnnounceVerifyResult{Valid: false, Reason: "OP_REVOKE sig_2 (cosigner) invalid", Kind: kind, SigCount: 2}, nil
		}
	}
	return AnnounceVerifyResult{Valid: true, Kind: kind, SigCount: sigCount}, nil
}
