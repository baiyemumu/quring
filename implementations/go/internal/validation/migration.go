// §15 migration wiring (Go Stage 4, lane ①).
//
// Connects the pieces Stage 3 built separately — the announce
// signature checks (announce.go), the 0x08 logic registry
// (registry.go) and the transaction verifier
// (consensus.VerifyTransaction) — to the draft §15.4/§15.5/§15.6
// height and permission rules. Pure functions wherever the rule is a
// pure function of heights; the only chain-state inputs (h_inc,
// anchor_hash_at_h_l2, the caller's UTXO view) are explicit
// parameters, never read from a chain the module does not own.
//
// Rules (draft v7.17 §15.4/§15.5/§15.6, F123/F145/F167/F178/F200/F202/
// F212/F224/F240/F241/F284):
//
//   - Heights are pure functions of (level, H_L2, single-sig emergency):
//     L2 (level 1): notice 86,400, upgrade 40,320;
//     L3 (level 2): notice 20,160, upgrade 7,200;
//     single-sig emergency doubles the notice: L2 172,800, L3 40,320.
//     H_start = H_L2 + notice + upgrade; H_end = H_start + 518,400;
//     H_cut = H_start - min(20,160, upgrade_blocks);
//     freeze (L3 verification window): L2 20,160, L3 7,200 blocks.
//     Four combinations (tx layer; TLS layer is symmetric, same numbers
//     with H_L2_tls): L2 dual H_L2+126,720, L3 dual H_L2+27,360,
//     L2 single H_L2+213,120, L3 single H_L2+47,520.
//   - Announcement takes effect on-chain only if (a) the OP_ANNOUNCE
//     inclusion height h_inc satisfies H_L2 <= h_inc <= H_L2 + 2,880
//     (freshness), (b) anchor_hash equals the best-chain block hash at
//     H_L2, (c) it has not been effectively withdrawn, (d) the on-chain
//     signatures verify (dual, or single-sig emergency + valid envelope).
//   - Withdrawal takes effect iff the OP_WITHDRAW inclusion height
//     h_w <= H_cut (per the withdrawn announcement's own level/mode).
//   - Replacement: seq <= 3; the replacement must be on-chain before the
//     current winner's H_start; the replacement's own H_cut must be
//     <= the replaced announcement's H_start (F240). Conflict: largest
//     seq wins; same seq, dual beats single; same seq and mode, smallest
//     ann_id wins.
//   - Revocation permission (§15.6/F284): the backup key may revoke the
//     main key; the main key may NOT revoke the backup key; either key
//     may revoke itself. A key fingerprint is SHA3-256(public key)
//     (draft §2.1 item 7). VerifyRevoke checks signatures only;
//     CheckRevokePermission is the permission check the caller must
//     apply to the M_revoke payload fingerprint.
//   - ann_id = SHA3-256("QAM/v7/l2-announce" || 0x00 || fp ||
//     canonical_announcement); ann_id_tls = SHA3-256("QAM/v7/tls-announce"
//     || 0x00 || fp || tls_announcement). Note the ann_id domain differs
//     from the signature ctx ("QAM/v7/announce", 15 B) — do not mix them.
//
// Chain-state derivation lives in section15_state.go (2026-12-12
// §15 drill): DeriveSection15State scans a block list for
// OP_ANNOUNCE/OP_WITHDRAW/OP_REVOKE and derives the winner.
// Compressed drill heights enter only via Section15Params
// (TEST-ONLY, regtest); consensus defaults are unchanged.
//
// Python counterpart: qam_node/validation/migration.py — ported rule
// by rule.
package validation

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
)

// --- §15.4/§15.5 height constants (blocks; 30 s/block => 2,880/day) ---
const (
	// HEndSpan is H_end - H_start (180 d).
	HEndSpan = 518_400
	// HCutMinWindow is the H_cut window: H_cut = H_start - min(...).
	HCutMinWindow = 20_160
	// FreshnessWindow is H_L2 <= h_inc <= H_L2+2,880.
	FreshnessWindow = 2_880
	// MaxSeq is the max announcement seq (first + 2 replacements).
	MaxSeq = 3
)

// NoticeBlocks are the notice periods per level (L2 30 d, L3 7 d).
var NoticeBlocks = map[int]int64{1: 86_400, 2: 20_160}

// UpgradeBlocks are the upgrade periods per level (L2 14 d, L3 2.5 d).
var UpgradeBlocks = map[int]int64{1: 40_320, 2: 7_200}

// NoticeBlocksSingle are the single-sig emergency notice periods
// (notice doubled).
var NoticeBlocksSingle = map[int]int64{1: 172_800, 2: 40_320}

// FreezeBlocks are the L3 verification windows per level.
var FreezeBlocks = map[int]int64{1: 20_160, 2: 7_200}

// Section15Params bundles the §15 height parameters.  The zero
// value is NOT valid; use ConsensusSection15Params.  Non-consensus
// values are a TEST-ONLY drill hook (compressed heights, regtest
// only, mirroring the regtest target); production code must use
// the consensus values.  Maps are keyed by level (1=L2, 2=L3).
type Section15Params struct {
	NoticeBlocks       map[int]int64
	UpgradeBlocks      map[int]int64
	NoticeBlocksSingle map[int]int64
	HEndSpan           int64
	HCutWindow         int64
	FreshnessWindow    int64
	FreezeBlocks       map[int]int64
}

// ConsensusSection15Params returns the draft §15.4 consensus values.
func ConsensusSection15Params() Section15Params {
	return Section15Params{
		NoticeBlocks:       map[int]int64{1: 86_400, 2: 20_160},
		UpgradeBlocks:      map[int]int64{1: 40_320, 2: 7_200},
		NoticeBlocksSingle: map[int]int64{1: 172_800, 2: 40_320},
		HEndSpan:           HEndSpan,
		HCutWindow:         HCutMinWindow,
		FreshnessWindow:    FreshnessWindow,
		FreezeBlocks:       map[int]int64{1: 20_160, 2: 7_200},
	}
}

// IsConsensus reports whether p equals the consensus values.
func (p Section15Params) IsConsensus() bool {
	c := ConsensusSection15Params()
	eq := func(a, b map[int]int64) bool {
		if len(a) != len(b) {
			return false
		}
		for k, v := range b {
			if a[k] != v {
				return false
			}
		}
		return true
	}
	return eq(p.NoticeBlocks, c.NoticeBlocks) &&
		eq(p.UpgradeBlocks, c.UpgradeBlocks) &&
		eq(p.NoticeBlocksSingle, c.NoticeBlocksSingle) &&
		p.HEndSpan == c.HEndSpan && p.HCutWindow == c.HCutWindow &&
		p.FreshnessWindow == c.FreshnessWindow &&
		eq(p.FreezeBlocks, c.FreezeBlocks)
}

func (p Section15Params) validate() error {
	for _, m := range []map[int]int64{p.NoticeBlocks, p.UpgradeBlocks,
		p.NoticeBlocksSingle, p.FreezeBlocks} {
		for _, level := range []int{1, 2} {
			if m[level] <= 0 {
				return fmt.Errorf("validation: Section15Params values must be positive")
			}
		}
	}
	if p.HEndSpan <= 0 || p.HCutWindow <= 0 || p.FreshnessWindow < 0 {
		return fmt.Errorf("validation: Section15Params spans must be positive")
	}
	return nil
}

// DomainL2Announce is the ann_id domain for tx-layer announcements.
var DomainL2Announce = []byte("QAM/v7/l2-announce")

// DomainTLSAnnounce is the ann_id domain for TLS-layer announcements.
var DomainTLSAnnounce = []byte("QAM/v7/tls-announce")

// AnnounceHeights are the pure-function heights for one announcement
// (tx or TLS layer).
type AnnounceHeights struct {
	HL2                int64
	Level              int // 1 = L2, 2 = L3
	SingleSigEmergency bool
	NoticeBlocks       int64
	UpgradeBlocks      int64
	HStart             int64
	HEnd               int64
	HCut               int64
	FreezeBlocks       int64
}

// AnnouncementHeights returns H_start/H_end/H_cut/freeze as a pure
// function of (level, H_L2, single-sig emergency) — draft §15.4
// (F123/F178/F200/F240).
//
// Only two legal (notice, upgrade) combinations exist per level
// (F145); anything else is rejected here, never silently normalised.
func AnnouncementHeights(level int, hL2 int64, singleSigEmergency bool) (AnnounceHeights, error) {
	return AnnouncementHeightsWithParams(level, hL2, singleSigEmergency,
		ConsensusSection15Params())
}

// AnnouncementHeightsWithParams is AnnouncementHeights with explicit
// §15 parameters (TEST-ONLY compressed drill heights; consensus
// default above).
func AnnouncementHeightsWithParams(level int, hL2 int64, singleSigEmergency bool, params Section15Params) (AnnounceHeights, error) {
	if err := params.validate(); err != nil {
		return AnnounceHeights{}, err
	}
	if level != 1 && level != 2 {
		return AnnounceHeights{}, fmt.Errorf("validation: announcement level must be 1 (L2) or 2 (L3), got %d", level)
	}
	if hL2 < 0 {
		return AnnounceHeights{}, fmt.Errorf("validation: H_L2 must be >= 0")
	}
	var notice int64
	if singleSigEmergency {
		notice = params.NoticeBlocksSingle[level]
	} else {
		notice = params.NoticeBlocks[level]
	}
	upgrade := params.UpgradeBlocks[level]
	hStart := hL2 + notice + upgrade
	minWindow := params.HCutWindow
	if upgrade < minWindow {
		minWindow = upgrade
	}
	return AnnounceHeights{
		HL2: hL2, Level: level, SingleSigEmergency: singleSigEmergency,
		NoticeBlocks: notice, UpgradeBlocks: upgrade,
		HStart: hStart, HEnd: hStart + params.HEndSpan,
		HCut:         hStart - minWindow,
		FreezeBlocks: params.FreezeBlocks[level],
	}, nil
}

// CanonicalAnnouncement is the parsed 214 B canonical_announcement
// (§15.4 v2 layout).
type CanonicalAnnouncement struct {
	Version       uint32
	Level         byte
	Seq           int64
	HL2           int64
	AnchorHash    []byte // 32 B
	HStart        int64
	HEnd          int64
	PkgHash       []byte // 32 B
	EvidenceHash  []byte // 32 B
	NoticeBlocks  int64
	UpgradeBlocks int64
	Flags         byte
	L3SignalHash  []byte // 32 B
	RevokeRef     []byte // 32 B
}

// ParseCanonicalAnnouncement parses the 214 B canonical_announcement.
func ParseCanonicalAnnouncement(data []byte) (*CanonicalAnnouncement, error) {
	if len(data) != AnnouncementTxLen {
		return nil, fmt.Errorf("validation: canonical_announcement must be %d B, got %d",
			AnnouncementTxLen, len(data))
	}
	p := &CanonicalAnnouncement{
		Version:       binary.LittleEndian.Uint32(data[0:4]),
		Level:         data[4],
		Seq:           int64(binary.LittleEndian.Uint64(data[5:13])),
		HL2:           int64(binary.LittleEndian.Uint64(data[13:21])),
		AnchorHash:    append([]byte(nil), data[21:53]...),
		HStart:        int64(binary.LittleEndian.Uint64(data[53:61])),
		HEnd:          int64(binary.LittleEndian.Uint64(data[61:69])),
		PkgHash:       append([]byte(nil), data[69:101]...),
		EvidenceHash:  append([]byte(nil), data[101:133]...),
		NoticeBlocks:  int64(binary.LittleEndian.Uint64(data[133:141])),
		UpgradeBlocks: int64(binary.LittleEndian.Uint64(data[141:149])),
		Flags:         data[149],
		L3SignalHash:  append([]byte(nil), data[150:182]...),
		RevokeRef:     append([]byte(nil), data[182:214]...),
	}
	return p, nil
}

// TLSAnnouncement is the parsed 182 B tls_announcement (§15.6 layout,
// no l3_signal_hash).
type TLSAnnouncement struct {
	Version       uint32
	Level         byte
	Seq           int64
	HL2TLS        int64
	AnchorHashTLS []byte // 32 B
	HStartTLS     int64
	HEndTLS       int64
	PkgHash       []byte // 32 B
	EvidenceHash  []byte // 32 B
	NoticeBlocks  int64
	UpgradeBlocks int64
	Flags         byte
	RevokeRef     []byte // 32 B
}

// ParseTLSAnnouncement parses the 182 B tls_announcement.
func ParseTLSAnnouncement(data []byte) (*TLSAnnouncement, error) {
	if len(data) != AnnouncementTLSLen {
		return nil, fmt.Errorf("validation: tls_announcement must be %d B, got %d",
			AnnouncementTLSLen, len(data))
	}
	p := &TLSAnnouncement{
		Version:       binary.LittleEndian.Uint32(data[0:4]),
		Level:         data[4],
		Seq:           int64(binary.LittleEndian.Uint64(data[5:13])),
		HL2TLS:        int64(binary.LittleEndian.Uint64(data[13:21])),
		AnchorHashTLS: append([]byte(nil), data[21:53]...),
		HStartTLS:     int64(binary.LittleEndian.Uint64(data[53:61])),
		HEndTLS:       int64(binary.LittleEndian.Uint64(data[61:69])),
		PkgHash:       append([]byte(nil), data[69:101]...),
		EvidenceHash:  append([]byte(nil), data[101:133]...),
		NoticeBlocks:  int64(binary.LittleEndian.Uint64(data[133:141])),
		UpgradeBlocks: int64(binary.LittleEndian.Uint64(data[141:149])),
		Flags:         data[149],
		RevokeRef:     append([]byte(nil), data[150:182]...),
	}
	return p, nil
}

// ComputeAnnID returns ann_id = SHA3-256("QAM/v7/l2-announce" || 0x00
// || fp || canonical_announcement) (F123).
func ComputeAnnID(chainFingerprint, canonicalAnnouncement []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("validation: chain_fingerprint must be 32 bytes")
	}
	if len(canonicalAnnouncement) != AnnouncementTxLen {
		return nil, fmt.Errorf("validation: canonical_announcement must be %d B", AnnouncementTxLen)
	}
	h := sha3.New256()
	_, _ = h.Write(DomainL2Announce)
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chainFingerprint)
	_, _ = h.Write(canonicalAnnouncement)
	return h.Sum(nil), nil
}

// ComputeAnnIDTLS returns ann_id_tls =
// SHA3-256("QAM/v7/tls-announce" || 0x00 || fp || tls_announcement)
// (F171/F202).
func ComputeAnnIDTLS(chainFingerprint, tlsAnnouncement []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("validation: chain_fingerprint must be 32 bytes")
	}
	if len(tlsAnnouncement) != AnnouncementTLSLen {
		return nil, fmt.Errorf("validation: tls_announcement must be %d B", AnnouncementTLSLen)
	}
	h := sha3.New256()
	_, _ = h.Write(DomainTLSAnnounce)
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chainFingerprint)
	_, _ = h.Write(tlsAnnouncement)
	return h.Sum(nil), nil
}

// PublicKeyFingerprint returns a key fingerprint = SHA3-256(public
// key) (draft §2.1 item 7).
func PublicKeyFingerprint(publicKey []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(publicKey)
	return h.Sum(nil)
}

// CheckRevokePermission checks revocation permission (§15.6/F284).
//
// Inputs are key fingerprints (SHA3-256 of the public keys), not the
// keys themselves. Rules: the backup key may revoke the main key;
// the main key may NOT revoke the backup key; either key may revoke
// itself. An unknown issuer or an unknown revoked key is refused
// (fail closed — the caller must know both keys).
// Returns (allowed, reason); reason is "" when allowed.
func CheckRevokePermission(revokedFingerprint, issuerFingerprint, mainFingerprint, backupFingerprint []byte) (bool, string) {
	for name, fp := range map[string][]byte{
		"revoked_fingerprint": revokedFingerprint,
		"issuer_fingerprint":  issuerFingerprint,
		"main_fingerprint":    mainFingerprint,
		"backup_fingerprint":  backupFingerprint,
	} {
		if len(fp) != 32 {
			return false, fmt.Sprintf("%s must be 32 bytes", name)
		}
	}
	if bytes.Equal(mainFingerprint, backupFingerprint) {
		return false, "main and backup fingerprints are identical"
	}
	if bytes.Equal(issuerFingerprint, revokedFingerprint) {
		return true, "" // self-revocation: either key may revoke itself
	}
	if bytes.Equal(issuerFingerprint, backupFingerprint) &&
		bytes.Equal(revokedFingerprint, mainFingerprint) {
		return true, "" // backup may revoke main
	}
	if bytes.Equal(issuerFingerprint, mainFingerprint) &&
		bytes.Equal(revokedFingerprint, backupFingerprint) {
		return false, "main key may not revoke the backup key (F284)"
	}
	if !bytes.Equal(issuerFingerprint, mainFingerprint) &&
		!bytes.Equal(issuerFingerprint, backupFingerprint) {
		return false, "issuer is neither the main nor the backup key"
	}
	return false, "revoked key is neither the main nor the backup key"
}

// AnnounceRecord is one injected L2/L3 announcement (tx layer, or TLS
// layer when Layer == 0x02). HInc is the on-chain inclusion height of
// the OP_ANNOUNCE output; heights are the pure-function values.
type AnnounceRecord struct {
	AnnID              []byte
	Layer              int // 0x01 tx, 0x02 TLS
	Level              int
	Seq                int64
	HL2                int64
	AnchorHash         []byte
	HStart             int64
	HEnd               int64
	HCut               int64
	SingleSigEmergency bool
	HInc               int64
}

// InjectResult is the result of InjectAnnounce / InjectAnnounceTLS.
type InjectResult struct {
	Valid  bool
	Reason string
	Record *AnnounceRecord
}

func checkAnnouncementFields(version uint32, expectedVersion uint32, flags byte, notice, upgrade, hStart, hEnd int64, seq int64, heights AnnounceHeights, layerName string) string {
	if expectedVersion != 0 && version != expectedVersion {
		return fmt.Sprintf("%s version %d != %d (current format version)", layerName, version, expectedVersion)
	}
	if flags&^0x01 != 0 {
		return fmt.Sprintf("%s flags %#x has reserved bits set", layerName, flags)
	}
	if seq < 1 {
		return fmt.Sprintf("%s seq %d < 1 (first announcement is seq 1)", layerName, seq)
	}
	if notice != heights.NoticeBlocks {
		return fmt.Sprintf("%s notice_blocks %d != %d for level %d (%s)",
			layerName, notice, heights.NoticeBlocks, heights.Level,
			map[bool]string{true: "single-sig", false: "dual"}[heights.SingleSigEmergency])
	}
	if upgrade != heights.UpgradeBlocks {
		return fmt.Sprintf("%s upgrade_blocks %d != %d for level %d",
			layerName, upgrade, heights.UpgradeBlocks, heights.Level)
	}
	if hStart != heights.HStart {
		return fmt.Sprintf("%s h_start %d != pure-function value %d",
			layerName, hStart, heights.HStart)
	}
	if hEnd != heights.HEnd {
		return fmt.Sprintf("%s h_end %d != pure-function value %d",
			layerName, hEnd, heights.HEnd)
	}
	if seq > MaxSeq {
		return fmt.Sprintf("%s seq %d > MAX_SEQ %d", layerName, seq, MaxSeq)
	}
	return ""
}

// InjectAnnounce injects a tx-layer OP_ANNOUNCE (0xB3, layer 0x01)
// from the chain.
//
// Checks, in order: signature verification (dual, or single-sig
// emergency + valid envelope — via VerifyAnnounce), level/(notice,
// upgrade) legality (F145), H_start/H_end against the pure function,
// seq <= 3, freshness (H_L2 <= h_inc <= H_L2+2,880), anchor_hash ==
// best-chain block hash at H_L2. Any failure returns Valid=false
// with the reason; missing keys return an error (fail closed, same as
// the announce module).
func InjectAnnounce(payload, chainFingerprint, mainPK, backupPK []byte, hInc int64, anchorHashAtHL2 []byte) (InjectResult, error) {
	return InjectAnnounceWithParams(payload, chainFingerprint, mainPK, backupPK, hInc, anchorHashAtHL2, ConsensusSection15Params())
}

// InjectAnnounceWithParams is InjectAnnounce with explicit §15
// parameters (TEST-ONLY compressed drill heights).
func InjectAnnounceWithParams(payload, chainFingerprint, mainPK, backupPK []byte, hInc int64, anchorHashAtHL2 []byte, params Section15Params) (InjectResult, error) {
	ver, err := VerifyAnnounce(payload, chainFingerprint, mainPK, backupPK)
	if err != nil {
		return InjectResult{}, err
	}
	if !ver.Valid {
		return InjectResult{Valid: false, Reason: "signature: " + ver.Reason}, nil
	}
	if len(payload) < 2 || payload[0] != LayerTx {
		return InjectResult{Valid: false, Reason: "not a tx-layer (0x01) announcement"}, nil
	}
	parsed, err := ParseCanonicalAnnouncement(payload[2 : 2+AnnouncementTxLen])
	if err != nil {
		return InjectResult{Valid: false, Reason: err.Error()}, nil
	}
	single := parsed.Flags&0x01 != 0
	heights, err := AnnouncementHeightsWithParams(int(parsed.Level), parsed.HL2, single, params)
	if err != nil {
		return InjectResult{Valid: false, Reason: err.Error()}, nil
	}
	if msg := checkAnnouncementFields(parsed.Version, 2, parsed.Flags, parsed.NoticeBlocks, parsed.UpgradeBlocks,
		parsed.HStart, parsed.HEnd, parsed.Seq, heights, "tx announcement"); msg != "" {
		return InjectResult{Valid: false, Reason: msg}, nil
	}
	if !(parsed.HL2 <= hInc && hInc <= parsed.HL2+params.FreshnessWindow) {
		return InjectResult{Valid: false, Reason: fmt.Sprintf(
			"inclusion height h_inc=%d outside freshness window [%d, %d]",
			hInc, parsed.HL2, parsed.HL2+params.FreshnessWindow)}, nil
	}
	if !bytes.Equal(parsed.AnchorHash, anchorHashAtHL2) {
		return InjectResult{Valid: false, Reason: "anchor_hash != best-chain block hash at H_L2"}, nil
	}
	annID, err := ComputeAnnID(chainFingerprint, payload[2:2+AnnouncementTxLen])
	if err != nil {
		return InjectResult{Valid: false, Reason: err.Error()}, nil
	}
	return InjectResult{Valid: true, Record: &AnnounceRecord{
		AnnID: annID, Layer: LayerTx, Level: int(parsed.Level),
		Seq: parsed.Seq, HL2: parsed.HL2,
		AnchorHash: parsed.AnchorHash, HStart: heights.HStart,
		HEnd: heights.HEnd, HCut: heights.HCut,
		SingleSigEmergency: single, HInc: hInc,
	}}, nil
}

// InjectAnnounceTLS injects a TLS-layer OP_ANNOUNCE (0xB3, layer
// 0x02). Same checks as InjectAnnounce, with the TLS announcement
// layout, the "QAM/v7/tls-announce" ann_id domain, and TLS-layer
// heights (F171/F202 — symmetric to the tx layer).
func InjectAnnounceTLS(payload, chainFingerprint, mainPK, backupPK []byte, hInc int64, anchorHashAtHL2TLS []byte) (InjectResult, error) {
	return InjectAnnounceTLSWithParams(payload, chainFingerprint, mainPK, backupPK, hInc, anchorHashAtHL2TLS, ConsensusSection15Params())
}

// InjectAnnounceTLSWithParams is InjectAnnounceTLS with explicit
// §15 parameters (TEST-ONLY compressed drill heights).
func InjectAnnounceTLSWithParams(payload, chainFingerprint, mainPK, backupPK []byte, hInc int64, anchorHashAtHL2TLS []byte, params Section15Params) (InjectResult, error) {
	ver, err := VerifyAnnounce(payload, chainFingerprint, mainPK, backupPK)
	if err != nil {
		return InjectResult{}, err
	}
	if !ver.Valid {
		return InjectResult{Valid: false, Reason: "signature: " + ver.Reason}, nil
	}
	if len(payload) < 2 || payload[0] != LayerTLS {
		return InjectResult{Valid: false, Reason: "not a TLS-layer (0x02) announcement"}, nil
	}
	parsed, err := ParseTLSAnnouncement(payload[2 : 2+AnnouncementTLSLen])
	if err != nil {
		return InjectResult{Valid: false, Reason: err.Error()}, nil
	}
	single := parsed.Flags&0x01 != 0
	heights, err := AnnouncementHeightsWithParams(int(parsed.Level), parsed.HL2TLS, single, params)
	if err != nil {
		return InjectResult{Valid: false, Reason: err.Error()}, nil
	}
	if msg := checkAnnouncementFields(parsed.Version, 0, parsed.Flags, parsed.NoticeBlocks, parsed.UpgradeBlocks,
		parsed.HStartTLS, parsed.HEndTLS, parsed.Seq, heights, "TLS announcement"); msg != "" {
		return InjectResult{Valid: false, Reason: msg}, nil
	}
	if !(parsed.HL2TLS <= hInc && hInc <= parsed.HL2TLS+params.FreshnessWindow) {
		return InjectResult{Valid: false, Reason: fmt.Sprintf(
			"inclusion height h_inc=%d outside freshness window [%d, %d]",
			hInc, parsed.HL2TLS, parsed.HL2TLS+params.FreshnessWindow)}, nil
	}
	if !bytes.Equal(parsed.AnchorHashTLS, anchorHashAtHL2TLS) {
		return InjectResult{Valid: false, Reason: "anchor_hash_tls != best-chain block hash at H_L2_tls"}, nil
	}
	annID, err := ComputeAnnIDTLS(chainFingerprint, payload[2:2+AnnouncementTLSLen])
	if err != nil {
		return InjectResult{Valid: false, Reason: err.Error()}, nil
	}
	return InjectResult{Valid: true, Record: &AnnounceRecord{
		AnnID: annID, Layer: LayerTLS, Level: int(parsed.Level),
		Seq: parsed.Seq, HL2: parsed.HL2TLS,
		AnchorHash: parsed.AnchorHashTLS, HStart: heights.HStart,
		HEnd: heights.HEnd, HCut: heights.HCut,
		SingleSigEmergency: single, HInc: hInc,
	}}, nil
}

// WithdrawEffective reports whether a withdrawal takes effect: iff
// its OP_WITHDRAW inclusion height h_w <= H_cut (per the withdrawn
// announcement's own level/mode; F167/F200). After H_cut the
// announcement can no longer be withdrawn — it will activate at its
// H_start.
func WithdrawEffective(hW, hCut int64) bool {
	return hW <= hCut
}

// AnnouncementActive reports whether the announcement is in its
// active window [H_start, H_end) at height and has not been
// effectively withdrawn. Before H_start it is announced but not yet
// active; at/after H_end it is spent.
func AnnouncementActive(record *AnnounceRecord, height int64, withdrawn bool) bool {
	if withdrawn {
		return false
	}
	return record.HStart <= height && height < record.HEnd
}

// ResolveConflict applies the unique conflict rule (F123): largest
// seq wins; same seq, dual beats single-sig emergency; same seq and
// mode, smallest ann_id wins. Returns nil for an empty set.
func ResolveConflict(records []*AnnounceRecord) *AnnounceRecord {
	if len(records) == 0 {
		return nil
	}
	best := records[0]
	for _, r := range records[1:] {
		if r.Seq > best.Seq {
			best = r
			continue
		}
		if r.Seq < best.Seq {
			continue
		}
		// Same seq: dual beats single.
		if best.SingleSigEmergency && !r.SingleSigEmergency {
			best = r
			continue
		}
		if r.SingleSigEmergency && !best.SingleSigEmergency {
			continue
		}
		// Same seq and mode: smallest ann_id wins.
		if bytes.Compare(r.AnnID, best.AnnID) < 0 {
			best = r
		}
	}
	return best
}

// ReplacementValid checks a replacement announcement against the
// current winner (F167/F200/F240): seq <= 3, seq strictly increases,
// it must be on-chain before the current winner's H_start, and its
// own H_cut must be <= the current winner's H_start (otherwise the
// replacement could not itself be withdrawn in time).
func ReplacementValid(newRec, current *AnnounceRecord) (bool, string) {
	if newRec.Seq > MaxSeq {
		return false, fmt.Sprintf("replacement seq %d > MAX_SEQ %d", newRec.Seq, MaxSeq)
	}
	if newRec.Seq <= current.Seq {
		return false, fmt.Sprintf("replacement seq %d does not increase on current seq %d",
			newRec.Seq, current.Seq)
	}
	if newRec.HInc >= current.HStart {
		return false, fmt.Sprintf("replacement h_inc %d is not before current H_start %d",
			newRec.HInc, current.HStart)
	}
	if newRec.HCut > current.HStart {
		return false, fmt.Sprintf("replacement H_cut %d > current H_start %d (F240)",
			newRec.HCut, current.HStart)
	}
	if bytes.Equal(newRec.AnnID, current.AnnID) {
		return false, "replacement is identical to the current winner"
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// 0x08 activation helper (used by consensus.VerifyTransaction)

// CheckVersionedLogic is the thin re-export of CheckLogic for the
// transaction layer: the activation heights come from injected L2
// announcements (via InjectAnnounce), never from a default.
func CheckVersionedLogic(logicID uint16, height int64, activationHeights map[uint16]int64) (bool, string) {
	res := CheckLogic(logicID, height, activationHeights)
	return res.Valid, res.Reason
}
