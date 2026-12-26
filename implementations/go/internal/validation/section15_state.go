package validation

// §15 chain-state derivation (2026-12-12 migration drill).
//
// Go mirror of Python qam_node/validation/section15_state.py:
// scan a block list in order for OP_BIND (0xB1) / OP_WITHDRAW
// (0xB2) / OP_ANNOUNCE (0xB3) / OP_ROTATE (0xB4) / OP_REVOKE
// (0xB5) outputs and derive the effective §15 state (announcement
// winner, idbind bindings + trust, OP_ROTATE rotated set) as a
// pure function of the chain.  A bad §15 output does not
// invalidate its block; it simply never takes effect and is
// recorded in Rejected with the reason.
//
// No effective announcement => no H_start/H_end: Phase is
// "pre-announcement" at every height and ValidationHeights
// returns the far-future sentinel, so R-FREEZE and the SLH
// coinbase matrix never activate (126,720/645,120 are H_L2=0
// example offsets, not absolute heights; draft F317).
//
// Compressed drill heights enter only via Section15Params
// (TEST-ONLY, regtest).  Missing release keys fail closed:
// announcements/withdrawals/revocations never take effect.
//
// Go has no nodeapp/miner layer; wiring this state into block
// acceptance is the caller's job (ValidateBlockOptions.HStart /
// HEnd).  That gap is recorded in the drill report, not hidden.

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"fmt"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

// NoMigrationHeight is the far-future sentinel for "no effective
// announcement" validation heights.
const NoMigrationHeight = int64(^uint64(0) >> 1)

// Section15Rejected is one §15 output that never took effect.
type Section15Rejected struct {
	Height   int64
	TypeByte byte
	Reason   string
}

// Section15Revocation is one effective OP_REVOKE.
type Section15Revocation struct {
	Height             int64
	RevokedFingerprint []byte
	RevokeSeq          int64
	IssuerFingerprint  []byte
}

// Section15Binding is one OP_BIND identity binding (draft §15.6).
type Section15Binding struct {
	NodeID   []byte
	NodeIDV2 []byte
	Height   int64
}

// Section15Rotation is one OP_ROTATE completion record (draft
// §15.2 F219/F220).  DeathHeight = CompleteHeight + 5 (6
// confirmations after finalize/atomic inclusion).
type Section15Rotation struct {
	OldDigest      []byte
	NewDigest      []byte
	DeclareHeight  int64
	CompleteHeight int64
	DeathHeight    int64
}

type section15Declare struct {
	oldDigest, newDigest []byte
	height               int64
}

// Section15State is the derived §15 state at a chain tip.
type Section15State struct {
	Winner          *AnnounceRecord // tx layer, nil = none
	TLSWinner       *AnnounceRecord
	Candidates      []*AnnounceRecord
	WithdrawnAnnIDs [][]byte
	Revocations     []Section15Revocation
	Rejected        []Section15Rejected
	TipHeight       int64
	// OP_BIND / idbind (Python: bindings, first_announce_h_l2 /
	// first_announce_level).  Bindings is keyed by raw node_id
	// bytes as string; first binding wins.
	Bindings           map[string]Section15Binding
	FirstAnnounceHL2   int64 // H_L2^idbind (F241), tx layer only
	FirstAnnounceLevel int
	HasFirstAnnounce   bool
	// OP_ROTATE rotated set (Python: rotations, _declares keyed
	// by declare txid as string).
	Rotations []Section15Rotation
	declares  map[string]section15Declare
}

// L3First reports L3 evidence/announcement before any L2
// announcement (first tx-layer announcement level == 2): the
// idbind conditional trust root fails and all mappings degrade
// to UNTRUSTED-L3 (draft F103/F126; Python l3_first).
func (s *Section15State) L3First() bool {
	return s.HasFirstAnnounce && s.FirstAnnounceLevel == 2
}

// BindingTrust classifies one node_id at the current tip:
// TRUSTED / PROVISIONAL / UNTRUSTED-L3 / UNTRUSTED-LATE-BIND /
// UNBOUND / PRE-ANNOUNCEMENT (Python binding_trust).  Trusted iff
// a binding exists at height < H_L2^idbind, it is the first
// binding for that node_id (first-bind wins at derivation), and
// it has 6 confirmations (tip >= height + 5, F93).
func (s *Section15State) BindingTrust(nodeID []byte) string {
	binding, ok := s.Bindings[string(nodeID)]
	if !ok {
		return "UNBOUND"
	}
	if s.L3First() {
		return "UNTRUSTED-L3"
	}
	if !s.HasFirstAnnounce {
		return "PRE-ANNOUNCEMENT"
	}
	if binding.Height >= s.FirstAnnounceHL2 {
		return "UNTRUSTED-LATE-BIND"
	}
	if s.TipHeight < binding.Height+5 {
		return "PROVISIONAL"
	}
	return "TRUSTED"
}

// RotatedDead maps old_digest (raw bytes as string) to its death
// height: the first completed rotation wins (minimum death
// height).  Spending from or paying to a dead digest at height
// >= death height is invalid, input and output side (F220;
// Python rotated_dead).
func (s *Section15State) RotatedDead() map[string]int64 {
	out := map[string]int64{}
	for _, r := range s.Rotations {
		k := string(r.OldDigest)
		if cur, ok := out[k]; !ok || r.DeathHeight < cur {
			out[k] = r.DeathHeight
		}
	}
	return out
}

// RotatedViolation returns the rejection reason if tx at height
// spends from or pays to a rotated-dead digest, else "".
// spentDigests are the owner digests of the tx inputs (caller
// resolves via its UTXO view); payment outputs (0x01/0x02/0x04/
// 0x07/0x08) are checked directly.  Reason text mirrors Python
// rotated_violation.
func RotatedViolation(tx *consensus.Transaction, height int64,
	rotatedDead map[string]int64, spentDigests [][]byte) string {
	if len(rotatedDead) == 0 || tx == nil {
		return ""
	}
	for _, digest := range spentDigests {
		if death, ok := rotatedDead[string(digest)]; ok &&
			height >= death {
			return fmt.Sprintf(
				"OP_ROTATE: spending rotated-dead old_digest %x.. "+
					"at height %d >= death height %d (F220)",
				digest[:min(8, len(digest))], height, death)
		}
	}
	for i := range tx.Outputs {
		out := &tx.Outputs[i]
		if consensus.IsPaymentType(out.TypeByte) {
			if death, ok := rotatedDead[string(out.Payload)]; ok &&
				height >= death {
				return fmt.Sprintf(
					"OP_ROTATE: paying rotated-dead old_digest %x.. "+
						"at height %d >= death height %d (F220)",
					out.Payload[:min(8, len(out.Payload))],
					height, death)
			}
		}
	}
	return ""
}

// HStart returns the winner's H_start, or NoMigrationHeight.
func (s *Section15State) HStart() int64 {
	if s.Winner == nil {
		return NoMigrationHeight
	}
	return s.Winner.HStart
}

// HEnd returns the winner's H_end, or NoMigrationHeight.
func (s *Section15State) HEnd() int64 {
	if s.Winner == nil {
		return NoMigrationHeight
	}
	return s.Winner.HEnd
}

// ValidationHeights returns (hStart, hEnd) for block validation.
func (s *Section15State) ValidationHeights() (int64, int64) {
	return s.HStart(), s.HEnd()
}

// Phase names the §15 phase at height.
func (s *Section15State) Phase(height int64) string {
	if s.Winner == nil || height < s.Winner.HStart {
		if s.Winner == nil {
			return "pre-announcement"
		}
		return "announced"
	}
	if height < s.Winner.HEnd {
		return "transition"
	}
	return "frozen"
}

// RevokedFingerprints maps revoked fingerprint (hex) to the
// minimum effective revoke_seq (F261).
func (s *Section15State) RevokedFingerprints() map[string]int64 {
	out := map[string]int64{}
	for _, r := range s.Revocations {
		k := fmt.Sprintf("%x", r.RevokedFingerprint)
		if cur, ok := out[k]; !ok || r.RevokeSeq < cur {
			out[k] = r.RevokeSeq
		}
	}
	return out
}

func (s *Section15State) recomputeWinners() {
	var txC, tlsC []*AnnounceRecord
	for _, c := range s.Candidates {
		withdrawn := false
		for _, w := range s.WithdrawnAnnIDs {
			if bytes.Equal(w, c.AnnID) {
				withdrawn = true
			}
		}
		if withdrawn {
			continue
		}
		if c.Layer == LayerTLS {
			tlsC = append(tlsC, c)
		} else {
			txC = append(txC, c)
		}
	}
	s.Winner = ResolveConflict(txC)
	s.TLSWinner = ResolveConflict(tlsC)
}

// DeriveSection15State scans blocks (genesis first; blockHashes[i]
// is blocks[i]'s header hash, used for announcement anchoring).
// mainPK/backupPK may be nil (fail closed).  params must be valid;
// pass ConsensusSection15Params() outside regtest drills.
func DeriveSection15State(blocks []Block, blockHashes [][]byte,
	chainFingerprint, mainPK, backupPK []byte,
	params Section15Params) *Section15State {
	st := &Section15State{TipHeight: -1,
		Bindings: map[string]Section15Binding{},
		declares: map[string]section15Declare{}}
	hashAt := func(h int64) []byte {
		if h < 0 || h >= int64(len(blockHashes)) {
			return nil
		}
		return blockHashes[h]
	}
	reject := func(height int64, typeByte byte, reason string) {
		st.Rejected = append(st.Rejected, Section15Rejected{
			Height: height, TypeByte: typeByte, Reason: reason})
	}
	var mainFP, backupFP []byte
	if mainPK != nil {
		mainFP = PublicKeyFingerprint(mainPK)
	}
	if backupPK != nil {
		backupFP = PublicKeyFingerprint(backupPK)
	}
	seenAnn := map[string]bool{}

	for i := range blocks {
		height := int64(blocks[i].Header.Height)
		st.TipHeight = height
		for ti := range blocks[i].Transactions {
			tx := &blocks[i].Transactions[ti]
			for _, out := range tx.Outputs {
				switch out.TypeByte {
				case consensus.TagBind:
					deriveBind(st, out.Payload, height,
						chainFingerprint, reject)
				case consensus.TagRotate:
					deriveRotate(st, out.Payload, height, tx,
						chainFingerprint, reject)
				case consensus.TagAnnounce:
					deriveAnnounce(st, out.Payload, height,
						chainFingerprint, mainPK, backupPK, mainFP,
						params, hashAt, seenAnn, reject)
				case consensus.TagWithdraw:
					deriveWithdraw(st, out.Payload, height,
						chainFingerprint, mainPK, backupPK, reject)
				case consensus.TagRevoke:
					deriveRevoke(st, out.Payload, height,
						chainFingerprint, mainPK, backupPK,
						mainFP, backupFP, reject)
				}
			}
		}
	}
	st.recomputeWinners()
	return st
}

func deriveAnnounce(st *Section15State, payload []byte, height int64,
	fp, mainPK, backupPK, mainFP []byte, params Section15Params,
	hashAt func(int64) []byte, seenAnn map[string]bool,
	reject func(int64, byte, string)) {
	if len(payload) < 2 {
		reject(height, consensus.TagAnnounce, "announce payload too short")
		return
	}
	layer := int(payload[0])
	annLen := AnnouncementTxLen
	if layer == LayerTLS {
		annLen = AnnouncementTLSLen
	}
	if len(payload) < 2+annLen {
		reject(height, consensus.TagAnnounce, "announce payload truncated")
		return
	}
	var hL2 int64
	var single bool
	if layer == LayerTLS {
		parsed, err := ParseTLSAnnouncement(payload[2 : 2+annLen])
		if err != nil {
			reject(height, consensus.TagAnnounce, err.Error())
			return
		}
		hL2, single = parsed.HL2TLS, parsed.Flags&0x01 != 0
	} else {
		parsed, err := ParseCanonicalAnnouncement(payload[2 : 2+annLen])
		if err != nil {
			reject(height, consensus.TagAnnounce, err.Error())
			return
		}
		hL2, single = parsed.HL2, parsed.Flags&0x01 != 0
	}
	anchor := hashAt(hL2)
	if anchor == nil {
		reject(height, consensus.TagAnnounce,
			fmt.Sprintf("H_L2 %d not on this chain (no anchor block)", hL2))
		return
	}
	var res InjectResult
	var err error
	if layer == LayerTLS {
		res, err = InjectAnnounceTLSWithParams(payload, fp, mainPK,
			backupPK, height, anchor, params)
	} else {
		res, err = InjectAnnounceWithParams(payload, fp, mainPK,
			backupPK, height, anchor, params)
	}
	if err != nil {
		reject(height, consensus.TagAnnounce,
			"release keys not configured (fail closed): "+err.Error())
		return
	}
	if !res.Valid {
		reject(height, consensus.TagAnnounce, res.Reason)
		return
	}
	rec := res.Record
	if seenAnn[string(rec.AnnID)] {
		reject(height, consensus.TagAnnounce, "duplicate ann_id")
		return
	}
	if single {
		// Envelope M_revoke must revoke the main release key.
		env := payload[len(payload)-16360:]
		revokedFP := env[32+56 : 32+88]
		if mainFP == nil || !bytes.Equal(revokedFP, mainFP) {
			reject(height, consensus.TagAnnounce,
				"single-sig emergency envelope does not revoke the main release key")
			return
		}
	}
	st.recomputeWinners()
	current := st.Winner
	if layer == LayerTLS {
		current = st.TLSWinner
	}
	if current != nil && rec.Seq > current.Seq {
		if ok, reason := ReplacementValid(rec, current); !ok {
			reject(height, consensus.TagAnnounce, "replacement: "+reason)
			return
		}
	}
	seenAnn[string(rec.AnnID)] = true
	st.Candidates = append(st.Candidates, rec)
	if layer != LayerTLS && !st.HasFirstAnnounce {
		st.HasFirstAnnounce = true
		st.FirstAnnounceHL2 = rec.HL2
		st.FirstAnnounceLevel = rec.Level
	}
	st.recomputeWinners()
}

func deriveWithdraw(st *Section15State, payload []byte, height int64,
	fp, mainPK, backupPK []byte,
	reject func(int64, byte, string)) {
	if len(payload) < 96 {
		reject(height, consensus.TagWithdraw, "withdraw payload too short")
		return
	}
	annID := payload[56:88]
	ver, err := VerifyWithdraw(payload, fp, mainPK, backupPK)
	if err != nil {
		reject(height, consensus.TagWithdraw,
			"release keys not configured (fail closed): "+err.Error())
		return
	}
	if !ver.Valid {
		reject(height, consensus.TagWithdraw, "signature: "+ver.Reason)
		return
	}
	var target *AnnounceRecord
	for _, c := range st.Candidates {
		if bytes.Equal(c.AnnID, annID) {
			target = c
		}
	}
	if target == nil {
		reject(height, consensus.TagWithdraw, "withdrawal of unknown ann_id")
		return
	}
	for _, w := range st.WithdrawnAnnIDs {
		if bytes.Equal(w, annID) {
			reject(height, consensus.TagWithdraw, "ann_id already withdrawn")
			return
		}
	}
	if !WithdrawEffective(height, target.HCut) {
		reject(height, consensus.TagWithdraw, fmt.Sprintf(
			"withdrawal at h_w=%d after H_cut=%d: not effective",
			height, target.HCut))
		return
	}
	st.WithdrawnAnnIDs = append(st.WithdrawnAnnIDs,
		append([]byte(nil), annID...))
	st.recomputeWinners()
}

func deriveRevoke(st *Section15State, payload []byte, height int64,
	fp, mainPK, backupPK, mainFP, backupFP []byte,
	reject func(int64, byte, string)) {
	if len(payload) < 104 {
		reject(height, consensus.TagRevoke, "revoke payload too short")
		return
	}
	revokedFP := payload[56:88]
	revokeSeq := int64(binary.LittleEndian.Uint64(payload[88:96]))
	sigCount := payload[104]
	type attempt struct {
		issuer, cosigner, issuerFP []byte
	}
	var attempts []attempt
	if sigCount == 1 {
		attempts = []attempt{
			{backupPK, nil, backupFP}, {mainPK, nil, mainFP}}
	} else {
		attempts = []attempt{
			{backupPK, mainPK, backupFP}, {mainPK, backupPK, mainFP}}
	}
	var lastReason string
	for _, a := range attempts {
		if a.issuer == nil || (sigCount == 2 && a.cosigner == nil) {
			lastReason = "release keys not configured (fail closed)"
			continue
		}
		ver, err := VerifyRevoke(payload, fp, a.issuer, a.cosigner)
		if err != nil {
			lastReason = "release keys not configured (fail closed): " +
				err.Error()
			continue
		}
		if !ver.Valid {
			lastReason = "signature: " + ver.Reason
			continue
		}
		if ok, reason := CheckRevokePermission(revokedFP, a.issuerFP,
			mainFP, backupFP); !ok {
			reject(height, consensus.TagRevoke, reason)
			return
		}
		st.Revocations = append(st.Revocations, Section15Revocation{
			Height:             height,
			RevokedFingerprint: append([]byte(nil), revokedFP...),
			RevokeSeq:          revokeSeq,
			IssuerFingerprint:  a.issuerFP,
		})
		return
	}
	reject(height, consensus.TagRevoke, lastReason)
}

// --- OP_BIND / idbind + OP_ROTATE handlers (Python _handle_bind /
// _handle_rotate; reasons mirror the Python text) ---

const (
	bindPayloadLen = 5297
	idPKLen        = 1952
	bindSigLen     = 3309
)

// CtxIDBind is the OP_BIND signature context "QAM/v7/idbind".
var CtxIDBind = []byte("QAM/v7/idbind")

// BuildBindPayload builds an OP_BIND payload: uint32le(1952) ||
// id_pk || node_id_v2 || bind_sig (5,297 B, draft §15.6).
func BuildBindPayload(idPK, nodeIDV2, bindSig []byte) ([]byte, error) {
	if len(idPK) != idPKLen || len(nodeIDV2) != 32 ||
		len(bindSig) != bindSigLen {
		return nil, fmt.Errorf("bind payload field length mismatch")
	}
	out := make([]byte, 0, bindPayloadLen)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], idPKLen)
	out = append(out, tmp[:]...)
	out = append(out, idPK...)
	out = append(out, nodeIDV2...)
	out = append(out, bindSig...)
	return out, nil
}

// BindMessage is the signed OP_BIND message: ctx || 0x00 ||
// chain_fingerprint || node_id || node_id_v2.
func BindMessage(chainFingerprint, nodeID, nodeIDV2 []byte) []byte {
	out := make([]byte, 0, len(CtxIDBind)+1+len(chainFingerprint)+64)
	out = append(out, CtxIDBind...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, nodeID...)
	out = append(out, nodeIDV2...)
	return out
}

func deriveBind(st *Section15State, payload []byte, height int64,
	fp []byte, reject func(int64, byte, string)) {
	if len(payload) != bindPayloadLen {
		reject(height, consensus.TagBind, fmt.Sprintf(
			"OP_BIND payload %d B != %d B", len(payload), bindPayloadLen))
		return
	}
	if pkLen := binary.LittleEndian.Uint32(payload[:4]); pkLen != idPKLen {
		reject(height, consensus.TagBind, fmt.Sprintf(
			"OP_BIND id_pk length prefix %d", pkLen))
		return
	}
	idPK := payload[4 : 4+idPKLen]
	nodeIDV2 := payload[4+idPKLen : 4+idPKLen+32]
	bindSig := payload[4+idPKLen+32:]
	h := sha3.New256()
	_, _ = h.Write([]byte{0x03})
	_, _ = h.Write(idPK)
	nodeID := h.Sum(nil)
	if _, dup := st.Bindings[string(nodeID)]; dup {
		reject(height, consensus.TagBind, fmt.Sprintf(
			"duplicate/conflicting binding for node_id %x..; "+
				"first binding wins", nodeID[:8]))
		return
	}
	ok, err := crypto.Verify(crypto.AlgMLDSA65, idPK,
		BindMessage(fp, nodeID, nodeIDV2), bindSig, CtxIDBind)
	if err != nil || !ok {
		reject(height, consensus.TagBind,
			"bind_sig does not verify under id_pk")
		return
	}
	st.Bindings[string(nodeID)] = Section15Binding{
		NodeID:   append([]byte(nil), nodeID...),
		NodeIDV2: append([]byte(nil), nodeIDV2...),
		Height:   height,
	}
}

func deriveRotate(st *Section15State, payload []byte, height int64,
	tx *consensus.Transaction, fp []byte,
	reject func(int64, byte, string)) {
	if len(payload) != 65 {
		reject(height, consensus.TagRotate, fmt.Sprintf(
			"OP_ROTATE payload %d B != 65 B", len(payload)))
		return
	}
	phase := payload[0]
	oldDigest := payload[1:33]
	third := payload[33:65]
	// P0-1 defense-in-depth: rotation MUST be authorized by a
	// signed input proving ownership of old_digest (never allow
	// arbitrary third-party freeze).  No versioned-input logic
	// ids are injected, mirroring Python input_owner_digests(tx).
	if len(tx.Inputs) == 0 {
		reject(height, consensus.TagRotate,
			"OP_ROTATE unauthorized: no transaction input proves "+
				"ownership of old_digest")
		return
	}
	if _, ok := consensus.InputOwnerDigests(tx, nil)[string(oldDigest)]; !ok {
		reject(height, consensus.TagRotate,
			"OP_ROTATE unauthorized: no transaction input proves "+
				"ownership of old_digest")
		return
	}
	if _, dead := st.RotatedDead()[string(oldDigest)]; dead {
		reject(height, consensus.TagRotate,
			"old_digest already rotated dead; further declare/"+
				"finalize/atomic for it is invalid (F220)")
		return
	}
	switch phase {
	case 0x00: // declare
		body, err := consensus.SerializeTxBody(tx)
		if err != nil {
			reject(height, consensus.TagRotate,
				"declare tx body not serializable: "+err.Error())
			return
		}
		txid, err := consensus.ComputeTxid(body, fp)
		if err != nil {
			reject(height, consensus.TagRotate,
				"declare txid not computable: "+err.Error())
			return
		}
		st.declares[string(txid)] = section15Declare{
			oldDigest: append([]byte(nil), oldDigest...),
			newDigest: append([]byte(nil), third...),
			height:    height,
		}
	case 0x02: // atomic: single-tx completion
		st.Rotations = append(st.Rotations, Section15Rotation{
			OldDigest:      append([]byte(nil), oldDigest...),
			NewDigest:      append([]byte(nil), third...),
			DeclareHeight:  height,
			CompleteHeight: height,
			DeathHeight:    height + 5,
		})
	case 0x01: // finalize: third = Tx1 (declare) txid
		declare, ok := st.declares[string(third)]
		if !ok {
			reject(height, consensus.TagRotate,
				"finalize references unknown declare txid; "+
					"no declare, no rotation (R1)")
			return
		}
		if !bytes.Equal(declare.oldDigest, oldDigest) {
			reject(height, consensus.TagRotate,
				"finalize old_digest does not match declare")
			return
		}
		st.Rotations = append(st.Rotations, Section15Rotation{
			OldDigest:      append([]byte(nil), oldDigest...),
			NewDigest:      declare.newDigest,
			DeclareHeight:  declare.height,
			CompleteHeight: height,
			DeathHeight:    height + 5,
		})
	default:
		reject(height, consensus.TagRotate, fmt.Sprintf(
			"unknown OP_ROTATE phase %#x", phase))
	}
}
