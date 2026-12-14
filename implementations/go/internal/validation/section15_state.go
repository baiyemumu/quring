package validation

// §15 chain-state derivation (2026-12-12 migration drill).
//
// Go mirror of Python qam_node/validation/section15_state.py:
// scan a block list in order for OP_ANNOUNCE (0xB3) / OP_WITHDRAW
// (0xB2) / OP_REVOKE (0xB5) outputs and derive the effective
// announcement state as a pure function of the chain.  A bad
// announcement does not invalidate its block; it simply never
// takes effect and is recorded in Rejected with the reason.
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
	"encoding/binary"
	"fmt"

	"qam-node-go/internal/consensus"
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

// Section15State is the derived §15 state at a chain tip.
type Section15State struct {
	Winner           *AnnounceRecord // tx layer, nil = none
	TLSWinner        *AnnounceRecord
	Candidates       []*AnnounceRecord
	WithdrawnAnnIDs  [][]byte
	Revocations      []Section15Revocation
	Rejected         []Section15Rejected
	TipHeight        int64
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
	st := &Section15State{TipHeight: -1}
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
			for _, out := range blocks[i].Transactions[ti].Outputs {
				switch out.TypeByte {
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
