// Application-layer replay rules (draft v7.16/v7.17 §2.2 item 6,
// v6 rewrite). Python counterpart: qam_node/p2p/replay.py — ported
// rule by rule.
//
// Rules summary:
//   - The receiver keeps highest_seq + a 10,000-entry seen window per
//     sender.
//   - First contact with a sender: any seq is accepted, but the
//     signature must be valid and the timestamp within ±10 minutes
//     (gossip content replayed within 10 minutes is idempotent,
//     deduped by txid / block hash).
//   - Afterwards only seq > highest_seq or out-of-order seqs inside
//     the window that have not been seen are accepted.
//   - A jump of more than 10,000 must go through resync (a signed
//     sync-request / sync-response), never be accepted directly.
//   - last_seq is persisted per (sender, chain), across sessions and
//     restarts.
//   - 0-RTT/PSK off only removes TLS-session replay, not application
//     message replay in a new TLS session — application-layer replay
//     protection is session-independent.
//
// M_p2p = "QAM/v6/p2p" || 0x00 || chain_fingerprint || msg_type ||
// sender_node_id || seq || timestamp || payload (§2.2 item 2).
//
// Window boundaries (implementation convention — the draft's two
// statements overlap at exactly highest_seq - 10,000; this
// implementation takes the fail-closed side):
//   - Forward: seq - highest_seq > 10,000 → reject (resync required).
//   - Backward: seq <= highest_seq - 10,000 → reject (resync required).
//   - So the acceptable out-of-order range is
//     highest_seq - 9,999 <= seq <= highest_seq (10,000 sequence slots
//     including highest_seq itself, matching
//     SeenWindowSize = 10,000).
//
// seen eviction (bounded, stated): seen only keeps seqs in
// [highest_seq - 9,999, highest_seq]. Each time highest_seq advances,
// entries <= highest_seq - 10,000 are dropped; out-of-order accepts
// only add in-range seqs (out-of-range seqs can never be accepted, so
// they are never added). seen therefore stays <= 10,000.
//
// Persistence note: this type only holds in-memory state. The draft
// requires last_seq to be persisted per (sender, chain), across
// sessions and restarts — persistence is the caller's job: the caller
// must write (sender_node_id, chain_fingerprint, highest_seq) to disk
// after highest_seq changes, and call ReplayWindow.Restore after
// rebuilding a window. Unrestored state is equivalent to first
// contact (any seq accepted); the caller must not misread "not
// restored" as "the peer's seq is legitimate".
//
// sync-request wire format (implementation-defined — the draft only
// fixes that a sync-request carries our highest_seq + timestamp and a
// signature, not the wire serialization; this format is only for this
// implementation's internal two-node test and tests, never to be
// claimed as a draft format):
//
//	"QAMSRQ" (6 B) || version 0x01 (1 B) || chain_fingerprint (32 B)
//	|| sender_node_id (32 B) || highest_seq uint64le (8 B)
//	|| timestamp uint64le (8 B) || sig_len uint32le (4 B) || signature
//
// The signed message M follows the draft §2.2 item 2 M_p2p shape:
// "QAM/v6/p2p" || 0x00 || chain_fingerprint || msg_type ||
// sender_node_id || seq || timestamp || payload, with msg_type
// SyncRequestMsgType = 0xF0 (implementation-assigned — the draft does
// not enumerate msg_type values, see the same note in gossip.go), seq
// = our highest_seq, payload empty. Signature algorithm is ML-DSA-65,
// ctx "QAM/v6/p2p" (F234: ML-DSA-65 0x0905 is the only live track;
// the SLH track does not work).
package p2p

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

// sync-request wire-format constants (implementation-defined, see
// package docstring).
const (
	// SyncRequestMagic is the 6-byte sync-request magic.
	SyncRequestMagic = "QAMSRQ"
	// SyncRequestVersion is the sync-request wire version.
	SyncRequestVersion = 0x01
	// SyncRequestMsgType is the implementation-assigned msg_type for
	// sync-requests (0xF0; the draft does not enumerate msg_type values).
	SyncRequestMsgType = 0xF0
	// SyncRequestHeaderLen is 6 + 1 + 32 + 32 + 8 + 8 + 4 = 91 B.
	SyncRequestHeaderLen = 6 + 1 + 32 + 32 + 8 + 8 + 4
)

// SeenWindowSize is the replay seen-window length, 10,000
// (config.P2P_SEEN_WINDOW_SIZE).
const SeenWindowSize = 10000

// TimestampToleranceSeconds is the replay timestamp tolerance, ±600 s
// (config.P2P_REPLAY_TIMESTAMP_TOLERANCE_SECONDS).
const TimestampToleranceSeconds = 600

// ReplayWindow is one sender's replay-protection state (highest_seq +
// seen window).
//
// State machine (draft §2.2 item 6 + the boundary convention in the
// package docstring): first contact accepts any seq (timestamp still
// within ±600 s); afterwards only seq > highest_seq (jump <= 10,000)
// or an unseen out-of-order seq inside the window is accepted; all
// else returns false and the caller must resync (RequestResync).
type ReplayWindow struct {
	SenderNodeID []byte // 32 bytes
	HighestSeq   *int64 // nil = sender not yet contacted
	seen         map[int64]struct{}
}

// NewReplayWindow creates a replay window for one sender.
func NewReplayWindow(senderNodeID []byte) *ReplayWindow {
	return &ReplayWindow{SenderNodeID: append([]byte(nil), senderNodeID...), seen: make(map[int64]struct{})}
}

// Seen returns a snapshot of the current seen window (always
// <= 10,000 entries).
func (w *ReplayWindow) Seen() map[int64]struct{} {
	out := make(map[int64]struct{}, len(w.seen))
	for s := range w.seen {
		out[s] = struct{}{}
	}
	return out
}

// SeenCount returns the number of entries in the seen window.
func (w *ReplayWindow) SeenCount() int {
	return len(w.seen)
}

// Restore rebuilds the window from persisted state (the caller calls
// this after rebuilding a window).
//
// highestSeq must be >= 0; seen entries outside
// [highestSeq - 9,999, highestSeq] are dropped (same rule as Accept's
// eviction). After restore the window is equivalent to never having
// restarted.
func (w *ReplayWindow) Restore(highestSeq int64, seen map[int64]struct{}) error {
	if highestSeq < 0 {
		return fmt.Errorf("p2p: highest_seq must be >= 0")
	}
	w.HighestSeq = &highestSeq
	lo := highestSeq - (SeenWindowSize - 1)
	w.seen = make(map[int64]struct{})
	for s := range seen {
		if lo <= s && s <= highestSeq {
			w.seen[s] = struct{}{}
		}
	}
	return nil
}

func (w *ReplayWindow) prune() {
	if w.HighestSeq == nil {
		return
	}
	lo := *w.HighestSeq - (SeenWindowSize - 1)
	for s := range w.seen {
		if s < lo {
			delete(w.seen, s)
		}
	}
}

// Accept decides whether a message is accepted.
//
// timestamp must be within ±10 minutes of local time now
// (TimestampToleranceSeconds = 600); seq must satisfy: first contact
// accepts any seq, afterwards only seq > highest_seq or an unseen
// out-of-order seq inside the window; a jump over 10,000
// (SeenWindowSize) returns false and the caller must resync. Rejected
// messages change no state (stale timestamp, replay, too-large jump
// all leave highest_seq / seen untouched).
func (w *ReplayWindow) Accept(seq, timestamp, now int64) bool {
	// Timestamp check first: out of range rejects directly, no state change.
	if timestamp-now > TimestampToleranceSeconds || now-timestamp > TimestampToleranceSeconds {
		return false
	}
	if seq < 0 {
		return false
	}
	if w.HighestSeq == nil {
		// First contact: accept any seq (timestamp already checked).
		w.HighestSeq = &seq
		w.seen = map[int64]struct{}{seq: {}}
		return true
	}
	highest := *w.HighestSeq
	if seq > highest {
		// Forward jump: over 10,000 needs resync, never accept directly.
		if seq-highest > SeenWindowSize {
			return false
		}
		w.HighestSeq = &seq
		w.seen[seq] = struct{}{}
		w.prune()
		return true
	}
	// seq <= highest: unseen out-of-order inside the window accepts;
	// seen is a replay; outside the window (<= highest - 10,000)
	// needs resync.
	if seq <= highest-SeenWindowSize {
		return false
	}
	if _, ok := w.seen[seq]; ok {
		return false
	}
	w.seen[seq] = struct{}{}
	return true
}

// ApplyResync accepts a sync-response: set highest_seq = the response
// seq and clear the seen window (draft §2.2 item 6 "resync" part).
//
// The response itself is bound by the ±10 minute timestamp; out of
// range returns false and changes no state. seq must be >= 0, else
// false.
func (w *ReplayWindow) ApplyResync(seq, timestamp, now int64) bool {
	if timestamp-now > TimestampToleranceSeconds || now-timestamp > TimestampToleranceSeconds {
		return false
	}
	if seq < 0 {
		return false
	}
	w.HighestSeq = &seq
	w.seen = map[int64]struct{}{seq: {}}
	return true
}

// BuildSyncRequestMessage builds the signed message M for a
// sync-request (draft §2.2 item 2 M_p2p shape).
//
// "QAM/v6/p2p" || 0x00 || chain_fingerprint || msg_type(0xF0) ||
// sender_node_id || seq(uint64le, = highest_seq) ||
// timestamp(uint64le) || payload(empty).
func BuildSyncRequestMessage(chainFingerprint, senderNodeID []byte, highestSeq, timestamp int64) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("p2p: chain_fingerprint must be 32 bytes")
	}
	if len(senderNodeID) != 32 {
		return nil, fmt.Errorf("p2p: sender_node_id must be 32 bytes")
	}
	out := make([]byte, 0, 10+1+32+1+32+8+8)
	out = append(out, consensus.CtxP2P...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, SyncRequestMsgType)
	out = append(out, senderNodeID...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], uint64(highestSeq))
	out = append(out, tmp[:]...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(timestamp))
	out = append(out, tmp[:]...)
	return out, nil
}

// SerializeSyncRequest serializes a sync-request on the wire
// (implementation-defined, see package docstring).
func SerializeSyncRequest(chainFingerprint, senderNodeID []byte, highestSeq, timestamp int64, signature []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("p2p: chain_fingerprint must be 32 bytes")
	}
	if len(senderNodeID) != 32 {
		return nil, fmt.Errorf("p2p: sender_node_id must be 32 bytes")
	}
	out := make([]byte, 0, SyncRequestHeaderLen+len(signature))
	out = append(out, []byte(SyncRequestMagic)...)
	out = append(out, SyncRequestVersion)
	out = append(out, chainFingerprint...)
	out = append(out, senderNodeID...)
	var tmp8 [8]byte
	var tmp4 [4]byte
	binary.LittleEndian.PutUint64(tmp8[:], uint64(highestSeq))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint64(tmp8[:], uint64(timestamp))
	out = append(out, tmp8[:]...)
	binary.LittleEndian.PutUint32(tmp4[:], uint32(len(signature)))
	out = append(out, tmp4[:]...)
	out = append(out, signature...)
	return out, nil
}

// SyncRequestFields is the parsed form of a sync-request.
type SyncRequestFields struct {
	ChainFingerprint []byte
	SenderNodeID     []byte
	HighestSeq       int64
	Timestamp        int64
	Signature        []byte
	Message          []byte // recomputed signed message M, ready to verify
}

// ParseSyncRequest parses the sync-request wire format; structural
// errors return an error.
func ParseSyncRequest(data []byte) (*SyncRequestFields, error) {
	if len(data) < SyncRequestHeaderLen {
		return nil, fmt.Errorf("p2p: sync-request too short: %d B < %d B", len(data), SyncRequestHeaderLen)
	}
	if string(data[:6]) != SyncRequestMagic {
		return nil, errors.New("p2p: sync-request bad magic")
	}
	if data[6] != SyncRequestVersion {
		return nil, fmt.Errorf("p2p: sync-request unsupported version: %d", data[6])
	}
	off := 7
	chainFingerprint := append([]byte(nil), data[off:off+32]...)
	off += 32
	senderNodeID := append([]byte(nil), data[off:off+32]...)
	off += 32
	highestSeq := int64(binary.LittleEndian.Uint64(data[off : off+8]))
	off += 8
	timestamp := int64(binary.LittleEndian.Uint64(data[off : off+8]))
	off += 8
	sigLen := binary.LittleEndian.Uint32(data[off : off+4])
	off += 4
	if len(data) != off+int(sigLen) {
		return nil, fmt.Errorf("p2p: sync-request length mismatch: sig_len=%d, total=%d B", sigLen, len(data))
	}
	signature := append([]byte(nil), data[off:off+int(sigLen)]...)
	msg, err := BuildSyncRequestMessage(chainFingerprint, senderNodeID, highestSeq, timestamp)
	if err != nil {
		return nil, err
	}
	return &SyncRequestFields{
		ChainFingerprint: chainFingerprint,
		SenderNodeID:     senderNodeID,
		HighestSeq:       highestSeq,
		Timestamp:        timestamp,
		Signature:        signature,
		Message:          msg,
	}, nil
}

// RequestResync builds a signed sync-request (our highest_seq +
// timestamp).
//
// The signature is ML-DSA-65, ctx "QAM/v6/p2p", via internal/crypto.
// The caller must pass our node identity key secretKey (a 3,309 B
// signature length is enforced by crypto) and our nodeID (32 B — the
// sync-request's sender_node_id is us). highestSeq is 0 when we have
// never contacted the peer (HighestSeq nil). now == 0 means the
// current Unix second.
//
// Without secretKey / nodeID this returns an error — the draft
// requires sync-requests to be signed; an unsigned sync-request is
// invalid, and this implementation neither builds nor sends one (fail
// closed, no fake signatures). The wire format and signed message are
// in the package docstring.
func (w *ReplayWindow) RequestResync(secretKey, nodeID []byte, now int64, chainFingerprint []byte) ([]byte, error) {
	if len(secretKey) == 0 || len(nodeID) == 0 {
		return nil, errors.New("p2p: request_resync requires secret_key and node_id: a sync-request must be signed (draft §2.2 item 6); refusing to build an unsigned sync-request")
	}
	if len(nodeID) != 32 {
		return nil, fmt.Errorf("p2p: node_id must be 32 bytes")
	}
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("p2p: chain_fingerprint must be 32 bytes")
	}
	timestamp := now
	if timestamp == 0 {
		timestamp = time.Now().Unix()
	}
	var highest int64
	if w.HighestSeq != nil {
		highest = *w.HighestSeq
	}
	msg, err := BuildSyncRequestMessage(chainFingerprint, nodeID, highest, timestamp)
	if err != nil {
		return nil, err
	}
	signature, err := crypto.Sign(crypto.AlgMLDSA65, secretKey, msg, consensus.CtxP2P)
	if err != nil {
		return nil, err
	}
	return SerializeSyncRequest(chainFingerprint, nodeID, highest, timestamp, signature)
}

// VerifySyncRequest verifies a sync-request.
//
// It returns (ok, fields): ok true means fields is the
// ParseSyncRequest result; otherwise fields is nil. Check order:
// structure -> chain fingerprint -> signature length (3,309 B,
// ML-DSA-65) -> timestamp ±600 s -> ML-DSA-65 verification (ctx
// "QAM/v6/p2p"). Any step failing returns (false, nil), never an
// error (a wrong-length public key / signature is a structural
// refusal, also false — callers that need to tell "verify failed"
// from "structurally wrong" apart should use ParseSyncRequest
// themselves).
func VerifySyncRequest(data, publicKey []byte, now int64, chainFingerprint []byte) (bool, *SyncRequestFields) {
	fields, err := ParseSyncRequest(data)
	if err != nil {
		return false, nil
	}
	if len(chainFingerprint) != 32 || !equalBytes(fields.ChainFingerprint, chainFingerprint) {
		return false, nil
	}
	if len(fields.Signature) != crypto.MLDSA65SignatureLen {
		return false, nil
	}
	localNow := now
	if localNow == 0 {
		localNow = time.Now().Unix()
	}
	if fields.Timestamp-localNow > TimestampToleranceSeconds || localNow-fields.Timestamp > TimestampToleranceSeconds {
		return false, nil
	}
	ok, err := crypto.Verify(crypto.AlgMLDSA65, publicKey, fields.Message, fields.Signature, consensus.CtxP2P)
	if err != nil {
		return false, nil
	}
	if !ok {
		return false, nil
	}
	return true, fields
}

// SyncRequestTicket returns a content digest of a sync-request (debug /
// logging): the first 16 hex chars of SHA3-256(wire bytes).
func SyncRequestTicket(data []byte) string {
	h := sha3.New256()
	_, _ = h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))[:16]
}

func equalBytes(a, b []byte) bool {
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
