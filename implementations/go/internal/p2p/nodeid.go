// NODEID wire verification and session dedup (draft v7.24 §2.2
// item 7, §5.2, §7 threshold 2).
// Python counterpart: qam_node/p2p/nodeid.py
// (build_nodeid_wire / verify_nodeid_wire / NodeIdSessionDedup) —
// ported rule by rule.
//
// Rules (user decision 2026-12-07):
//   - Do NOT add a seq field to NODEID; NODEID replay protection is
//     transcript_hash binding (cross-session) + this byte-exact dedup
//     (most recent accepted message per (session, peer)), no seq /
//     timestamp field.
//   - The P2P message seq rule (item 6) does NOT extend to NODEID.
//   - A NODEID repeated within a session (byte-identical to the most
//     recently accepted one for that (session, peer)) is dropped
//     directly — no re-verification, no state change.
//   - Re-delivery only idempotently restates the same identity and
//     grants no new capability — this is not a security hole, it is a
//     dedup rule added by design (a gap found by MVP handshake test R7).
//
// Order is part of the rule: check the slot first, verify only on a
// miss, and record/overwrite only after EVERY check passes. A NODEID
// that fails any check must not occupy or overwrite the slot —
// otherwise an unverified payload could block the legitimate NODEID
// that follows it. NodeIDSessionDedup.Process enforces that order
// atomically (one critical section: slot check -> verify -> record);
// the separate IsDuplicate / RecordAccepted primitives exist for
// parity with Python but do not by themselves guarantee the order
// under concurrency — production callers should use Process.
//
// Lifetime: dedup records die with the TLS session (DropSession on
// disconnect) — not cross-session, not persisted, not across
// restarts (draft item 7).
//
// Production wiring (2026-12-12): internal/nodeapp's PeerManager
// supplies the real TLS session ID, authenticated peer, RPK, and
// transcript hash from p2p.TLSConnection to this code (raw NODEID
// frames via NodeIDSessionDedup.Process, gossip envelopes via
// HandleGossipMessageWithNodeIDContext). A caller that cannot
// supply a genuine per-session context must still fail closed (see
// gossip.go: HandleGossipMessage without a NodeIDSessionContext
// discards NODEID), not invent one. Synthetic contexts remaining
// in unit tests / p2p-smoke are labeled synthetic and prove only
// the dedup/verify logic, not production session binding.
package p2p

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"sync"

	"qam-node-go/internal/crypto"
)

// NODEID wire v1 (draft §2.2 item 7):
// "QNID" || version 0x01 || chain_fingerprint (32 B) || node_id
// (32 B) || transcript_hash (48 B, SHA-384) || sig_len uint16be ||
// ML-DSA-65 signature. Header is 119 B.
const (
	// NodeIDMagic is the 4-byte NODEID wire magic.
	NodeIDMagic = "QNID"
	// NodeIDVersion is the NODEID wire version.
	NodeIDVersion = 1
	// NodeIDHeaderLen is 4 + 1 + 32 + 32 + 48 + 2 = 119 B.
	NodeIDHeaderLen = 119
	// NodeIDTranscriptHashLen is the SHA-384 transcript hash length.
	NodeIDTranscriptHashLen = 48
)

// NodeIDCtx is the ML-DSA context string for NODEID signatures
// (draft §2.2 item 2 ctx table, "nodeid" row).
var NodeIDCtx = []byte("QAM/v6/nodeid")

// nodeIDMessage builds M_nodeid = "QAM/v6/nodeid" || 0x00 ||
// chain_fingerprint || node_id || transcript_hash (draft §2.2
// items 2+7). Callers must have length-checked the three fields.
func nodeIDMessage(chainFingerprint, nodeID, transcriptHash []byte) []byte {
	out := make([]byte, 0, len(NodeIDCtx)+1+32+32+48)
	out = append(out, NodeIDCtx...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, nodeID...)
	out = append(out, transcriptHash...)
	return out
}

// BuildNodeIDWire builds and signs this node's NODEID for one TLS
// session. transcriptHash must be THIS session's transcript hash
// (48 B); it is what binds the NODEID to the session. No seq /
// timestamp field, ever.
func BuildNodeIDWire(chainFingerprint, nodeID, transcriptHash, secretKey []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("p2p: chain_fingerprint must be 32 bytes, got %d", len(chainFingerprint))
	}
	if len(nodeID) != 32 {
		return nil, fmt.Errorf("p2p: node_id must be 32 bytes, got %d", len(nodeID))
	}
	if len(transcriptHash) != NodeIDTranscriptHashLen {
		return nil, fmt.Errorf("p2p: transcript_hash must be 48 bytes (SHA-384), got %d", len(transcriptHash))
	}
	if len(secretKey) != crypto.MLDSA65SecretKeyLen {
		return nil, fmt.Errorf("p2p: ML-DSA-65 secret key must be 4032 bytes, got %d", len(secretKey))
	}
	sig, err := crypto.Sign(crypto.AlgMLDSA65, secretKey,
		nodeIDMessage(chainFingerprint, nodeID, transcriptHash), NodeIDCtx)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, NodeIDHeaderLen+len(sig))
	out = append(out, NodeIDMagic...)
	out = append(out, NodeIDVersion)
	out = append(out, chainFingerprint...)
	out = append(out, nodeID...)
	out = append(out, transcriptHash...)
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], uint16(len(sig)))
	out = append(out, tmp[:]...)
	out = append(out, sig...)
	return out, nil
}

// VerifyNodeIDWire runs every draft §2.2 item 7 check on one NODEID
// wire. It returns "" to accept, or the rejection reason (mirroring
// Python verify_nodeid_wire's None / reason). Checks, in order:
// expected-input lengths (fail closed), structure / magic / version,
// sig_len vs actual length, chain fingerprint, node_id ==
// TLS-authenticated peer node_id, peer public key hashing to that
// node_id (SHA3-256(0x03 || RPK), draft §5.2), transcript binding to
// THIS session, and the ML-DSA-65 signature under ctx
// "QAM/v6/nodeid" with the peer RPK.
//
// Dedup is the caller's job: check the slot before calling this,
// record only on "" — NodeIDSessionDedup.Process does exactly that.
func VerifyNodeIDWire(wire, chainFingerprint, peerNodeID, peerPublicKey, transcriptHash []byte) string {
	if len(chainFingerprint) != 32 {
		return fmt.Sprintf("NODEID expected chain_fingerprint must be 32 bytes, got %d", len(chainFingerprint))
	}
	if len(peerNodeID) != 32 {
		return fmt.Sprintf("NODEID expected peer node_id must be 32 bytes, got %d", len(peerNodeID))
	}
	if len(transcriptHash) != NodeIDTranscriptHashLen {
		return fmt.Sprintf("NODEID expected transcript_hash must be 48 bytes (SHA-384), got %d", len(transcriptHash))
	}
	if len(peerPublicKey) != crypto.MLDSA65PublicKeyLen {
		return fmt.Sprintf("NODEID peer public key must be 1952 bytes, got %d", len(peerPublicKey))
	}
	if len(wire) < NodeIDHeaderLen {
		return fmt.Sprintf("NODEID too short: %d B", len(wire))
	}
	if string(wire[:4]) != NodeIDMagic {
		return "NODEID bad magic"
	}
	if wire[4] != NodeIDVersion {
		return fmt.Sprintf("NODEID bad version %d", wire[4])
	}
	sigLen := int(binary.BigEndian.Uint16(wire[117:119]))
	if len(wire) != NodeIDHeaderLen+sigLen {
		return "NODEID length mismatch"
	}
	if sigLen != crypto.MLDSA65SignatureLen {
		return fmt.Sprintf("NODEID signature length %d != 3309 B (ML-DSA-65)", sigLen)
	}
	if !bytes.Equal(wire[5:37], chainFingerprint) {
		return "NODEID chain fingerprint mismatch"
	}
	if !bytes.Equal(wire[37:69], peerNodeID) {
		return "NODEID node_id != TLS-authenticated peer node_id"
	}
	wantNodeID, err := NodeIDForPublicKey(peerPublicKey)
	if err != nil || !bytes.Equal(wantNodeID, peerNodeID) {
		return "NODEID peer public key does not hash to peer node_id (SHA3-256(0x03 || RPK))"
	}
	if !bytes.Equal(wire[69:117], transcriptHash) {
		return "NODEID transcript_hash != this session transcript hash"
	}
	ok, err := crypto.Verify(crypto.AlgMLDSA65, peerPublicKey,
		nodeIDMessage(chainFingerprint, peerNodeID, transcriptHash),
		wire[NodeIDHeaderLen:], NodeIDCtx)
	if err != nil || !ok {
		return "NODEID ML-DSA signature invalid (ctx QAM/v6/nodeid)"
	}
	return ""
}

// NodeIDProcessOutcome is the result of NodeIDSessionDedup.Process.
type NodeIDProcessOutcome int

const (
	// NodeIDAccepted: slot miss, verification passed, slot recorded.
	NodeIDAccepted NodeIDProcessOutcome = iota
	// NodeIDDuplicate: byte-identical to the slot; verification was
	// NOT run and no state changed.
	NodeIDDuplicate
	// NodeIDRejected: verification (or key validation) failed; the
	// slot was NOT recorded or overwritten.
	NodeIDRejected
)

// String names the outcome for logs and test failures.
func (o NodeIDProcessOutcome) String() string {
	switch o {
	case NodeIDAccepted:
		return "accepted"
	case NodeIDDuplicate:
		return "duplicate"
	case NodeIDRejected:
		return "rejected"
	default:
		return fmt.Sprintf("NodeIDProcessOutcome(%d)", int(o))
	}
}

type nodeIDSessionKey struct {
	sessionID  string
	peerNodeID string // raw 32 bytes as string
}

// NodeIDSessionDedup is the single-slot NODEID dedup keyed by
// (session, peer) (draft §2.2 item 7): per key exactly one slot
// holding SHA-384(wire) of the most recently ACCEPTED NODEID. A
// byte-identical re-delivery hits the slot and is dropped without
// re-verifying; any other accepted NODEID overwrites the slot
// unconditionally (no seq, no new/old comparison — a re-signed
// NODEID is accepted once, and an older one re-delivered after a
// newer accept is not stopped by dedup, only by the full checks;
// that is the draft's stated honest boundary).
//
// The zero value is ready to use. All methods are safe for
// concurrent use. Do not copy a NodeIDSessionDedup after first use
// (it contains a mutex).
//
// Session ID contract: the CALLER must guarantee that sessionID is
// non-empty and unique per TLS session — never reused across
// sessions, never shared between two live sessions. This type
// cannot check that; reusing an ID across sessions silently merges
// their slots and breaks the draft's session scoping. Records must
// be dropped with DropSession when the session ends.
type NodeIDSessionDedup struct {
	mu    sync.Mutex
	slots map[nodeIDSessionKey][NodeIDTranscriptHashLen]byte
}

func validNodeIDKey(sessionID string, peerNodeID []byte) string {
	if sessionID == "" {
		return "NODEID session ID must be non-empty (caller must supply a unique ID per TLS session)"
	}
	if len(peerNodeID) != 32 {
		return fmt.Sprintf("NODEID peer node_id must be 32 bytes, got %d", len(peerNodeID))
	}
	return ""
}

// IsDuplicate reports whether wire is byte-identical to the
// (session, peer) slot's accepted NODEID. Check-only: it does not
// record, so a NODEID that then fails verification cannot pollute
// the slot. An invalid key (empty session ID, wrong-length peer
// node_id) is never a duplicate.
func (d *NodeIDSessionDedup) IsDuplicate(sessionID string, peerNodeID, wire []byte) bool {
	if validNodeIDKey(sessionID, peerNodeID) != "" {
		return false
	}
	digest := sha512.Sum384(wire)
	d.mu.Lock()
	defer d.mu.Unlock()
	slot, ok := d.slots[nodeIDSessionKey{sessionID, string(peerNodeID)}]
	return ok && slot == digest
}

// RecordAccepted overwrites the (session, peer) slot with wire,
// regardless of content age (no seq comparison). Callers must only
// record NODEIDs that passed every check; prefer Process, which
// enforces that order atomically. It returns false (recording
// nothing) for an invalid key.
func (d *NodeIDSessionDedup) RecordAccepted(sessionID string, peerNodeID, wire []byte) bool {
	if validNodeIDKey(sessionID, peerNodeID) != "" {
		return false
	}
	digest := sha512.Sum384(wire)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.slots == nil {
		d.slots = make(map[nodeIDSessionKey][NodeIDTranscriptHashLen]byte)
	}
	d.slots[nodeIDSessionKey{sessionID, string(peerNodeID)}] = digest
	return true
}

// DropSession discards every slot for sessionID (call when the TLS
// session ends; records are never persisted or carried across
// sessions).
func (d *NodeIDSessionDedup) DropSession(sessionID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for key := range d.slots {
		if key.sessionID == sessionID {
			delete(d.slots, key)
		}
	}
}

// Len returns the number of (session, peer) slots currently held.
func (d *NodeIDSessionDedup) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.slots)
}

// Process atomically applies the draft item 7 order for one NODEID
// in a single critical section:
//
//  1. slot hit (byte-identical to the last accepted) -> Duplicate,
//     verify is NOT called, no state change;
//  2. slot miss -> verify() runs (still under the lock, so a
//     concurrent delivery of the same wire cannot also verify and
//     accept — exactly one of them is Accepted, the rest Duplicate);
//  3. verify() == "" -> the slot is recorded/overwritten, Accepted;
//     verify() != "" -> Rejected with that reason, slot untouched.
//
// verify must return "" to accept or a rejection reason (e.g.
// VerifyNodeIDWire's result). A nil verify fails closed (Rejected,
// nothing recorded). verify runs under the dedup lock: it must be
// pure verification and must NOT call back into this
// NodeIDSessionDedup (that would deadlock).
func (d *NodeIDSessionDedup) Process(sessionID string, peerNodeID, wire []byte, verify func() string) (NodeIDProcessOutcome, string) {
	if reason := validNodeIDKey(sessionID, peerNodeID); reason != "" {
		return NodeIDRejected, reason
	}
	if verify == nil {
		return NodeIDRejected, "NODEID verification callback missing (fail closed)"
	}
	digest := sha512.Sum384(wire)
	key := nodeIDSessionKey{sessionID, string(peerNodeID)}
	d.mu.Lock()
	defer d.mu.Unlock()
	if slot, ok := d.slots[key]; ok && slot == digest {
		return NodeIDDuplicate, "duplicate NODEID (byte-identical to last accepted in this session)"
	}
	if reason := verify(); reason != "" {
		return NodeIDRejected, reason
	}
	if d.slots == nil {
		d.slots = make(map[nodeIDSessionKey][NodeIDTranscriptHashLen]byte)
	}
	d.slots[key] = digest
	return NodeIDAccepted, ""
}
