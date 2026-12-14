// Deep-reorg manual review (draft v7.16/v7.17 §14.4, deep-reorg
// manual review; D-1 module ⑦).
// Python counterpart: qam_node/reorg/review.py — ported rule by rule.
//
// Rules summary: a reorg that reaches the alert threshold (120
// blocks) only alerts, never blocks, but must enter the manual review
// flow — the review conclusion, reviewer and review time must be kept
// on file; the review flow itself does not change chain selection
// (chain selection is still the max-cumulative-work rule), review is a
// response to an anomaly, not a veto over consensus.
//
// Ticket ID derivation (deterministic, re-checkable): ticket ID =
// "QAM-RVW-" + SHA3-256(canonical encoding)[:20 hex], where the
// canonical encoding = "QAM/v1/reorg-review" || 0x00 ||
// old_tip_hash(32 B) || new_tip_hash(32 B) || fork_height(uint64le) ||
// depth(uint64le) || reviewer(UTF-8) || registered_at(uint64le, Unix
// seconds). The same (event, reviewer, registered time) always yields
// the same ticket ID; any field differing yields a different ticket
// ID. registered_at defaults to the current Unix second when 0 (the
// caller may pass a fixed time to re-check / reproduce the same
// ticket ID).
//
// Registry: an in-memory registry (per ReviewRegistry instance,
// process lifetime; durable record-keeping is an operations
// integration item, not this stage — the registry clears on restart,
// while the ticket ID itself can still be recomputed and verified
// from the formula above). GetReviewRecord / ListReviewRecords read
// it for tests and operations; review registration changes no chain
// selection state (this package holds no chain state and calls no
// chain-selection function — tests assert the DetectReorg verdict is
// unchanged before and after a review).
package reorg

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ReviewIDPrefix is the ticket ID prefix.
const ReviewIDPrefix = "QAM-RVW-"

var reviewDomain = []byte("QAM/v1/reorg-review")

// ReviewRecord is one registered manual review.
type ReviewRecord struct {
	TicketID     string
	OldTipHash   []byte
	NewTipHash   []byte
	ForkHeight   int64
	Depth        int64
	NeedsAlert   bool
	Reviewer     string
	RegisteredAt int64
}

func canonicalEncoding(event *ReorgEvent, reviewer string, registeredAt int64) []byte {
	out := make([]byte, 0, len(reviewDomain)+1+32+32+8+8+len(reviewer)+8)
	out = append(out, reviewDomain...)
	out = append(out, 0x00)
	out = append(out, event.OldTipHash...)
	out = append(out, event.NewTipHash...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], uint64(event.ForkHeight))
	out = append(out, tmp[:]...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(event.Depth))
	out = append(out, tmp[:]...)
	out = append(out, []byte(reviewer)...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(registeredAt))
	out = append(out, tmp[:]...)
	return out
}

// DeriveReviewID computes a ticket ID by the derivation in the package
// docstring (computes only, does not register).
func DeriveReviewID(event *ReorgEvent, reviewer string, registeredAt int64) string {
	h := sha3.New256()
	_, _ = h.Write(canonicalEncoding(event, reviewer, registeredAt))
	return ReviewIDPrefix + fmt.Sprintf("%x", h.Sum(nil))[:20]
}

// ReviewRegistry is the in-memory review registry (see package
// docstring). Use NewReviewRegistry; the zero value is not usable
// (its map is nil — use NewReviewRegistry).
type ReviewRegistry struct {
	mu      sync.Mutex
	records map[string]ReviewRecord
	order   []string
}

// NewReviewRegistry creates an empty review registry.
func NewReviewRegistry() *ReviewRegistry {
	return &ReviewRegistry{records: make(map[string]ReviewRecord)}
}

// RequestManualReview registers one deep-reorg manual review and
// returns the review ticket ID.
//
// The ticket records: the reorg event (old tip / new tip / fork height
// / depth), the reviewer, and the registration time. Review neither
// blocks a chain switch nor changes chain selection.
//
// reviewer must be a non-empty string, else an error; registeredAt
// defaults to the current Unix second when 0. Registering the same
// (event, reviewer, registered time) twice returns the same ticket ID
// (idempotent, no duplicate filing). Records live in the in-memory
// registry (see package docstring).
func (r *ReviewRegistry) RequestManualReview(event *ReorgEvent, reviewer string, registeredAt int64) (string, error) {
	if strings.TrimSpace(reviewer) == "" {
		return "", fmt.Errorf("reorg: reviewer must be a non-empty string")
	}
	if registeredAt == 0 {
		registeredAt = time.Now().Unix()
	}
	if registeredAt < 0 {
		return "", fmt.Errorf("reorg: registered_at must be >= 0")
	}
	ticketID := DeriveReviewID(event, reviewer, registeredAt)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.records[ticketID]; !ok {
		r.records[ticketID] = ReviewRecord{
			TicketID:     ticketID,
			OldTipHash:   append([]byte(nil), event.OldTipHash...),
			NewTipHash:   append([]byte(nil), event.NewTipHash...),
			ForkHeight:   event.ForkHeight,
			Depth:        event.Depth,
			NeedsAlert:   event.NeedsAlert(),
			Reviewer:     reviewer,
			RegisteredAt: registeredAt,
		}
		r.order = append(r.order, ticketID)
	}
	return ticketID, nil
}

// GetReviewRecord fetches a record by ticket ID (a copy; nil when
// there is no such ticket).
func (r *ReviewRegistry) GetReviewRecord(ticketID string) *ReviewRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[ticketID]
	if !ok {
		return nil
	}
	cp := rec
	return &cp
}

// ListReviewRecords returns all records (in registration order;
// copies).
func (r *ReviewRegistry) ListReviewRecords() []ReviewRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ReviewRecord, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.records[id])
	}
	return out
}
