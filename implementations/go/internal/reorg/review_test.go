package reorg_test

import (
	"strings"
	"testing"

	"qam-node-go/internal/reorg"
)

func reviewEvent() *reorg.ReorgEvent {
	return &reorg.ReorgEvent{
		OldTipHash: tipHash(0x01),
		NewTipHash: tipHash(0x02),
		ForkHeight: 1000,
		Depth:      120,
	}
}

func TestReviewTicketDeterministic(t *testing.T) {
	ev := reviewEvent()
	id1 := reorg.DeriveReviewID(ev, "alice", 1_700_000_000)
	id2 := reorg.DeriveReviewID(ev, "alice", 1_700_000_000)
	if id1 != id2 {
		t.Fatalf("same inputs must derive the same ticket: %q != %q", id1, id2)
	}
	if !strings.HasPrefix(id1, "QAM-RVW-") {
		t.Fatalf("ticket must start with QAM-RVW-, got %q", id1)
	}
	if len(id1) != len("QAM-RVW-")+20 {
		t.Fatalf("ticket must be QAM-RVW- + 20 hex chars, got %q", id1)
	}
	reg := reorg.NewReviewRegistry()
	got, err := reg.RequestManualReview(ev, "alice", 1_700_000_000)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if got != id1 {
		t.Fatalf("registered ticket %q != derived %q", got, id1)
	}
	// Re-registering the same (event, reviewer, time) is idempotent.
	got2, err := reg.RequestManualReview(ev, "alice", 1_700_000_000)
	if err != nil || got2 != id1 {
		t.Fatalf("re-register must return the same ticket (err=%v got=%q)", err, got2)
	}
	if len(reg.ListReviewRecords()) != 1 {
		t.Fatalf("registry must hold 1 record after an idempotent re-register, got %d", len(reg.ListReviewRecords()))
	}
}

func TestReviewTicketChangesWithInputs(t *testing.T) {
	ev := reviewEvent()
	base := reorg.DeriveReviewID(ev, "alice", 1_700_000_000)
	// Different reviewer.
	if got := reorg.DeriveReviewID(ev, "bob", 1_700_000_000); got == base {
		t.Fatal("a different reviewer must change the ticket")
	}
	// Different time.
	if got := reorg.DeriveReviewID(ev, "alice", 1_700_000_001); got == base {
		t.Fatal("a different registered_at must change the ticket")
	}
	// Different depth.
	ev2 := reviewEvent()
	ev2.Depth = 121
	if got := reorg.DeriveReviewID(ev2, "alice", 1_700_000_000); got == base {
		t.Fatal("a different depth must change the ticket")
	}
	// Different old tip.
	ev3 := reviewEvent()
	ev3.OldTipHash = tipHash(0x03)
	if got := reorg.DeriveReviewID(ev3, "alice", 1_700_000_000); got == base {
		t.Fatal("a different old tip must change the ticket")
	}
}

func TestReviewRecordComplete(t *testing.T) {
	reg := reorg.NewReviewRegistry()
	ev := reviewEvent()
	id, err := reg.RequestManualReview(ev, "alice", 1_700_000_000)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	rec := reg.GetReviewRecord(id)
	if rec == nil {
		t.Fatal("registered ticket must be retrievable")
	}
	if rec.Reviewer != "alice" || rec.RegisteredAt != 1_700_000_000 {
		t.Fatalf("record = %+v, want reviewer alice at 1700000000", rec)
	}
	if rec.ForkHeight != 1000 || rec.Depth != 120 || !rec.NeedsAlert {
		t.Fatalf("record = %+v, want fork 1000 depth 120 alert=true", rec)
	}
	if len(rec.OldTipHash) != 32 || len(rec.NewTipHash) != 32 {
		t.Fatal("record must carry both 32-byte tip hashes")
	}
}

func TestReviewUnknownTicketNone(t *testing.T) {
	reg := reorg.NewReviewRegistry()
	if rec := reg.GetReviewRecord("QAM-RVW-00000000000000000000"); rec != nil {
		t.Fatalf("unknown ticket must return nil, got %+v", rec)
	}
	if len(reg.ListReviewRecords()) != 0 {
		t.Fatal("a fresh registry must list no records")
	}
}

func TestReviewEmptyReviewerRejected(t *testing.T) {
	reg := reorg.NewReviewRegistry()
	if _, err := reg.RequestManualReview(reviewEvent(), "", 1_700_000_000); err == nil {
		t.Fatal("an empty reviewer must be rejected")
	}
	if _, err := reg.RequestManualReview(reviewEvent(), "   ", 1_700_000_000); err == nil {
		t.Fatal("a blank reviewer must be rejected")
	}
	if _, err := reg.RequestManualReview(reviewEvent(), "alice", -1); err == nil {
		t.Fatal("a negative registered_at must be rejected")
	}
}

func TestReviewDoesNotChangeChainSelection(t *testing.T) {
	// Review registration must not change the DetectReorg verdict.
	oldTip, newTip := tipHash(0x01), tipHash(0x02)
	before, err := reorg.DetectReorg(oldTip, newTip, 1000, 120, nil, nil)
	if err != nil || before == nil {
		t.Fatalf("detect before review: err=%v ev=%v", err, before)
	}
	reg := reorg.NewReviewRegistry()
	if _, err := reg.RequestManualReview(before, "alice", 1_700_000_000); err != nil {
		t.Fatalf("register: %v", err)
	}
	after, err := reorg.DetectReorg(oldTip, newTip, 1000, 120, nil, nil)
	if err != nil || after == nil {
		t.Fatalf("detect after review: err=%v ev=%v", err, after)
	}
	if before.Depth != after.Depth || before.ForkHeight != after.ForkHeight {
		t.Fatal("review must not change the chain-selection verdict")
	}
}
