package sync_test

import (
	"strings"
	"testing"

	"qam-node-go/internal/sync"
)

func TestInSyncEqualHeights(t *testing.T) {
	v, err := sync.ClassifyLateNode(100, 100, nil)
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if v.Verdict != "in-sync" {
		t.Fatalf("verdict = %q, want in-sync", v.Verdict)
	}
}

func TestBehindNeedsMigrationHeightOnlyLimitationNoted(t *testing.T) {
	v, err := sync.ClassifyLateNode(90, 100, nil)
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if v.Verdict != "needs-migration" {
		t.Fatalf("verdict = %q, want needs-migration", v.Verdict)
	}
	if !strings.Contains(v.Reason, "no announcement index supplied") {
		t.Fatalf("reason must honestly note the missing index, got: %q", v.Reason)
	}
	if !strings.Contains(v.Reason, "10 block(s) behind") {
		t.Fatalf("reason must name the gap, got: %q", v.Reason)
	}
}

func TestAheadIsRejected(t *testing.T) {
	v, err := sync.ClassifyLateNode(110, 100, nil)
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if v.Verdict != "rejected" {
		t.Fatalf("verdict = %q, want rejected", v.Verdict)
	}
}

func TestMissedActiveAnnouncementNamed(t *testing.T) {
	v, err := sync.ClassifyLateNode(90, 100, []sync.Announcement{
		{Height: 95, Kind: "announce", Status: "active", AnnID: "ann-95"},
		{Height: 85, Kind: "announce", Status: "active", AnnID: "ann-85"},
	})
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if v.Verdict != "needs-migration" {
		t.Fatalf("verdict = %q, want needs-migration", v.Verdict)
	}
	if !strings.Contains(v.Reason, "95") || strings.Contains(v.Reason, "85") {
		t.Fatalf("reason must name 95 (missed) and not 85 (before local tip), got: %q", v.Reason)
	}
	if !strings.Contains(v.Reason, "ann-95") {
		t.Fatalf("reason must name the announcement id, got: %q", v.Reason)
	}
}

func TestWithdrawnAnnouncementNotMissed(t *testing.T) {
	v, err := sync.ClassifyLateNode(90, 100, []sync.Announcement{
		{Height: 95, Kind: "announce", Status: "withdrawn"},
	})
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if v.Verdict != "needs-migration" {
		t.Fatalf("verdict = %q, want needs-migration", v.Verdict)
	}
	if strings.Contains(v.Reason, "missed active") {
		t.Fatalf("a withdrawn announcement must not count as missed, got: %q", v.Reason)
	}
}

func TestNonAnnounceKindsIgnored(t *testing.T) {
	v, err := sync.ClassifyLateNode(90, 100, []sync.Announcement{
		{Height: 95, Kind: "withdraw", Status: "active"},
		{Height: 96, Kind: "revoke", Status: "active"},
	})
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if strings.Contains(v.Reason, "missed active") {
		t.Fatalf("withdraw/revoke kinds must not count as missed announcements, got: %q", v.Reason)
	}
}

func TestAnnouncementBeyondChainTipNotMissed(t *testing.T) {
	v, err := sync.ClassifyLateNode(90, 100, []sync.Announcement{
		{Height: 105, Kind: "announce", Status: "active"},
	})
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if strings.Contains(v.Reason, "missed active") {
		t.Fatalf("an announcement beyond the chain tip must not count as missed, got: %q", v.Reason)
	}
}

func TestInvalidHeightsRejected(t *testing.T) {
	if _, err := sync.ClassifyLateNode(-1, 100, nil); err == nil {
		t.Fatal("negative local height must be rejected")
	}
	if _, err := sync.ClassifyLateNode(90, -1, nil); err == nil {
		t.Fatal("negative chain height must be rejected")
	}
}

func TestMalformedAnnouncementRejected(t *testing.T) {
	if _, err := sync.ClassifyLateNode(90, 100, []sync.Announcement{
		{Height: -5, Kind: "announce"},
	}); err == nil {
		t.Fatal("an announcement with a negative height must be rejected")
	}
	if _, err := sync.ClassifyLateNode(90, 100, []sync.Announcement{
		{Height: 95, Kind: ""},
	}); err == nil {
		t.Fatal("an announcement without a kind must be rejected")
	}
}

func TestDefaultStatusIsActive(t *testing.T) {
	// Status "" defaults to "active" (the Python port's default).
	v, err := sync.ClassifyLateNode(90, 100, []sync.Announcement{
		{Height: 95, Kind: "announce"},
	})
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if !strings.Contains(v.Reason, "95") {
		t.Fatalf("an announcement with no status must count as active, got: %q", v.Reason)
	}
}
