package utxo_test

import (
	"errors"
	"testing"

	"qam-node-go/internal/utxo"
)

func heightSet(heights ...int64) map[int64]struct{} {
	out := make(map[int64]struct{}, len(heights))
	for _, h := range heights {
		out[h] = struct{}{}
	}
	return out
}

func byteMap(heights map[int64]int64) map[int64]int64 { return heights }

func TestKeepRotatedSetFalseRefused(t *testing.T) {
	_, err := utxo.Prune(10, false, heightSet(), heightSet(), byteMap(map[int64]int64{0: 100}))
	var refusal *utxo.PruneRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("keep_rotated_set=false must return *PruneRefusal, got %T: %v", err, err)
	}
}

func TestMissingProtectionDataFailClosed(t *testing.T) {
	// Each missing input alone must refuse.
	if _, err := utxo.Prune(10, true, nil, heightSet(), byteMap(map[int64]int64{})); !isRefusal(err) {
		t.Fatalf("missing rotated_utxo_heights must refuse, got %v", err)
	}
	if _, err := utxo.Prune(10, true, heightSet(), nil, byteMap(map[int64]int64{})); !isRefusal(err) {
		t.Fatalf("missing revoke_heights must refuse, got %v", err)
	}
	if _, err := utxo.Prune(10, true, heightSet(), heightSet(), nil); !isRefusal(err) {
		t.Fatalf("missing prunable_bytes_by_height must refuse, got %v", err)
	}
}

func isRefusal(err error) bool {
	var refusal *utxo.PruneRefusal
	return errors.As(err, &refusal)
}

func TestProtectedRotatedHeightRefused(t *testing.T) {
	_, err := utxo.Prune(10, true, heightSet(5), heightSet(), byteMap(map[int64]int64{0: 100, 5: 50}))
	if !isRefusal(err) {
		t.Fatalf("a rotated-set height inside the range must refuse, got %v", err)
	}
	// A rotated height OUTSIDE the range does not block pruning.
	n, err := utxo.Prune(5, true, heightSet(5), heightSet(), byteMap(map[int64]int64{0: 100, 1: 50}))
	if err != nil {
		t.Fatalf("a rotated height outside the range must not block pruning: %v", err)
	}
	if n != 150 {
		t.Fatalf("pruned = %d, want 150", n)
	}
}

func TestProtectedRevokeHeightRefused(t *testing.T) {
	_, err := utxo.Prune(10, true, heightSet(), heightSet(7), byteMap(map[int64]int64{0: 100}))
	if !isRefusal(err) {
		t.Fatalf("a 0xB5 height inside the range must refuse, got %v", err)
	}
}

func TestCleanPruneReturnsBytes(t *testing.T) {
	n, err := utxo.Prune(4, true, heightSet(), heightSet(), byteMap(map[int64]int64{0: 100, 1: 200, 2: 300, 3: 400, 4: 999}))
	if err != nil {
		t.Fatalf("clean prune: %v", err)
	}
	if n != 1000 {
		t.Fatalf("pruned = %d, want 1000 (heights [0,4) only; height 4 excluded)", n)
	}
}

func TestEmptyRangePrunesZero(t *testing.T) {
	n, err := utxo.Prune(0, true, heightSet(), heightSet(), byteMap(map[int64]int64{}))
	if err != nil {
		t.Fatalf("empty range: %v", err)
	}
	if n != 0 {
		t.Fatalf("pruned = %d, want 0", n)
	}
}

func TestNegativeHeightRejected(t *testing.T) {
	if _, err := utxo.Prune(-1, true, heightSet(), heightSet(), byteMap(map[int64]int64{})); err == nil {
		t.Fatal("a negative up_to_height must be rejected")
	}
	if _, err := utxo.Prune(-1, true, heightSet(), heightSet(), byteMap(map[int64]int64{})); isRefusal(err) {
		t.Fatal("a negative height is a plain error, not a PruneRefusal")
	}
}
