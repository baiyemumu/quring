package mempool_test

import (
	"errors"
	"testing"

	"qam-node-go/internal/mempool"
)

func TestMinFeeRateFloorDivision(t *testing.T) {
	// Pure arithmetic: min_fee_qunit // tx_size_bytes, rounded down.
	if got, err := mempool.MinFeeRate(100_000, 1_000); err != nil || got != 100 {
		t.Fatalf("min fee rate = %d, err=%v, want 100", got, err)
	}
	if got, err := mempool.MinFeeRate(100_001, 1_000); err != nil || got != 100 {
		t.Fatalf("min fee rate = %d, err=%v, want 100 (floor)", got, err)
	}
	if got, err := mempool.MinFeeRate(99, 1_000); err != nil || got != 0 {
		t.Fatalf("min fee rate = %d, err=%v, want 0", got, err)
	}
	if got, err := mempool.MinFeeRate(0, 1_000); err != nil || got != 0 {
		t.Fatalf("min fee rate = %d, err=%v, want 0", got, err)
	}
}

func TestMinFeeRateInvalidInputs(t *testing.T) {
	if _, err := mempool.MinFeeRate(-1, 100); err == nil {
		t.Fatal("a negative fee must return an error")
	}
	if _, err := mempool.MinFeeRate(100, 0); err == nil {
		t.Fatal("a zero size must return an error")
	}
	if _, err := mempool.MinFeeRate(100, -5); err == nil {
		t.Fatal("a negative size must return an error")
	}
}

func TestRotationFeePremiumStillPlaceholder(t *testing.T) {
	// T4 (draft :2697 / v7.13 T4): no mempool measurement data exists,
	// so rotation_fee_premium must still raise -- it must not return
	// an invented premium. Missing data: fee-rate distribution under
	// rotation conditions; candidate rule ("upper quantile of the
	// then-current fee distribution") still needs its quantile
	// measured.
	_, err := mempool.RotationFeePremium(nil)
	if !errors.Is(err, mempool.ErrRotationPremiumNotDetermined) {
		t.Fatalf("rotation fee premium must return ErrRotationPremiumNotDetermined, got %v", err)
	}
}
