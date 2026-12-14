// Fee rate and rotation premium (draft v7.16/v7.17 §2.1, fee-rate
// example: 0.0064 QAM/tx; announcement tx fee example ~0.0390 QAM,
// F192; §15.2 T4, how the rotation mempool fee premium is taken).
// Python counterpart: qam_node/mempool/fees.py — ported rule by rule.
//
// Honest labeling: the draft explicitly says the T4 rotation fee
// premium's exact taking "depends on the mempool state at rotation
// time, no measured data; must be set after mempool measurement (or
// set to 'take an upper quantile of the fee-rate distribution at the
// time', the quantile value still needs measurement)" (draft :2697).
// This package does not invent a value: RotationFeePremium stays a
// placeholder (it returns ErrRotationPremiumNotDetermined) until
// measurement data exists, and callers must not read it as "the
// premium is 0" or any number.
package mempool

import (
	"errors"
	"fmt"
)

// ErrRotationPremiumNotDetermined is returned by RotationFeePremium:
// the T4 rotation fee premium has no measurement data yet (draft
// :2697).
var ErrRotationPremiumNotDetermined = errors.New("mempool: rotation fee premium (T4) is not determined: no measurement data yet — see draft :2697")

// MinFeeRate returns the minimum fee rate (qunit/byte) = minimum fee
// / transaction size (rounded down).
//
// Pure arithmetic: minFeeQunit // txSizeBytes. txSizeBytes <= 0 or
// minFeeQunit < 0 returns an error (a zero-size transaction does not
// exist; a negative fee is meaningless).
func MinFeeRate(minFeeQunit, txSizeBytes int64) (int64, error) {
	if txSizeBytes <= 0 {
		return 0, fmt.Errorf("mempool: tx_size_bytes must be > 0")
	}
	if minFeeQunit < 0 {
		return 0, fmt.Errorf("mempool: min_fee_qunit must be >= 0")
	}
	return minFeeQunit / txSizeBytes, nil
}

// RotationFeePremium is the rotation fee premium (T4): how much higher
// a rotation transaction must be than the mempool fee-rate
// distribution at the time.
//
// NOT determined: no measurement data. The draft :2697 explicitly
// says it must be set after mempool measurement; the candidate "take
// an upper quantile of the fee-rate distribution at the time" still
// needs its quantile measured. Until measurement, this function stays
// a placeholder returning ErrRotationPremiumNotDetermined — it must
// never return an invented number.
func RotationFeePremium(feeRateDistribution []int64) (int64, error) {
	return 0, ErrRotationPremiumNotDetermined
}
