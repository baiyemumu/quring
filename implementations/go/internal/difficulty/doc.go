// Package difficulty implements QAM difficulty adjustment (LWMA) for the
// Go node, plus the Monte Carlo simulation engine used to validate it.
//
// Implemented (Stage 2, lane ②):
//
//   - LWMA consensus arithmetic in lwma.go — integer-only, math/big.
//     Python counterpart: qam_node/difficulty/lwma.py and
//     qam_node/difficulty/initial_window.py. Draft: v7.16 §1.4 (F141,
//     F31, F292, F294, F305).
//   - Monte Carlo engine in montecarlo.go — S-A / S-B / S-C / F156-60 /
//     F156-40 / F156-40-control and the S-A long-window (F294/T10)
//     simulation. Python counterpart:
//     qam_node/difficulty/monte_carlo/simulate.py. The engine reproduces
//     CPython's Mersenne Twister stream bit-for-bit (see montecarlo.go),
//     so the same seed yields the same draws as the Python engine.
//
// Consensus rule (all integer arithmetic, floor everywhere; no float is
// used to compute difficulty — see lwma.go):
//
//   - window N = 60 blocks, linear weights w_i = i (i = 1 oldest, 60 newest),
//     weight sum W = 1,830;
//   - s_i clamped to [1, 180] seconds first;
//   - t_avg = floor(sum(i*s_i) / 1830);
//   - target_new_raw = floor(target_prev * t_avg / 30);
//   - target_new = clamp(raw, max(1, floor(target_prev/2)), target_prev*2),
//     then min(target_new, 2^228);
//   - h <= 60: target frozen at 2^224 (F141); h >= 61: LWMA.
package difficulty
