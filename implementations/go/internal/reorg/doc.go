// Package reorg implements QAM chain reorganization for the Go node.
//
// STAGE-3 (implemented): reorg detection (max-cumulative-work chain,
// first-seen wins on ties, 120-block alert threshold that only alerts
// and never blocks) and manual-review registration for deep reorgs.
// Python counterpart: qam_node/reorg/.
//
// This package only detects and registers; chain switching itself is
// the caller's job, decided by the max-cumulative-work rule (draft
// §2.1). The review registry is in-memory (process lifetime);
// durable record-keeping is an operations integration item.
//
// 2026-12-11: selection.go adds the pure chain-selection decisions
// aligned with the Python nodeapp reorg implementation (strict-
// greater chainwork switch, §14.4 depth>threshold alert, F316 lag
// eligibility, orphan target cap) with shared vectors. The Go entry
// point is not a full nodeapp: side-chain retention, UTXO rollback
// switching, tip persistence and peer fork-ancestry are unverified
// on the Go side.
package reorg
