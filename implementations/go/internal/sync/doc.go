// Package sync implements QAM initial block download and chain sync for
// the Go node.
//
// STAGE-4 (implemented): IBD -> UTXO complete wiring — IBDSession
// resume, SyncBodiesParallel parallel fetch, OrphanCache, RollbackTo
// reorg rollback+replay (ibd_full.go); the apply_fn seam is wired by
// the caller (utxo.IBDApplyFn / utxo.RollbackBlock).
//
// NOT in this stage: state-root comparison — the draft defines no
// state-root format, so VerifyState refuses it instead of inventing
// one.
package sync
