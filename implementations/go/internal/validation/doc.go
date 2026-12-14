// Package validation implements whole-block and coinbase validation
// for the Go node.
//
// Stage 2 lane 1 (implemented): coinbase validation (shape, witness,
// outputs, signature matrix C1–C5, F63 item ②), whole-block
// validation (size/count, coinbase first/only, header linkage,
// TARGET-CHECK, per-transaction validation incl. R-FREEZE, txid/wtxid
// uniqueness, intra-block double-spend F296, tx_root / wtxid root,
// coinbase payment cap), block reward R(h), Merkle roots.
//
// Python counterpart: qam_node/validation/block.py,
// qam_node/validation/coinbase.py. Draft basis: v7.16 §1.2/§1.3/§2.1,
// §3.2, §15.2, Appendix A.5.
//
// Scope note (mirrors Python): PoW and MTP timestamp are NOT
// re-checked here — they live in consensus.ValidateHeader, which
// callers must run on the header as well (except the orphan
// minimum-PoW check and the genesis PoW exemption, which are handled
// here). The orphan cache itself is a later lane: this package only
// flags orphan=true; it does not store anything.
package validation
