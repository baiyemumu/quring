// Package consensus implements QAM consensus rules for the Go node.
//
// Stage 2 lane 1 (implemented): block headers (serialization,
// header_hash, chainwork, TARGET-CHECK, MTP timestamp, whole-header
// validation), transactions (txid/wtxid, serialization, witness
// rules, output sum type, fee conservation), R-FREEZE.
//
// Python counterpart: qam_node/consensus/ (header.py, transaction.py,
// rfreeze.py). Draft basis: v7.16 §2.1, §1.4, §1.5, §3.2, §15.2,
// Appendix A.5.
//
// Known limits of this lane (not silently worked around):
//   - 0x08 versioned addresses fail closed: there is no Go logic
//     registry yet (Python: validation.registry, Stage 4 lane 2).
//   - LWMA difficulty (expected_target for h >= 61) is computed by
//     the difficulty lane (internal/difficulty); this package only
//     checks the value it is given.
//   - PoW verification uses the Go-native Ethash reference backend
//     (internal/ethash), which is correctness verification, not the
//     production C/CUDA backend.
package consensus
