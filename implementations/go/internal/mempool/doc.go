// Package mempool implements the QAM transaction mempool for the Go node.
//
// STAGE-3 (implemented): admission (fee -> size -> double-spend,
// first-confirmed-wins F220), eviction (lowest fee rate first), and
// the minimum fee rate. Python counterpart: qam_node/mempool/.
//
// NOT in this stage: the T4 rotation fee premium — the draft says its
// value needs mempool measurements that do not exist yet, so
// RotationFeePremium stays a placeholder (fees.go) and must not be
// read as any number.
package mempool
