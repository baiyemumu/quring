// Package utxo implements the QAM UTXO set for the Go node.
//
// STAGE-3 (implemented): in-memory UTXO set (spend/create), pruning
// with the two hard vetoes (F219 rotated set, §15.6 0xB5 records), and
// block apply / rollback wiring (apply.go). Python counterpart:
// qam_node/utxo/.
//
// NOT in this stage: persistent backend (LevelDB/SQLite) — Stage 4.
// The in-memory set is lost on restart; callers must not treat it as
// durable state.
package utxo
