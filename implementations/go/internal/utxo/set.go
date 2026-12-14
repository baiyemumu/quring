// UTXO set (draft v7.16/v7.17 §2.1, UTXO model: transactions spend
// inputs and create outputs; §15.6, 0xB5 OP_REVOKE outputs do not
// enter the UTXO set: no amount, not spendable, nodes must not index
// them into the UTXO set; F284).
// Python counterpart: qam_node/utxo/set.py — ported rule by rule.
//
// Backend choice (Stage 3 decision): an in-memory map backend. Stage
// 3's goal is consensus logic correctness (spend / create / veto
// semantics), not production persistence; LevelDB / SQLite persistence
// is a later-stage item, and this package does not pretend to be
// production persistence — the in-memory set is lost on restart, and
// callers must not treat it as durable state. UtxoSet only guarantees
// indexing semantics inside one process; concurrent-write protection,
// multi-process sharing, and apply / rebuild are not in this stage.
package utxo

import (
	"fmt"

	"qam-node-go/internal/consensus"
)

// TagRevoke is 0xB5 OP_REVOKE: a data output, never in the UTXO set
// (draft §2.1, F284).
const TagRevoke = 0xB5

// Utxo is one unspent output: (txid, output index) -> amount +
// output type + locking-script digest.
type Utxo struct {
	TxID        [32]byte
	Index       uint32
	AmountQunit int64
	TypeByte    byte   // output first byte (0x01 / 0x04 / 0xC1, ...; 0xB5 never enters the set)
	OwnerDigest []byte // address digest (draft §2.2: SHA3-256(alg tag || public key))
}

// Key returns the (txid, index) key of this UTXO.
func (u Utxo) Key() consensus.UTXOKey {
	return consensus.UTXOKey{TxID: u.TxID, Index: u.Index}
}

// UtxoSet is the UTXO set: index, spend, create (in-memory map
// backend, see package docstring).
//
// Key is (txid, index). Semantics:
//   - Lookup: absent returns nil;
//   - Spend: absent returns an error (ErrUTXONotFound);
//   - Create: a 0xB5 output returns an error (F284); creating the same
//     key twice returns an error.
type UtxoSet struct {
	store map[consensus.UTXOKey]Utxo
}

// NewUtxoSet creates an empty UTXO set.
func NewUtxoSet() *UtxoSet {
	return &UtxoSet{store: make(map[consensus.UTXOKey]Utxo)}
}

// Len returns the number of UTXOs in the set.
func (s *UtxoSet) Len() int {
	return len(s.store)
}

// Snapshot returns a full-set snapshot (a copy of key -> Utxo; Stage 4
// wiring use: key-by-key comparison for apply / rollback semantics,
// spent_outputs view construction. The caller mutating it does not
// affect the set itself).
func (s *UtxoSet) Snapshot() map[consensus.UTXOKey]Utxo {
	out := make(map[consensus.UTXOKey]Utxo, len(s.store))
	for k, v := range s.store {
		out[k] = v
	}
	return out
}

// Lookup finds one UTXO by key; absent returns nil.
func (s *UtxoSet) Lookup(txid [32]byte, index uint32) *Utxo {
	if u, ok := s.store[consensus.UTXOKey{TxID: txid, Index: index}]; ok {
		cp := u
		return &cp
	}
	return nil
}

// ErrUTXONotFound is returned by Spend for a missing UTXO.
type ErrUTXONotFound struct {
	TxID  [32]byte
	Index uint32
}

func (e *ErrUTXONotFound) Error() string {
	return fmt.Sprintf("utxo: UTXO not found: txid=%x index=%d", e.TxID, e.Index)
}

// Spend spends one UTXO (removes it from the set). Absent returns an
// *ErrUTXONotFound.
func (s *UtxoSet) Spend(txid [32]byte, index uint32) error {
	key := consensus.UTXOKey{TxID: txid, Index: index}
	if _, ok := s.store[key]; !ok {
		return &ErrUTXONotFound{TxID: txid, Index: index}
	}
	delete(s.store, key)
	return nil
}

// Create creates one UTXO (writes it into the set).
//
// A 0xB5 output must never reach this method (a data output does not
// enter the UTXO set, F284) — passing one returns an error. Creating
// the same key twice also returns an error (the caller must Spend the
// old entry first, or Lookup first).
func (s *UtxoSet) Create(u Utxo) error {
	if u.AmountQunit < 0 {
		return fmt.Errorf("utxo: utxo amount must be >= 0")
	}
	if u.TypeByte == TagRevoke {
		return fmt.Errorf("utxo: 0xB5 OP_REVOKE output must not enter the UTXO set (F284)")
	}
	key := u.Key()
	if _, ok := s.store[key]; ok {
		return fmt.Errorf("utxo: UTXO already exists: txid=%x index=%d", u.TxID, u.Index)
	}
	s.store[key] = u
	return nil
}
