// UTXO persistence backend (Go Stage 4, lane ②).
//
// The working set stays the in-memory UtxoSet (set.go); this file is
// the persistence seam behind it. Backend is the seam interface:
// callers persist through a Backend, and the SQLite implementation
// (UtxoStore) and the in-memory implementation (MemoryBackend, for
// tests and for callers that do not want a file) are interchangeable.
//
// 0xB5 hard veto (F284, §15.6): the veto is NOT re-implemented here.
// Every write path validates the entries through a fresh UtxoSet's
// Create first — 0xB5, negative amounts and duplicate keys are all
// refused there, and only then does any SQL run. LoadSet rebuilds
// through UtxoSet.Create too, so a 0xB5 row smuggled into the file by
// hand fails the rebuild (fail closed) instead of being silently
// skipped.
//
// PrunePhysical is the true-delete step (Stage 3 Prune only returns a
// byte count and deletes nothing): it first runs the Stage 3 Prune
// vetoes (rotated set must never be pruned, F219; heights carrying
// 0xB5 records must never be pruned, §15.6; protection data missing
// fails closed), then checks each key's recorded height, then
// physically DELETEs the rows and fsyncs.
//
// Python counterpart: qam_node/utxo/store.py — ported rule by rule.
package utxo

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/sqlite"
)

// Backend is the persistence seam for the UTXO set. Implementations:
// UtxoStore (SQLite, production) and MemoryBackend (in-memory, for
// tests). All methods are sequential-calls only; no concurrent
// writers.
type Backend interface {
	// SaveUTXO writes one UTXO; a duplicate key is an error (no
	// silent overwrite).
	SaveUTXO(u Utxo) error
	// SaveAll writes the whole set at once (DELETE + full insert, one
	// transaction).
	SaveAll(set *UtxoSet) error
	// DeleteUTXOs physically deletes the given keys; returns the
	// number of rows actually deleted.
	DeleteUTXOs(keys []consensus.UTXOKey) (int, error)
	// Get reads one UTXO by key; found=false when absent.
	Get(txid [32]byte, index uint32) (Utxo, bool, error)
	// LoadAll reads the whole table (key -> Utxo).
	LoadAll() (map[consensus.UTXOKey]Utxo, error)
	// LoadSet rebuilds a UtxoSet from disk (via UtxoSet.Create, so a
	// 0xB5 row fails closed).
	LoadSet() (*UtxoSet, error)
	// Len returns the number of rows.
	Len() (int, error)
	// Close closes the backend (idempotent).
	Close() error
}

// validateViaSet runs entries through a fresh UtxoSet.Create (the
// single place the 0xB5 veto and shape checks live).
func validateViaSet(utxos []Utxo) error {
	tmp := NewUtxoSet()
	for _, u := range utxos {
		if err := tmp.Create(u); err != nil {
			return err
		}
	}
	return nil
}

// UtxoStore is the SQLite persistence backend (one .db file, shared
// with the last_seq table — see internal/sqlite).
type UtxoStore struct {
	db   *sql.DB
	path string
}

// NewUtxoStore opens (creating as needed) the database at path.
func NewUtxoStore(path string) (*UtxoStore, error) {
	db, err := sqlite.Open(path)
	if err != nil {
		return nil, err
	}
	return &UtxoStore{db: db, path: path}, nil
}

// DB exposes the underlying connection for tests that need to
// hand-build a corrupt row (e.g. a smuggled 0xB5 row). Production
// callers must not use it.
func (s *UtxoStore) DB() *sql.DB { return s.db }

// SaveUTXO writes one UTXO (validated via UtxoSet.Create first; a
// duplicate key returns an error). Commits, then fsyncs the file.
func (s *UtxoStore) SaveUTXO(u Utxo) error {
	if err := validateViaSet([]Utxo{u}); err != nil {
		return err
	}
	_, err := s.db.Exec(
		"INSERT INTO utxo (txid, idx, amount, type, digest) VALUES (?, ?, ?, ?, ?)",
		u.TxID[:], u.Index, u.AmountQunit, u.TypeByte, u.OwnerDigest)
	if err != nil {
		return fmt.Errorf("utxo: UTXO already exists: txid=%x index=%d: %w", u.TxID, u.Index, err)
	}
	return sqlite.FsyncFile(s.path)
}

// SaveAll writes the whole set at once (DELETE + full insert, one
// transaction, validated via UtxoSet.Create first). Commits, then
// fsyncs the file.
func (s *UtxoStore) SaveAll(set *UtxoSet) error {
	snap := set.Snapshot()
	utxos := make([]Utxo, 0, len(snap))
	for _, u := range snap {
		utxos = append(utxos, u)
	}
	if err := validateViaSet(utxos); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("utxo: save_all begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("DELETE FROM utxo"); err != nil {
		return fmt.Errorf("utxo: save_all delete: %w", err)
	}
	stmt, err := tx.Prepare("INSERT INTO utxo (txid, idx, amount, type, digest) VALUES (?, ?, ?, ?, ?)")
	if err != nil {
		return fmt.Errorf("utxo: save_all prepare: %w", err)
	}
	defer stmt.Close()
	for _, u := range utxos {
		if _, err := stmt.Exec(u.TxID[:], u.Index, u.AmountQunit, u.TypeByte, u.OwnerDigest); err != nil {
			return fmt.Errorf("utxo: save_all insert txid=%x index=%d: %w", u.TxID, u.Index, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("utxo: save_all commit: %w", err)
	}
	return sqlite.FsyncFile(s.path)
}

// DeleteUTXOs physically deletes the given keys (rows, not flags).
// Returns the number of rows actually deleted.
func (s *UtxoStore) DeleteUTXOs(keys []consensus.UTXOKey) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("utxo: delete_utxos begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare("DELETE FROM utxo WHERE txid = ? AND idx = ?")
	if err != nil {
		return 0, fmt.Errorf("utxo: delete_utxos prepare: %w", err)
	}
	defer stmt.Close()
	var deleted int
	for _, k := range keys {
		res, err := stmt.Exec(k.TxID[:], k.Index)
		if err != nil {
			return 0, fmt.Errorf("utxo: delete_utxos txid=%x index=%d: %w", k.TxID, k.Index, err)
		}
		n, _ := res.RowsAffected()
		deleted += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("utxo: delete_utxos commit: %w", err)
	}
	if err := sqlite.FsyncFile(s.path); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// Get reads one UTXO by key; found=false when absent.
func (s *UtxoStore) Get(txid [32]byte, index uint32) (Utxo, bool, error) {
	var u Utxo
	var txidB, digestB []byte
	var typeByte int
	err := s.db.QueryRow(
		"SELECT txid, idx, amount, type, digest FROM utxo WHERE txid = ? AND idx = ?",
		txid[:], index).Scan(&txidB, &u.Index, &u.AmountQunit, &typeByte, &digestB)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Utxo{}, false, nil
		}
		return Utxo{}, false, fmt.Errorf("utxo: get txid=%x index=%d: %w", txid, index, err)
	}
	copy(u.TxID[:], txidB)
	u.TypeByte = byte(typeByte)
	u.OwnerDigest = digestB
	return u, true, nil
}

// LoadAll reads the whole table (key -> Utxo).
func (s *UtxoStore) LoadAll() (map[consensus.UTXOKey]Utxo, error) {
	rows, err := s.db.Query("SELECT txid, idx, amount, type, digest FROM utxo")
	if err != nil {
		return nil, fmt.Errorf("utxo: load_all: %w", err)
	}
	defer rows.Close()
	out := make(map[consensus.UTXOKey]Utxo)
	for rows.Next() {
		var u Utxo
		var txidB, digestB []byte
		var typeByte int
		if err := rows.Scan(&txidB, &u.Index, &u.AmountQunit, &typeByte, &digestB); err != nil {
			return nil, fmt.Errorf("utxo: load_all scan: %w", err)
		}
		copy(u.TxID[:], txidB)
		u.TypeByte = byte(typeByte)
		u.OwnerDigest = digestB
		out[u.Key()] = u
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("utxo: load_all rows: %w", err)
	}
	return out, nil
}

// LoadSet rebuilds a UtxoSet from disk, entry by entry through
// UtxoSet.Create — a 0xB5 row in the file fails the rebuild (fail
// closed), it is never silently skipped.
func (s *UtxoStore) LoadSet() (*UtxoSet, error) {
	all, err := s.LoadAll()
	if err != nil {
		return nil, err
	}
	out := NewUtxoSet()
	for _, u := range all {
		if err := out.Create(u); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Len returns the number of rows.
func (s *UtxoStore) Len() (int, error) {
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM utxo").Scan(&n); err != nil {
		return 0, fmt.Errorf("utxo: len: %w", err)
	}
	return n, nil
}

// Close closes the database connection (idempotent).
func (s *UtxoStore) Close() error {
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// ---------------------------------------------------------------------------
// MemoryBackend: the in-memory Backend (tests, and callers that do not
// want a file). Same veto and duplicate-key rules as UtxoStore, same
// interface, no SQL.

// MemoryBackend is an in-memory Backend.
type MemoryBackend struct {
	rows map[consensus.UTXOKey]Utxo
}

// NewMemoryBackend creates an empty in-memory backend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{rows: make(map[consensus.UTXOKey]Utxo)}
}

func (m *MemoryBackend) SaveUTXO(u Utxo) error {
	if err := validateViaSet([]Utxo{u}); err != nil {
		return err
	}
	if _, ok := m.rows[u.Key()]; ok {
		return fmt.Errorf("utxo: UTXO already exists: txid=%x index=%d", u.TxID, u.Index)
	}
	m.rows[u.Key()] = u
	return nil
}

func (m *MemoryBackend) SaveAll(set *UtxoSet) error {
	snap := set.Snapshot()
	utxos := make([]Utxo, 0, len(snap))
	for _, u := range snap {
		utxos = append(utxos, u)
	}
	if err := validateViaSet(utxos); err != nil {
		return err
	}
	m.rows = make(map[consensus.UTXOKey]Utxo, len(snap))
	for k, u := range snap {
		m.rows[k] = u
	}
	return nil
}

func (m *MemoryBackend) DeleteUTXOs(keys []consensus.UTXOKey) (int, error) {
	deleted := 0
	for _, k := range keys {
		if _, ok := m.rows[k]; ok {
			delete(m.rows, k)
			deleted++
		}
	}
	return deleted, nil
}

func (m *MemoryBackend) Get(txid [32]byte, index uint32) (Utxo, bool, error) {
	u, ok := m.rows[consensus.UTXOKey{TxID: txid, Index: index}]
	return u, ok, nil
}

func (m *MemoryBackend) LoadAll() (map[consensus.UTXOKey]Utxo, error) {
	out := make(map[consensus.UTXOKey]Utxo, len(m.rows))
	for k, u := range m.rows {
		out[k] = u
	}
	return out, nil
}

func (m *MemoryBackend) LoadSet() (*UtxoSet, error) {
	out := NewUtxoSet()
	for _, u := range m.rows {
		if err := out.Create(u); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (m *MemoryBackend) Len() (int, error) { return len(m.rows), nil }

func (m *MemoryBackend) Close() error { return nil }

// ---------------------------------------------------------------------------
// PrunePhysical

// PrunePhysicalOptions tunes PrunePhysical (mirrors Python's
// prune_physical keyword arguments).
type PrunePhysicalOptions struct {
	// UpToHeight is the prune horizon: only keys with a recorded
	// height < UpToHeight may be deleted.
	UpToHeight int64
	// KeepRotatedSet must be true (F219: the rotated set must never
	// be pruned); false refuses everything.
	KeepRotatedSet bool
	// RotatedUtxoHeights / RevokeHeights are the protected-height
	// sets (nil = protection data missing -> refuse, fail closed).
	RotatedUtxoHeights map[int64]struct{}
	RevokeHeights      map[int64]struct{}
	// PrunableBytesByHeight maps height -> prunable bytes (nil =
	// protection data missing -> refuse).
	PrunableBytesByHeight map[int64]int64
}

// PrunePhysical physically deletes spent/expired entries.
//
// Steps: (1) run the Stage 3 Prune vetoes (rotated set, 0xB5 heights,
// missing protection data) — a veto deletes nothing; (2) per key:
// the key must have a recorded height (missing fails closed), the
// height must be < UpToHeight, and the height must not be in the
// protected set (rotated / revoke); (3) Backend.DeleteUTXOs
// physically deletes the rows. Returns (Prune-reported bytes, rows
// actually deleted).
func PrunePhysical(store Backend, keys []consensus.UTXOKey, keyHeights map[consensus.UTXOKey]int64, opts PrunePhysicalOptions) (int64, int, error) {
	nBytes, err := Prune(opts.UpToHeight, opts.KeepRotatedSet, opts.RotatedUtxoHeights, opts.RevokeHeights, opts.PrunableBytesByHeight)
	if err != nil {
		return 0, 0, err
	}
	protected := make(map[int64]struct{})
	for h := range opts.RotatedUtxoHeights {
		protected[h] = struct{}{}
	}
	for h := range opts.RevokeHeights {
		protected[h] = struct{}{}
	}
	for _, key := range keys {
		height, ok := keyHeights[key]
		if !ok {
			return 0, 0, fmt.Errorf("utxo: prune_physical: no height recorded for key txid=%x index=%d; refusing to delete an entry whose height cannot be proven below the prune horizon (fail closed)", key.TxID, key.Index)
		}
		if height >= opts.UpToHeight {
			return 0, 0, fmt.Errorf("utxo: prune_physical: key txid=%x index=%d at height %d >= up_to_height %d; refusing to delete above the horizon", key.TxID, key.Index, height, opts.UpToHeight)
		}
		if _, ok := protected[height]; ok {
			return 0, 0, &PruneRefusal{Reason: fmt.Sprintf("prune_physical: key at protected height %d (rotated set / 0xB5 record); refusing", height)}
		}
	}
	deleted, err := store.DeleteUTXOs(keys)
	if err != nil {
		return 0, 0, err
	}
	return nBytes, deleted, nil
}

// sortedKeys returns the keys of m in deterministic order (used by
// tests that need stable iteration).
func sortedKeys(m map[consensus.UTXOKey]Utxo) []consensus.UTXOKey {
	keys := make([]consensus.UTXOKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if string(keys[i].TxID[:]) != string(keys[j].TxID[:]) {
			return string(keys[i].TxID[:]) < string(keys[j].TxID[:])
		}
		return keys[i].Index < keys[j].Index
	})
	return keys
}
