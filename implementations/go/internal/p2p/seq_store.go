// last_seq persistence (Go Stage 4, lane ②).
//
// Draft §2.2 item 6: the receiver keeps highest_seq + a 10,000-long
// seen window per sender; last_seq is persisted per (sender, chain),
// valid across sessions and restarts; the highest_seq + seen-window
// receive rules are unchanged.
//
// Same backend as the UTXO store (SQLite, one .db file, the last_seq
// table — see internal/sqlite). Row format: last_seq(sender BLOB,
// chain_fp BLOB, highest_seq INTEGER, seen BLOB, PRIMARY KEY(sender,
// chain_fp)); seen is the window's seqs as sorted uint64le
// concatenation (window always <= 10,000 entries, <= 80,000 B).
//
// Restore semantics: Load returns a window equivalent to the saved
// one — same highest_seq, same seen (entries outside
// [highest_seq-9,999, highest_seq] are dropped by ReplayWindow.Restore,
// same as the in-memory eviction). A never-saved (sender, chain)
// returns (nil, nil): the caller treats it as first contact (any seq
// accepted) — "not restored" must never be misread as "the peer's seq
// is valid". A corrupt row (seen length not a multiple of 8,
// highest_seq < 0) returns an error (fail closed, never guess a
// window).
//
// Python counterpart: qam_node/p2p/seq_store.py — ported rule by rule.
package p2p

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"qam-node-go/internal/sqlite"
)

// SeqStore is the SQLite persistence for last_seq, keyed by (sender,
// chain fingerprint). One .db file may be shared with UtxoStore;
// each store holds its own connection and calls are sequential.
type SeqStore struct {
	db   *sql.DB
	path string
}

// NewSeqStore opens (creating as needed) the database at path.
func NewSeqStore(path string) (*SeqStore, error) {
	db, err := sqlite.Open(path)
	if err != nil {
		return nil, err
	}
	return &SeqStore{db: db, path: path}, nil
}

// DB exposes the underlying connection for tests that need to
// hand-build a corrupt row. Production callers must not use it.
func (s *SeqStore) DB() *sql.DB { return s.db }

// encodeSeen serializes the seen set as sorted uint64le.
func encodeSeen(seen map[int64]struct{}) []byte {
	seqs := make([]int64, 0, len(seen))
	for seq := range seen {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	out := make([]byte, 0, len(seqs)*8)
	var tmp [8]byte
	for _, seq := range seqs {
		binary.LittleEndian.PutUint64(tmp[:], uint64(seq))
		out = append(out, tmp[:]...)
	}
	return out
}

// decodeSeen parses the seen blob; a length that is not a multiple of
// 8 is corrupt (fail closed).
func decodeSeen(blob []byte) (map[int64]struct{}, error) {
	if len(blob)%8 != 0 {
		return nil, fmt.Errorf("p2p: last_seq seen blob length %d is not a multiple of 8; refusing to restore (corrupt row)", len(blob))
	}
	out := make(map[int64]struct{}, len(blob)/8)
	for off := 0; off < len(blob); off += 8 {
		out[int64(binary.LittleEndian.Uint64(blob[off:off+8]))] = struct{}{}
	}
	return out, nil
}

// Save persists one sender's replay window (highest_seq + seen). A
// never-contacted window (HighestSeq == nil) writes nothing — there
// is no state to persist, and the caller must not read "no row" as
// highest_seq=0. Commits, then fsyncs the file.
func (s *SeqStore) Save(senderNodeID, chainFingerprint []byte, w *ReplayWindow) error {
	if len(senderNodeID) != 32 || len(chainFingerprint) != 32 {
		return fmt.Errorf("p2p: sender_node_id and chain_fingerprint must be 32 bytes")
	}
	if w.HighestSeq == nil {
		return nil
	}
	_, err := s.db.Exec(
		"INSERT OR REPLACE INTO last_seq (sender, chain_fp, highest_seq, seen) VALUES (?, ?, ?, ?)",
		senderNodeID, chainFingerprint, *w.HighestSeq, encodeSeen(w.Seen()))
	if err != nil {
		return fmt.Errorf("p2p: seq_store save: %w", err)
	}
	return sqlite.FsyncFile(s.path)
}

// Load rebuilds one sender's replay window from disk; (nil, nil) when
// never saved (first contact). A corrupt row returns an error (fail
// closed).
func (s *SeqStore) Load(senderNodeID, chainFingerprint []byte) (*ReplayWindow, error) {
	if len(senderNodeID) != 32 || len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("p2p: sender_node_id and chain_fingerprint must be 32 bytes")
	}
	var highestSeq int64
	var seenBlob []byte
	err := s.db.QueryRow(
		"SELECT highest_seq, seen FROM last_seq WHERE sender = ? AND chain_fp = ?",
		senderNodeID, chainFingerprint).Scan(&highestSeq, &seenBlob)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("p2p: seq_store load: %w", err)
	}
	if highestSeq < 0 {
		return nil, fmt.Errorf("p2p: last_seq row corrupt: highest_seq %d < 0", highestSeq)
	}
	seen, err := decodeSeen(seenBlob)
	if err != nil {
		return nil, err
	}
	w := NewReplayWindow(senderNodeID)
	if err := w.Restore(highestSeq, seen); err != nil {
		return nil, fmt.Errorf("p2p: seq_store restore: %w", err)
	}
	return w, nil
}

// Close closes the database connection (idempotent).
func (s *SeqStore) Close() error {
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}
