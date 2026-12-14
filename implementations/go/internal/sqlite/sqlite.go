// SQLite open + shared schema for the QAM node database.
//
// One .db file holds both tables (draft §2.1 UTXO model, §2.2 item 6
// last_seq; F233): utxo and last_seq. The schema is created by
// whichever store opens the file first (CREATE TABLE IF NOT EXISTS),
// so UtxoStore and SeqStore can share one file with separate
// connections, exactly like the Python stores.
//
// Durability (mirrors Python store.py): journal_mode=DELETE (single
// file on disk, no -wal/-shm sidecars), synchronous=FULL (commit
// fsyncs), plus an explicit file fsync after each write and a parent
// directory fsync when the file is first created. No WAL, no
// concurrent writers — sequential calls only; multi-writer is a later
// stage.
//
// Driver: github.com/mattn/go-sqlite3 (cgo, bundles the SQLite
// amalgamation — no system libsqlite3 needed). Selection rationale
// (Go side, same scoring as Python): zero extra runtime dependency
// beyond a Go module (the amalgamation is compiled in), single-file
// backup, crash recovery via the rollback journal. LevelDB was not
// chosen: it would add a C++ dependency and a multi-file directory
// for a KV mapping SQLite expresses as one table.
package sqlite

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "github.com/mattn/go-sqlite3"
)

// SchemaUTXO is the utxo table (same as Python store.py).
const SchemaUTXO = `
CREATE TABLE IF NOT EXISTS utxo (
    txid   BLOB    NOT NULL,
    idx    INTEGER NOT NULL,
    amount INTEGER NOT NULL,
    type   INTEGER NOT NULL,
    digest BLOB    NOT NULL,
    PRIMARY KEY (txid, idx)
);
`

// SchemaLastSeq is the last_seq table (same as Python seq_store.py).
const SchemaLastSeq = `
CREATE TABLE IF NOT EXISTS last_seq (
    sender      BLOB    NOT NULL,
    chain_fp    BLOB    NOT NULL,
    highest_seq INTEGER NOT NULL,
    seen        BLOB    NOT NULL,
    PRIMARY KEY (sender, chain_fp)
);
`

// Open opens (creating parent directories and the file as needed) the
// node database at path, applies the durability pragmas, creates both
// tables, commits, and fsyncs the file (and the parent directory when
// the file is new). The caller owns the returned *sql.DB and must
// Close it.
func Open(path string) (*sql.DB, error) {
	parent := filepath.Dir(filepath.Clean(path))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("sqlite: create parent dir %s: %w", parent, err)
	}
	_, statErr := os.Stat(path)
	existed := statErr == nil
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %s: %w", path, err)
	}
	// Single connection: sequential calls only; a pool would only
	// invite "database is locked" surprises under DELETE journal mode.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA synchronous=FULL"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: PRAGMA synchronous: %w", err)
	}
	if _, err := db.Exec("PRAGMA journal_mode=DELETE"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: PRAGMA journal_mode: %w", err)
	}
	if _, err := db.Exec(SchemaUTXO + SchemaLastSeq); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: create schema: %w", err)
	}
	if err := FsyncFile(path); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !existed {
		if err := FsyncDir(parent); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return db, nil
}

// FsyncFile fsyncs the database file (called after every committed
// write, mirroring Python's _fsync_file).
func FsyncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("sqlite: open %s for fsync: %w", path, err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sqlite: fsync %s: %w", path, err)
	}
	return nil
}

// FsyncDir fsyncs a directory (called when the database file is first
// created, so the directory entry itself is durable).
func FsyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("sqlite: open dir %s for fsync: %w", path, err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sqlite: fsync dir %s: %w", path, err)
	}
	return nil
}
