package utxo_test

import (
	"bytes"
	"errors"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/utxo"
)

func txidOf(b byte) [32]byte {
	var id [32]byte
	for i := range id {
		id[i] = b
	}
	return id
}

func digestOf(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestCreateLookupSpendRoundtrip(t *testing.T) {
	s := utxo.NewUtxoSet()
	u := utxo.Utxo{TxID: txidOf(0x01), Index: 0, AmountQunit: 1_000_000, TypeByte: 0x01, OwnerDigest: digestOf(0xAA)}
	if err := s.Create(u); err != nil {
		t.Fatalf("create: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("len = %d, want 1", s.Len())
	}
	got := s.Lookup(txidOf(0x01), 0)
	if got == nil {
		t.Fatal("lookup must find the created UTXO")
	}
	if got.AmountQunit != 1_000_000 || got.TypeByte != 0x01 || !bytes.Equal(got.OwnerDigest, digestOf(0xAA)) {
		t.Fatalf("lookup returned %+v, want the created UTXO", got)
	}
	if s.Lookup(txidOf(0x02), 0) != nil {
		t.Fatal("lookup of a missing UTXO must return nil")
	}
	if err := s.Spend(txidOf(0x01), 0); err != nil {
		t.Fatalf("spend: %v", err)
	}
	if s.Len() != 0 {
		t.Fatalf("len = %d after spend, want 0", s.Len())
	}
	if s.Lookup(txidOf(0x01), 0) != nil {
		t.Fatal("spent UTXO must be gone")
	}
}

func TestCreateDuplicateRejected(t *testing.T) {
	s := utxo.NewUtxoSet()
	u := utxo.Utxo{TxID: txidOf(0x01), Index: 0, AmountQunit: 100, TypeByte: 0x01, OwnerDigest: digestOf(0xAA)}
	if err := s.Create(u); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.Create(u); err == nil {
		t.Fatal("creating the same key twice must be rejected")
	}
}

func TestCreateRevokeOutputRejected(t *testing.T) {
	s := utxo.NewUtxoSet()
	u := utxo.Utxo{TxID: txidOf(0x01), Index: 0, AmountQunit: 0, TypeByte: 0xB5, OwnerDigest: digestOf(0xAA)}
	if err := s.Create(u); err == nil {
		t.Fatal("a 0xB5 OP_REVOKE output must never enter the UTXO set (F284)")
	}
	if s.Len() != 0 {
		t.Fatal("the set must stay empty after a rejected 0xB5 create")
	}
}

func TestSpendMissingRaisesError(t *testing.T) {
	s := utxo.NewUtxoSet()
	err := s.Spend(txidOf(0x01), 0)
	if err == nil {
		t.Fatal("spending a missing UTXO must return an error")
	}
	var notFound *utxo.ErrUTXONotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("error must be *ErrUTXONotFound, got %T: %v", err, err)
	}
}

func TestCreateValidatesShape(t *testing.T) {
	s := utxo.NewUtxoSet()
	if err := s.Create(utxo.Utxo{TxID: txidOf(0x01), Index: 0, AmountQunit: -1, TypeByte: 0x01, OwnerDigest: digestOf(0xAA)}); err == nil {
		t.Fatal("a negative amount must be rejected")
	}
}

func TestMultipleOutputsSameTxidIndependent(t *testing.T) {
	s := utxo.NewUtxoSet()
	for i := uint32(0); i < 3; i++ {
		if err := s.Create(utxo.Utxo{TxID: txidOf(0x01), Index: i, AmountQunit: int64(100 * (i + 1)), TypeByte: 0x01, OwnerDigest: digestOf(0xAA)}); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	if s.Len() != 3 {
		t.Fatalf("len = %d, want 3", s.Len())
	}
	if err := s.Spend(txidOf(0x01), 1); err != nil {
		t.Fatalf("spend 1: %v", err)
	}
	if s.Lookup(txidOf(0x01), 0) == nil || s.Lookup(txidOf(0x01), 2) == nil {
		t.Fatal("spending index 1 must not touch indexes 0 and 2")
	}
	// Snapshot is a copy: mutating it must not affect the set.
	snap := s.Snapshot()
	delete(snap, consensus.UTXOKey{})
	if s.Len() != 2 {
		t.Fatal("mutating a snapshot must not affect the set")
	}
}
