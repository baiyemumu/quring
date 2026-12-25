// SPDX-License-Identifier: Apache-2.0
// Go OP_ROTATE authorization equivalence (P0-1) + ParseWitnessChunk
// preallocation bound + T-13 fuzz targets for consensus parsers.
// Python counterparts: qam_node/consensus/transaction.py
// input_owner_digests / verify_transaction OP_ROTATE check, and
// tests/test_p0_security_regressions.py::test_p0_1_*.
package consensus_test

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

func rotateTx(inputPK, oldDigest []byte) consensus.Transaction {
	var prev [32]byte
	prev[0] = 0x01
	payload := append([]byte{0x02}, oldDigest...)
	payload = append(payload, bytes.Repeat([]byte{0x99}, 32)...)
	return consensus.Transaction{
		Version: 1,
		Inputs: []consensus.TxInput{{
			PrevTxID:   prev,
			PrevIndex:  0,
			AddrType:   consensus.AddrML,
			Pubkeys:    [][]byte{inputPK},
			Signatures: [][]byte{bytes.Repeat([]byte{0x33}, consensus.SigLenML)},
		}},
		Outputs: []consensus.TxOutput{
			{TypeByte: consensus.TagRotate, AmountQunit: 0, Payload: payload},
		},
	}
}

func alwaysTrueSig(_, _, _, _ []byte) (bool, error) { return true, nil }

// Attacker spending own key cannot emit OP_ROTATE targeting a victim
// digest; the owner can. Mirrors the Python P0-1 regression exactly
// (same dummy keys, same stub verifier).
func TestVerifyRotateRequiresOwnerInput(t *testing.T) {
	ownerPK := bytes.Repeat([]byte{0x11}, consensus.PKLenML)
	attackerPK := bytes.Repeat([]byte{0x22}, consensus.PKLenML)
	ownerDigest, err := crypto.AddressDigest(consensus.AddrML, ownerPK)
	if err != nil {
		t.Fatalf("owner digest: %v", err)
	}

	bad := rotateTx(attackerPK, ownerDigest)
	res := consensus.VerifyTransaction(&bad, consensus.VerifyTxOptions{VerifySig: alwaysTrueSig})
	if res.Valid || !strings.Contains(res.Reason, "OP_ROTATE") {
		t.Errorf("unauthorized rotate must fail with OP_ROTATE reason, got valid=%v reason=%q", res.Valid, res.Reason)
	}

	good := rotateTx(ownerPK, ownerDigest)
	if _, ok := consensus.InputOwnerDigests(&good, nil)[string(ownerDigest)]; !ok {
		t.Errorf("InputOwnerDigests must contain owner digest")
	}
	res = consensus.VerifyTransaction(&good, consensus.VerifyTxOptions{VerifySig: alwaysTrueSig})
	if !res.Valid {
		t.Errorf("authorized rotate must pass, got %q", res.Reason)
	}
}

// Dual-key (0x04) and versioned (0x08) owner digests, coinbase skip,
// malformed pubkeys skipped (never panic) — Python input_owner_digests
// semantics.
func TestInputOwnerDigestsShapes(t *testing.T) {
	mlPK := bytes.Repeat([]byte{0x11}, consensus.PKLenML)
	slhPK := bytes.Repeat([]byte{0x22}, consensus.PKLenSLH)
	dualDigest, err := crypto.AddressDigest04(mlPK, slhPK)
	if err != nil {
		t.Fatalf("dual digest: %v", err)
	}
	tx := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{
		{AddrType: consensus.AddrCoinbaseTag},
		{AddrType: consensus.AddrDual, Pubkeys: [][]byte{mlPK, slhPK}},
		{AddrType: consensus.AddrML, Pubkeys: [][]byte{[]byte("short")}},
		{AddrType: consensus.AddrVersioned, Pubkeys: [][]byte{mlPK}},
	}}
	got := consensus.InputOwnerDigests(&tx, nil)
	if len(got) != 1 {
		t.Fatalf("want exactly the dual digest (coinbase/malformed/no-logic skipped), got %d entries", len(got))
	}
	if _, ok := got[string(dualDigest)]; !ok {
		t.Errorf("dual digest missing from InputOwnerDigests")
	}
	// With a logic_id supplied the 0x08 input contributes a digest.
	got = consensus.InputOwnerDigests(&tx, map[int]uint16{3: consensus.VersionedLogicML})
	if len(got) != 2 {
		t.Errorf("want dual + 0x08 digests with logic_id, got %d entries", len(got))
	}
	if consensus.InputOwnerDigests(nil, nil) != nil && len(consensus.InputOwnerDigests(nil, nil)) != 0 {
		t.Errorf("nil tx must yield no digests")
	}
}

// A witness chunk claiming 0xFFFFFFFF signatures in 4 bytes must be
// rejected by a remaining-bytes bound BEFORE preallocating the slice
// (same class as the gossip.go P0-5 fix; transaction.go was the
// known leftover).
func TestParseWitnessChunkRejectsHugeCountWithoutPrealloc(t *testing.T) {
	chunk := make([]byte, 4)
	binary.LittleEndian.PutUint32(chunk, 0xFFFFFFFF)
	if _, err := consensus.ParseWitnessChunk(chunk); err == nil {
		t.Fatal("expected error for huge witness count")
	}
	// Count that fits the length-prefix bound but truncates later.
	chunk = make([]byte, 4+4)
	binary.LittleEndian.PutUint32(chunk[0:4], 1)
	binary.LittleEndian.PutUint32(chunk[4:8], 0xFFFFFFFF)
	if _, err := consensus.ParseWitnessChunk(chunk); err == nil {
		t.Fatal("expected error for huge signature length")
	}
	// Well-formed chunk still parses.
	chunk = make([]byte, 4+4+3)
	binary.LittleEndian.PutUint32(chunk[0:4], 1)
	binary.LittleEndian.PutUint32(chunk[4:8], 3)
	copy(chunk[8:], []byte("abc"))
	sigs, err := consensus.ParseWitnessChunk(chunk)
	if err != nil || len(sigs) != 1 || string(sigs[0]) != "abc" {
		t.Fatalf("well-formed chunk: sigs=%v err=%v", sigs, err)
	}
}

func FuzzParseWitnessChunk(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{1, 0, 0, 0, 3, 0, 0, 0, 'a', 'b', 'c'})
	f.Fuzz(func(t *testing.T, data []byte) {
		sigs, err := consensus.ParseWitnessChunk(data)
		if err == nil {
			// Round-trip: re-serializing the parsed sigs must
			// reproduce the chunk byte-for-byte (canonical form).
			out := make([]byte, 4)
			binary.LittleEndian.PutUint32(out, uint32(len(sigs)))
			for _, s := range sigs {
				var tmp [4]byte
				binary.LittleEndian.PutUint32(tmp[:], uint32(len(s)))
				out = append(out, tmp[:]...)
				out = append(out, s...)
			}
			if !bytes.Equal(out, data) {
				t.Fatalf("round-trip mismatch: %x != %x", out, data)
			}
		}
	})
}
