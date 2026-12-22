// SPDX-License-Identifier: Apache-2.0
// T-13 Go parser fuzz targets + P0-5 OOM panic regressions.
package p2p

import (
	"encoding/binary"
	"testing"
)

func TestDecodeParsersRejectHugeCountsWithoutOOM(t *testing.T) {
	// 1) tx_body with nIn = 0xFFFFFFFF
	txHugeIn := make([]byte, 8)
	binary.LittleEndian.PutUint32(txHugeIn[0:4], 1)
	binary.LittleEndian.PutUint32(txHugeIn[4:8], 0xFFFFFFFF)
	if _, err := parseTxBody(txHugeIn); err == nil {
		t.Fatal("expected error for huge nIn")
	}

	// 2) tx_body with nIn = 0, nOut = 0xFFFFFFFF
	txHugeOut := make([]byte, 12)
	binary.LittleEndian.PutUint32(txHugeOut[0:4], 1)
	binary.LittleEndian.PutUint32(txHugeOut[4:8], 0)
	binary.LittleEndian.PutUint32(txHugeOut[8:12], 0xFFFFFFFF)
	if _, err := parseTxBody(txHugeOut); err == nil {
		t.Fatal("expected error for huge nOut")
	}

	// 3) witness with count = 0xFFFFFFFF
	witHuge := make([]byte, 4)
	binary.LittleEndian.PutUint32(witHuge[0:4], 0xFFFFFFFF)
	if _, err := parseWitnessAt(witHuge, 0, 1); err == nil {
		t.Fatal("expected error for huge witness count")
	}

	// 4) block payload with nTx = 0xFFFFFFFF
	blkHuge := make([]byte, 116+8+4)
	binary.LittleEndian.PutUint32(blkHuge[124:128], 0xFFFFFFFF)
	if _, err := DecodeBlockPayload(blkHuge, nil); err == nil {
		t.Fatal("expected error for huge nTx")
	}
}

func FuzzDecodeTxPayload(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeTxPayload(data, nil)
	})
}

func FuzzDecodeBlockPayload(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 128))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeBlockPayload(data, nil)
	})
}

func FuzzDecodeGossipEnvelope(f *testing.F) {
	f.Add([]byte{})
	f.Add(append([]byte("QAMGSP\x01"), make([]byte, 90)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeGossipEnvelope(data)
	})
}
