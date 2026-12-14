package nodeapp

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
)

// Shared vectors with Python nodeapp/genesis.py (computed
// 2026-12-12 from the Python implementation; payload 226 B both).
func TestGenesisSharedVectors(t *testing.T) {
	for _, tc := range []struct {
		network string
		target  interface{ String() string }
		hashHex string
		txidHex string
	}{
		{"testnet", nil, "69e506717fd1d2ce356eaddfebd1bd63d72203283543d8931b691c27f304ff5a",
			"7ac1bd86989f316042d2728c1325fc4a61b5e16ed2398b0a769ad0abc93cf440"},
		{"regtest", consensus.TargetPow2(254), "9d2085bc8d7de100d151c7c76faa3e31e828815a473333db7c072570a5f649a4",
			"c47cf6a78510bec6da2567fb8f99ea092812914ccf541b6207ddf1783927436f"},
	} {
		var target = consensus.TargetPow2(254)
		if tc.network == "testnet" {
			target = nil
		}
		hash, err := GenesisHash(tc.network, target)
		if err != nil {
			t.Fatalf("%s genesis hash: %v", tc.network, err)
		}
		if hex.EncodeToString(hash) != tc.hashHex {
			t.Errorf("%s genesis hash = %x, want Python vector %s", tc.network, hash, tc.hashHex)
		}
		block, err := GenesisBlock(tc.network, target)
		if err != nil {
			t.Fatalf("%s genesis block: %v", tc.network, err)
		}
		if hex.EncodeToString(block.Transactions[0].TxID) != tc.txidHex {
			t.Errorf("%s genesis txid = %x, want %s", tc.network, block.Transactions[0].TxID, tc.txidHex)
		}
	}
	if _, err := GenesisBlock("mainnet", nil); err == nil {
		t.Error("mainnet genesis must be refused (not open in this entry point)")
	}
	if _, err := GenesisBlock("regtest", nil); err == nil {
		t.Error("regtest genesis without regtest_target must fail")
	}
}

func syntheticPK() []byte {
	pk := make([]byte, 1952)
	for i := range pk {
		pk[i] = byte((7*i + 1) % 256)
	}
	return pk
}

func TestSeedPinParseValidForms(t *testing.T) {
	pk := syntheticPK()
	nodeID, err := NodeIDForSeedPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := SPKIDERForPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	if len(spki) != SPKIDERBytes {
		t.Fatalf("SPKI DER = %d B, want %d", len(spki), SPKIDERBytes)
	}
	nodeIDHex := hex.EncodeToString(nodeID)
	spkiHex := hex.EncodeToString(spki)

	plain, err := ParseSeedEntry("127.0.0.1:31415")
	if err != nil || plain.Pinned() || plain.Host != "127.0.0.1" || plain.Port != 31415 {
		t.Fatalf("plain seed: %+v err=%v", plain, err)
	}
	byNodeID, err := ParseSeedEntry("seed.example:31415@node_id=" + nodeIDHex)
	if err != nil || !bytes.Equal(byNodeID.NodeID, nodeID) {
		t.Fatalf("node_id pin: %+v err=%v", byNodeID, err)
	}
	bySPKI, err := ParseSeedEntry("seed.example:31415@spki_hex=" + spkiHex)
	if err != nil || !bytes.Equal(bySPKI.SPKIDER, spki) {
		t.Fatalf("spki pin: err=%v", err)
	}
	both, err := ParseSeedEntry("seed.example:31415@node_id=" + nodeIDHex + ",spki_hex=" + spkiHex)
	if err != nil || !both.Pinned() {
		t.Fatalf("both pins: err=%v", err)
	}
	if both.Canonical() != "seed.example:31415@node_id="+nodeIDHex+",spki_hex="+spkiHex {
		t.Errorf("canonical round-trip mismatch: %s", both.Canonical()[:80])
	}
	if d := both.Display(); len(d) > 120 || !strings.Contains(d, nodeIDHex[:16]+"...") {
		t.Errorf("display must truncate pins: %s", d)
	}
	// Uppercase hex is accepted (Python _HEX_RE), canonical lowercases.
	upper, err := ParseSeedEntry("h:1@node_id=" + strings.ToUpper(nodeIDHex))
	if err != nil || !bytes.Equal(upper.NodeID, nodeID) {
		t.Fatalf("uppercase hex: err=%v", err)
	}
	// Table forms.
	tab, err := ParseSeedEntry(map[string]any{"host": "h", "port": 31415, "node_id": nodeIDHex})
	if err != nil || !bytes.Equal(tab.NodeID, nodeID) {
		t.Fatalf("table host+port: err=%v", err)
	}
	tab2, err := ParseSeedEntry(map[string]any{"address": "h:31415", "spki_hex": spkiHex})
	if err != nil || !bytes.Equal(tab2.SPKIDER, spki) {
		t.Fatalf("table address: err=%v", err)
	}
	host, port, err := ParseSeed("h:31415@node_id=" + nodeIDHex)
	if err != nil || host != "h" || port != 31415 {
		t.Fatalf("legacy ParseSeed: %s %d %v", host, port, err)
	}
}

func TestSeedPinParseBadSyntax(t *testing.T) {
	pk := syntheticPK()
	nodeID, _ := NodeIDForSeedPublicKey(pk)
	spki, _ := SPKIDERForPublicKey(pk)
	nodeIDHex := hex.EncodeToString(nodeID)
	spkiHex := hex.EncodeToString(spki)
	otherID := strings.Repeat("ab", 32)
	badSPKI := append([]byte(nil), spki...)
	badSPKI[10] ^= 0xFF // corrupt OID area -> non-canonical
	cases := []any{
		"", "hostonly", "h:0", "h:65536", "h:abc", "h :31415", " h:31415",
		"h:31415@", "h:31415@node_id=", "h:31415@node_id",
		"h:31415@unknown=" + nodeIDHex,
		"h:31415@node_id=" + nodeIDHex + ",node_id=" + nodeIDHex,
		"h:31415@node_id=0x" + nodeIDHex,
		"h:31415@node_id=" + nodeIDHex[:62],
		"h:31415@node_id=" + strings.Repeat("zz", 32),
		"h:31415@spki_hex=" + spkiHex[:100],
		"h:31415@node_id=" + otherID + ",spki_hex=" + spkiHex, // disagree
		"h:31415@spki_hex=" + hex.EncodeToString(badSPKI),
		"h:31415@node_id=" + nodeIDHex + "@spki_hex=" + spkiHex,
		"[::1]:31415",               // IPv6 unsupported (Python parity)
		map[string]any{"host": "h"}, // missing port
		map[string]any{"address": "h:1", "host": "h", "port": 1},   // both forms
		map[string]any{"host": "h", "port": "31415"},               // port type
		map[string]any{"host": "h", "port": 31415, "bogus": 1},     // unknown field
		map[string]any{"host": "h", "port": 31415, "node_id": 123}, // pin type
		map[string]any{"address": 42},                              // address type
		42,                                                         // entry type
	}
	for i, c := range cases {
		if entry, err := ParseSeedEntry(c); err == nil {
			t.Errorf("case %d (%v): parsed as %+v, want error (never degrade to unpinned)", i, c, entry.Display())
		}
	}
}

func TestSeedPinMergeAndConflict(t *testing.T) {
	pk := syntheticPK()
	nodeID, _ := NodeIDForSeedPublicKey(pk)
	spki, _ := SPKIDERForPublicKey(pk)
	nodeIDHex := hex.EncodeToString(nodeID)
	spkiHex := hex.EncodeToString(spki)
	// One pinned + one unpinned same endpoint merges to pinned.
	merged, err := ParseSeedEntries([]any{"h:31415", "h:31415@node_id=" + nodeIDHex})
	if err != nil || len(merged) != 1 || !merged[0].Pinned() {
		t.Fatalf("merge unpinned+pinned: %v err=%v", merged, err)
	}
	// node_id-only + spki-only (agreeing) merges to both.
	merged, err = ParseSeedEntries([]any{
		"h:31415@node_id=" + nodeIDHex, "h:31415@spki_hex=" + spkiHex})
	if err != nil || len(merged) != 1 || merged[0].NodeID == nil || merged[0].SPKIDER == nil {
		t.Fatalf("merge complementary pins: err=%v", err)
	}
	// Conflicting pins are a startup error.
	otherID := strings.Repeat("cd", 32)
	if _, err := ParseSeedEntries([]any{
		"h:31415@node_id=" + nodeIDHex, "h:31415@node_id=" + otherID}); err == nil {
		t.Error("conflicting node_id pins must error")
	}
	// Settings validation surfaces bad pins at startup.
	s := DefaultNodeSettings()
	s.Seeds = []string{"h:31415@node_id=xyz"}
	if err := s.Validate(); err == nil {
		t.Error("settings with bad pin must fail validation")
	}
	s.Seeds = []string{"h:31415@node_id=" + nodeIDHex}
	if err := s.Validate(); err != nil {
		t.Errorf("settings with good pin: %v", err)
	}
}

func TestSeedPinCheckAndTLSPinSelection(t *testing.T) {
	pk := syntheticPK()
	nodeID, _ := NodeIDForSeedPublicKey(pk)
	spki, _ := SPKIDERForPublicKey(pk)
	entry := SeedEntry{Host: "h", Port: 31415, NodeID: nodeID, SPKIDER: spki}
	if err := CheckSeedPin(entry, nodeID, spki); err != nil {
		t.Errorf("matching pin must pass: %v", err)
	}
	otherID := bytes.Repeat([]byte{0xAB}, 32)
	if err := CheckSeedPin(entry, otherID, spki); err == nil ||
		!strings.Contains(err.Error(), "no accept-any fallback") {
		t.Errorf("wrong node_id must reject without fallback: %v", err)
	}
	if err := CheckSeedPin(entry, nodeID, []byte{1, 2, 3}); err == nil {
		t.Error("wrong SPKI must reject")
	}
	unpinned := SeedEntry{Host: "h", Port: 31415}
	if err := CheckSeedPin(unpinned, otherID, nil); err != nil {
		t.Errorf("unpinned seed is accept-any (warned separately): %v", err)
	}
	if w := UnpinnedSeedWarning(unpinned, "startup"); !strings.Contains(w, "UNPINNED SEED") ||
		!strings.Contains(w, "accepts ANY") {
		t.Errorf("unpinned warning wording: %s", w)
	}
	// TLS pin selection: configured spki wins; learned used only if
	// it does not contradict a configured node_id pin.
	if got := TLSPinForSeed(entry, otherID, []byte{9}); !bytes.Equal(got, spki) {
		t.Error("configured spki pin must win over learned")
	}
	nodeOnly := SeedEntry{Host: "h", Port: 31415, NodeID: nodeID}
	if got := TLSPinForSeed(nodeOnly, otherID, spki); got != nil {
		t.Error("learned key contradicting node_id pin must not be pinned")
	}
	if got := TLSPinForSeed(nodeOnly, nodeID, spki); !bytes.Equal(got, spki) {
		t.Error("learned key matching node_id pin should be reconnect-pinned")
	}
	if got := TLSPinForSeed(unpinned, otherID, spki); !bytes.Equal(got, spki) {
		t.Error("unpinned seed reconnect-pins learned SPKI")
	}
	if got := TLSPinForSeed(unpinned, nil, nil); got != nil {
		t.Error("nothing learned = accept-any (nil pin)")
	}
}
