// A.5 KMAC vectors (draft §2.2 item 3, F232/F281).
//
// Vector source: v7.14 draft Appendix A.5 (hardcoded hex below, copied
// from the draft — NOT recomputed from the code under test) and
// testdata/exp1-drbg-result.json (md5 3385be821c8ee8c87b141248831b9c78,
// 7,017 B) — the server Exp 1 record: part_a (pure-Python KMAC
// recompute) all True, part_b (OpenSSL CLI cross-check of the six
// drbg_seed values) all True.
//
// Test seeds (A.5 definitions): A = bytes(range(32)), B = bytes(range(32,64)),
// C = bytes(range(64,96)). These are test seeds only — never real keys.
package crypto

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A.5 key_material vectors (KMAC256, S="QAM/v6/key-derivation",
// msg = key_type || uint32le(seq=0)).
var expectedKM = map[byte]string{
	0x01: "70e0c42d069e0149832283cae0a732870a43b64b94cee96eb1be173891dd8b25",
	0x02: "fcfff9029f1af9cbda6f24a6d6c60403ea8804ac2e1c43b00049a984bb6c8e061fdf90cb1e130c91b9691b5eeeec626b27602b26f8cf175fdc5315244d29fb39b14ea4d4ed6f0103",
	0x03: "4e280ca33f4dbe3a96e2554c5866cd6fcb8a3e8fbd0ab850e013ce49fb27b568",
	0x05: "31bf60b334d7e55ad38b464c47b99d6e00e1b705d71d964d2a054087e7c78fa876c2914be9649172ca9a3f1e501395dad0c17039e980a975659830f75523d25f928c38fa1bcef615",
	0x06: "18069c611a6e6ea770f25cb5fb8510ea55eaa33b9a9e44bc240b2d39671991257565d900e57c9ef186e12b0f4e2a314e3d3e7f7b763be89d31096e42d6dd99bd4abf2ea34778db47",
	0x07: "e66280805515139b6dc10d86842aa7a0157e701e2ba65c93291fc3f262f572c1e761dddcf45e2d5c3a987148a85bbe7962cdbae86b32b626e7b41344b8c3c95e03566657cc909078",
}

// A.5 drbg_seed vectors (KMAC256, S="QAM/v7/drbg-seed", L=48, seq=0).
var expectedDRBG = map[byte]string{
	0x01: "b5498e899e10bfffc617030be564342d49c0696086a034d9ad2d1f7ef5d67bc01f79ccc7670a0a6fd452ac4d452c7427",
	0x02: "4da1aa4a92f120afc5f68fa26bad76870088362ac105dd449ca4b3f2fdd42ca5df8278f56a7dae37a8a7745054f95290",
	0x03: "fda2e13d8181a238a30ff27fad6065bc6b61cebc0ef968b0fd32c93ba3e8a8a72448b0daacea0fdbee59b83fddcb877e",
	0x05: "8d34e43766ecc183fd571ccf13e258b75ff2802fa6a711643d75d89528431f2ce167f0ae4db0b84a144be4d1dd79b376",
	0x06: "11f79456a7d11d83ecb1bc78feec8e21d3b1ccbfb3f07125ac02ed8008268eda7162b47cb2b43ee41c2f89971f534f5a",
	0x07: "f7f1b910bac4ce454b4262ee2acccef795381124fda64e17a9665010c8a74a5fa22f89dd24b39b016d2838a6a385725a",
}

var kmacSeeds = map[byte][]byte{
	0x01: SeedA, 0x02: SeedB, 0x03: SeedC,
	0x05: SeedC, 0x06: SeedA, 0x07: SeedA,
}

type exp1Doc struct {
	PartAAllMatch bool `json:"part_a_all_match"`
	PartBAllMatch bool `json:"part_b_all_match"`
	PartB         map[string]struct {
		OpenSSLMatch  bool   `json:"openssl_match"`
		OpenSSLOutput string `json:"openssl_output"`
	} `json:"part_b_openssl_kmac"`
	PartCCustomCallbackAllPass bool `json:"part_c_custom_callback_all_pass"`
	PartCNISTKATAsSpecified    bool `json:"part_c_nist_kat_as_specified"`
	PartCDRBG                  struct {
		Keys map[string]struct {
			PubkeyHex string `json:"pubkey_hex"`
			PubkeyLen int    `json:"pubkey_len"`
		} `json:"keys"`
	} `json:"part_c_drbg"`
}

func loadExp1(t *testing.T) ([]byte, exp1Doc) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "exp1-drbg-result.json"))
	if err != nil {
		t.Fatalf("read exp1 fixture: %v", err)
	}
	var doc exp1Doc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse exp1 fixture: %v", err)
	}
	return raw, doc
}

func TestExp1ResultFileMD5(t *testing.T) {
	raw, _ := loadExp1(t)
	sum := md5.Sum(raw)
	if got := hex.EncodeToString(sum[:]); got != "3385be821c8ee8c87b141248831b9c78" {
		t.Fatalf("exp1 md5 = %s, want 3385be821c8ee8c87b141248831b9c78", got)
	}
	if len(raw) != 7017 {
		t.Fatalf("exp1 size = %d, want 7017", len(raw))
	}
}

func TestExp1RecordedKMACAllMatch(t *testing.T) {
	_, doc := loadExp1(t)
	if !doc.PartAAllMatch {
		t.Error("exp1 part_a_all_match is false")
	}
	if !doc.PartBAllMatch {
		t.Error("exp1 part_b_all_match is false")
	}
	if !doc.PartCCustomCallbackAllPass {
		t.Error("exp1 part_c_custom_callback_all_pass is false")
	}
	if doc.PartCNISTKATAsSpecified {
		t.Error("exp1 part_c_nist_kat_as_specified is true (NIST-KAT path is dead)")
	}
}

func TestA5KeyMaterialAllSix(t *testing.T) {
	for typ, expected := range expectedKM {
		got, err := DeriveKeyMaterial(kmacSeeds[typ], typ, 0)
		if err != nil {
			t.Fatalf("key_material 0x%02x: %v", typ, err)
		}
		if hex.EncodeToString(got) != expected {
			t.Errorf("key_material 0x%02x mismatch:\n got %x\nwant %s", typ, got, expected)
		}
		if len(got) != KeyTypes[typ].OutLen {
			t.Errorf("key_material 0x%02x len = %d, want %d", typ, len(got), KeyTypes[typ].OutLen)
		}
	}
}

func TestA5DRBGSeedAllSix(t *testing.T) {
	for typ, expected := range expectedDRBG {
		km, err := DeriveKeyMaterial(kmacSeeds[typ], typ, 0)
		if err != nil {
			t.Fatalf("key_material 0x%02x: %v", typ, err)
		}
		got, err := DeriveDRBGSeed(km, typ, 0)
		if err != nil {
			t.Fatalf("drbg_seed 0x%02x: %v", typ, err)
		}
		if hex.EncodeToString(got) != expected {
			t.Errorf("drbg_seed 0x%02x mismatch:\n got %x\nwant %s", typ, got, expected)
		}
		if len(got) != 48 {
			t.Errorf("drbg_seed 0x%02x len = %d, want 48", typ, len(got))
		}
	}
}

func TestA5DRBGSeedMatchesExp1OpenSSLOutput(t *testing.T) {
	// The six drbg_seed values must equal the independent OpenSSL CLI
	// outputs recorded in exp1 part_b (second implementation).
	_, doc := loadExp1(t)
	for typ, expected := range expectedDRBG {
		key := "0x" + hex.EncodeToString([]byte{typ})
		rec, ok := doc.PartB[key]
		if !ok {
			t.Fatalf("exp1 part_b has no entry for %s", key)
		}
		if rec.OpenSSLOutput != expected {
			t.Errorf("exp1 openssl output %s = %s, want %s", key, rec.OpenSSLOutput, expected)
		}
		if !rec.OpenSSLMatch {
			t.Errorf("exp1 openssl_match %s is false", key)
		}
	}
}

func TestDRBGSeedFromMasterEndToEnd(t *testing.T) {
	// One-call path must equal the two-step path, for all six types.
	for typ, expected := range expectedDRBG {
		got, err := DeriveDRBGSeedFromMaster(kmacSeeds[typ], typ, 0)
		if err != nil {
			t.Fatalf("DeriveDRBGSeedFromMaster 0x%02x: %v", typ, err)
		}
		if hex.EncodeToString(got) != expected {
			t.Errorf("drbg_seed(from master) 0x%02x mismatch", typ)
		}
	}
}

func TestDRBGSeedDiffersFromKeyMaterial(t *testing.T) {
	// Sanity: the two KMAC layers (different customization strings) must
	// not collapse onto each other.
	for typ := range expectedKM {
		km, _ := DeriveKeyMaterial(kmacSeeds[typ], typ, 0)
		ds, _ := DeriveDRBGSeed(km, typ, 0)
		if string(ds) == string(km) {
			t.Errorf("drbg_seed 0x%02x equals key_material", typ)
		}
		if len(km) >= 48 && string(ds) == string(km[:48]) {
			t.Errorf("drbg_seed 0x%02x equals key_material prefix", typ)
		}
	}
}

func TestKMACLengthsByType(t *testing.T) {
	// F236 guard: SLH types use L=72 (key-generation input), never 96.
	if KeyTypes[0x02].OutLen != 72 || KeyTypes[0x05].OutLen != 72 ||
		KeyTypes[0x06].OutLen != 72 || KeyTypes[0x07].OutLen != 72 {
		t.Error("SLH key_material length is not 72")
	}
	if KeyTypes[0x01].OutLen != 32 || KeyTypes[0x03].OutLen != 32 {
		t.Error("ML key_material length is not 32")
	}
	// seq changes the derivation.
	a, _ := DeriveKeyMaterial(SeedA, 0x01, 0)
	b, _ := DeriveKeyMaterial(SeedA, 0x01, 1)
	if string(a) == string(b) {
		t.Error("seq=0 and seq=1 give the same key_material")
	}
}

func TestKMACRejectsBadInputs(t *testing.T) {
	if _, err := DeriveKeyMaterial(make([]byte, 31), 0x01, 0); err == nil {
		t.Error("31-byte master seed accepted")
	}
	if _, err := DeriveKeyMaterial(SeedA, 0x09, 0); err == nil {
		t.Error("unknown key type 0x09 accepted")
	}
	if _, err := DeriveDRBGSeed(make([]byte, 32), 0x09, 0); err == nil {
		t.Error("unknown key type 0x09 accepted by DeriveDRBGSeed")
	}
	if _, err := DeriveDRBGSeedFromMaster(SeedA, 0x04, 0); err == nil {
		t.Error("key type 0x04 (dual address, not a key type) accepted")
	}
}
