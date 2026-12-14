// Ethash tests — port of qam-node/tests/test_ethash.py (lane 1).
//
// Values are copied from qam-bench/ethash_verify.py / ethash_verify.log
// (Python <-> C cross-validation 8/8 PASS, libethash C on a private test machine) —
// NOT invented here. Keccak vectors were printed by pycryptodome
// (Crypto.Hash.keccak) in the same session; the synthetic-cache test
// derives its fixed cache from Keccak instead of Python's
// random.Random(20261208) — semantics unchanged (any fixed 16-node cache
// exercises the same mixing logic), and the fixed input makes failures
// reproducible.
package ethash

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"
)

// C ground truth (ethash_verify.py): header = 32 zero bytes, block 0.
var cDagItem = map[uint32]string{
	0: "22db2229cc516c46d2210086f1ab417e0bd1c3827c5ecc6af7d3a33f8dae332bab5aa31fc58e71cff27666e81bf418775e74839743ca9d410fdf514d009bcec2",
	1: "e5263184c4985ca0570d1ebdf507049e427dc86c7e96485739c0960a2ce4e6eb386d5aa39471876225c23c5b69443f6d5db8120fe3204cedcfefd0347f69ec1d",
	2: "5032bb01e2f49e791d56e1fe216bea4887ec06b1859e2f025f6cd029d9144620f0d1e805a94e662720bac97da59c0a0189a64b0c492f18cab4a99e27b37ab7d5",
}

var cLight = map[uint64][2]string{
	0: {"c763d8572dec8e75534d2007e265fa95f21be2912fa0625842683ef4329f9021",
		"66168636ccf123558a858e585bf81400de28947be61d503c311dbb9d09703eed"},
	1: {"fa321566c7a4a577cfb1da824bd0559fef18b9581be8541f438c27c0d95aee89",
		"cc1db6e8454bd7194c2cfb4695c21346ea355ef9134f954cd2232c5eb0cbd34c"},
	2: {"f205d4cb655e1374322edd64a899af748785db440c4d404d97b758ffbec133fb",
		"c03d9bb7fe57aeb7fc351f23cbdb5d658c5be09fcead67700354ef5da510500f"},
	3: {"e4d49d0e1db5a9d8d19241e630d159acba35430043a5c06fd6aa00a8860a80b4",
		"a8ab313d32dbbb30a6bfd40e6fe5a35c84afd23fedf27e60fc8ba30f8d284610"},
	4: {"cfb6442c0e52662873c86a066e30968ed2a2f5e89b2e14ae2a23d0ab709854f6",
		"a719906778aa3774ea55f25f4ffcf54ec9e1b6a0198ea3aa4fc0809f2f344f2c"},
}

func TestKeccakVectors(t *testing.T) {
	k256empty := Keccak256(nil)
	if got := hex.EncodeToString(k256empty[:]); got != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatalf("keccak256 empty: got %s", got)
	}
	k512empty := Keccak512(nil)
	if got := hex.EncodeToString(k512empty[:]); got != "0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304c00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e" {
		t.Fatalf("keccak512 empty: got %s", got)
	}
	k256abc := Keccak256([]byte("abc"))
	if got := hex.EncodeToString(k256abc[:]); got != "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45" {
		t.Fatalf("keccak256 abc: got %s", got)
	}
	k512abc := Keccak512([]byte("abc"))
	if got := hex.EncodeToString(k512abc[:]); got != "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96" {
		t.Fatalf("keccak512 abc: got %s", got)
	}
	// Keccak != FIPS SHA3: same input, different output.
	sha := sha3.Sum256(nil)
	k256 := Keccak256(nil)
	if bytes.Equal(k256[:], sha[:]) {
		t.Fatal("keccak256(empty) == sha3_256(empty): padding is wrong")
	}
}

func TestSizesAndSeedhash(t *testing.T) {
	if got := GetCacheSize(0); got != 16_776_896 {
		t.Fatalf("cachesize(0): got %d, want 16776896", got)
	}
	if got := GetDataSize(0); got != 1_073_739_904 {
		t.Fatalf("datasize(0): got %d, want 1073739904", got)
	}
	if got := GetSeedhash(0); got != [32]byte{} {
		t.Fatalf("seedhash(0): got %x, want 32 zero bytes", got)
	}
	want := Keccak256(make([]byte, 32))
	if got := GetSeedhash(30_000); got != want {
		t.Fatalf("seedhash(30000): got %x, want keccak256(zeros)", got)
	}
}

func TestFNV(t *testing.T) {
	if got := FNV(0, 0); got != 0 {
		t.Fatalf("fnv(0,0): got %x", got)
	}
	if got := FNV(1, 0); got != 0x01000193 {
		t.Fatalf("fnv(1,0): got %x", got)
	}
	if got := FNV(0x01000193, 0); got != (0x01000193*0x01000193)&0xFFFFFFFF {
		t.Fatalf("fnv(p,0): got %x", got)
	}
}

func TestCalcDatasetItemVsC(t *testing.T) {
	cache, n := GetCache(0) // epoch-0 cache, built once (~1 s)
	if n != 262_139 {
		t.Fatalf("cache nodes: got %d, want 262139", n)
	}
	for idx, want := range cDagItem {
		got := CalcDatasetItem(cache, idx)
		if hex.EncodeToString(got[:]) != want {
			t.Fatalf("dag item %d: got %x, want %s", idx, got, want)
		}
	}
}

func TestHashimotoLightVsC(t *testing.T) {
	cache, _ := GetCache(0)
	fullSize := GetDataSize(0)
	var header [32]byte
	for nonce, want := range cLight {
		mix, res := HashimotoLight(header, nonce, cache, fullSize)
		if hex.EncodeToString(mix[:]) != want[0] {
			t.Fatalf("nonce %d mix: got %x, want %s", nonce, mix, want[0])
		}
		if hex.EncodeToString(res[:]) != want[1] {
			t.Fatalf("nonce %d result: got %x, want %s", nonce, res, want[1])
		}
	}
}

// fixedSyntheticCache derives a deterministic 16-node cache from Keccak
// (counter -> Keccak-512). Any fixed cache exercises the same mixing
// logic; Keccak derivation keeps this test self-contained.
func fixedSyntheticCache() [][64]byte {
	cache := make([][64]byte, 16)
	for i := range cache {
		var ctr [8]byte
		binary.LittleEndian.PutUint64(ctr[:], uint64(i))
		cache[i] = Keccak512(ctr[:])
	}
	return cache
}

func TestHashimotoSmallSyntheticDatasetEndToEnd(t *testing.T) {
	cache := fixedSyntheticCache()
	var dataset []byte
	for i := uint32(0); i < 16; i++ {
		item := CalcDatasetItem(cache, i)
		dataset = append(dataset, item[:]...)
	}
	fullSize := int64(8 * 128)
	var header [32]byte
	for _, nonce := range []uint64{0, 1, 7} {
		m1, r1 := HashimotoLight(header, nonce, cache, fullSize)
		m2, r2 := HashimotoFull(header, nonce, dataset, fullSize)
		if m1 != m2 || r1 != r2 {
			t.Fatalf("nonce %d: light (%x,%x) != full (%x,%x)", nonce, m1, r1, m2, r2)
		}
		if len(m1) != 32 || len(r1) != 32 {
			t.Fatalf("nonce %d: wrong hash lengths", nonce)
		}
	}
}

func TestVerifyPoWEasyVsHardTarget(t *testing.T) {
	cache := fixedSyntheticCache()
	var dataset []byte
	for i := uint32(0); i < 16; i++ {
		item := CalcDatasetItem(cache, i)
		dataset = append(dataset, item[:]...)
	}
	var header [32]byte
	_, _, expected := VerifyPoW(header, 0, big.NewInt(1), dataset, nil, 8*128, 0)
	for _, target := range []*big.Int{new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1)} {
		ok, _, res := VerifyPoW(header, 0, target, dataset, nil, 8*128, 0)
		if !bytes.Equal(res[:], expected[:]) {
			t.Fatalf("target %s: result mismatch", target.String())
		}
		if ok != (new(big.Int).SetBytes(res[:]).Cmp(target) < 0) {
			t.Fatalf("target %s: ok mismatch", target.String())
		}
	}
	// target <= 0 never verifies and short-circuits to zero hashes.
	ok, _, res := VerifyPoW(header, 0, big.NewInt(0), dataset, nil, 8*128, 0)
	if ok || res != [32]byte{} {
		t.Fatalf("target 0: ok=%v res=%x, want false/zeros", ok, res)
	}
}

func TestBackendIsReferenceOnly(t *testing.T) {
	if BackendName() != "go-native-reference" {
		t.Fatalf("backend: got %q, want go-native-reference", BackendName())
	}
	if err := RequireProductionBackend(); err == nil {
		t.Fatal("RequireProductionBackend: want error, got nil")
	}
}
