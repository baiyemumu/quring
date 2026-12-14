package ethash

import (
	"encoding/binary"
	"errors"
	"math/big"
	"sync"
)

// Ethash reference implementation — port of qam_node/consensus/ethash.py.
// Algorithm (no QAM constant changed):
//   - Keccak-256/512 with ORIGINAL Keccak padding (0x01), NOT FIPS SHA3.
//   - node = 64 B = 16 little-endian uint32 words; MIX = 128 B = 32 words;
//     dataset page = 128 B = 2 nodes.
//   - epoch length 30,000 blocks; cache/DAG sizes prime-adjusted
//     (epoch 0: cache 16,776,896 B / 262,139 nodes, DAG 1,073,739,904 B /
//     16,777,186 nodes — draft §3.2).
//   - fnv(a, b) = ((a * 0x01000193) mod 2^32) ^ b.
//   - cache[0] = Keccak-512(seedhash); cache[i] = Keccak-512(cache[i-1]);
//     3 rounds of RandMemoHash.
//   - calc_dataset_item: 256 parent rounds, FNV mixing, Keccak-512.
//   - hashimoto: s = header_hash || nonce LE64; s_mix = Keccak-512(s);
//     64 accesses, 2 DAG nodes per access; 32 words -> 8 words chained-FNV
//     compression; result = Keccak-256(s_mix || mix_hash); difficulty
//     comparison is big-endian: result < target.
//
// This package is the reference path only (see package doc). Production
// verification must go through the C/CUDA boundary; see
// RequireProductionBackend.

const (
	// FNVPrime is the 32-bit FNV prime.
	FNVPrime = 0x01000193
	// EpochLength is 30,000 blocks per epoch.
	EpochLength = 30000
	// CacheRounds is the RandMemoHash round count.
	CacheRounds = 3
	// DatasetParents is the per-item parent round count.
	DatasetParents = 256
	// Accesses is the hashimoto access count.
	Accesses = 64
	// NodeBytes is one dataset node (64 B = 16 words).
	NodeBytes = 64
	// NodeWords is 16.
	NodeWords = 16
	// MixBytes is the 128-byte mix.
	MixBytes = 128
	// MixWords is 32.
	MixWords = 32
)

// BackendName reports the backend this package provides. Callers must
// check it: "go-native-reference" is correctness verification, not
// production verification (mirrors ethash_c.backend_name()).
func BackendName() string { return "go-native-reference" }

// RequireProductionBackend rejects presenting this reference implementation
// as production verification (mirrors ethash_c.require_c_backend).
func RequireProductionBackend() error {
	return errors.New("ethash: production verification requires the C/CUDA backend; " +
		"this package is the Go-native reference (small-vector correctness only)")
}

// FNV is the 32-bit FNV-1a step: ((a * 0x01000193) mod 2^32) ^ b.
func FNV(a, b uint32) uint32 { return (a * FNVPrime) ^ b }

func isPrime(n int64) bool {
	if n < 2 {
		return false
	}
	if n%2 == 0 {
		return n == 2
	}
	for i := int64(3); i*i <= n; i += 2 {
		if n%i == 0 {
			return false
		}
	}
	return true
}

func largestPrimeLEQ(n int64) int64 {
	for !isPrime(n) {
		n--
	}
	return n
}

// GetCacheSize returns the cache size in bytes for an epoch
// (epoch 0: 16,776,896).
func GetCacheSize(epoch int64) int64 {
	return largestPrimeLEQ((1<<24+1<<17*epoch)/64) * 64
}

// GetDataSize returns the full DAG size in bytes for an epoch
// (epoch 0: 1,073,739,904).
func GetDataSize(epoch int64) int64 {
	return largestPrimeLEQ((1<<30+1<<23*epoch)/128) * 128
}

// GetSeedhash returns the epoch seedhash: 32 zero bytes at epoch 0,
// Keccak-256 iterated per epoch.
func GetSeedhash(blockNumber int64) [32]byte {
	seed := [32]byte{}
	for i := int64(0); i < blockNumber/EpochLength; i++ {
		seed = Keccak256(seed[:])
	}
	return seed
}

// MkCache builds the epoch cache for blockNumber.
// Returns the cache nodes and their count (epoch 0: 262,139 nodes).
// Slow (~1 s for epoch 0 in Go); callers verifying many headers should
// build once and reuse it — see GetCache.
func MkCache(blockNumber int64) ([][64]byte, int) {
	epoch := blockNumber / EpochLength
	seed := GetSeedhash(blockNumber)
	n := int(GetCacheSize(epoch) / NodeBytes)
	nodes := make([][64]byte, n)
	nodes[0] = Keccak512(seed[:])
	for i := 1; i < n; i++ {
		nodes[i] = Keccak512(nodes[i-1][:])
	}
	for r := 0; r < CacheRounds; r++ {
		for i := 0; i < n; i++ {
			idx := int(binary.LittleEndian.Uint32(nodes[i][0:4]) % uint32(n))
			prev := nodes[(n-1+i)%n]
			src := nodes[idx]
			var data [64]byte
			for j := 0; j < 64; j++ {
				data[j] = prev[j] ^ src[j]
			}
			nodes[i] = Keccak512(data[:])
		}
	}
	return nodes, n
}

var (
	cacheMu   sync.Mutex
	cacheMemo = map[int64]struct {
		nodes [][64]byte
		n     int
	}{}
)

// GetCache returns the memoized epoch cache for blockNumber (read-only;
// callers must not mutate the returned slice).
func GetCache(blockNumber int64) ([][64]byte, int) {
	epoch := blockNumber / EpochLength
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if c, ok := cacheMemo[epoch]; ok {
		return c.nodes, c.n
	}
	nodes, n := MkCache(blockNumber)
	cacheMemo[epoch] = struct {
		nodes [][64]byte
		n     int
	}{nodes, n}
	return nodes, n
}

// CalcDatasetItem computes one 64-byte DAG node, per libethash
// ethash_calculate_dag_item. cache is the list from MkCache; nodeIndex
// is the DAG item index.
func CalcDatasetItem(cache [][64]byte, nodeIndex uint32) [64]byte {
	nCache := uint32(len(cache))
	ret := cache[nodeIndex%nCache]
	// ret[0] ^= nodeIndex (little-endian uint32).
	v := binary.LittleEndian.Uint32(ret[0:4]) ^ nodeIndex
	binary.LittleEndian.PutUint32(ret[0:4], v)
	ret = Keccak512(ret[:])
	words := make([]uint32, NodeWords)
	for i := 0; i < NodeWords; i++ {
		words[i] = binary.LittleEndian.Uint32(ret[i*4:])
	}
	for i := 0; i < DatasetParents; i++ {
		parentIndex := FNV(nodeIndex^uint32(i), words[i%NodeWords]) % nCache
		parent := cache[parentIndex]
		for w := 0; w < NodeWords; w++ {
			words[w] = FNV(words[w], binary.LittleEndian.Uint32(parent[w*4:]))
		}
	}
	var packed [64]byte
	for i, w := range words {
		binary.LittleEndian.PutUint32(packed[i*4:], w)
	}
	return Keccak512(packed[:])
}

func hashimoto(headerHash [32]byte, nonce uint64, getPage func(index uint32) [MixBytes]byte, numPages uint32) ([32]byte, [32]byte) {
	var s [40]byte
	copy(s[:32], headerHash[:])
	binary.LittleEndian.PutUint64(s[32:], nonce)
	sMix := Keccak512(s[:])
	sWords := make([]uint32, NodeWords)
	for i := 0; i < NodeWords; i++ {
		sWords[i] = binary.LittleEndian.Uint32(sMix[i*4:])
	}
	mix := make([]uint32, MixWords)
	for w := 0; w < MixWords; w++ {
		mix[w] = sWords[w%NodeWords]
	}
	for i := 0; i < Accesses; i++ {
		index := FNV(sWords[0]^uint32(i), mix[i%MixWords]) % numPages
		page := getPage(index)
		for n := 0; n < 2; n++ {
			base := n * NodeWords
			for w := 0; w < NodeWords; w++ {
				nodeWord := binary.LittleEndian.Uint32(page[(n*64 + w*4):])
				mix[base+w] = FNV(mix[base+w], nodeWord)
			}
		}
	}
	var mixHash [32]byte
	for w := 0; w < MixWords; w += 4 {
		r := mix[w]
		r = FNV(r, mix[w+1])
		r = FNV(r, mix[w+2])
		r = FNV(r, mix[w+3])
		binary.LittleEndian.PutUint32(mixHash[(w/4)*4:], r)
	}
	var mixInput [96]byte
	copy(mixInput[:64], sMix[:])
	copy(mixInput[64:], mixHash[:])
	result := Keccak256(mixInput[:])
	return mixHash, result
}

// HashimotoLight is the light hashimoto: DAG items recomputed on demand
// from cache. fullSize is the full DAG size in bytes (GetDataSize(epoch));
// it fixes the number of 128-byte pages. Verification only — never mining.
func HashimotoLight(headerHash [32]byte, nonce uint64, cache [][64]byte, fullSize int64) ([32]byte, [32]byte) {
	numPages := uint32(fullSize / MixBytes)
	getPage := func(index uint32) [MixBytes]byte {
		var page [MixBytes]byte
		a := CalcDatasetItem(cache, index*2)
		b := CalcDatasetItem(cache, index*2+1)
		copy(page[:64], a[:])
		copy(page[64:], b[:])
		return page
	}
	return hashimoto(headerHash, nonce, getPage, numPages)
}

// HashimotoFull is the full hashimoto: pages read from an in-memory
// dataset. dataset must be at least fullSize bytes. fullSize may be small
// (it only fixes the page count), which exercises the mixing logic
// end-to-end without a 1 GiB DAG.
func HashimotoFull(headerHash [32]byte, nonce uint64, dataset []byte, fullSize int64) ([32]byte, [32]byte) {
	numPages := uint32(fullSize / MixBytes)
	getPage := func(index uint32) [MixBytes]byte {
		var page [MixBytes]byte
		off := int(index) * MixBytes
		copy(page[:], dataset[off:off+MixBytes])
		return page
	}
	return hashimoto(headerHash, nonce, getPage, numPages)
}

// VerifyPoW runs one Ethash attempt: returns (ok, mixHash, result).
// ok is true iff int(result, big-endian) < target. Exactly one of
// dataset (full mode) or cache (light mode) must be supplied; otherwise
// the epoch cache for blockNumber is built lazily. target <= 0 never
// verifies (returns zero hashes).
func VerifyPoW(headerHash [32]byte, nonce uint64, target *big.Int, dataset []byte, cache [][64]byte, fullSize int64, blockNumber int64) (bool, [32]byte, [32]byte) {
	zero := [32]byte{}
	if target == nil || target.Sign() <= 0 {
		return false, zero, zero
	}
	var mix, result [32]byte
	if dataset != nil {
		size := fullSize
		if size == 0 {
			size = int64(len(dataset))
		}
		mix, result = HashimotoFull(headerHash, nonce, dataset, size)
	} else {
		if cache == nil {
			cache, _ = GetCache(blockNumber)
		}
		size := fullSize
		if size == 0 {
			size = GetDataSize(blockNumber / EpochLength)
		}
		mix, result = HashimotoLight(headerHash, nonce, cache, size)
	}
	ok := new(big.Int).SetBytes(result[:]).Cmp(target) < 0
	return ok, mix, result
}
