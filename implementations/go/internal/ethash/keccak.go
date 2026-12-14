// Package ethash is a pure-Go Ethash reference implementation for the
// Go node (Stage 2, lane ②).
//
// Python counterpart: qam_node/consensus/ethash.py (pure-Python reference)
// and qam_node/consensus/ethash_c.py (C backend). Draft: v7.16 §3.2
// (Ethash spec, borrowed unchanged from the Ethereum Yellow Paper /
// libethash), §3.4, appendix A.2.
//
// # Decision: Go native, NOT cgo/libethash (see LANE2-2-REPORT.md §Ethash)
//
// The Go node implements Ethash natively in pure Go (Keccak-f[1600]
// below, written from the Keccak specification — no external dependency,
// go.mod stays dependency-free). The production verification path stays
// the C/CUDA boundary (as in Python: ethash_c.require_c_backend); this
// package is the same status as the Python reference: small-vector
// correctness only. It must never be presented as production verification:
// use RequireProductionBackend at production call sites.
//
// # Correctness bar (same 8 vectors as Python/C)
//
//   - calc_dataset_item indices 0-2 and hashimoto_light nonces 0-4, header
//     = 32 zero bytes, block 0 — byte-identical to the libethash C values
//     (see ethash_test.go).
//
// # Performance boundary (honest, do NOT present as production)
//
// Pure-Go light hashimoto is on the order of 10 ms per attempt (33k
// Keccak-512 calls); epoch-0 mkcache takes ~1 s. Python light is ~5.9
// attempts/s, C light 163.2 attempts/s, GPU ~143.3 MH/s (4x V100, MVP).
// A 2^32-attempt search at Go-reference speed would take ~1.4 years —
// this package verifies headers, it does not mine.
package ethash

// Keccak-256 / Keccak-512 with the ORIGINAL Keccak padding (0x01), NOT
// FIPS 202 SHA3 (0x06). Implemented from the Keccak specification
// (Keccak-f[1600], pad10*1); verified against pycryptodome's
// Crypto.Hash.keccak vectors in ethash_test.go.

// keccakRoundConstants are the 24 Keccak-f[1600] round constants RC.
var keccakRoundConstants = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
	0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
	0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
	0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
	0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
	0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
	0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// keccakRotOffsets[x][y] is the Rho rotation offset r[x][y] (Keccak spec
// Table 2; x = column 0..4, y = row 0..4, lane index x+5*y).
var keccakRotOffsets = [5][5]uint{
	{0, 36, 3, 41, 18},
	{1, 44, 10, 45, 2},
	{62, 6, 43, 15, 61},
	{28, 55, 25, 21, 56},
	{27, 20, 39, 8, 14},
}

func rotl64(x uint64, n uint) uint64 { return (x << n) | (x >> (64 - n)) }

// keccakF1600 applies the 24-round Keccak-f[1600] permutation to the
// 25-lane state in place.
func keccakF1600(a *[25]uint64) {
	for round := 0; round < 24; round++ {
		// Theta.
		var c [5]uint64
		for x := 0; x < 5; x++ {
			c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20]
		}
		var d [5]uint64
		for x := 0; x < 5; x++ {
			d[x] = c[(x+4)%5] ^ rotl64(c[(x+1)%5], 1)
		}
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				a[x+5*y] ^= d[x]
			}
		}
		// Rho + Pi: B[y][2x+3y] = ROT(A[x][y], r[x][y]).
		var b [25]uint64
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				b[y+5*((2*x+3*y)%5)] = rotl64(a[x+5*y], keccakRotOffsets[x][y])
			}
		}
		// Chi.
		for x := 0; x < 5; x++ {
			for y := 0; y < 5; y++ {
				a[x+5*y] = b[x+5*y] ^ (^b[(x+1)%5+5*y] & b[(x+2)%5+5*y])
			}
		}
		// Iota.
		a[0] ^= keccakRoundConstants[round]
	}
}

// keccakSponge runs the Keccak sponge with legacy padding (pad10*1 with
// domain byte 0x01): append 0x01, zeros, and set 0x80 on the last byte of
// the final block. rate is in bytes; outLen is the output length in bytes.
func keccakSponge(data []byte, rate, outLen int) []byte {
	var state [25]uint64
	// Absorb.
	for len(data) >= rate {
		for i := 0; i < rate/8; i++ {
			state[i] ^= le64(data[i*8:])
		}
		keccakF1600(&state)
		data = data[rate:]
	}
	// Final block with padding.
	block := make([]byte, rate)
	copy(block, data)
	block[len(data)] ^= 0x01
	block[rate-1] ^= 0x80
	for i := 0; i < rate/8; i++ {
		state[i] ^= le64(block[i*8:])
	}
	keccakF1600(&state)
	// Squeeze.
	out := make([]byte, 0, outLen)
	for len(out) < outLen {
		for i := 0; i < rate/8 && len(out) < outLen; i++ {
			var tmp [8]byte
			putLE64(tmp[:], state[i])
			out = append(out, tmp[:]...)
		}
		if len(out) < outLen {
			keccakF1600(&state)
		}
	}
	return out[:outLen]
}

func le64(b []byte) uint64 {
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

func putLE64(b []byte, v uint64) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
	b[4] = byte(v >> 32)
	b[5] = byte(v >> 40)
	b[6] = byte(v >> 48)
	b[7] = byte(v >> 56)
}

// Keccak256 returns the original Keccak-256 digest (rate 1088 bits).
func Keccak256(data []byte) [32]byte {
	var out [32]byte
	copy(out[:], keccakSponge(data, 136, 32))
	return out
}

// Keccak512 returns the original Keccak-512 digest (rate 576 bits).
func Keccak512(data []byte) [64]byte {
	var out [64]byte
	copy(out[:], keccakSponge(data, 72, 64))
	return out
}
