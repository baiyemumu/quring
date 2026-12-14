// F232 DRBG: deterministic SHAKE256 stream used as liboqs's random
// source during deterministic key generation.
//
// Draft: v7.13 §2.2 item 3, F232/F281. Python counterpart:
// qam_node/crypto/drbg.py (ShakeDRBG) — byte-identical construction:
//
//	SHAKE256(drbg_seed || uint64le(counter)), 136-byte blocks,
//	counter starting at 0.
//
// The stream is the determinism vehicle for the prototype: the same
// (master_seed, type, seq) derives the same public key on any machine
// with the same liboqs version. It is NOT a production DRBG claim —
// production should use AES-256-CTR-DRBG per NIST SP 800-90A (see
// drbg.py's production note).
package crypto

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
)

// shakeDRBGBlockLen is the SHAKE256 rate in bytes (136).
const shakeDRBGBlockLen = 136

// ShakeDRBG is a deterministic byte stream seeded by a 48-byte drbg_seed.
type ShakeDRBG struct {
	seed []byte
	ctr  uint64
	buf  []byte
}

// NewShakeDRBG creates a ShakeDRBG from a 48-byte drbg_seed.
func NewShakeDRBG(seed []byte) (*ShakeDRBG, error) {
	if len(seed) != 48 {
		return nil, fmt.Errorf("crypto: drbg_seed must be 48 bytes, got %d", len(seed))
	}
	cp := make([]byte, 48)
	copy(cp, seed)
	return &ShakeDRBG{seed: cp}, nil
}

// Fill writes exactly len(out) stream bytes into out.
func (d *ShakeDRBG) Fill(out []byte) {
	for len(d.buf) < len(out) {
		var ctrBytes [8]byte
		binary.LittleEndian.PutUint64(ctrBytes[:], d.ctr)
		h := sha3.NewSHAKE256()
		_, _ = h.Write(d.seed)
		_, _ = h.Write(ctrBytes[:])
		block := make([]byte, shakeDRBGBlockLen)
		_, _ = h.Read(block)
		d.buf = append(d.buf, block...)
		d.ctr++
	}
	copy(out, d.buf[:len(out)])
	d.buf = append([]byte(nil), d.buf[len(out):]...)
}

// Read implements io.Reader over the deterministic stream.
func (d *ShakeDRBG) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	d.Fill(p)
	return len(p), nil
}
