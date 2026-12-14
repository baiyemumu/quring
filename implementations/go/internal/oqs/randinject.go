// Deterministic-RNG injection for liboqs (F232 callback route, F281).
//
// Lane ② addition (Stage 1, 2026-12-09). This file extends lane ①'s
// internal/oqs binding with the two public randombytes functions from
// oqs/rand.h that the F232 DRBG path needs:
//
//   - OQS_randombytes_custom_algorithm: install a caller-side random
//     source (here: the SHAKE256 stream in internal/crypto, seeded by
//     drbg_seed) for the duration of one key generation.
//   - OQS_randombytes_switch_algorithm: switch liboqs back to the
//     system RNG afterwards. Switching back is MANDATORY and asserted
//     by the caller (internal/crypto.DeriveKeypair): leaving the
//     deterministic stream installed would make every later keypair
//     deterministic — a silent, total failure.
//
// The NIST-KAT path (OQS_randombytes_nist_kat_init_256bit +
// switch_algorithm("NIST-KAT")) is DEAD in liboqs 0.16.0: the shared
// library does not export the init symbol and the switch returns -1
// (OQS_ERROR). Verified on the server and on this VM (Python
// qam_node.crypto.drbg.check_nist_kat_path). Do not re-attempt it.
//
// The installed callback is process-global liboqs state, so injection
// is NOT safe for concurrent use: internal/crypto.DeriveKeypair holds a
// mutex around install → keypair → switch-back, and no other goroutine
// may generate keys while an injection is active.
package oqs

/*
#include <stdlib.h>
#include <oqs/rand.h>

// Trampoline: liboqs calls this C function; it forwards to the exported
// Go function qamGoRandomBytes. A Go function value cannot be passed to
// C as a function pointer, hence the static C wrapper.
extern void qamGoRandomBytes(unsigned char *out, size_t n);
static void qamRandomBytesTrampoline(uint8_t *out, size_t n) {
	qamGoRandomBytes(out, n);
}
static void qamInstallCustomRandomBytes(void) {
	OQS_randombytes_custom_algorithm(qamRandomBytesTrampoline);
}
static int qamSwitchRandomBytes(const char *alg) {
	return (int)OQS_randombytes_switch_algorithm(alg);
}
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"
)

var (
	randMu sync.Mutex
	// randFn is the active deterministic source, or nil. Guarded by randMu.
	randFn func([]byte)
)

//export qamGoRandomBytes
func qamGoRandomBytes(out *C.uchar, n C.size_t) {
	if n == 0 {
		return
	}
	randMu.Lock()
	fn := randFn
	randMu.Unlock()
	if fn == nil {
		// No deterministic source installed. This must not happen while
		// an injection is active; zero-fill rather than crash, and let
		// the caller's switch-back assertion catch the misuse.
		dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(n))
		for i := range dst {
			dst[i] = 0
		}
		return
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(n))
	fn(dst)
}

// InstallCustomRandomBytes installs fn as liboqs's random source. fn is
// called with the exact buffers liboqs asks for and must fill them fully.
// The caller MUST call SwitchRandomBytes("system") afterwards (and check
// its error) — see the file header. Not safe for concurrent use with any
// other key generation while installed.
func InstallCustomRandomBytes(fn func([]byte)) {
	randMu.Lock()
	randFn = fn
	randMu.Unlock()
	C.qamInstallCustomRandomBytes()
}

// SwitchRandomBytes switches liboqs's RNG to the named algorithm
// ("system", "OpenSSL"). Returns an error unless liboqs reports
// OQS_SUCCESS. Switching back to "system" also clears the installed
// deterministic source, so a later key generation cannot accidentally
// reuse it.
func SwitchRandomBytes(alg string) error {
	cAlg := C.CString(alg)
	defer C.free(unsafe.Pointer(cAlg))
	if C.qamSwitchRandomBytes(cAlg) != C.OQS_SUCCESS {
		return fmt.Errorf("oqs: switch randombytes to %q failed", alg)
	}
	if alg == "system" {
		randMu.Lock()
		randFn = nil
		randMu.Unlock()
	}
	return nil
}
