"""F232 DRBG injection — callback route (F281, verified PASS).

Draft: v7.13 §2.2 item 3, F232/F281. Server report
v712-server-verification-20261208.md Exp 1 (2026-12-08, liboqs 0.16.0).

Status, stated plainly:
  * The path specified in the v7.12 text — NIST-KAT injection
    (``OQS_randombytes_nist_kat_init_256bit`` + ``switch_algorithm("NIST-KAT")``)
    — is DEAD in liboqs 0.16.0: the shared library does not export the init
    symbol (``rand_nist.c`` is compiled only into the internal test library),
    and switching to "NIST-KAT" returns -1 (OQS_ERROR). Verified on the
    server AND on this VM. Do not re-attempt it; :func:`check_nist_kat_path`
    records the evidence.
  * The working path is the public ``OQS_randombytes_custom_algorithm``
    callback hook with a caller-side DRBG:
    ``SHAKE256(drbg_seed || counter-block)`` deterministic stream,
    counter uint64le, 136-byte blocks — byte-identical to ``exp1-drbg.py``
    (the server prototype), so the same (master_seed, type, seq) derives
    the same public key on both machines. ML-DSA-65 public key prefix
    ``8d7e1c83...`` and SLH-DSA public key prefix ``17c95abb...`` are the
    cross-machine anchors (seed A, type 0x01 / 0x07, seq 0).

  drbg_seed(type, seq) = KMAC256(key_material(type, seq),
      type || uint32le(seq), L=48, S="QAM/v7/drbg-seed")

After key generation the caller MUST switch back to the system RNG —
:func:`injected_rng` does this on exit and asserts the switch succeeded
(validation gate ④). Leaving the deterministic stream installed would
make every later keypair deterministic: a silent, total failure.

Production note (from the server report, not a claim made here): a
production DRBG should be AES-256-CTR-DRBG per NIST SP 800-90A; the
SHAKE256 stream construction is the determinism vehicle for the
prototype, not the security claim.
"""
from __future__ import annotations

import ctypes as ct
import hashlib

from . import kmac
from .keys import (ALG_ML_DSA_65, ALG_SLH_DSA_SHAKE_192S, LIBOQS_ALG,
                   _require_oqs, generate_keypair)

# liboqs randombytes callback type: void (*)(uint8_t *, size_t)
_CB_TYPE = ct.CFUNCTYPE(None, ct.POINTER(ct.c_ubyte), ct.c_size_t)


class ShakeDRBG:
    """Deterministic stream: SHAKE256(drbg_seed || uint64le(counter)),
    136-byte blocks, counter starting at 0. Byte-identical to exp1-drbg.py.
    """

    def __init__(self, seed: bytes):
        if len(seed) != 48:
            raise ValueError("drbg_seed must be 48 bytes")
        self.seed = seed
        self.ctr = 0
        self.buf = b""

    def read(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += hashlib.shake_256(
                self.seed + self.ctr.to_bytes(8, "little")).digest(136)
            self.ctr += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _lib():
    """liboqs native handle with the randombytes functions typed."""
    oqs = _require_oqs()
    lib = oqs.native()
    lib.OQS_randombytes_switch_algorithm.argtypes = [ct.c_char_p]
    lib.OQS_randombytes_switch_algorithm.restype = ct.c_int
    lib.OQS_randombytes_custom_algorithm.argtypes = [ct.c_void_p]
    lib.OQS_randombytes_custom_algorithm.restype = None
    return lib


def check_nist_kat_path() -> dict:
    """Evidence for F232-as-specified FAIL (do not use the NIST-KAT path).

    Returns {"init_symbol_exported": bool, "switch_to_NIST-KAT_rc": int,
    "as_specified_works": bool}. On liboqs 0.16.0 the expected values are
    False / -1 / False. The switch call is immediately undone by switching
    back to "system".
    """
    lib = _lib()
    try:
        getattr(lib, "OQS_randombytes_nist_kat_init_256bit")
        init_exported = True
    except AttributeError:
        init_exported = False
    rc = lib.OQS_randombytes_switch_algorithm(b"NIST-KAT")
    lib.OQS_randombytes_switch_algorithm(b"system")
    return {
        "init_symbol_exported": init_exported,
        "switch_to_NIST-KAT_rc": rc,
        "as_specified_works": bool(init_exported and rc == 0),
    }


def switch_to_system_rng() -> int:
    """Switch liboqs back to the system RNG. Returns the liboqs rc (0 = ok).
    Callers MUST assert rc == 0 — see injected_rng."""
    return _lib().OQS_randombytes_switch_algorithm(b"system")


class injected_rng:
    """Context manager: install a deterministic SHAKE256 stream as liboqs'
    random source, switch back to the system RNG on exit (asserted).

    Usage:
        with injected_rng(drbg_seed):
            pk, sk = generate_keypair(ALG_ML_DSA_65)
        # system RNG is restored here; assertion failure means the switch
        # back did not happen — treat as fatal, do not continue.
    """

    def __init__(self, drbg_seed: bytes):
        self.drbg = ShakeDRBG(drbg_seed)
        self._cb = None

    def __enter__(self):
        lib = _lib()

        def _cb(out, n, _drbg=self.drbg):
            data = _drbg.read(n)
            ct.memmove(out, data, n)

        # Keep the CFUNCTYPE object alive for the whole injection window;
        # letting it be collected while liboqs still holds it segfaults.
        self._cb = _CB_TYPE(_cb)
        lib.OQS_randombytes_custom_algorithm(self._cb)
        return self

    def __exit__(self, exc_type, exc, tb):
        rc = switch_to_system_rng()
        assert rc == 0, f"switch back to system RNG failed, rc={rc}"
        self._cb = None
        return False


def alg_for_key_type(key_type: int) -> int:
    """0x01/0x03 -> ML-DSA-65; 0x02/0x05/0x06/0x07 -> SLH-DSA-SHAKE-192s."""
    _, _, family = kmac.KEY_TYPES[key_type]
    return ALG_ML_DSA_65 if family == "ml" else ALG_SLH_DSA_SHAKE_192S


def derive_keypair(master_seed: bytes, key_type: int, seq: int = 0):
    """Deterministic keypair from a master seed only (draft §2.2 item 3).

    key_material -> drbg_seed -> callback injection -> generate_keypair ->
    switch back to system RNG. Returns (alg_id, public_key, secret_key).
    The same (master_seed, key_type, seq) always yields the same keypair,
    on any machine with the same liboqs version — that is the "only back
    up the master seed" property (F281, verified end-to-end by Exp 1).
    """
    drbg_seed = kmac.derive_drbg_seed_from_master(master_seed, key_type, seq)
    alg_id = alg_for_key_type(key_type)
    with injected_rng(drbg_seed):
        pk, sk = generate_keypair(alg_id)
    return alg_id, pk, sk


def derive_pubkey_from_master(master_seed: bytes, key_type: int,
                              seq: int = 0) -> bytes:
    """Public key only, recomputed from the master seed (recompute helper)."""
    _, pk, _ = derive_keypair(master_seed, key_type, seq)
    return pk


def demo() -> bool:
    """End-to-end demo: recompute the Exp 1 anchor public keys from the
    test master seeds only (seed A, type 0x01 seq 0 -> ML-DSA-65;
    seed A, type 0x07 seq 0 -> SLH-DSA-SHAKE-192s) and compare against the
    recorded values in tests/fixtures/exp1-drbg-result.json. Prints the result and
    returns True iff both match. Run: python -m qam_node.crypto.drbg
    """
    import json
    import os

    anchors = {
        (0x01, "ML-DSA-65"): None,
        (0x07, "SLH_DSA_PURE_SHAKE_192S"): None,
    }
    candidates = [
        os.path.join(os.path.dirname(__file__), "..", "..",
                     "tests", "fixtures", "exp1-drbg-result.json"),
    ]
    result_path = next(
        (os.path.normpath(c) for c in candidates
         if os.path.exists(os.path.normpath(c))), candidates[0])
    recorded = {}
    if os.path.exists(result_path):
        with open(result_path) as f:
            recorded = json.load(f)["part_c_drbg"]["keys"]
    ok = True
    for (key_type, alg_name), _ in anchors.items():
        pk = derive_pubkey_from_master(kmac.SEED_A, key_type, 0)
        expected = recorded.get(alg_name, {}).get("pubkey_hex")
        match = (expected is not None and pk.hex() == expected)
        print(f"{alg_name}: pk={pk.hex()[:32]}... len={len(pk)} "
              f"recorded_match={match}")
        ok = ok and match
    print("demo recompute all match =", ok)
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if demo() else 1)
