"""KMAC256 (SP 800-185) pure-Python reference implementation.

Draft: v7.13 §2.2 item 3 (key derivation) and F232 (drbg_seed).
Adapted from the MVP wallet ``qam_wallet.py`` / ``exp1-drbg.py`` reference
implementation — the same code already cross-checked there against
``hashlib.shake_256``, OpenSSL 3.0.13/3.5.10 KMAC256 CLI, and the
draft-ietf-ipsecme-sha3 KMAC256-PRF-1/PRF-2 vectors. Reused, not rewritten,
so the A.5 vectors below stay byte-identical to the verified ones.

Key derivation (draft §2.2 item 3):
    key_material = KMAC256(key=master_seed,
        message = key_type || uint32le(seq),
        customization = "QAM/v6/key-derivation", L)
    L=32 for ML-DSA-65 types (0x01, 0x03); L=72 for SLH-DSA types
    (0x02, 0x05, 0x06, 0x07). 72 B is the key-generation INPUT
    (SK.seed 24 + SK.prf 24 + PK.seed 24); the SLH private key is 96 B
    (PK.root 24 B is derived by key generation, F236). L=96 would produce
    an INVALID keypair — never recompute the A.5 L=72 vectors at L=96.

drbg_seed (F232, F281):
    drbg_seed(type, seq) = KMAC256(key_material(type, seq),
        type || uint32le(seq), L=48, S="QAM/v7/drbg-seed")
"""
from __future__ import annotations

KMAC_CUSTOM_KEY_DERIVATION = b"QAM/v6/key-derivation"
KMAC_CUSTOM_DRBG_SEED = b"QAM/v7/drbg-seed"

# Test master seeds (draft A.5, definitions only — never use for real keys).
SEED_A = bytes(range(32))       # hot funds master seed (test)
SEED_B = bytes(range(32, 64))   # cold funds master seed (test)
SEED_C = bytes(range(64, 96))   # node identity master seed (test)

# key_type -> (test master seed, key_material length L, algorithm family)
# Families: "ml" = ML-DSA-65, "slh" = SLH-DSA-SHAKE-192s.
KEY_TYPES = {
    0x01: (SEED_A, 32, "ml"),    # hot wallet
    0x02: (SEED_B, 72, "slh"),   # cold wallet
    0x03: (SEED_C, 32, "ml"),    # node identity v1
    0x05: (SEED_C, 72, "slh"),   # node identity v2
    0x06: (SEED_A, 72, "slh"),   # dual-address (0x04) SLH half
    0x07: (SEED_A, 72, "slh"),   # hot SLH single-sign
}


def _left_encode(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big") if x else b"\x00"
    return bytes([len(b)]) + b


def _right_encode(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big") if x else b"\x00"
    return b + bytes([len(b)])


def _encode_string(s: bytes) -> bytes:
    return _left_encode(len(s) * 8) + s


def _bytepad(x: bytes, w: int) -> bytes:
    z = _left_encode(w) + x
    return z + b"\x00" * ((-len(z)) % w)


def _keccak_f1600(a):
    RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
          0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
          0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
          0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
          0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
          0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
          0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
          0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
         [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    MASK = (1 << 64) - 1

    def rol(x, n):
        return ((x << n) | (x >> (64 - n))) & MASK if n else x

    for rnd in range(24):
        C = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        D = [C[(x + 4) % 5] ^ rol(C[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= D[x]
        B = [0] * 25
        for x in range(5):
            for y in range(5):
                B[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], R[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = B[x + 5 * y] ^ ((~B[(x + 1) % 5 + 5 * y]) & B[(x + 2) % 5 + 5 * y])
        a[0] ^= RC[rnd]
    return a


def _keccak(rate, suffix_bits, suffix_len, data: bytes, outlen: int) -> bytes:
    state = [0] * 25
    bits = []
    for byte in data:
        for i in range(8):
            bits.append((byte >> i) & 1)
    for i in range(suffix_len):
        bits.append((suffix_bits >> i) & 1)
    bits.append(1)
    while len(bits) % (rate * 8) != rate * 8 - 1:
        bits.append(0)
    bits.append(1)
    for off in range(0, len(bits), rate * 8):
        block = bits[off:off + rate * 8]
        for i in range(rate // 8):
            lane = 0
            for j in range(64):
                lane |= block[i * 64 + j] << j
            state[i] ^= lane
        state = _keccak_f1600(state)
    out = bytearray()
    while len(out) < outlen:
        for i in range(rate // 8):
            for j in range(8):
                if len(out) >= outlen:
                    break
                out.append((state[i] >> (8 * j)) & 0xFF)
            if len(out) >= outlen:
                break
        if len(out) < outlen:
            state = _keccak_f1600(state)
    return bytes(out)


def _cshake256(x: bytes, outlen: int, N: bytes, S: bytes) -> bytes:
    rate = 136
    if N == b"" and S == b"":
        return _keccak(rate, 0b1111, 4, x, outlen)
    prefix = _bytepad(_encode_string(N) + _encode_string(S), rate)
    return _keccak(rate, 0b00, 2, prefix + x, outlen)


def kmac256(key: bytes, msg: bytes, outlen: int, custom: bytes) -> bytes:
    """KMAC256 per SP 800-185. ``custom`` is the customization string."""
    new_x = _bytepad(_encode_string(key), 136) + msg + _right_encode(outlen * 8)
    return _cshake256(new_x, outlen, b"KMAC", custom)


def derive_key_material(master_seed: bytes, key_type: int, seq: int) -> bytes:
    """Draft §2.2 item 3: key_material = KMAC256(master_seed,
    key_type || uint32le(seq), L, S="QAM/v6/key-derivation").

    L is fixed by key_type (32 for 0x01/0x03, 72 for 0x02/0x05/0x06/0x07);
    the caller does not choose L. master_seed must be 32 bytes.
    """
    if len(master_seed) != 32:
        raise ValueError("master seed must be 32 bytes")
    if key_type not in KEY_TYPES:
        raise ValueError(f"unknown key type: {key_type:#x}")
    _, outlen, _ = KEY_TYPES[key_type]
    msg = bytes([key_type]) + seq.to_bytes(4, "little")
    return kmac256(master_seed, msg, outlen, KMAC_CUSTOM_KEY_DERIVATION)


def derive_drbg_seed(key_material: bytes, key_type: int, seq: int) -> bytes:
    """F232/F281: drbg_seed(type, seq) = KMAC256(key_material,
    type || uint32le(seq), L=48, S="QAM/v7/drbg-seed")."""
    if key_type not in KEY_TYPES:
        raise ValueError(f"unknown key type: {key_type:#x}")
    msg = bytes([key_type]) + seq.to_bytes(4, "little")
    return kmac256(key_material, msg, 48, KMAC_CUSTOM_DRBG_SEED)


def derive_drbg_seed_from_master(master_seed: bytes, key_type: int,
                                 seq: int) -> bytes:
    """key_material -> drbg_seed in one call (master seed only)."""
    return derive_drbg_seed(derive_key_material(master_seed, key_type, seq),
                            key_type, seq)
