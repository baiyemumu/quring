"""Address derivation: 0x01 / 0x04 (+0x02/0x07) and Bech32m encoding.

Draft: v7.13 §2.1/§2.2 item 4.
  address digest = SHA3-256(alg_id || public_key)
    0x01: ML-DSA-65 pk (1,952 B)
    0x02: SLH-DSA-SHAKE-192s pk (48 B) — cold, offline only
    0x04: ML-DSA-65 pk (1,952 B) || SLH-DSA-SHAKE-192s pk (48 B), ML first
    0x07: SLH-DSA-SHAKE-192s pk (48 B) — hot single-sign
  address = "qm1" + Bech32m(digest).

The type byte does NOT enter the address string as a separate field — the
digest commits to it, and the Bech32m human-readable part is literally
"qm1", so rendered addresses start "qm11..." (HRP "qm1" + separator "1").
HRP "qm" gives a different checksum and FAILS the A.5 vectors (verified
by the MVP wallet test suite, 72 PASS). The type byte is stored in the
transaction output (draft §2.1 output sum type) and is the authority at
spend time; an address string alone does not carry the type.

Bech32m code adapted from the MVP wallet ``qam_wallet.py`` (BIP-350),
already validated there against the BIP-350 vectors ('A1LQFN3A' valid,
'A12UEL5L' invalid as Bech32m) and the A.5 address vectors.
"""
from __future__ import annotations

import hashlib

from .keys import (ALG_DUAL, ALG_HOT_SLH, ALG_ML_DSA_65,
                   ALG_SLH_DSA_SHAKE_192S, PK_LEN)

ADDRESS_HRP = "qm1"  # Bech32m HRP is literally "qm1" (A.5 vectors pin this)


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


# --- Bech32m (BIP-350) ---

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3
_BECH32_CONST = 1


def _bech32_polymod(values):
    chk = 1
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits: int, tobits: int, pad: bool = True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def _bech32_create_checksum(hrp: str, data, spec_const: int):
    values = _hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ spec_const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32m_encode(hrp: str, data5) -> str:
    combined = data5 + _bech32_create_checksum(hrp, data5, _BECH32M_CONST)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in combined)


def bech32m_verify(addr: str, max_len: int = 90):
    """Return (hrp, data5_without_checksum) if addr is valid Bech32m, else None.

    Also rejects strings that are valid Bech32 (const 1) but not Bech32m.
    """
    if addr != addr.lower() and addr != addr.upper():
        return None
    addr = addr.lower()
    if len(addr) < 8 or len(addr) > max_len:
        return None
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr):
        return None
    hrp = addr[:pos]
    data = [_BECH32_CHARSET.find(c) for c in addr[pos + 1:]]
    if any(d < 0 for d in data):
        return None
    if _bech32_polymod(_hrp_expand(hrp) + data) != _BECH32M_CONST:
        return None
    return hrp, data[:-6]


# --- address derivation ---

def _check_pk(alg_id: int, public_key: bytes) -> None:
    if len(public_key) != PK_LEN[alg_id]:
        raise ValueError(
            f"public key length {len(public_key)} != {PK_LEN[alg_id]} "
            f"for alg_id {alg_id:#x}")


def address_digest(alg_id: int, public_key: bytes) -> bytes:
    """32-byte digest SHA3-256(alg_id || public_key) for 0x01/0x02/0x07."""
    if alg_id not in (ALG_ML_DSA_65, ALG_SLH_DSA_SHAKE_192S, ALG_HOT_SLH):
        raise ValueError(f"unknown single-key alg_id: {alg_id:#x}")
    check_id = (ALG_SLH_DSA_SHAKE_192S if alg_id == ALG_HOT_SLH else alg_id)
    _check_pk(check_id, public_key)
    return sha3_256(bytes([alg_id]) + public_key)


def address_digest_04(ml_public_key: bytes, slh_public_key: bytes) -> bytes:
    """0x04 dual-key digest (F278/R-DUAL-04 step ① commitment):
    SHA3-256(0x04 || ML-DSA pk 1,952 B || SLH-DSA pk 48 B), ML first.
    The digest commits to both public-key bytes; it does NOT commit to
    the derivation path (consensus cannot tell 0x06 from 0x02 from the
    bytes — that is a wallet rule, F44)."""
    _check_pk(ALG_ML_DSA_65, ml_public_key)
    _check_pk(ALG_SLH_DSA_SHAKE_192S, slh_public_key)
    return sha3_256(bytes([ALG_DUAL]) + ml_public_key + slh_public_key)


def address_from_digest(digest: bytes) -> str:
    """Bech32m(32-byte digest) with HRP "qm1" (renders as "qm11...")."""
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    data5 = _convertbits(digest, 8, 5, True)
    return bech32m_encode(ADDRESS_HRP, data5)


def address(alg_id: int, public_key: bytes) -> str:
    """Single-key address (0x01 / 0x02 / 0x07)."""
    return address_from_digest(address_digest(alg_id, public_key))


def address_04(ml_public_key: bytes, slh_public_key: bytes) -> str:
    """Dual-key address (0x04)."""
    return address_from_digest(address_digest_04(ml_public_key, slh_public_key))


def digest_to_bytes(addr: str) -> bytes | None:
    """Decode a qm1 address back to its 32-byte digest, or None if invalid
    Bech32m / wrong HRP. Used by the round-trip test."""
    out = bech32m_verify(addr)
    if out is None:
        return None
    hrp, data5 = out
    if hrp != ADDRESS_HRP:
        return None
    raw = _convertbits(data5, 5, 8, False)
    return bytes(raw) if raw is not None and len(raw) == 32 else None


# --- unified typed address qm1u (draft F280, wallet/payment layer) ---
#
# "qm1u" + Bech32m(version 0x01 || recipient_count || recipients),
# recipient = type_byte (1 B) || digest (32 B).  Same type at most
# once.  Wallet selection priority: 0x08 > 0x04 > 0x07 > 0x02 > 0x01
# (never pick 0x01 while 0x04 is available).  This is a wallet-layer
# encoding only: it creates no new validation logic, never goes
# on-chain, and never enters the UTXO set; the output type byte on
# chain remains the authority at spend time.
#
# Legacy compatibility: bare "qm11..." addresses (digest only, no
# type) remain valid as *display* strings forever, but a payment
# request carrying only a legacy address is incomplete — the sender
# must confirm the type out of band (wallet CLI: --to-type required
# for legacy, optional-and-checked for qm1u).  New wallets display
# qm1u as primary and legacy as secondary.
#
# 0x08 recipients carry an extra logic_id per F280, but the draft
# does not fix logic_id's length in the qm1u encoding; parsing a
# 0x08 recipient is therefore rejected (fail closed) until the
# draft clarifies — flagged for F322.

UNIFIED_HRP = "qm1u"
UNIFIED_VERSION = 0x01
UNIFIED_TYPES = (0x01, 0x02, 0x04, 0x07)  # 0x08: see note above
_RECIPIENT_PRIORITY = (0x08, 0x04, 0x07, 0x02, 0x01)


def unified_address(recipients) -> str:
    """[(type_byte, digest32), ...] -> "qm1u1..." typed address."""
    recips = list(recipients)
    if not recips:
        raise ValueError("unified address needs at least one recipient")
    if len(recips) > 255:
        raise ValueError("too many recipients")
    seen = set()
    payload = bytearray([UNIFIED_VERSION, len(recips)])
    for type_byte, digest in recips:
        if type_byte not in UNIFIED_TYPES:
            raise ValueError(
                f"unsupported unified recipient type {type_byte:#x} "
                "(0x08 logic_id length undefined in draft; fail closed)")
        if type_byte in seen:
            raise ValueError(
                f"duplicate recipient type {type_byte:#x} in unified address")
        if len(digest) != 32:
            raise ValueError("recipient digest must be 32 bytes")
        seen.add(type_byte)
        payload.append(type_byte)
        payload += digest
    return bech32m_encode(UNIFIED_HRP, _convertbits(bytes(payload), 8, 5, True))


def parse_unified_address(addr: str):
    """Parse "qm1u1..." -> [(type_byte, digest), ...] or None if invalid."""
    if not isinstance(addr, str):
        return None
    out = bech32m_verify(addr.strip(), max_len=512)
    if out is None:
        return None
    hrp, data5 = out
    if hrp != UNIFIED_HRP:
        return None
    raw = _convertbits(data5, 5, 8, False)
    if raw is None:
        return None
    payload = bytes(raw)
    if len(payload) < 2 or payload[0] != UNIFIED_VERSION:
        return None
    count = payload[1]
    if count == 0 or len(payload) != 2 + 33 * count:
        return None
    recips = []
    seen = set()
    for i in range(count):
        off = 2 + 33 * i
        type_byte = payload[off]
        if type_byte not in UNIFIED_TYPES or type_byte in seen:
            return None
        seen.add(type_byte)
        recips.append((type_byte, payload[off + 1:off + 33]))
    return recips


def select_unified_recipient(recipients):
    """Pick (type, digest) by F280 priority 0x08>0x04>0x07>0x02>0x01."""
    by_type = dict(recipients)
    for type_byte in _RECIPIENT_PRIORITY:
        if type_byte in by_type:
            return type_byte, by_type[type_byte]
    return None
