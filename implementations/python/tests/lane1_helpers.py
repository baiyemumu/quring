"""Shared builders for lane-1 (Stage 2) tests only.

Key material: fresh liboqs keypairs generated once per pytest process
(module-level lazy singletons). ML-DSA-65 keygen/sign is fast; SLH-DSA
keygen/sign costs ~seconds each, so SLH keypairs are generated once and
reused across tests in the same process — signatures are per-message, so
each distinct tx_body still pays one SLH sign.

Synthetic public keys / digests are the draft Appendix A.5 values
(ML pk byte i = (7i+1) mod 256; SLH pk byte i = (13i+5) mod 256).
"""
import hashlib
import struct

from qam_node import config
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput,
    compute_txid, serialize_tx_body, serialize_witness,
)
from qam_node.crypto import keys

FP = config.CHAIN_FINGERPRINT_MAINNET
T0 = config.GENESIS_TIMESTAMP_EXAMPLE  # 1798761600

ML_PK_SYN = bytes((7 * i + 1) % 256 for i in range(1952))
SLH_PK_SYN = bytes((13 * i + 5) % 256 for i in range(48))
ML_DIGEST_SYN = bytes.fromhex(
    "b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d")
SLH_DIGEST_SYN = bytes.fromhex(
    "94018b9eb741a01323f28c8b6feafc5e7dcf11d817d7045ffc268c4ddb0cc383")
DUAL_DIGEST_SYN = bytes.fromhex(
    "6c10231ec30be14c18fd19cf5e1f7993756f5104869c707a52206ab3eaf8b766")
HOT_SLH_DIGEST_SYN = bytes.fromhex(
    "6b9d7b520ed68955fa00da91a809a947071b48b3361a33c001d010d0f28fab52")

_ML_KEYS = None
_SLH_KEYS = None


def ml_keys():
    global _ML_KEYS
    if _ML_KEYS is None:
        _ML_KEYS = keys.generate_keypair(keys.ALG_ML_DSA_65)
    return _ML_KEYS


def slh_keys():
    global _SLH_KEYS
    if _SLH_KEYS is None:
        _SLH_KEYS = keys.generate_keypair(keys.ALG_SLH_DSA_SHAKE_192S)
    return _SLH_KEYS


def ml_sign(sk, ctx, msg):
    return keys.sign(keys.ALG_ML_DSA_65, sk, msg, ctx)


def slh_sign(sk, ctx, msg):
    return keys.sign(keys.ALG_SLH_DSA_SHAKE_192S, sk, msg, ctx)


def pay_out(type_byte, digest, amount):
    return TxOutput(type_byte, amount, digest)


def make_tx_0x01(prev_txid, amount_in, outputs):
    """Valid 0x01 tx with a real ML-DSA signature. ``outputs`` is a list
    of TxOutput. Returns (tx, min_fee, input_sum)."""
    pk, sk = ml_keys()
    inp = TxInput(prev_txid, 0, b"", 0x01, (pk,), ())
    tx0 = Transaction(1, (inp,), tuple(outputs))
    body = serialize_tx_body(tx0)
    msg = keys.CTX_TX + b"\x00" + FP + body
    sig = ml_sign(sk, keys.CTX_TX, msg)
    inp = TxInput(prev_txid, 0, b"", 0x01, (pk,), (sig,))
    tx = Transaction(1, (inp,), tuple(outputs))
    size = len(serialize_tx_body(tx)) + len(serialize_witness(tx))
    min_fee = 100_000 + size * 100
    return tx, min_fee


def make_tx_0x04(prev_txid, outputs):
    """Valid 0x04 dual tx with real ML+SLH signatures (one SLH sign)."""
    ml_pk, ml_sk = ml_keys()
    slh_pk, slh_sk = slh_keys()
    inp = TxInput(prev_txid, 0, b"", 0x04, (ml_pk, slh_pk), ())
    tx0 = Transaction(1, (inp,), tuple(outputs))
    body = serialize_tx_body(tx0)
    m_dual = keys.dual_message(FP, body)
    ml_sig = ml_sign(ml_sk, keys.CTX_DUAL_TX, m_dual)
    slh_sig = slh_sign(slh_sk, keys.CTX_DUAL_TX, m_dual)
    inp = TxInput(prev_txid, 0, b"", 0x04, (ml_pk, slh_pk), (ml_sig, slh_sig))
    tx = Transaction(1, (inp,), tuple(outputs))
    size = len(serialize_tx_body(tx)) + len(serialize_witness(tx))
    return tx, 100_000 + size * 100


def make_tx_slh(prev_txid, addr_type, outputs):
    """Valid single-sig SLH tx (0x02 cold or 0x07 hot)."""
    pk, sk = slh_keys()
    ctx = keys.CTX_COLD_TX if addr_type == 0x02 else keys.CTX_HOT_SLH_TX
    inp = TxInput(prev_txid, 0, b"", addr_type, (pk,), ())
    tx0 = Transaction(1, (inp,), tuple(outputs))
    body = serialize_tx_body(tx0)
    sig = slh_sign(sk, ctx, FP + body)
    inp = TxInput(prev_txid, 0, b"", addr_type, (pk,), (sig,))
    tx = Transaction(1, (inp,), tuple(outputs))
    size = len(serialize_tx_body(tx)) + len(serialize_witness(tx))
    return tx, 100_000 + size * 100


def make_coinbase(height, pay_outputs, wtxid_root, alg="ml"):
    """Coinbase tx with a real signature at ``height`` (ML or SLH).
    ``pay_outputs``: payment TxOutputs; the 0xC1 output is appended."""
    if alg == "ml":
        pk, sk = ml_keys()
        ctx = keys.CTX_COINBASE
        sign = ml_sign
    else:
        pk, sk = slh_keys()
        ctx = keys.CTX_COINBASE_SLH
        sign = slh_sign
    outs = tuple(pay_outputs) + (TxOutput(0xC1, 0, wtxid_root),)
    # F313: commit to the block height in the coinbase input.
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (), height)
    tx0 = Transaction(1, (inp,), outs)
    body = serialize_tx_body(tx0)
    sig = sign(sk, ctx, ctx + b"\x00" + FP + body)
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (sig,), height)
    return Transaction(1, (inp,), outs)


def genesis_tx():
    """The fixed genesis coinbase (draft §1.2/A.5): 86 B body, 4 B
    witness, txid 262af474...."""
    root = bytes.fromhex(
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (b"",), ())
    return Transaction(1, (inp,), (TxOutput(0xC1, 0, root),))


def genesis_header():
    """Genesis header (h=0, T0, target 2**224, tx_root = genesis tx_root)."""
    tx = genesis_tx()
    txid = compute_txid(serialize_tx_body(tx), FP)
    root = hashlib.sha3_256(b"QAM/v7/txid-leaf" + b"\x00" + FP + txid).digest()
    return BlockHeader(0, bytes(32), T0, 2**224, 0, root, b"")


def header_for_child(parent, height, timestamp, target, merkle_root,
                    nonce=0, extra=b""):
    return BlockHeader(height, header_hash(parent), timestamp, target,
                       nonce, merkle_root, extra)
