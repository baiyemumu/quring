"""Coinbase validation (F233 Stage 2, lane 1) — implemented.

Draft basis: v7.21 §1.2/§5 (genesis coinbase layout: input 41 B,
tx_body 86 B, witness 4 B, total 90 B — unchanged by F313), §2.1
(coinbase format incl. the F313 height commitment: non-genesis
coinbase inputs carry ``height`` as uint64le after the miner public
key, +8 B; minimum coinbase 5,404 B ML / 16,415 B SLH), §15.2
(F63 item ②: no 0x01 coinbase payout at/after H_end; coinbase exempt
from R-FREEZE), Appendix A.5 (genesis vectors; C1–C5 boundary
vectors, F283 as regenerated for F313 — vector file
``tests/fixtures/exp3-coinbase-vectors.json``; md5 recorded in the tests).

Genesis validation (F314, v7.21): the expected 0xC1 root and txid
are RECOMPUTED from the supplied ``chain_fingerprint`` — no mainnet
A.5 value is hard-coded as a gate — so mainnet, testnet and regtest
genesis coinbases all pass through this same code path. The A.5
constants below remain only as the mainnet example anchors that the
tests cross-check the recomputation against.

The signature matrix is NOT re-implemented here: algorithm acceptance
is delegated to ``crypto.keys.coinbase_matrix_accept`` (F243), and the
signature itself is verified with ``crypto.keys.verify`` under the
ctx the matrix implies (ML-DSA: ``QAM/v6/coinbase``; SLH-DSA:
``QAM/v7/coinbase-slh``). C1–C5 are covered by reusing the existing
``tests/test_coinbase_c1_c5.py`` vectors (same JSON file, same md5) —
this module's tests build real ``Transaction`` objects from those
vectors instead of inventing new ones.

Coinbase payment-output total cap (<= R(h) + sum of block fees) is NOT
checked here — it needs the whole block's fees, so it lives in
:mod:`qam_node.validation.block` (:func:`block_reward_qunit`).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from qam_node import config
from qam_node.consensus.transaction import (
    ADDR_COINBASE_TAG,
    ADDR_ML,
    Transaction,
    compute_txid,
    serialize_tx_body,
    serialize_witness,
)

# Genesis example anchors (draft §1.2 / Appendix A.5, MAINNET
# fingerprint, example timestamp T0). F314: these are documentation /
# test anchors only — validation recomputes from the current network
# fingerprint and never gates on these values.
GENESIS_TXID_HEX = (
    "262af474107e81b104f94346fd9ad1003188feafb965afa23e1638da6e12babe")
GENESIS_WTXID_ROOT_HEX = (
    "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")


def genesis_wtxid_root(chain_fingerprint: bytes) -> bytes:
    """Expected genesis 0xC1 root for a network fingerprint (F314):
    the single-leaf wtxid root over the coinbase's fixed zero wtxid,
    ``SHA3-256("QAM/v7/wtxid-leaf" || 0x00 || fingerprint || 0x00*32)``.
    For the mainnet fingerprint this equals the A.5 anchor
    ``8d622812...``; testnet/regtest get their own roots."""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    return hashlib.sha3_256(
        b"QAM/v7/wtxid-leaf" + b"\x00" + chain_fingerprint
        + bytes(32)).digest()


@dataclass(frozen=True)
class CoinbaseValidationResult:
    """Detailed coinbase result. ``matrix`` is the
    ``coinbase_matrix_accept`` verdict (None when no signature exists,
    i.e. genesis); ``sig_valid`` is the liboqs verification verdict
    (None for genesis)."""

    valid: bool
    reason: str = ""
    alg_id: int | None = None  # 0x01 ML-DSA-65 / 0x02 SLH-DSA-SHAKE-192s
    matrix_accept: bool | None = None
    sig_valid: bool | None = None


def _is_coinbase_shaped(tx: Transaction) -> str | None:
    """Coinbase input shape; returns a reason or None."""
    if len(tx.inputs) != 1:
        return "coinbase must have exactly 1 input"
    inp = tx.inputs[0]
    if inp.prev_txid != bytes(32):
        return "coinbase prev_txid must be 32 zero bytes"
    if inp.prev_index != 0xFFFFFFFF:
        return "coinbase prev_index must be 0xFFFFFFFF"
    if inp.addr_type != ADDR_COINBASE_TAG:
        return "coinbase input tag must be 0x00"
    return None


def validate_coinbase_detailed(
    tx: Transaction, height: int, h_end: int,
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
    expected_wtxid_root: bytes | None = None,
    h_start: int | None = None,
) -> CoinbaseValidationResult:
    """Full coinbase validation.

    Checks, in order: input shape; witness shape (exactly 1 signature,
    genesis excepted); outputs (>= 1 payment output, genesis excepted;
    exactly one 0xC1 output, last; no 0xB1/0xB2/0xB3/0xB4/0xB5; 0xC1 root
    equals ``expected_wtxid_root`` when supplied); signature matrix
    (reused) + liboqs signature verification; F63 item ② (no 0x01
    coinbase payout at height >= h_end, checked after the matrix).
    F313 height commitment: a non-genesis coinbase input must commit
    to exactly ``height`` (checked before the signature matrix, so a
    wrong-height coinbase is rejected for that reason even when its
    signature verifies). Genesis (h = 0): 0 payment outputs,
    1 commitment output, no witness, no signature, total 90 B, no
    height field; the 0xC1 root is recomputed from
    ``chain_fingerprint`` (F314 — mainnet example txid
    ``262af474...``).
    """
    from qam_node.crypto import keys

    if h_start is None:
        # Library/vector default: H_L2 = 0 example (see keys.H_START).
        # Node validation passes chain-derived heights explicitly.
        h_start = keys.H_START

    def fail(reason: str, **kw) -> CoinbaseValidationResult:
        return CoinbaseValidationResult(False, reason, **kw)

    shape_err = _is_coinbase_shaped(tx)
    if shape_err is not None:
        return fail(shape_err)

    inp = tx.inputs[0]
    notes: list[str] = []

    if height == 0:
        # Genesis: no witness, no signature, 0 payment outputs, 1 x 0xC1,
        # no F313 height field (coinbase_height must be 0).
        if inp.pubkeys != (b"",):
            return fail("genesis coinbase input must carry an empty public key")
        if inp.coinbase_height != 0:
            return fail("genesis coinbase carries no height field; "
                        "coinbase_height must be 0 (F313)")
        if tx.inputs[0].signatures or tx.inputs[0].witness:
            return fail("genesis coinbase must have no witness/signature")
        if len(tx.outputs) != 1 or tx.outputs[0].type_byte != 0xC1:
            return fail("genesis coinbase must have exactly one 0xC1 output")
        if tx.outputs[0].amount_qunit != 0:
            return fail("genesis 0xC1 output amount must be 0")
        try:
            body = serialize_tx_body(tx)
            wit = serialize_witness(tx)
        except ValueError as e:
            return fail(f"genesis serialization failed: {e}")
        if len(body) != 86 or len(wit) != 4 or len(body) + len(wit) != 90:
            return fail(
                f"genesis coinbase must total 90 B (body 86 + witness 4), "
                f"got body {len(body)} + witness {len(wit)}")
        # F314: recompute the expected root from THIS network's
        # fingerprint (mainnet/testnet/regtest share this path). The
        # genesis body is then fully determined (shape + sizes above),
        # so the txid is determined too; no A.5 mainnet value gates.
        try:
            want_root = genesis_wtxid_root(chain_fingerprint)
        except ValueError as e:
            return fail(f"genesis fingerprint invalid: {e}")
        if tx.outputs[0].payload != want_root:
            return fail("genesis 0xC1 root != root recomputed from "
                        "chain fingerprint (F314)")
        if expected_wtxid_root is not None and (
                tx.outputs[0].payload != expected_wtxid_root):
            return fail("genesis 0xC1 root != expected wtxid root")
        return CoinbaseValidationResult(True, "", None, None, None)

    # Non-genesis: exactly one public key, exactly one signature.
    if len(inp.pubkeys) != 1:
        return fail("coinbase input must carry exactly 1 public key")
    # F313 height commitment (before matrix/signature: a coinbase
    # committing to any other height is invalid at this height even
    # if its signature verifies over its own body).
    if inp.coinbase_height != height:
        return fail(
            f"coinbase height commitment {inp.coinbase_height} != "
            f"block height {height} (F313)")
    pk = inp.pubkeys[0]
    if len(pk) == 1_952:
        alg_id = keys.ALG_ML_DSA_65
        ctx = keys.CTX_COINBASE
    elif len(pk) == 48:
        alg_id = keys.ALG_SLH_DSA_SHAKE_192S
        ctx = keys.CTX_COINBASE_SLH
    else:
        return fail(
            f"coinbase public key must be 1952 B (ML-DSA-65) or 48 B "
            f"(SLH-DSA), got {len(pk)}")
    try:
        from qam_node.consensus.transaction import input_signatures
        sigs = input_signatures(inp)
    except ValueError as e:
        return fail(f"coinbase witness malformed: {e}", alg_id=alg_id)
    if len(sigs) != 1:
        return fail(
            f"coinbase witness must contain exactly 1 signature, got {len(sigs)}",
            alg_id=alg_id)
    sig = sigs[0]
    if len(sig) != keys.SIG_LEN[alg_id]:
        return fail(
            f"coinbase signature length {len(sig)} != {keys.SIG_LEN[alg_id]} "
            f"for alg 0x{alg_id:02X}", alg_id=alg_id)

    # Outputs: >= 1 payment output + exactly one 0xC1, last; no data tags.
    payment_types = (0x01, 0x02, 0x04, 0x07)
    n_pay = 0
    for out in tx.outputs:
        if out.type_byte in payment_types:
            n_pay += 1
            if len(out.payload) != 32:
                return fail("coinbase payment output payload must be 32 bytes",
                            alg_id=alg_id)
            if out.amount_qunit < 0:
                return fail("coinbase payment output amount must be >= 0",
                            alg_id=alg_id)
        elif out.type_byte == 0xC1:
            if out is not tx.outputs[-1]:
                return fail("0xC1 output must be the last coinbase output",
                            alg_id=alg_id)
            if len(out.payload) != 32:
                return fail("0xC1 output payload must be 32-byte root",
                            alg_id=alg_id)
        elif out.type_byte == 0x08:
            return fail("coinbase must not pay 0x08 (not activated)",
                        alg_id=alg_id)
        else:
            return fail(
                f"coinbase must not contain 0x{out.type_byte:02X} output",
                alg_id=alg_id)
    if n_pay < 1:
        return fail("coinbase must have >= 1 payment output", alg_id=alg_id)
    if sum(1 for o in tx.outputs if o.type_byte == 0xC1) != 1:
        return fail("coinbase must contain exactly one 0xC1 output",
                    alg_id=alg_id)
    if expected_wtxid_root is not None:
        if tx.outputs[-1].payload != expected_wtxid_root:
            return fail("coinbase 0xC1 root != recomputed wtxid root",
                        alg_id=alg_id)
    else:
        notes.append("wtxid-root check skipped (no expected root supplied)")

    # Signature matrix (reused, F243) + liboqs verification. The matrix
    # runs BEFORE the F63 payout-type rule so a vector like C3 (ML-signed
    # at H_end) is attributed to the matrix, its actual cause.
    matrix = keys.coinbase_matrix_accept(height, alg_id,
                                         h_start, h_end)
    if not matrix:
        return fail(
            f"coinbase signature matrix rejects alg 0x{alg_id:02X} at height "
            f"{height} (C3 case: signature may verify, matrix rejects)",
            alg_id=alg_id, matrix_accept=False)
    try:
        tx_body = serialize_tx_body(tx)
    except ValueError as e:
        return fail(f"coinbase serialization failed: {e}", alg_id=alg_id,
                    matrix_accept=True)
    msg = ctx + b"\x00" + chain_fingerprint + tx_body
    try:
        sig_ok = bool(keys.verify(alg_id, pk, msg, sig, ctx))
    except ValueError:
        sig_ok = False
    if not sig_ok:
        return fail("coinbase signature verification failed", alg_id=alg_id,
                    matrix_accept=True, sig_valid=False)

    # F63 item ②: no 0x01 coinbase payout at/after H_end (checked after
    # the matrix, so C3 is attributed to the matrix, not to this rule).
    if height >= h_end:
        if any(o.type_byte == ADDR_ML for o in tx.outputs):
            return fail(
                f"coinbase paying 0x01 invalid at height {height} >= H_end "
                f"{h_end} (F63)", alg_id=alg_id, matrix_accept=True,
                sig_valid=True)

    return CoinbaseValidationResult(
        True, "; ".join(notes), alg_id, True, True)


def validate_coinbase(tx: Transaction, height: int, h_end: int,
                      chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
                      expected_wtxid_root: bytes | None = None,
                      h_start: int | None = None) -> bool:
    """Coinbase validation (bool form): delegates to
    :func:`validate_coinbase_detailed`. See that function for the rule
    list; the coinbase payment-total cap lives in
    :mod:`qam_node.validation.block`."""
    return validate_coinbase_detailed(
        tx, height, h_end, chain_fingerprint, expected_wtxid_root,
        h_start=h_start).valid
