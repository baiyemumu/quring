"""Transaction validation (F233 Stage 2, lane 1) — implemented.

Draft basis: v7.13 §2.1 (canonical encoding, output sum type, tx
serialization, witness rules, fee conservation, coinbase format),
§2.2 item 2 (19-item ctx table; M definitions per address type),
§15.2 (R-DUAL-04, F278; R-FREEZE — enforced by :mod:`rfreeze`, NOT
here), Appendix A.5 (T1-T4 txid vectors, size/fee table).

Data model notes (skeleton extensions, reported to the coordinator):
  - The skeleton ``TxInput`` carried only ``prev_txid``/``prev_index``/
    ``witness`` — no address type and no public keys, so canonical
    serialization (§2.1: input = prev txid || index || addr type ||
    length-prefixed public key(s)) was unrepresentable. ``TxInput`` is
    extended with ``addr_type`` (default 0x01) and ``pubkeys`` (tuple,
    ML first / SLH second for 0x04). Old positional construction
    ``TxInput(prev_txid, prev_index)`` still works.
  - ``TxInput.signatures`` (tuple, per-input, in witness order) is the
    structured form; ``TxInput.witness`` (bytes) is kept as the raw
    per-input witness chunk (uint32le count + length-prefixed sigs) for
    inputs built from raw bytes. When ``signatures`` is non-empty it
    takes precedence; otherwise ``witness`` is parsed.
  - ``TxOutput.payload`` holds the 32-byte address digest for payment
    outputs, the 32-byte root for 0xC1, and the full payload (without
    type byte / length prefix) for data outputs (0xB1/0xB2/0xB3/0xB4/
    0xB5). ``amount_qunit`` is meaningful only for payment outputs
    (data outputs must carry 0).
  - ``TxInput`` carries no amount: input amounts live in the spent
    outputs (UTXO state). See ``spent_outputs`` / ``input_amounts``.

Signature messages (draft §2.2 item 2 — note the two shapes):
  - 0x01: ctx ``QAM/v6/tx``, M = ctx || 0x00 || fingerprint || tx_body.
  - 0x04: ctx ``QAM/v7/dual-tx``, M_dual = ctx || 0x00 || fingerprint
    || tx_body; BOTH signatures over the SAME M_dual, verified by a
    direct call to ``crypto.keys.verify_dual_tx`` (R-DUAL-04, F278 —
    the injection point is converged here, per MODULE.md).
  - 0x02: ctx ``QAM/v6/cold-tx``, M = fingerprint || tx_body (no ctx
    prefix inside M). 0x07: ctx ``QAM/v7/hot-slh-tx``, same M shape.
  - Single-sig paths use the injected ``verify_sig`` when given
    (``(ctx, message, public_key, signature) -> bool``); when
    ``verify_sig is None`` they default to ``crypto.keys.verify``.
    The 0x04 path always calls ``crypto.keys.verify_dual_tx`` directly.

UTXO honesty (Stage 3 boundary): the input address type must equal the
type byte stored in the spent output, and the recomputed address digest
must match the spent output's digest — but this lane has no UTXO module.
``verify_transaction`` therefore accepts an optional ``spent_outputs``
mapping ``(prev_txid, prev_index) -> type_byte`` (task-specified shape)
whose values may also be ``(amount_qunit, type_byte)`` or
``(amount_qunit, type_byte, address_digest)`` tuples. When the mapping
is ``None`` the type/digest checks are SKIPPED and the result ``reason``
says so (``type-consistency skipped (no UTXO state, Stage 3)``); nothing
is pretended to have been checked. Fee balance likewise needs input
amounts (``input_amounts`` tuple aligned with inputs, or amounts inside
``spent_outputs`` tuples); without them the fee-balance check is skipped
and noted. R-FREEZE is not executed here (see :mod:`rfreeze`).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Callable

from qam_node import config

_STAGE2_NOTE = "Stage 2 implemented (lane 1)"

# Signature-verification injection: (ctx, message, public_key, signature).
VerifySig = Callable[[bytes, bytes, bytes, bytes], bool]

# Address types (draft §2.1/§2.2 item 4).
ADDR_ML = 0x01
ADDR_SLH_COLD = 0x02
ADDR_DUAL = 0x04
ADDR_SLH_HOT = 0x07
ADDR_VERSIONED = 0x08
ADDR_COINBASE_TAG = 0x00
PAYMENT_TYPES = (ADDR_ML, ADDR_SLH_COLD, ADDR_DUAL, ADDR_SLH_HOT, ADDR_VERSIONED)

# Output tags (draft §2.1 output sum type).
TAG_BIND = 0xB1
TAG_WITHDRAW = 0xB2
TAG_ANNOUNCE = 0xB3
TAG_ROTATE = 0xB4
TAG_REVOKE = 0xB5
TAG_WTXID_COMMIT = 0xC1

# Exact data-output payload sizes (draft §2.1; totals include the 1-byte
# tag + 4-byte length prefix, payloads exclude them).
BIND_PAYLOAD_LEN = 5_297
WITHDRAW_PAYLOAD_DUAL = 32_545
WITHDRAW_PAYLOAD_SINGLE = 32_681
ANNOUNCE_PAYLOAD_TX_DUAL = 32_664
ANNOUNCE_PAYLOAD_TLS_DUAL = 32_632
ANNOUNCE_PAYLOAD_TX_SINGLE = 32_800
ANNOUNCE_PAYLOAD_TLS_SINGLE = 32_768
ROTATE_PAYLOAD_LEN = 65
REVOKE_PAYLOAD_SINGLE = 16_329
REVOKE_PAYLOAD_DUAL = 32_553

# Signature / public-key sizes (FIPS 204/205; config re-exports).
SIG_LEN_ML = config.ML_DSA_65_SIGNATURE_BYTES  # 3,309
SIG_LEN_SLH = config.SLH_DSA_SHAKE_192S_SIGNATURE_BYTES  # 16,224
PK_LEN_ML = 1_952
PK_LEN_SLH = 48

# Fee (draft §1.5/§2.1): fee_qunit = 100_000 + size_bytes * 100
# (0.001 QAM base + 0.001 QAM/KB; size includes witness).
FEE_BASE_QUNIT = 100_000
FEE_PER_BYTE_QUNIT = 100

# ctx strings (draft §2.2 item 2).
CTX_TX = b"QAM/v6/tx"
CTX_DUAL_TX = b"QAM/v7/dual-tx"
CTX_COLD_TX = b"QAM/v6/cold-tx"
CTX_HOT_SLH_TX = b"QAM/v7/hot-slh-tx"


@dataclass(frozen=True)
class TxInput:
    """Transaction input (draft §2.1).

    ``addr_type`` is the address type of the spent output (must equal the
    type byte stored in that output); ``pubkeys`` holds the public key(s)
    shown at spend time (1 for 0x01/0x02/0x07, 2 for 0x04 with ML first).
    Coinbase inputs use ``addr_type == 0x00`` with exactly one pubkey
    entry (empty bytes for the genesis block, the miner key otherwise).
    ``coinbase_height`` is the F313 (v7.21) height commitment: for a
    non-genesis coinbase input it is serialized as uint64le immediately
    after the miner public key and must equal the block height; the
    genesis coinbase (empty pubkey) carries no height field and must
    have ``coinbase_height == 0``. Non-coinbase inputs must carry 0
    (the field is not serialized for them).
    """

    prev_txid: bytes  # 32 bytes
    prev_index: int
    witness: bytes = b""  # raw per-input witness chunk (see module docstring)
    addr_type: int = ADDR_ML
    pubkeys: tuple[bytes, ...] = ()
    signatures: tuple[bytes, ...] = ()
    coinbase_height: int = 0  # F313 height commitment (coinbase only)


@dataclass(frozen=True)
class TxOutput:
    """Transaction output (draft §2.1 output sum type).

    ``payload``: 32-byte address digest (payment), 32-byte root (0xC1),
    or full data payload (0xB1/0xB2/0xB3/0xB4/0xB5). ``amount_qunit``
    is meaningful only for payment outputs; data outputs must be 0.
    """

    type_byte: int
    amount_qunit: int  # qunit; 1 QAM = 100,000,000 qunit
    payload: bytes = b""


@dataclass(frozen=True)
class Transaction:
    """Transaction (draft §2.1 / §3.2 serialization).

    ``txid`` is empty when not yet computed; :func:`compute_txid` over
    :func:`serialize_tx_body` fills it (F142 unified rule — txid preimage
    is NOT the signed message M).
    """

    version: int
    inputs: tuple[TxInput, ...]
    outputs: tuple[TxOutput, ...]
    txid: bytes = b""  # 32 bytes; empty = not computed


@dataclass(frozen=True)
class TxValidationResult:
    """Transaction validation result. ``valid`` False => ``reason`` names
    the violated draft rule. When valid but a check was skipped for lack
    of UTXO state, ``reason`` carries the skip note (never empty-silent).
    ``fee_qunit`` is the actual fee paid (inputs - payment outputs) when
    input amounts are known, else the required minimum fee.
    ``fee_checked`` tells callers (block validation) whether the
    fee-balance check really ran.
    """

    valid: bool
    reason: str = ""
    fee_qunit: int = 0
    fee_checked: bool = False


def compute_txid(tx_body: bytes, chain_fingerprint: bytes,
                 ctx: bytes = b"QAM/v6/txid") -> bytes:
    """txid = SHA3-256(ctx || 0x00 || chain_fingerprint || tx_body)
    (§2.2, F142 unified rule; ctx is a hash domain label, NOT a
    signature ctx)."""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    return hashlib.sha3_256(ctx + b"\x00" + chain_fingerprint + tx_body).digest()


def _serialize_input(inp: TxInput) -> bytes:
    out = inp.prev_txid + struct.pack("<I", inp.prev_index) + bytes([inp.addr_type])
    for pk in inp.pubkeys:
        out += struct.pack("<I", len(pk)) + pk
    if inp.addr_type == ADDR_COINBASE_TAG and inp.pubkeys != (b"",):
        # F313 (v7.21): non-genesis coinbase inputs commit to the block
        # height as uint64le immediately after the miner public key
        # (8 B, no length prefix), before the output count. The genesis
        # coinbase (single empty pubkey) has no height field: its input
        # stays exactly 41 B (draft §1.2/A.5 unchanged). The height is
        # inside tx_body, so both the coinbase signature message and
        # the txid commit to it; identical empty-block coinbases from
        # one miner at different heights can no longer collide.
        if not 0 <= inp.coinbase_height < 2**64:
            raise ValueError("coinbase_height must fit uint64")
        out += struct.pack("<Q", inp.coinbase_height)
    return out


def _serialize_output(out: TxOutput) -> bytes:
    if out.type_byte in PAYMENT_TYPES:
        if len(out.payload) != 32:
            raise ValueError("payment output payload must be 32-byte digest")
        return bytes([out.type_byte]) + out.payload + struct.pack("<Q", out.amount_qunit)
    if out.type_byte == TAG_WTXID_COMMIT:
        if len(out.payload) != 32:
            raise ValueError("0xC1 output payload must be 32-byte root")
        return bytes([out.type_byte]) + out.payload
    # Data outputs: tag || uint32le(payload length) || payload.
    return bytes([out.type_byte]) + struct.pack("<I", len(out.payload)) + out.payload


def serialize_tx_body(tx: Transaction) -> bytes:
    """Canonical tx_body (draft §2.1): version uint32le || input count
    uint32le || inputs || output count uint32le || outputs."""
    body = struct.pack("<I", tx.version) + struct.pack("<I", len(tx.inputs))
    for inp in tx.inputs:
        body += _serialize_input(inp)
    body += struct.pack("<I", len(tx.outputs))
    for out in tx.outputs:
        body += _serialize_output(out)
    return body


def _parse_witness_chunk(chunk: bytes) -> tuple[bytes, ...]:
    """Parse one input's witness chunk: uint32le count || per-signature
    uint32le length + bytes. Raises ValueError on any truncation/trailing
    bytes (non-canonical witness)."""
    if len(chunk) < 4:
        raise ValueError("witness chunk shorter than 4-byte count")
    (count,) = struct.unpack_from("<I", chunk, 0)
    off = 4
    sigs: list[bytes] = []
    for _ in range(count):
        if off + 4 > len(chunk):
            raise ValueError("witness signature length prefix truncated")
        (n,) = struct.unpack_from("<I", chunk, off)
        off += 4
        if off + n > len(chunk):
            raise ValueError("witness signature truncated")
        sigs.append(chunk[off:off + n])
        off += n
    if off != len(chunk):
        raise ValueError("witness chunk has trailing bytes")
    return tuple(sigs)


def input_signatures(inp: TxInput) -> tuple[bytes, ...]:
    """Signatures for one input: structured ``signatures`` first, else
    the raw ``witness`` chunk parsed (raises ValueError if malformed)."""
    if inp.signatures:
        return tuple(inp.signatures)
    if inp.witness:
        return _parse_witness_chunk(inp.witness)
    return ()


def serialize_witness(tx: Transaction) -> bytes:
    """Canonical witness (draft §2.1): per input, in input order:
    uint32le signature count || per-signature uint32le length + bytes."""
    out = b""
    for inp in tx.inputs:
        sigs = input_signatures(inp)
        out += struct.pack("<I", len(sigs))
        for sig in sigs:
            out += struct.pack("<I", len(sig)) + sig
    return out


def compute_wtxid(tx: Transaction, chain_fingerprint: bytes) -> bytes:
    """wtxid = SHA3-256("QAM/v7/wtxid" || 0x00 || fingerprint || tx_body
    || witness) (draft §2.1, F101). Coinbase is NOT computed here — its
    wtxid is fixed to 32 zero bytes (callers must special-case it)."""
    if len(chain_fingerprint) != 32:
        raise ValueError("chain_fingerprint must be 32 bytes")
    return hashlib.sha3_256(
        b"QAM/v7/wtxid" + b"\x00" + chain_fingerprint
        + serialize_tx_body(tx) + serialize_witness(tx)).digest()


def tx_size_bytes(tx: Transaction) -> int:
    """Transaction size = len(tx_body) + len(witness) (§2.1)."""
    return len(serialize_tx_body(tx)) + len(serialize_witness(tx))


def required_fee_qunit(tx: Transaction) -> int:
    """Minimum fee (draft §1.5): 100_000 + size_bytes * 100 qunit."""
    return FEE_BASE_QUNIT + tx_size_bytes(tx) * FEE_PER_BYTE_QUNIT


# ---------------------------------------------------------------------------
# helpers

def _expected_sig_lengths(addr_type: int) -> tuple[int, ...] | None:
    if addr_type in (ADDR_ML,):
        return (SIG_LEN_ML,)
    if addr_type in (ADDR_SLH_COLD, ADDR_SLH_HOT):
        return (SIG_LEN_SLH,)
    if addr_type == ADDR_DUAL:
        return (SIG_LEN_ML, SIG_LEN_SLH)
    return None


def _expected_sig_lengths_08(logic_id: int) -> tuple[int, ...] | None:
    """Witness signature lengths for a 0x08 input (registry F223):
    0x0001 ML single (3,309), 0x0002 SLH single (16,224),
    0x0003 dual (3,309, 16,224). Unknown logic -> None."""
    if logic_id == 0x0001:
        return (SIG_LEN_ML,)
    if logic_id == 0x0002:
        return (SIG_LEN_SLH,)
    if logic_id == 0x0003:
        return (SIG_LEN_ML, SIG_LEN_SLH)
    return None


def _versioned_logic_id(versioned_inputs, i: int) -> int | None:
    """logic_id for a 0x08 input (caller-injected mapping), or None."""
    if versioned_inputs is None:
        return None
    logic_id = versioned_inputs.get(i)
    return logic_id if isinstance(logic_id, int) else None


def _expected_pk_lengths(addr_type: int) -> tuple[int, ...] | None:
    if addr_type == ADDR_ML:
        return (PK_LEN_ML,)
    if addr_type in (ADDR_SLH_COLD, ADDR_SLH_HOT):
        return (PK_LEN_SLH,)
    if addr_type == ADDR_DUAL:
        return (PK_LEN_ML, PK_LEN_SLH)
    return None


def _default_verify_sig(ctx: bytes, message: bytes, public_key: bytes,
                        signature: bytes) -> bool:
    """Default single-sig verifier via crypto.keys (alg from ctx)."""
    from qam_node.crypto import keys

    if ctx in (CTX_TX,):
        alg = keys.ALG_ML_DSA_65
    elif ctx in (CTX_COLD_TX, CTX_HOT_SLH_TX):
        alg = keys.ALG_SLH_DSA_SHAKE_192S
    else:  # pragma: no cover - internal guard
        raise ValueError(f"no default verifier for ctx {ctx!r}")
    try:
        return bool(keys.verify(alg, public_key, message, signature, ctx))
    except ValueError:
        return False


def _spent_entry(spent_outputs, prev_txid: bytes, prev_index: int):
    """Normalise one spent-output entry to (amount|None, type|None,
    digest|None). Accepts int (type only), (amount, type), or
    (amount, type, digest)."""
    if spent_outputs is None:
        return None, None, None
    entry = spent_outputs.get((prev_txid, prev_index))
    if entry is None:
        return None, None, None
    if isinstance(entry, int):
        return None, entry, None
    if isinstance(entry, tuple) and len(entry) == 2:
        return entry[0], entry[1], None
    if isinstance(entry, tuple) and len(entry) == 3:
        return entry[0], entry[1], entry[2]
    raise ValueError("spent_outputs values must be int or 2/3-tuples")


def _validate_outputs(tx: Transaction, *, is_coinbase: bool,
                      height: int | None = None,
                      activation_heights: dict[int, int] | None = None,
                      versioned_outputs: dict[int, int] | None = None
                      ) -> str | None:
    """Output sum-type checks (draft §2.1). Returns a reason or None.

    0x08 payment outputs (Stage 4 lane 2): the payload must be the
    32-byte address digest, and the output's logic must be activated
    at ``height`` per the registry (activation heights come from
    injected L2 announcements — see
    :mod:`qam_node.validation.migration`). Without ``height`` or
    without a ``versioned_outputs`` entry for the output, the output
    fails closed (the pre-Stage-4 behaviour is preserved).
    """
    n_rotate = 0
    n_revoke = 0
    for out_i, out in enumerate(tx.outputs):
        t = out.type_byte
        if t in PAYMENT_TYPES:
            if t == ADDR_VERSIONED:
                if len(out.payload) != 32:
                    return ("0x08 payment output payload must be the "
                            f"32-byte address digest, got {len(out.payload)}")
                if out.amount_qunit < 0:
                    return "payment output amount must be >= 0"
                logic_id = (versioned_outputs or {}).get(out_i)
                if logic_id is None:
                    return ("0x08 payment output invalid: no logic_id "
                            "for this output (versioned_outputs) — "
                            "fail closed")
                if height is None:
                    return ("0x08 payment output invalid: no height "
                            "supplied — activation cannot be checked "
                            "(fail closed)")
                from qam_node.validation import registry as _reg
                chk = _reg.check_logic(
                    logic_id, height, activation_heights=activation_heights)
                if not chk.valid:
                    return (f"0x08 payment output invalid: {chk.reason}")
                continue
            if len(out.payload) != 32:
                return f"payment output payload must be 32 bytes, got {len(out.payload)}"
            if out.amount_qunit < 0:
                return "payment output amount must be >= 0"
            continue
        if t == TAG_WTXID_COMMIT:
            if not is_coinbase:
                return "0xC1 output only allowed in coinbase"
            if len(out.payload) != 32:
                return "0xC1 output payload must be 32-byte root"
            if out.amount_qunit != 0:
                return "0xC1 output amount must be 0"
            continue
        # Data outputs: amount must be 0 (no amount field on the wire).
        if out.amount_qunit != 0:
            return f"data output 0x{t:02X} amount must be 0"
        if is_coinbase:
            return f"coinbase must not contain 0x{t:02X} output"
        if t == TAG_BIND:
            if len(out.payload) != BIND_PAYLOAD_LEN:
                return (f"OP_BIND payload must be {BIND_PAYLOAD_LEN} B, "
                        f"got {len(out.payload)}")
            (pk_len,) = struct.unpack_from("<I", out.payload, 0)
            if pk_len != PK_LEN_ML:
                return "OP_BIND payload must start with uint32le(1952)"
        elif t == TAG_WITHDRAW:
            if len(out.payload) not in (WITHDRAW_PAYLOAD_DUAL, WITHDRAW_PAYLOAD_SINGLE):
                return (f"OP_WITHDRAW payload must be {WITHDRAW_PAYLOAD_DUAL} or "
                        f"{WITHDRAW_PAYLOAD_SINGLE} B, got {len(out.payload)}")
            want_count = 2 if len(out.payload) == WITHDRAW_PAYLOAD_DUAL else 1
            if out.payload[96] != want_count:
                return "OP_WITHDRAW sig_count byte inconsistent with payload length"
        elif t == TAG_ANNOUNCE:
            if len(out.payload) not in (ANNOUNCE_PAYLOAD_TX_DUAL,
                                        ANNOUNCE_PAYLOAD_TLS_DUAL,
                                        ANNOUNCE_PAYLOAD_TX_SINGLE,
                                        ANNOUNCE_PAYLOAD_TLS_SINGLE):
                return (f"OP_ANNOUNCE payload length {len(out.payload)} "
                        "is not a valid dual/single size")
            layer = out.payload[0]
            count = out.payload[1]
            expect = {(0x01, ANNOUNCE_PAYLOAD_TX_DUAL): 2,
                      (0x01, ANNOUNCE_PAYLOAD_TX_SINGLE): 1,
                      (0x02, ANNOUNCE_PAYLOAD_TLS_DUAL): 2,
                      (0x02, ANNOUNCE_PAYLOAD_TLS_SINGLE): 1}
            if expect.get((layer, len(out.payload))) != count:
                return "OP_ANNOUNCE layer/sig_count inconsistent with payload length"
        elif t == TAG_ROTATE:
            n_rotate += 1
            if n_rotate > 1:
                return "at most 1 OP_ROTATE output per transaction"
            if len(out.payload) != ROTATE_PAYLOAD_LEN:
                return (f"OP_ROTATE payload must be {ROTATE_PAYLOAD_LEN} B, "
                        f"got {len(out.payload)}")
            if out.payload[0] not in (0x00, 0x01, 0x02):
                return "OP_ROTATE phase must be 0x00/0x01/0x02"
        elif t == TAG_REVOKE:
            n_revoke += 1
            if n_revoke > 1:
                return "at most 1 OP_REVOKE output per transaction"
            if len(out.payload) not in (REVOKE_PAYLOAD_SINGLE, REVOKE_PAYLOAD_DUAL):
                return (f"OP_REVOKE payload must be {REVOKE_PAYLOAD_SINGLE} or "
                        f"{REVOKE_PAYLOAD_DUAL} B, got {len(out.payload)}")
            want_count = 1 if len(out.payload) == REVOKE_PAYLOAD_SINGLE else 2
            if out.payload[104] != want_count:
                return "OP_REVOKE sig_count byte inconsistent with payload length"
        else:
            return f"illegal output type byte 0x{t:02X}: transaction invalid"
    return None


def input_owner_digests(
    tx: Transaction,
    versioned_inputs: dict[int, int] | None = None,
) -> set[bytes]:
    """Derive the 32-byte owner address digests of all non-coinbase inputs.

    Used by OP_ROTATE ownership validation (preventing an unauthenticated
    third party from freezing a victim address via phase 0x00/0x01/0x02).
    """
    from qam_node.crypto import address as _address

    digests: set[bytes] = set()
    for i, inp in enumerate(tx.inputs):
        if inp.addr_type == ADDR_COINBASE_TAG:
            continue
        try:
            if inp.addr_type == ADDR_DUAL and len(inp.pubkeys) == 2:
                digests.add(_address.address_digest_04(
                    inp.pubkeys[0], inp.pubkeys[1]))
            elif inp.addr_type == ADDR_VERSIONED and len(inp.pubkeys) == 1:
                logic_id = _versioned_logic_id(versioned_inputs, i)
                if logic_id is not None:
                    from qam_node.validation import registry as _reg08
                    digests.add(_reg08.address_digest_08(
                        logic_id, inp.pubkeys[0]))
            elif len(inp.pubkeys) == 1:
                digests.add(_address.address_digest(
                    inp.addr_type, inp.pubkeys[0]))
        except ValueError:
            continue
    return digests


# ---------------------------------------------------------------------------

def verify_transaction(
    tx: Transaction,
    chain_fingerprint: bytes,
    verify_sig: VerifySig | None = None,
    *,
    is_coinbase: bool = False,
    spent_outputs: dict | None = None,
    input_amounts: tuple[int, ...] | None = None,
    height: int | None = None,
    activation_heights: dict[int, int] | None = None,
    versioned_inputs: dict[int, int] | None = None,
    versioned_outputs: dict[int, int] | None = None,
) -> TxValidationResult:
    """Transaction validation (draft §2.1/§2.2): structure -> witness ->
    signatures -> output sum type -> fee conservation.

    ``is_coinbase=True``: coinbase shape + output rules only (no fee
    check, no signature verification — the coinbase signature matrix
    lives in :mod:`qam_node.validation.coinbase`, which reuses
    ``crypto.keys.coinbase_matrix_accept``).
    R-FREEZE is NOT executed here; callers must call
    :func:`qam_node.consensus.rfreeze.enforce_rfreeze` (coinbase exempt).
    When ``verify_sig is None``, single-sig paths default to
    ``crypto.keys.verify``; the 0x04 path always calls
    ``crypto.keys.verify_dual_tx`` directly (R-DUAL-04).

    0x08 versioned addresses (Stage 4 lane 2, F223/F225): a 0x08 input
    or output is only valid when the caller supplies the logic_id for
    it (``versioned_inputs`` / ``versioned_outputs``, keyed by input /
    output index) AND the height at which the transaction is evaluated
    (``height``) AND the L2 activation heights
    (``activation_heights``, from injected L2 announcements — see
    :mod:`qam_node.validation.migration`). Any of the three missing
    fails closed for that 0x08 input/output. The 0x08 input carries
    its key_material as a single pubkey blob (1,952 / 48 / 2,000 B
    per the registry); the digest is
    ``registry.address_digest_08``; the signature ctx follows the
    equivalent legacy type (0x0001 -> QAM/v6/tx, 0x0002 ->
    QAM/v7/hot-slh-tx, 0x0003 -> QAM/v7/dual-tx via verify_dual_tx).
    """
    notes: list[str] = []

    def fail(reason: str) -> TxValidationResult:
        return TxValidationResult(False, reason)

    # --- structure ------------------------------------------------------
    if tx.version != 1:
        return fail(f"version must be 1, got {tx.version}")
    if len(tx.inputs) < 1:
        return fail("transaction must have >= 1 input")
    if len(tx.outputs) < 1:
        return fail("transaction must have >= 1 output")
    if len(chain_fingerprint) != 32:
        return fail("chain_fingerprint must be 32 bytes")

    if is_coinbase:
        if len(tx.inputs) != 1:
            return fail("coinbase must have exactly 1 input")
        inp0 = tx.inputs[0]
        if inp0.prev_txid != bytes(32) or inp0.prev_index != 0xFFFFFFFF:
            return fail("coinbase input must be zero prev txid + 0xFFFFFFFF")
        if inp0.addr_type != ADDR_COINBASE_TAG:
            return fail("coinbase input tag must be 0x00")
        # F313: the committed height itself is checked against the
        # block height in validation.coinbase (this function does not
        # always know the height); here only the field's shape.
        if inp0.coinbase_height < 0:
            return fail("coinbase_height must be >= 0 (F313)")
        if inp0.pubkeys == (b"",) and inp0.coinbase_height != 0:
            return fail("genesis coinbase carries no height field; "
                        "coinbase_height must be 0 (F313)")
    else:
        for i, inp in enumerate(tx.inputs):
            if len(inp.prev_txid) != 32:
                return fail(f"input {i}: prev_txid must be 32 bytes")
            if inp.addr_type == ADDR_COINBASE_TAG:
                return fail(f"input {i}: tag 0x00 only allowed in coinbase")
            if inp.coinbase_height != 0:
                return fail(f"input {i}: coinbase_height only allowed "
                            "in coinbase (F313)")

    # --- outputs (sum type) ---------------------------------------------
    err = _validate_outputs(tx, is_coinbase=is_coinbase, height=height,
                            activation_heights=activation_heights,
                            versioned_outputs=versioned_outputs)
    if err is not None:
        return fail(err)
    if is_coinbase:
        # No fee check, no signature verification here (see docstring).
        return TxValidationResult(True, "", 0, False)

    # --- serialization (needed for M / txid / size) ----------------------
    try:
        tx_body = serialize_tx_body(tx)
        witness = serialize_witness(tx)
    except ValueError as e:
        return fail(f"serialization failed: {e}")
    size = len(tx_body) + len(witness)
    min_fee = FEE_BASE_QUNIT + size * FEE_PER_BYTE_QUNIT

    # --- per-input: pubkeys, witness, signatures, UTXO consistency -------
    from qam_node.crypto import address as _address

    input_sum = 0
    amounts_known = True
    type_checked = spent_outputs is not None
    digest_checked_any = False
    for i, inp in enumerate(tx.inputs):
        logic_id_08: int | None = None
        if inp.addr_type == ADDR_VERSIONED:
            # 0x08: logic comes from the caller-injected mapping; the
            # registry fixes key_material length and signature lengths.
            from qam_node.validation import registry as _reg08
            logic_id_08 = _versioned_logic_id(versioned_inputs, i)
            if logic_id_08 is None:
                return fail(
                    f"input {i}: 0x08 input needs a logic_id "
                    "(versioned_inputs) — fail closed")
            if logic_id_08 not in _reg08.KEY_MATERIAL_LEN:
                return fail(
                    f"input {i}: unknown 0x08 logic_id 0x{logic_id_08:04X}")
            want_pks = (_reg08.KEY_MATERIAL_LEN[logic_id_08],)
            want_sigs = _expected_sig_lengths_08(logic_id_08)
        else:
            want_pks = _expected_pk_lengths(inp.addr_type)
            want_sigs = _expected_sig_lengths(inp.addr_type)
        if want_pks is None:
            return fail(f"input {i}: unknown address type 0x{inp.addr_type:02X}")
        if tuple(len(p) for p in inp.pubkeys) != want_pks:
            return fail(
                f"input {i}: public-key lengths {tuple(len(p) for p in inp.pubkeys)} "
                f"do not match address type 0x{inp.addr_type:02X} "
                f"(want {want_pks})")
        try:
            sigs = input_signatures(inp)
        except ValueError as e:
            return fail(f"input {i}: malformed witness: {e}")
        if want_sigs is None or tuple(len(s) for s in sigs) != want_sigs:
            return fail(
                f"input {i}: witness signature lengths "
                f"{tuple(len(s) for s in sigs)} do not match address type "
                f"0x{inp.addr_type:02X} (want {want_sigs}); extra/missing/"
                "misordered witness items invalidate the transaction")
        # UTXO consistency (type + digest) — only when state is supplied.
        amount, spent_type, spent_digest = _spent_entry(
            spent_outputs, inp.prev_txid, inp.prev_index)
        if spent_outputs is not None:
            if spent_type is None:
                return fail(
                    f"input {i}: spent output "
                    f"({inp.prev_txid.hex()[:16]}.., {inp.prev_index}) not in "
                    "provided UTXO view")
            if spent_type != inp.addr_type:
                return fail(
                    f"input {i}: address type 0x{inp.addr_type:02X} != spent "
                    f"output type 0x{spent_type:02X}")
            if spent_digest is not None:
                digest_checked_any = True
                try:
                    if inp.addr_type == ADDR_DUAL:
                        want_digest = _address.address_digest_04(
                            inp.pubkeys[0], inp.pubkeys[1])
                    elif inp.addr_type == ADDR_VERSIONED:
                        from qam_node.validation import registry as _reg08d
                        assert logic_id_08 is not None
                        want_digest = _reg08d.address_digest_08(
                            logic_id_08, inp.pubkeys[0])
                    else:
                        want_digest = _address.address_digest(
                            inp.addr_type, inp.pubkeys[0])
                except ValueError as e:
                    return fail(f"input {i}: address digest failed: {e}")
                if want_digest != spent_digest:
                    return fail(f"input {i}: address digest mismatch")
        # Amounts for the fee check.
        if input_amounts is not None:
            if i >= len(input_amounts):
                return fail("input_amounts shorter than inputs")
            input_sum += input_amounts[i]
        elif amount is not None:
            input_sum += amount
        else:
            amounts_known = False
        # --- signature verification --------------------------------------
        if inp.addr_type == ADDR_DUAL or (
                inp.addr_type == ADDR_VERSIONED and logic_id_08 == 0x0003):
            # 0x04 and 0x08-logic-0x0003 share the dual path (R-DUAL-04);
            # a 0x08 dual input carries its key_material as one blob
            # (ML 1,952 B first, SLH 48 B last, registry order).
            from qam_node.crypto import keys as _keys

            if inp.addr_type == ADDR_VERSIONED:
                ml_pk, slh_pk = (inp.pubkeys[0][:PK_LEN_ML],
                                 inp.pubkeys[0][PK_LEN_ML:])
            else:
                ml_pk, slh_pk = inp.pubkeys[0], inp.pubkeys[1]
            try:
                ok = _keys.verify_dual_tx(
                    ml_pk, slh_pk, sigs[0], sigs[1],
                    chain_fingerprint, tx_body)
            except ValueError:
                ok = False
            if not ok:
                return fail(f"input {i}: 0x04 dual signature invalid (R-DUAL-04)")
        else:
            if inp.addr_type == ADDR_ML:
                ctx, msg = CTX_TX, CTX_TX + b"\x00" + chain_fingerprint + tx_body
            elif inp.addr_type == ADDR_SLH_COLD:
                ctx, msg = CTX_COLD_TX, chain_fingerprint + tx_body
            elif inp.addr_type == ADDR_VERSIONED and logic_id_08 == 0x0001:
                # 0x08 logic 0x0001 == 0x01 (ML single).
                ctx, msg = CTX_TX, CTX_TX + b"\x00" + chain_fingerprint + tx_body
            elif inp.addr_type == ADDR_VERSIONED and logic_id_08 == 0x0002:
                # 0x08 logic 0x0002 == 0x07 (hot SLH single).
                ctx, msg = CTX_HOT_SLH_TX, chain_fingerprint + tx_body
            else:  # ADDR_SLH_HOT
                ctx, msg = CTX_HOT_SLH_TX, chain_fingerprint + tx_body
            verifier = verify_sig if verify_sig is not None else _default_verify_sig
            try:
                ok = bool(verifier(ctx, msg, inp.pubkeys[0], sigs[0]))
            except ValueError:
                ok = False
            if not ok:
                return fail(
                    f"input {i}: signature invalid for address type "
                    f"0x{inp.addr_type:02X} (ctx {ctx.decode()})")

    # --- OP_ROTATE ownership check (P0-1: prevent arbitrary third-party freeze)
    for out in tx.outputs:
        if out.type_byte == TAG_ROTATE:
            old_digest = out.payload[1:33]
            if old_digest not in input_owner_digests(tx, versioned_inputs):
                return fail(
                    "OP_ROTATE requires a signed input proving ownership "
                    "of old_digest")

    # --- fee conservation -------------------------------------------------
    payment_out_sum = sum(
        o.amount_qunit for o in tx.outputs if o.type_byte in PAYMENT_TYPES)
    if not amounts_known:
        notes.append("fee-balance skipped (no input amounts / no UTXO state, Stage 3)")
        fee_qunit = min_fee
        fee_checked = False
    else:
        fee_qunit = input_sum - payment_out_sum
        fee_checked = True
        if fee_qunit < min_fee:
            return fail(
                f"fee conservation: inputs {input_sum} - payment outputs "
                f"{payment_out_sum} = fee {fee_qunit} < required {min_fee} "
                f"(size {size} B)")
    if not type_checked:
        notes.append("type-consistency skipped (no UTXO state, Stage 3)")
    if spent_outputs is not None and not digest_checked_any:
        notes.append("address-digest check skipped (no spent-output digest)")
    return TxValidationResult(True, "; ".join(notes), fee_qunit, fee_checked)
