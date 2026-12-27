"""Whole-block validation (F233 Stage 2, lane 1) — implemented.

Draft basis: v7.13 §2.1 (whole-block validation order, txid/wtxid Merkle
rules, fee conservation, coinbase cap), §1.3 (block reward R(h), era
halving), §1.5 (size 2 MB, 370 tx/block single-sig rounded capacity),
§3.2 (tx_root / wtxid root construction), §15.2 (R-FREEZE call point;
per-block cap of 16 announcement-class outputs), §14.4 (orphan
handling: the orphan cache itself is a later lane — this function only
flags ``orphan=True``; it does not store anything).

Check order (draft §2.1, as listed in the task): size <= 2,000,000 B ->
transaction count (<= config.MAX_TRANSACTIONS_PER_BLOCK = 370 total,
single-sig rounded capacity) -> first transaction is the coinbase and
the only coinbase -> header target == expected_target (TARGET-CHECK)
-> per-transaction validation (incl. R-FREEZE; coinbase via
:mod:`qam_node.validation.coinbase`) -> txid uniqueness (F128) ->
wtxid uniqueness (F128) -> intra-block double-spend (Stage 5 lane 1;
see :func:`_check_intra_block_double_spend`) -> tx_root recompute/compare
-> wtxid root recompute/compare -> coinbase payment total <= R(h) + sum
of this block's non-coinbase fees.

Header checks performed HERE (block level): H-HEIGHT (h = parent.h+1,
invalid otherwise) and TARGET-CHECK (header.target == expected_target).
PoW and MTP timestamp are NOT re-checked here: they live in
:func:`qam_node.consensus.header.validate_header`, which callers must
run on the header as well (the draft's §2.1 block-validation list names
only the target equality, and the skeleton's ``validate_block``
docstring lists the same steps without PoW). The two exceptions handled
here are the genesis block (parent None, h = 0 — validated via
``validate_header`` with parent None, PoW-exempt per F161) and orphans
(see below).

Orphans: ``parent is None`` and height > 0 means the parent is unknown.
Then only the minimum-PoW check runs (header hash < self-reported
target AND target <= 2**228); passing it returns ``valid=True,
orphan=True`` — the block is NOT counted in chain weight, NOT
propagated, and the sender is NOT penalised as invalid (F110/F136).
The caller owns the orphan cache (1,000 blocks / TTL 600 s / global
2,000,000,000 B / 100 per peer) and must re-validate fully (including
:func:`header.validate_header`) when the parent arrives.

UTXO honesty (Stage 3 boundary): this function takes the same optional
``spent_outputs`` mapping as :func:`transaction.verify_transaction`
and passes it through. When it is ``None``, type-consistency and
balance checks are skipped inside transaction validation, the coinbase
cap check is skipped (fees unknown), and the result ``reason`` says so.
UTXO state updates are NOT part of this stage.

When ``spent_outputs`` IS supplied, per-transaction validation sees an
EVOLVING view (Stage 5 lane 1): the pre-block view plus the payment
outputs created by earlier transactions in this block (coinbase first,
then each transaction in order). Without this, a later transaction
spending an output created earlier in the same block — allowed by the
draft and by ``utxo.apply`` R3 — would fail "not in provided UTXO
view", so ``apply_validated_block`` would reject a block that
``apply_block_to_utxo`` accepts. The view is additive only (spent keys
are NOT removed): double-spends are rejected by
:func:`_check_intra_block_double_spend`, with its own explicit reason,
not by a confusing "not in view" failure. The caller's mapping is
copied, never mutated.

Intra-block double-spend (Stage 5 lane 1 ruling): the check needs NO
UTXO state — it only compares input keys inside the block — so it runs
even when ``spent_outputs`` is ``None``. Two different transactions in
the same block must not spend the same UTXO, and one transaction must
not spend the same UTXO twice. A later transaction MAY spend an output
created by an earlier transaction in the same block (Bitcoin-shaped,
draft does not forbid it; the apply layer's R3 allows it too) — the
check distinguishes the two by tracking which keys this block itself
created. The draft states the outcome in §15.2 (rotation race
subsection: "同一 UTXO 在同一有效块内只能花一次，后一笔无效")
but §2.1/§3.2 carry no explicit intra-block double-spend rule in the
whole-block validation list — that gap is a v7.15 candidate, not a
silent edit (see STAGE5-LANE1-REPORT.md). The apply layer's phase-one
KeyError (``utxo.apply`` R5) remains as defence in depth for blocks
that reach it unvalidated; it is not the validation rule.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from qam_node import config
from qam_node.consensus.header import (
    BlockHeader,
    header_hash,
    serialize_header,
    validate_header,
    verify_header_target,
)
from qam_node.consensus.rfreeze import RFreezeViolation, enforce_rfreeze
from qam_node.consensus.transaction import (
    ADDR_COINBASE_TAG,
    PAYMENT_TYPES,
    Transaction,
    TxValidationResult,
    VerifySig,
    compute_txid,
    compute_wtxid,
    serialize_tx_body,
    serialize_witness,
    verify_transaction,
)
from qam_node.validation.coinbase import validate_coinbase_detailed

# Announcement-class outputs (draft §2.1/F284): at most 16 per block.
ANNOUNCE_CLASS_TAGS = (0xB2, 0xB3, 0xB5)
MAX_ANNOUNCE_OUTPUTS_PER_BLOCK = config.MAX_ANNOUNCE_OUTPUTS_PER_BLOCK


@dataclass(frozen=True)
class Block:
    """Block (draft §3.2): header + transaction list."""

    header: BlockHeader
    transactions: tuple[Transaction, ...]  # [0] must be the coinbase
    raw_size_bytes: int = 0  # serialized size; must be <= 2,000,000 B


@dataclass(frozen=True)
class BlockValidationResult:
    """Whole-block validation result. ``valid`` False => ``reason`` names
    the violated draft rule. ``orphan`` True => parent unknown, minimum
    PoW passed, caller-owned orphan cache (not chain weight)."""

    valid: bool
    reason: str = ""
    orphan: bool = False  # True = parent unknown for now, into orphan cache


def _check_intra_block_double_spend(block: Block,
                                     txids: list[bytes]) -> str | None:
    """Intra-block double-spend check (Stage 5 lane 1).

    Ruling (see module docstring; full text in STAGE5-LANE1-REPORT.md):
    a UTXO may be spent at most once inside one valid block. Two cases
    are rejected, with distinct reasons:

    * two DIFFERENT transactions spending the same pre-existing UTXO;
    * one transaction spending the same UTXO twice (its two inputs name
      the same ``(prev_txid, prev_index)``) — ``verify_transaction``
      does not check this on its own, so the block layer must.

    Allowed: a later transaction spending a payment output created by an
    earlier transaction in the SAME block (Bitcoin-shaped; the draft
    does not forbid it and ``utxo.apply`` R3 allows it). The check
    tracks ``created`` keys (payment outputs only — data outputs never
    enter the UTXO set, draft §2.1) in block order and ``spent`` keys
    with their first spender, so a second spend of an intra-block
    created output is still rejected, with a reason that names its
    creator. Spending the block's OWN coinbase output later in the same
    block is permitted by this check in principle (matching apply R3)
    but is unconstructible in practice: the coinbase txid feeds the
    spender's tx_body while the coinbase body commits to the spender's
    wtxid — a SHA3 fixed point — so no positive test covers it.

    The check needs no UTXO state (it only compares keys inside the
    block), so it runs whether or not ``spent_outputs`` was supplied;
    existence of a spent key is the per-transaction check's job
    (``verify_transaction`` fails an input missing from the supplied
    view; without a view, existence is unverifiable by design — the
    ghost-UTXO case — and is NOT what this check decides).

    Placement in ``validate_block``: AFTER txid/wtxid uniqueness
    (F128). A pair of transactions with the same tx_body (same inputs,
    different witness) is a duplicate-txid block first and must keep
    reporting "duplicate txid", not "intra-block double-spend".
    Returns a failure reason, or None when the block passes.
    """
    # created: (txid, index) -> creator tx index, for payment outputs
    # created by earlier transactions in this block (coinbase included).
    created: dict[tuple[bytes, int], int] = {}
    # spent: (prev_txid, prev_index) -> (first spender tx index, input index).
    spent: dict[tuple[bytes, int], tuple[int, int]] = {}
    for tx_idx, tx in enumerate(block.transactions):
        if tx_idx != 0:
            for inp_idx, inp in enumerate(tx.inputs):
                key = (inp.prev_txid, inp.prev_index)
                first = spent.get(key)
                if first is not None:
                    first_tx, _first_inp = first
                    if first_tx == tx_idx:
                        return (
                            "intra-block double-spend: transaction "
                            f"{tx_idx} spends UTXO txid={key[0].hex()} "
                            f"index={key[1]} twice in the same transaction")
                    creator = created.get(key)
                    if creator is not None:
                        return (
                            "intra-block double-spend: UTXO "
                            f"txid={key[0].hex()} index={key[1]} created by "
                            f"transaction {creator} in this block and spent "
                            f"by both transaction {first_tx} and transaction "
                            f"{tx_idx}")
                    return (
                        "intra-block double-spend: UTXO "
                        f"txid={key[0].hex()} index={key[1]} spent by both "
                        f"transaction {first_tx} and transaction {tx_idx} "
                        "in the same block")
                spent[key] = (tx_idx, inp_idx)
        for out_idx, out in enumerate(tx.outputs):
            if out.type_byte in PAYMENT_TYPES:
                created[(txids[tx_idx], out_idx)] = tx_idx
    return None


def block_reward_qunit(height: int) -> int:
    """Block reward R(h) in qunit (draft §1.3).

    ``era = floor(height / 4,200,000)``; ``R = floor(250,000,000 / 2**era)``
    (integer division = right shift by ``era``). Genesis (h = 0) pays 0
    by rule, not by the era formula (which would give R(0)). Era 28+
    pays 0.
    """
    if height == 0:
        return 0
    era = height // config.ERA_BLOCKS
    return config.INITIAL_BLOCK_REWARD_QUNIT >> era


def _merkle_root(leaves: list[bytes], leaf_label: bytes, node_label: bytes,
                 chain_fingerprint: bytes) -> bytes:
    """Bitcoin-style Merkle root: leaf = SHA3-256(label || 0x00 || fp ||
    item); node = SHA3-256(label || 0x00 || fp || left || right); odd
    leaf duplicated; single leaf => root is that leaf."""
    level = [
        hashlib.sha3_256(leaf_label + b"\x00" + chain_fingerprint + leaf).digest()
        for leaf in leaves
    ]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha3_256(
                node_label + b"\x00" + chain_fingerprint + left + right).digest())
        level = nxt
    return level[0]


def compute_tx_root(txids: list[bytes],
                    chain_fingerprint: bytes) -> bytes:
    """tx_root over txids in block order (draft §3.2)."""
    return _merkle_root(txids, b"QAM/v7/txid-leaf", b"QAM/v7/txid-node",
                        chain_fingerprint)


def compute_wtxid_root(wtxids: list[bytes],
                       chain_fingerprint: bytes) -> bytes:
    """wtxid root over wtxids in block order (draft §2.1, F101).
    The coinbase wtxid is fixed to 32 zero bytes — callers pass it as
    the first element."""
    return _merkle_root(wtxids, b"QAM/v7/wtxid-leaf", b"QAM/v7/wtxid-node",
                        chain_fingerprint)


def _is_coinbase_shaped(tx: Transaction) -> bool:
    return (len(tx.inputs) == 1
            and tx.inputs[0].prev_txid == bytes(32)
            and tx.inputs[0].prev_index == 0xFFFFFFFF
            and tx.inputs[0].addr_type == ADDR_COINBASE_TAG)


def _estimated_size(block: Block) -> int:
    """Block size estimate when ``raw_size_bytes`` is 0: header bytes +
    8 (nonce, not in header) + 32 (mix_hash, not in header) + sum of
    transaction sizes. Only used when the caller did not supply a size."""
    total = len(serialize_header(block.header)) + 8 + 32
    for tx in block.transactions:
        total += len(serialize_tx_body(tx)) + len(serialize_witness(tx))
    return total


def validate_block(
    block: Block,
    parent: BlockHeader | None,
    expected_target: int,
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
    *,
    verify_sig: VerifySig | None = None,
    spent_outputs: dict | None = None,
    h_end: int | None = None,
    h_start: int | None = None,
    regtest_target: int | None = None,
    rotated_dead: dict | None = None,
) -> BlockValidationResult:
    """Whole-block validation (draft §2.1, order as in the module
    docstring). ``h_end`` defaults to ``crypto.keys.H_END`` (645,120).
    NOTE: PoW and MTP timestamp are verified by
    :func:`qam_node.consensus.header.validate_header`, NOT here (except
    the orphan minimum-PoW check and the genesis PoW exemption) — see
    the module docstring for the split.

    TEST-ONLY ``regtest_target``: when not None, this function's
    TARGET-CHECK becomes ``header.target == regtest_target`` (skipping
    the h <= 60 frozen value and the 2**228 cap), the orphan path's
    target cap becomes ``regtest_target``, and the genesis header check
    is forwarded the same hook. Default None = consensus behaviour
    unchanged. Local test-network hook only, NEVER a consensus change.
    """
    from qam_node.crypto import keys as _keys

    if h_end is None:
        h_end = _keys.H_END
    if h_start is None:
        h_start = _keys.H_START

    def fail(reason: str) -> BlockValidationResult:
        return BlockValidationResult(False, reason)

    height = block.header.height

    # --- size ------------------------------------------------------------
    size = block.raw_size_bytes if block.raw_size_bytes > 0 else _estimated_size(block)
    if size > config.MAX_BLOCK_SIZE_BYTES:
        return fail(
            f"block size {size} B > MAX_BLOCK_SIZE_BYTES "
            f"{config.MAX_BLOCK_SIZE_BYTES}")

    # --- transaction count ------------------------------------------------
    if len(block.transactions) > config.MAX_TRANSACTIONS_PER_BLOCK:
        return fail(
            f"transaction count {len(block.transactions)} > "
            f"MAX_TRANSACTIONS_PER_BLOCK {config.MAX_TRANSACTIONS_PER_BLOCK}")
    if len(block.transactions) < 1:
        return fail("block must contain at least the coinbase transaction")

    # --- coinbase first and unique ----------------------------------------
    if not _is_coinbase_shaped(block.transactions[0]):
        return fail("first transaction must be the coinbase")
    for tx in block.transactions[1:]:
        if _is_coinbase_shaped(tx):
            return fail("coinbase must be the first and only coinbase transaction")
    # Genesis block: exactly one transaction (draft §1.2).
    if height == 0 and len(block.transactions) != 1:
        return fail("genesis block must contain exactly one transaction")

    # --- header: orphan / genesis / normal ---------------------------------
    if parent is None and height != 0:
        # Orphan path (F110/F136): minimum-PoW check only.
        target = block.header.target
        # TEST-ONLY: regtest_target replaces the 2**228 orphan cap.
        orphan_cap = (config.TARGET_MAX if regtest_target is None
                      else regtest_target)
        if target < 1 or target > orphan_cap:
            cap_label = "2**228" if regtest_target is None else str(orphan_cap)
            return fail(
                f"orphan rejected: target {target} out of "
                f"[1, {cap_label}]")
        try:
            hh = header_hash(block.header, chain_fingerprint)
        except ValueError as e:
            return fail(f"orphan rejected: malformed header: {e}")
        if int.from_bytes(hh, "big") >= target:
            return fail("orphan rejected: header hash does not meet self-reported target")
        return BlockValidationResult(
            True,
            "orphan: parent unknown, minimum PoW passed (revalidate on parent arrival)",
            True)
    if parent is None:
        # Genesis: fields + hash only, PoW-exempt (F161).
        genesis_res = validate_header(block.header, None,
                                      chain_fingerprint=chain_fingerprint,
                                      regtest_target=regtest_target)
        if not genesis_res.valid:
            return fail(f"header invalid: {genesis_res.reason}")
    else:
        # H-HEIGHT + prev_hash linkage + TARGET-CHECK.
        if height != parent.height + 1:
            return fail(
                f"H-HEIGHT: h={height} != parent.h+1={parent.height + 1}")
        if block.header.prev_hash != header_hash(parent, chain_fingerprint):
            return fail("prev_hash does not match supplied parent header hash")
        if regtest_target is not None:
            # TEST-ONLY TARGET-CHECK override (see docstring).
            if block.header.target != regtest_target or regtest_target < 1:
                return fail(
                    f"TARGET-CHECK(regtest): header.target "
                    f"{block.header.target} != regtest_target "
                    f"{regtest_target} (TEST-ONLY)")
        elif not verify_header_target(
                block.header, expected_target, parent.timestamp,
                chain_fingerprint):
            if block.header.target < 1 or block.header.target > config.TARGET_MAX:
                reason = (f"TARGET-CHECK: target out of range [1, 2**228]: "
                          f"{block.header.target}")
            elif height <= config.INITIAL_WINDOW_END_HEIGHT:
                reason = (f"TARGET-CHECK: h={height} <= 60 requires target == "
                          f"2**224, got {block.header.target}")
            else:
                reason = (f"TARGET-CHECK: header.target {block.header.target} "
                          f"!= expected_target {expected_target}")
            return fail(reason)

    # --- precompute txids / wtxids (pure computation; checks follow in
    #     draft order below) ----------------------------------------------
    txids: list[bytes] = []
    wtxids: list[bytes] = []
    try:
        for tx in block.transactions:
            body = serialize_tx_body(tx)
            txids.append(compute_txid(body, chain_fingerprint))
        for idx, tx in enumerate(block.transactions):
            if idx == 0:
                wtxids.append(bytes(32))  # coinbase wtxid fixed zero (F101)
            else:
                wtxids.append(compute_wtxid(tx, chain_fingerprint))
    except ValueError as e:
        return fail(f"transaction serialization failed: {e}")
    # tx.txid field, when set, must match the recomputed txid.
    for idx, tx in enumerate(block.transactions):
        if tx.txid and tx.txid != txids[idx]:
            return fail(f"transaction {idx}: txid field != recomputed txid")
    tx_root = compute_tx_root(txids, chain_fingerprint)
    wtxid_root = compute_wtxid_root(wtxids, chain_fingerprint)

    # --- per-transaction validation (incl. R-FREEZE) -----------------------
    notes: list[str] = []
    total_fees = 0
    fees_known = True
    n_announce = 0
    for tx in block.transactions:
        for out in tx.outputs:
            if out.type_byte in ANNOUNCE_CLASS_TAGS:
                n_announce += 1
    if n_announce > MAX_ANNOUNCE_OUTPUTS_PER_BLOCK:
        return fail(
            f"announcement-class outputs {n_announce} > "
            f"{MAX_ANNOUNCE_OUTPUTS_PER_BLOCK} per block")
    # Coinbase first (its 0xC1 root is checked against the recomputed root).
    cb_res = validate_coinbase_detailed(
        block.transactions[0], height, h_end, chain_fingerprint, wtxid_root,
        h_start=h_start)
    if not cb_res.valid:
        return fail(f"coinbase invalid: {cb_res.reason}")
    if cb_res.reason:
        notes.append(f"coinbase: {cb_res.reason}")
    # Evolving UTXO view (Stage 5 lane 1; see module docstring): the
    # coinbase's payment outputs are spendable later in this block.
    view = dict(spent_outputs) if spent_outputs is not None else None
    if view is not None:
        for out_idx, out in enumerate(block.transactions[0].outputs):
            if out.type_byte in PAYMENT_TYPES:
                view[(txids[0], out_idx)] = (
                    out.amount_qunit, out.type_byte, out.payload)
    if rotated_dead:
        from qam_node.validation.section15_state import rotated_violation
        # Coinbase outputs are payment outputs too: paying a
        # rotated-dead digest invalidates the whole block (F220).
        reason = rotated_violation(
            block.transactions[0], height, rotated_dead)
        if reason:
            return fail(f"coinbase: {reason}")
    for idx, tx in enumerate(block.transactions[1:], start=1):
        if rotated_dead:
            from qam_node.validation.section15_state import (
                rotated_violation)
            spent = []
            if view is not None:
                for inp in tx.inputs:
                    entry = view.get((inp.prev_txid, inp.prev_index))
                    if entry is not None:
                        spent.append(entry[2])
            reason = rotated_violation(tx, height, rotated_dead, spent)
            if reason:
                return fail(f"transaction {idx}: {reason}")
        try:
            enforce_rfreeze(tx, height, h_end)
        except RFreezeViolation as e:
            return fail(f"transaction {idx}: {e}")
        res: TxValidationResult = verify_transaction(
            tx, chain_fingerprint, verify_sig,
            spent_outputs=view, height=height)
        if not res.valid:
            return fail(f"transaction {idx} invalid: {res.reason}")
        if res.reason:
            notes.append(f"tx {idx}: {res.reason}")
        if res.fee_checked:
            total_fees += res.fee_qunit
        else:
            fees_known = False
        # This transaction's payment outputs join the evolving view for
        # later transactions in the same block (create-then-spend).
        if view is not None:
            for out_idx, out in enumerate(tx.outputs):
                if out.type_byte in PAYMENT_TYPES:
                    view[(txids[idx], out_idx)] = (
                        out.amount_qunit, out.type_byte, out.payload)

    # --- txid uniqueness (F128) -------------------------------------------
    if len(set(txids)) != len(txids):
        return fail("duplicate txid in block (F128)")

    # --- wtxid uniqueness (F128; coinbase wtxid is fixed zero, exactly
    #     one coinbase per block, so a non-coinbase wtxid must be unique
    #     and must not be zero) -------------------------------------------
    if len(set(wtxids[1:])) != len(wtxids[1:]):
        return fail("duplicate wtxid in block (F128)")
    if bytes(32) in wtxids[1:]:
        return fail("non-coinbase wtxid must not be 32 zero bytes (F128)")

    # --- intra-block double-spend (Stage 5 lane 1; after F128 so a
    #     duplicate-txid block still reports "duplicate txid") -----------
    ds_reason = _check_intra_block_double_spend(block, txids)
    if ds_reason is not None:
        return fail(ds_reason)

    # --- tx_root -----------------------------------------------------------
    if tx_root != block.header.merkle_root:
        return fail("tx_root mismatch: recomputed root != header merkle_root")

    # --- wtxid root (already checked inside coinbase validation; re-assert
    #     here so the failure reason names the block rule) ------------------
    if block.transactions[0].outputs[-1].payload != wtxid_root:
        return fail("wtxid root mismatch: coinbase 0xC1 root != recomputed root")

    # --- coinbase payment cap ----------------------------------------------
    coinbase_pay = sum(
        o.amount_qunit for o in block.transactions[0].outputs
        if o.type_byte in PAYMENT_TYPES)
    if height == 0:
        if coinbase_pay != 0:
            return fail("genesis coinbase payment total must be 0")
    elif fees_known:
        cap = block_reward_qunit(height) + total_fees
        if coinbase_pay > cap:
            return fail(
                f"coinbase payment total {coinbase_pay} > R(h) + fees {cap} "
                f"(R={block_reward_qunit(height)}, fees={total_fees})")
    else:
        notes.append(
            "coinbase cap check skipped (fees unknown: no UTXO state, Stage 3)")

    if notes:
        return BlockValidationResult(True, "; ".join(notes))
    return BlockValidationResult(True, "")


# Frozen-constant re-exports (values live in qam_node.config).
MAX_BLOCK_SIZE_BYTES: int = config.MAX_BLOCK_SIZE_BYTES
ORPHAN_CACHE_MAX_BLOCKS: int = config.ORPHAN_CACHE_MAX_BLOCKS
ORPHAN_CACHE_TTL_SECONDS: int = config.ORPHAN_CACHE_TTL_SECONDS
