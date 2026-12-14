"""Stage 4 lane-1 tests: IBD -> UTXO wiring, validate_block + UtxoSet,
apply/rollback semantics (rules R1-R8, see qam_node/utxo/apply.py).

Draft: v7.14 §2.1 (UTXO model, data outputs never enter the set),
§15.2 (R-FREEZE, 16 announcement outputs/block), §14.4 (reorg:
alert only, never intercept).
"""
import pytest

from lane1_helpers import (
    FP, HOT_SLH_DIGEST_SYN, T0, genesis_header, make_coinbase, make_tx_0x01,
)
from qam_node import config
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    TxOutput, compute_txid, compute_wtxid, serialize_tx_body,
)
from qam_node.crypto.keys import H_END
from qam_node.sync.ibd import sync_bodies
from qam_node.utxo.apply import (
    apply_block_to_utxo,
    apply_validated_block,
    ibd_apply_fn,
    rollback_block,
    snapshot_utxo_set,
)
from qam_node.utxo.set import Utxo, UtxoSet
from qam_node.validation.block import (
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)
from stage4_lane1_helpers import (
    H1_COINBASE_PAY, H2_COINBASE_PAY, H2_SPEND_OUTS, ML_DIGEST_REAL,
    h1_coinbase_key, make_chain, make_spend_tx,
)


def _spend_tx_double(prev_txid):
    """Two DIFFERENT txs spending the same UTXO (different outputs)."""
    tx_a, _ = make_spend_tx(prev_txid, outputs=(1_000_000, 500_000))
    tx_b, _ = make_spend_tx(prev_txid, outputs=(900_000, 400_000))
    assert compute_txid(serialize_tx_body(tx_a), FP) != \
        compute_txid(serialize_tx_body(tx_b), FP)
    return tx_a, tx_b


def _h2_block_with_extra(parent_header, extra_txs, coinbase_pay=1_000_000):
    wtxids = [bytes(32)] + [compute_wtxid(tx, FP) for tx in extra_txs]
    root = compute_wtxid_root(wtxids, FP)
    cb = make_coinbase(2, [TxOutput(0x01, coinbase_pay, ML_DIGEST_REAL)],
                       root)
    txs = (cb,) + tuple(extra_txs)
    txids = [compute_txid(serialize_tx_body(tx), FP) for tx in txs]
    header = BlockHeader(2, header_hash(parent_header), T0 + 60, 2**224, 0,
                         compute_tx_root(txids, FP), b"")
    return Block(header, txs)


# --- item 1: IBD -> UTXO wiring ----------------------------------------------

def test_ibd_sync_applies_blocks_to_utxo_key_by_key():
    genesis_block, h1, h2, gh = make_chain()
    by_hash = {b.header: b for b in (genesis_block, h1, h2)}
    live = UtxoSet()
    synced = sync_bodies(
        [genesis_block.header, h1.header, h2.header],
        fetch_fn=lambda h: by_hash[h], parent=None,
        apply_fn=ibd_apply_fn(live))
    assert [b.header.height for b in synced] == [0, 1, 2]

    # Independent per-block apply on a fresh set: must match key by key
    # (not just by count).
    reference = UtxoSet()
    for blk in (genesis_block, h1, h2):
        apply_block_to_utxo(blk, reference)
    assert snapshot_utxo_set(live) == snapshot_utxo_set(reference)
    # Genesis creates nothing (0xC1 only); h1 coinbase spent by h2.
    assert len(live) == 3
    assert live.lookup(*h1_coinbase_key(h1)) is None  # spent by h2
    h2_cb_txid = compute_txid(serialize_tx_body(h2.transactions[0]), FP)
    assert live.lookup(h2_cb_txid, 0).amount_qunit == H2_COINBASE_PAY
    spend_txid = compute_txid(serialize_tx_body(h2.transactions[1]), FP)
    assert live.lookup(spend_txid, 0).amount_qunit == H2_SPEND_OUTS[0]
    assert live.lookup(spend_txid, 1).amount_qunit == H2_SPEND_OUTS[1]


def test_apply_genesis_creates_nothing_witness_commit_not_in_set():
    genesis_block, _, _, _ = make_chain()
    s = UtxoSet()
    receipt = apply_block_to_utxo(genesis_block, s)
    assert len(s) == 0
    assert receipt.spent == () and receipt.created_keys == ()


def test_apply_missing_input_fails_atomically():
    # A block that passes validation WITHOUT UTXO state (checks skipped)
    # but whose tx spends a nonexistent UTXO: apply must fail and the
    # set must be unchanged -- including the block's own coinbase output.
    _, h1, _, gh = make_chain()
    ghost_tx, _ = make_spend_tx(bytes.fromhex("aa" * 32))
    bad_h2 = _h2_block_with_extra(h1.header, [ghost_tx])
    assert validate_block(bad_h2, h1.header, 2**224).valid  # checks skipped

    s = UtxoSet()
    apply_block_to_utxo(h1, s)
    before = snapshot_utxo_set(s)
    with pytest.raises(KeyError, match="not found"):
        apply_block_to_utxo(bad_h2, s)
    assert snapshot_utxo_set(s) == before  # atomic: nothing landed


def test_apply_intra_block_double_spend_rejected_atomically():
    # Two different txs spending the same UTXO. Since Stage 5 lane 1,
    # validate_block rejects the block at the validation layer
    # ("intra-block double-spend"); apply still rejects it atomically
    # (KeyError) as defence in depth when called directly on an
    # unvalidated block, and apply_validated_block refuses at the
    # validation step (ValueError). The pre-Stage-5 behaviour
    # (validation accepts, apply rejects) is closed by this lane.
    _, h1, _, gh = make_chain()
    tx_a, tx_b = _spend_tx_double(h1_coinbase_key(h1)[0])
    bad_h2 = _h2_block_with_extra(h1.header, [tx_a, tx_b])
    res = validate_block(bad_h2, h1.header, 2**224)
    assert not res.valid and "intra-block double-spend" in res.reason

    s = UtxoSet()
    apply_block_to_utxo(h1, s)
    before = snapshot_utxo_set(s)
    with pytest.raises(KeyError, match="not found"):
        apply_block_to_utxo(bad_h2, s)
    assert snapshot_utxo_set(s) == before
    with pytest.raises(ValueError, match="intra-block double-spend"):
        apply_validated_block(bad_h2, s, h1.header)
    assert snapshot_utxo_set(s) == before


def test_apply_same_block_create_then_spend_nets_zero():
    # tx2 spends an output created by tx1 in the SAME block: allowed,
    # net effect on the set is zero for that key.
    _, h1, _, gh = make_chain()
    h1_key = h1_coinbase_key(h1)
    tx1, _ = make_spend_tx(h1_key[0], outputs=(2_000_000, 1_000_000))
    tx1_txid = compute_txid(serialize_tx_body(tx1), FP)
    tx2, _ = make_spend_tx(tx1_txid, outputs=(500_000, 400_000))
    blk = _h2_block_with_extra(h1.header, [tx1, tx2])
    assert validate_block(blk, h1.header, 2**224).valid

    s = UtxoSet()
    apply_block_to_utxo(h1, s)
    receipt = apply_block_to_utxo(blk, s)
    # tx2 spends only tx1's output 0; tx1's output 1 survives. Set holds:
    # h2 coinbase + tx1 out1 + tx2 out0 + tx2 out1.
    assert s.lookup(tx1_txid, 0) is None
    assert s.lookup(tx1_txid, 1).amount_qunit == 1_000_000
    assert len(s) == 4
    # Rollback of the same block restores the pre-block snapshot exactly.
    rollback_block(blk, s, receipt)
    after_h1_only = UtxoSet()
    apply_block_to_utxo(h1, after_h1_only)
    assert snapshot_utxo_set(s) == snapshot_utxo_set(after_h1_only)


# --- item 2: apply_validated_block + rollback ---------------------------------

def test_apply_validated_block_valid_chain():
    genesis_block, h1, h2, gh = make_chain()
    s = UtxoSet()
    r0 = apply_validated_block(genesis_block, s, None)
    assert r0.created_keys == ()
    r1 = apply_validated_block(h1, s, gh)
    assert len(s) == 1
    assert s.lookup(*h1_coinbase_key(h1)).amount_qunit == H1_COINBASE_PAY
    r2 = apply_validated_block(h2, s, h1.header)
    assert len(s) == 3
    assert r2.spent[0].txid == h1_coinbase_key(h1)[0]
    assert r2.spent[0].amount_qunit == H1_COINBASE_PAY


def test_apply_validated_block_rfreeze_rejected_set_unchanged():
    # R-FREEZE violating block at h == H_END: SLH coinbase paying 0x07
    # (valid at H_END: F63 item ② only bans 0x01 coinbase payouts) + a
    # 0x01-input tx -> validate fails on the tx-level R-FREEZE rule,
    # set untouched.
    genesis_block, h1, _, gh = make_chain()
    parent_h_end_1 = BlockHeader(H_END - 1, header_hash(gh), T0, 2**224, 0,
                                 gh.merkle_root, b"")
    spend_tx, _ = make_spend_tx(bytes.fromhex("aa" * 32))
    wtxids = [bytes(32), compute_wtxid(spend_tx, FP)]
    root = compute_wtxid_root(wtxids, FP)
    cb = make_coinbase(H_END, [TxOutput(0x07, 1_000_000, HOT_SLH_DIGEST_SYN)],
                       root, alg="slh")
    txs = (cb, spend_tx)
    txids = [compute_txid(serialize_tx_body(tx), FP) for tx in txs]
    header = BlockHeader(H_END, header_hash(parent_h_end_1), T0 + 30,
                         2**224, 0, compute_tx_root(txids, FP), b"")
    bad = Block(header, txs)
    res = validate_block(bad, parent_h_end_1, 2**224)
    assert not res.valid and "R-FREEZE" in res.reason

    s = UtxoSet()
    apply_block_to_utxo(h1, s)
    before = snapshot_utxo_set(s)
    with pytest.raises(ValueError, match="R-FREEZE"):
        apply_validated_block(bad, s, parent_h_end_1)
    assert snapshot_utxo_set(s) == before


def test_apply_validated_block_duplicate_txid_rejected_set_unchanged():
    # F128: two identical non-coinbase txs in one block.
    _, h1, _, gh = make_chain()
    tx, _ = make_spend_tx(h1_coinbase_key(h1)[0])
    dup = _h2_block_with_extra(h1.header, [tx, tx])
    res = validate_block(dup, h1.header, 2**224)
    assert not res.valid and "duplicate txid" in res.reason

    s = UtxoSet()
    apply_block_to_utxo(h1, s)
    before = snapshot_utxo_set(s)
    with pytest.raises(ValueError, match="duplicate txid"):
        apply_validated_block(dup, s, h1.header)
    assert snapshot_utxo_set(s) == before


def test_rollback_restores_snapshot_key_by_key():
    genesis_block, h1, h2, gh = make_chain()
    s = UtxoSet()
    apply_validated_block(genesis_block, s, None)
    apply_validated_block(h1, s, gh)
    before_h2 = snapshot_utxo_set(s)
    receipt = apply_validated_block(h2, s, h1.header)
    assert len(s) == 3
    rollback_block(h2, s, receipt)
    assert snapshot_utxo_set(s) == before_h2


def test_rollback_via_spent_outputs_map():
    genesis_block, h1, h2, gh = make_chain()
    s = UtxoSet()
    apply_validated_block(genesis_block, s, None)
    apply_validated_block(h1, s, gh)
    before_h2 = snapshot_utxo_set(s)
    receipt = apply_validated_block(h2, s, h1.header)
    # Rebuild the spent-outputs map from the pre-h2 snapshot (caller-side
    # record) and roll back without the receipt.
    spent_map = {
        key: (u.amount_qunit, u.type_byte, u.owner_digest)
        for key, u in before_h2.items()
    }
    rollback_block(h2, s, None, spent_outputs=spent_map)
    assert snapshot_utxo_set(s) == before_h2


def test_rollback_without_receipt_or_map_fails_closed():
    _, h1, h2, gh = make_chain()
    s = UtxoSet()
    apply_validated_block(h1, s, gh)
    apply_validated_block(h2, s, h1.header)
    before = snapshot_utxo_set(s)
    with pytest.raises(ValueError, match="need receipt"):
        rollback_block(h2, s, None)
    assert snapshot_utxo_set(s) == before


def test_rollback_wrong_state_fails_closed_set_unchanged():
    # Roll back a block whose created keys are already gone (e.g. rolled
    # back twice): second rollback must fail and change nothing.
    genesis_block, h1, h2, gh = make_chain()
    s = UtxoSet()
    apply_validated_block(genesis_block, s, None)
    apply_validated_block(h1, s, gh)
    receipt = apply_validated_block(h2, s, h1.header)
    rollback_block(h2, s, receipt)
    mid = snapshot_utxo_set(s)
    with pytest.raises(ValueError):
        rollback_block(h2, s, receipt)
    assert snapshot_utxo_set(s) == mid


def test_orphan_block_never_applied():
    # Orphan (parent unknown, minimum PoW passed) must not be applied.
    _, h1, _, gh = make_chain()
    orphan_header = BlockHeader(5, bytes(32), T0 + 30, 2**224, 0,
                                h1.header.merkle_root, b"")
    orphan = Block(orphan_header, h1.transactions)
    res = validate_block(orphan, None, 2**224)
    assert res.orphan is True or not res.valid
    s = UtxoSet()
    before = snapshot_utxo_set(s)
    with pytest.raises(ValueError):
        apply_validated_block(orphan, s, None)
    assert snapshot_utxo_set(s) == before


# --- item 6: T4 stays a placeholder (no invented fee numbers) -----------------

def test_t4_rotation_fee_premium_still_placeholder():
    """T4 (draft :2697 / v7.13 T4): no mempool measurement data exists,
    so rotation_fee_premium must still raise -- it must not return an
    invented premium. Missing data: fee-rate distribution under rotation
    conditions; candidate rule ('upper quantile of the then-current fee
    distribution') still needs its quantile measured."""
    from qam_node.mempool.fees import rotation_fee_premium

    with pytest.raises(NotImplementedError, match="no measurement data"):
        rotation_fee_premium([100, 200, 300])
