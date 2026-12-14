"""Stage 5 lane 1 — intra-block double-spend ruling + fix.

Ruling (full text in STAGE5-LANE1-REPORT.md): validate_block must
reject a block in which the same UTXO is spent twice — two different
transactions spending the same pre-existing UTXO, or one transaction
spending the same UTXO twice — while still accepting a later
transaction spending an output created by an earlier transaction in
the SAME block (Bitcoin-shaped, draft does not forbid it, apply R3
allows it). The check needs no UTXO state, so it fires with and
without spent_outputs. The apply layer's phase-one KeyError remains
as defence in depth for unvalidated blocks.

Positive case runs through BOTH paths: without state (Stage 3
semantics) and with the pre-block spent_outputs view — the latter
needs the evolving view in validate_block (Stage 5 lane 1), otherwise
the second transaction fails "not in provided UTXO view" at per-tx
validation and apply_validated_block would reject a block that
apply_block_to_utxo accepts.
"""
import pytest

from lane1_helpers import (
    FP, T0, genesis_header, make_coinbase, make_tx_0x01, ml_keys,
    ml_sign,
)
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, compute_txid, compute_wtxid,
    serialize_tx_body,
)
from qam_node.crypto import keys
from qam_node.utxo.apply import (
    apply_block_to_utxo, apply_validated_block, snapshot_utxo_set,
)
from qam_node.utxo.set import UtxoSet
from qam_node.validation.block import (
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)
from stage4_lane1_helpers import (
    ML_DIGEST_REAL, h1_coinbase_key, make_chain, make_spend_tx,
)


def _h2_block(parent_header, extra_txs, coinbase_pay=1_000_000):
    wtxids = [bytes(32)] + [compute_wtxid(tx, FP) for tx in extra_txs]
    root = compute_wtxid_root(wtxids, FP)
    cb = make_coinbase(2, [TxOutput(0x01, coinbase_pay, ML_DIGEST_REAL)],
                       root)
    txs = (cb,) + tuple(extra_txs)
    txids = [compute_txid(serialize_tx_body(tx), FP) for tx in txs]
    header = BlockHeader(2, header_hash(parent_header), T0 + 60, 2**224, 0,
                         compute_tx_root(txids, FP), b"")
    return Block(header, txs)


def _double_input_tx(prev_txid, outputs):
    """ONE transaction with TWO inputs both spending (prev_txid, 0).

    Both inputs show the same ML key and sign the same tx_body (hedged
    signatures may differ per call — identical inputs is the point).
    Input amount is counted twice by verify_transaction (2 x 10,000,000
    for the h=1 coinbase output), so the fee check passes and ONLY the
    intra-block double-spend check fires.
    """
    pk, sk = ml_keys()
    outs = tuple(TxOutput(0x01, amount, ML_DIGEST_REAL)
                 for amount in outputs)
    inp = TxInput(prev_txid, 0, b"", 0x01, (pk,), ())
    tx0 = Transaction(1, (inp, inp), outs)
    body = serialize_tx_body(tx0)
    sig = ml_sign(sk, keys.CTX_TX, keys.CTX_TX + b"\x00" + FP + body)
    inp_sig = TxInput(prev_txid, 0, b"", 0x01, (pk,), (sig,))
    return Transaction(1, (inp_sig, inp_sig), outs)


def _h1_view(h1):
    """Pre-block spent_outputs view after h=1 is applied."""
    key = h1_coinbase_key(h1)
    return {key: (10_000_000, 0x01, ML_DIGEST_REAL)}


# --- rejection 1: two different txs spend the same pre-existing UTXO ------

def test_two_txs_spend_same_utxo_rejected_with_state():
    _, h1, _, _ = make_chain()
    tx_a, _ = make_spend_tx(h1_coinbase_key(h1)[0],
                            outputs=(1_000_000, 500_000))
    tx_b, _ = make_spend_tx(h1_coinbase_key(h1)[0],
                            outputs=(900_000, 400_000))
    assert compute_txid(serialize_tx_body(tx_a), FP) != \
        compute_txid(serialize_tx_body(tx_b), FP)
    bad = _h2_block(h1.header, [tx_a, tx_b])
    res = validate_block(bad, h1.header, 2**224,
                         spent_outputs=_h1_view(h1))
    assert res.valid is False
    assert "intra-block double-spend" in res.reason
    assert "transaction 1 and transaction 2" in res.reason


def test_two_txs_spend_same_utxo_rejected_without_state():
    # The check needs no UTXO state: it only compares input keys inside
    # the block, so it fires with spent_outputs=None too.
    _, h1, _, _ = make_chain()
    tx_a, _ = make_spend_tx(h1_coinbase_key(h1)[0],
                            outputs=(1_000_000, 500_000))
    tx_b, _ = make_spend_tx(h1_coinbase_key(h1)[0],
                            outputs=(900_000, 400_000))
    bad = _h2_block(h1.header, [tx_a, tx_b])
    res = validate_block(bad, h1.header, 2**224)
    assert res.valid is False
    assert "intra-block double-spend" in res.reason


# --- rejection 2: one tx spends the same UTXO twice -------------------------

def test_same_tx_spends_same_utxo_twice_rejected_with_state():
    _, h1, _, _ = make_chain()
    tx = _double_input_tx(h1_coinbase_key(h1)[0], (1_000_000, 500_000))
    bad = _h2_block(h1.header, [tx])
    res = validate_block(bad, h1.header, 2**224,
                         spent_outputs=_h1_view(h1))
    assert res.valid is False
    assert "intra-block double-spend" in res.reason
    assert "twice in the same transaction" in res.reason


def test_same_tx_spends_same_utxo_twice_rejected_without_state():
    _, h1, _, _ = make_chain()
    tx = _double_input_tx(h1_coinbase_key(h1)[0], (1_000_000, 500_000))
    bad = _h2_block(h1.header, [tx])
    res = validate_block(bad, h1.header, 2**224)
    assert res.valid is False
    assert "intra-block double-spend" in res.reason
    assert "twice in the same transaction" in res.reason


# --- rejection 3: two txs spend the same intra-block-created output --------

def test_double_spend_of_intra_block_created_output_rejected():
    _, h1, _, _ = make_chain()
    h1_key = h1_coinbase_key(h1)
    tx1, _ = make_spend_tx(h1_key[0], outputs=(2_000_000, 1_000_000))
    tx1_txid = compute_txid(serialize_tx_body(tx1), FP)
    tx2, _ = make_spend_tx(tx1_txid, outputs=(500_000, 400_000))
    tx3, _ = make_spend_tx(tx1_txid, outputs=(600_000, 300_000))
    bad = _h2_block(h1.header, [tx1, tx2, tx3])
    res = validate_block(bad, h1.header, 2**224,
                         spent_outputs=_h1_view(h1))
    assert res.valid is False
    assert "intra-block double-spend" in res.reason
    assert "created by transaction 1 in this block" in res.reason
    assert "transaction 2 and transaction 3" in res.reason


# --- positive: create-then-spend in the same block still passes -------------

def test_create_then_spend_same_block_valid_without_state():
    _, h1, _, _ = make_chain()
    h1_key = h1_coinbase_key(h1)
    tx1, _ = make_spend_tx(h1_key[0], outputs=(2_000_000, 1_000_000))
    tx1_txid = compute_txid(serialize_tx_body(tx1), FP)
    tx2, _ = make_spend_tx(tx1_txid, outputs=(500_000, 400_000))
    blk = _h2_block(h1.header, [tx1, tx2])
    res = validate_block(blk, h1.header, 2**224)
    assert res.valid, res.reason


def test_create_then_spend_same_block_valid_with_state():
    # Same block, now with the pre-block view: the evolving view in
    # validate_block lets tx2 spend tx1's fresh output (fee + digest
    # checked against the created output, not skipped).
    _, h1, _, _ = make_chain()
    h1_key = h1_coinbase_key(h1)
    tx1, _ = make_spend_tx(h1_key[0], outputs=(2_000_000, 1_000_000))
    tx1_txid = compute_txid(serialize_tx_body(tx1), FP)
    tx2, _ = make_spend_tx(tx1_txid, outputs=(500_000, 400_000))
    blk = _h2_block(h1.header, [tx1, tx2])
    res = validate_block(blk, h1.header, 2**224,
                         spent_outputs=_h1_view(h1))
    assert res.valid, res.reason
    # Fee of tx2 is now really checked (not skipped): it spends
    # tx1 out0 (2,000,000) and pays 500,000 + 400,000.
    assert "fee-balance skipped" not in res.reason


def test_create_then_spend_applies_via_validated_path():
    # End-to-end: apply_validated_block accepts the create-then-spend
    # block (it rejected it before the evolving view: "not in provided
    # UTXO view") and the set ends up exactly as the direct apply.
    genesis_block, h1, _, gh = make_chain()
    h1_key = h1_coinbase_key(h1)
    tx1, _ = make_spend_tx(h1_key[0], outputs=(2_000_000, 1_000_000))
    tx1_txid = compute_txid(serialize_tx_body(tx1), FP)
    tx2, _ = make_spend_tx(tx1_txid, outputs=(500_000, 400_000))
    blk = _h2_block(h1.header, [tx1, tx2])

    s = UtxoSet()
    apply_validated_block(genesis_block, s, None)
    apply_validated_block(h1, s, gh)
    receipt = apply_validated_block(blk, s, h1.header)
    assert len(s) == 4  # h2 coinbase + tx1 out1 + tx2 out0 + tx2 out1
    assert s.lookup(tx1_txid, 0) is None
    assert s.lookup(tx1_txid, 1).amount_qunit == 1_000_000

    ref = UtxoSet()
    apply_block_to_utxo(genesis_block, ref)
    apply_block_to_utxo(h1, ref)
    apply_block_to_utxo(blk, ref)
    assert snapshot_utxo_set(s) == snapshot_utxo_set(ref)
    assert receipt.block_height == 2


# --- ordering pin: duplicate txid still reports "duplicate txid" -----------

def test_duplicate_txid_pair_still_reports_duplicate_txid():
    # Two txs with the SAME tx_body (same inputs, different witness):
    # the F128 txid rule fires first — the reason must stay
    # "duplicate txid", not "intra-block double-spend".
    _, h1, _, _ = make_chain()
    tx, _ = make_spend_tx(h1_coinbase_key(h1)[0])
    body = serialize_tx_body(tx)
    pk, sk = ml_keys()
    sig2 = ml_sign(sk, keys.CTX_TX, keys.CTX_TX + b"\x00" + FP + body)
    assert sig2 != tx.inputs[0].signatures[0]
    twin = Transaction(1, (TxInput(h1_coinbase_key(h1)[0], 0, b"", 0x01,
                                  (pk,), (sig2,)),), tx.outputs)
    assert compute_txid(serialize_tx_body(twin), FP) == \
        compute_txid(body, FP)
    bad = _h2_block(h1.header, [tx, twin])
    res = validate_block(bad, h1.header, 2**224,
                         spent_outputs=_h1_view(h1))
    assert res.valid is False
    assert "duplicate txid" in res.reason
    assert "intra-block double-spend" not in res.reason


# --- end-to-end: validated path refuses the double-spend, set unchanged ----

def test_apply_validated_block_rejects_double_spend_set_unchanged():
    genesis_block, h1, _, gh = make_chain()
    tx_a, _ = make_spend_tx(h1_coinbase_key(h1)[0],
                            outputs=(1_000_000, 500_000))
    tx_b, _ = make_spend_tx(h1_coinbase_key(h1)[0],
                            outputs=(900_000, 400_000))
    bad = _h2_block(h1.header, [tx_a, tx_b])
    s = UtxoSet()
    apply_validated_block(genesis_block, s, None)
    apply_validated_block(h1, s, gh)
    before = snapshot_utxo_set(s)
    with pytest.raises(ValueError, match="intra-block double-spend"):
        apply_validated_block(bad, s, h1.header)
    assert snapshot_utxo_set(s) == before
