"""Shared builders for Stage 4 lane-1 (wiring lane) tests only.

Chain built here (all heights << H_END, so R-FREEZE is inactive):
- genesis (h=0): fixed genesis tx, no payment outputs (0xC1 only);
- h=1: coinbase pays 10,000,000 qunit to the 0x01 address of
  ``lane1_helpers.ml_keys()`` (digest computed, not synthetic);
- h=2: coinbase pays 1,000,000 qunit to the same 0x01 address, plus
  one spending tx that spends the h=1 coinbase output (10,000,000 in,
  1,000,000 + 500,000 out, fee 8,500,000 >= min fee ~640,400).

All blocks are ``validate_block``-valid (PoW is NOT checked by
``validate_block``; see test_validation_block.py). Headers are built
with the real tx_root / wtxid root.
"""
import hashlib

from lane1_helpers import FP, T0, genesis_header, genesis_tx, make_coinbase, make_tx_0x01, ml_keys
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    TxOutput, compute_txid, compute_wtxid, serialize_tx_body,
)
from qam_node.crypto.address import address_digest
from qam_node.validation.block import (
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)

ML_DIGEST_REAL = address_digest(0x01, ml_keys()[0])

H1_COINBASE_PAY = 10_000_000
H2_COINBASE_PAY = 1_000_000
H2_SPEND_OUTS = (1_000_000, 500_000)


def _wtxid_root_for(extra_txs):
    wtxids = [bytes(32)] + [compute_wtxid(tx, FP) for tx in extra_txs]
    return compute_wtxid_root(wtxids, FP)


def _block_with_coinbase(height, parent, timestamp, extra_txs,
                         coinbase_pay, coinbase_pay_digest=ML_DIGEST_REAL,
                         coinbase_alg="ml"):
    root = _wtxid_root_for(extra_txs)
    cb = make_coinbase(height,
                       [TxOutput(0x01, coinbase_pay, coinbase_pay_digest)],
                       root, alg=coinbase_alg)
    txs = (cb,) + tuple(extra_txs)
    txids = [compute_txid(serialize_tx_body(tx), FP) for tx in txs]
    header = BlockHeader(height, header_hash(parent), timestamp, 2**224, 0,
                         compute_tx_root(txids, FP), b"")
    blk = Block(header, txs)
    res = validate_block(blk, parent, 2**224)
    assert res.valid, f"helper block h={height} invalid: {res.reason}"
    return blk


def make_spend_tx(prev_txid, outputs=None):
    """0x01 tx spending (prev_txid, 0); outputs default to H2_SPEND_OUTS
    paid to the real ML digest. Returns (tx, min_fee)."""
    outs = [TxOutput(0x01, amount, ML_DIGEST_REAL)
            for amount in (outputs or H2_SPEND_OUTS)]
    return make_tx_0x01(prev_txid, 0, outs)


def make_chain():
    """Return (genesis_block, h1_block, h2_block, genesis_header).

    h2 spends the h=1 coinbase output. All three blocks are
    validate_block-valid (with spent_outputs=None, i.e. Stage 3
    validation semantics)."""
    gh = genesis_header()
    genesis_block = Block(gh, (genesis_tx(),))
    assert validate_block(genesis_block, None, 2**224).valid

    h1 = _block_with_coinbase(1, gh, T0 + 30, [], H1_COINBASE_PAY)
    h1_cb_txid = compute_txid(serialize_tx_body(h1.transactions[0]), FP)
    spend_tx, _ = make_spend_tx(h1_cb_txid)
    h2 = _block_with_coinbase(2, h1.header, T0 + 60, [spend_tx],
                              H2_COINBASE_PAY)
    return genesis_block, h1, h2, gh


def h1_coinbase_key(h1_block):
    """Key of the h=1 coinbase payment output in the UTXO set."""
    txid = compute_txid(serialize_tx_body(h1_block.transactions[0]), FP)
    return (txid, 0)
