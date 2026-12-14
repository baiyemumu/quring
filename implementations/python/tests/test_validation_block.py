"""Whole-block validation tests (lane 1).

Note on scope (see validation.block docstring): PoW and MTP timestamp
are verified by consensus.header.validate_header, NOT by validate_block
(except the orphan minimum-PoW check and the genesis PoW exemption).
A fully-valid non-genesis block end-to-end would need ~2**32 Ethash
attempts at the frozen target 2**224 — infeasible in Python (reference
~1,326/s) and out of scope here; the draft itself ships PoW-unsatisfied
vectors (A.5: "PoW 未满足"). The orphan-acceptance fixture below is a
one-time mined header_hash < 2**228 (single SHA3 search, ~2**28 tries).
"""
import hashlib

import pytest

from lane1_helpers import (
    FP, HOT_SLH_DIGEST_SYN, ML_DIGEST_SYN, T0,
    genesis_header, genesis_tx, header_for_child, make_coinbase,
    make_tx_0x01,
)
from qam_node import config
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, compute_txid, compute_wtxid,
    serialize_tx_body,
)
from qam_node.crypto.keys import H_END
from qam_node.validation.block import (
    Block, block_reward_qunit, compute_tx_root, compute_wtxid_root,
    validate_block,
)

# One-time mined orphan fixture (see module docstring): h=5 header,
# parent unknown, target 2**228, extra_data = 4-byte LE counter,
# mined 2026-12-08 by 3 parallel SHA3 shards (shard 0 found it after
# 57,837,008 tries in 591.0 s; counter 173,511,021).
ORPHAN_EXTRA_HEX = "6d91570a"
ORPHAN_HEADER_HASH_HEX = (
    "0000000e62469ddeb711c49d17af84cfb21e25de0cde405ec248cbbf4b5e69ab")


def _wtxid_root_for(txs):
    wtxids = [bytes(32)] + [compute_wtxid(tx, FP) for tx in txs]
    return compute_wtxid_root(wtxids, FP)


def _build_block(height, parent, timestamp, extra_txs, coinbase_pay,
                 coinbase_alg="ml", coinbase_pay_type=0x01,
                 coinbase_pay_digest=ML_DIGEST_SYN):
    root = _wtxid_root_for(extra_txs)
    cb = make_coinbase(height,
                       [TxOutput(coinbase_pay_type, coinbase_pay,
                                 coinbase_pay_digest)],
                       root, alg=coinbase_alg)
    txs = (cb,) + tuple(extra_txs)
    txids = [compute_txid(serialize_tx_body(tx), FP) for tx in txs]
    tx_root = compute_tx_root(txids, FP)
    prev = header_hash(parent) if parent is not None else bytes(32)
    header = BlockHeader(height, prev, timestamp, 2**224, 0, tx_root, b"")
    return Block(header, txs)


def _tx_0x01_with_fee(prev_txid, total_in):
    outs = [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
            TxOutput(0x01, 500_000, ML_DIGEST_SYN)]
    tx, min_fee = make_tx_0x01(prev_txid, 0, outs)
    return tx, min_fee, {(prev_txid, 0): (total_in, 0x01)}


# --- reward ------------------------------------------------------------------

def test_block_reward_era_boundaries():
    assert block_reward_qunit(0) == 0  # genesis pays 0 by rule
    assert block_reward_qunit(1) == 250_000_000
    assert block_reward_qunit(4_199_999) == 250_000_000
    assert block_reward_qunit(4_200_000) == 125_000_000
    assert block_reward_qunit(4_200_001) == 125_000_000
    assert block_reward_qunit(8_400_000) == 62_500_000
    assert block_reward_qunit(27 * 4_200_000) == 1
    assert block_reward_qunit(28 * 4_200_000) == 0
    assert block_reward_qunit(100 * 4_200_000) == 0


# --- merkle roots --------------------------------------------------------------

def test_tx_root_single_leaf_and_wtxid_vectors():
    txid = bytes(32)
    leaf = hashlib.sha3_256(b"QAM/v7/txid-leaf" + b"\x00" + FP + txid).digest()
    assert compute_tx_root([txid], FP) == leaf
    assert leaf.hex() == (
        "071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77")
    # wtxid vectors (A.5, F139): only-coinbase + coinbase+2 synthetic.
    w1 = hashlib.sha3_256(b"tx1-synthetic-wtxid").digest()
    w2 = hashlib.sha3_256(b"tx2-synthetic-wtxid").digest()
    assert compute_wtxid_root([bytes(32)], FP).hex() == (
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    assert compute_wtxid_root([bytes(32), w1, w2], FP).hex() == (
        "13ca86c5db0793ada6edfad27c177ddef13b4fabfbc5322822c4c8d8e6f9054b")


# --- genesis block --------------------------------------------------------------

def test_genesis_block_valid_end_to_end():
    block = Block(genesis_header(), (genesis_tx(),))
    res = validate_block(block, None, 2**224)
    assert res.valid, res.reason
    assert res.orphan is False


def test_genesis_block_wrong_tx_root():
    gh = genesis_header()
    bad = BlockHeader(0, bytes(32), T0, 2**224, 0, bytes(32), b"")
    res = validate_block(Block(bad, (genesis_tx(),)), None, 2**224)
    assert res.valid is False and "tx_root" in res.reason


def test_genesis_block_two_transactions_invalid():
    gh = genesis_header()
    cb = make_coinbase(1, [TxOutput(0x01, 1, ML_DIGEST_SYN)],
                       bytes.fromhex("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736"))
    res = validate_block(Block(gh, (genesis_tx(), cb)), None, 2**224)
    assert res.valid is False


# --- h=1 / h=2 chain ------------------------------------------------------------

def test_h1_h2_continuous_valid():
    gh = genesis_header()
    b1 = _build_block(1, gh, T0 + 30, [], 250_000_000)
    r1 = validate_block(b1, gh, 2**224)
    assert r1.valid, r1.reason
    b2 = _build_block(2, b1.header, T0 + 60, [], 250_000_000)
    r2 = validate_block(b2, b1.header, 2**224)
    assert r2.valid, r2.reason


def test_h5_after_h2_invalid():
    gh = genesis_header()
    b1 = _build_block(1, gh, T0 + 30, [], 250_000_000)
    b2 = _build_block(2, b1.header, T0 + 60, [], 250_000_000)
    b5 = _build_block(5, b2.header, T0 + 150, [], 250_000_000)
    res = validate_block(b5, b2.header, 2**224)
    assert res.valid is False and "H-HEIGHT" in res.reason


def test_h1_with_fee_paying_tx_valid_and_cap():
    gh = genesis_header()
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee, spent = _tx_0x01_with_fee(prev, 1_500_000 + 640_400)
    assert min_fee == 640_400
    # Coinbase claims exactly R(1) + fee.
    b1 = _build_block(1, gh, T0 + 30, [tx], 250_000_000 + 640_400)
    res = validate_block(b1, gh, 2**224, spent_outputs=spent)
    assert res.valid, res.reason
    # One qunit over the cap -> invalid.
    b1_over = _build_block(1, gh, T0 + 30, [tx], 250_000_000 + 640_401)
    res2 = validate_block(b1_over, gh, 2**224, spent_outputs=spent)
    assert res2.valid is False and "coinbase payment total" in res2.reason


def test_h1_no_utxo_state_skips_cap_with_note():
    gh = genesis_header()
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee, _spent = _tx_0x01_with_fee(prev, 1_500_000 + 640_400)
    b1 = _build_block(1, gh, T0 + 30, [tx], 250_000_000 + 640_400)
    res = validate_block(b1, gh, 2**224)  # spent_outputs=None
    assert res.valid, res.reason
    assert "skipped" in res.reason


# --- target / size / count / coinbase shape --------------------------------------

def test_target_check_three_invalid():
    gh = genesis_header()
    # target != expected
    b = _build_block(1, gh, T0 + 30, [], 250_000_000)
    bad = Block(BlockHeader(1, b.header.prev_hash, T0 + 30, 2**223, 0,
                            b.header.merkle_root, b""), b.transactions)
    assert validate_block(bad, gh, 2**224).valid is False
    # target = 0
    bad0 = Block(BlockHeader(1, b.header.prev_hash, T0 + 30, 0, 0,
                             b.header.merkle_root, b""), b.transactions)
    assert validate_block(bad0, gh, 2**224).valid is False
    # target > 2**228
    badmax = Block(BlockHeader(1, b.header.prev_hash, T0 + 30, 2**228 + 1, 0,
                               b.header.merkle_root, b""), b.transactions)
    assert validate_block(badmax, gh, 2**224).valid is False


def test_oversize_block_invalid():
    gh = genesis_header()
    b1 = _build_block(1, gh, T0 + 30, [], 250_000_000)
    big = Block(b1.header, b1.transactions, raw_size_bytes=2_000_001)
    assert validate_block(big, gh, 2**224).valid is False


def test_too_many_transactions_invalid():
    gh = genesis_header()
    root = bytes.fromhex(
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    cb = make_coinbase(1, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)], root)
    dummies = tuple(
        Transaction(1, (TxInput(bytes([i % 256]) * 32, 0, b"", 0x01, (), ()),),
                    (TxOutput(0x01, 1, ML_DIGEST_SYN),))
        for i in range(370))
    txs = (cb,) + dummies
    txids = [compute_txid(serialize_tx_body(t), FP) for t in txs]
    tx_root = compute_tx_root(txids, FP)
    header = BlockHeader(1, header_hash(gh), T0 + 30, 2**224, 0, tx_root, b"")
    res = validate_block(Block(header, txs), gh, 2**224)
    assert res.valid is False and "transaction count" in res.reason


def test_first_tx_not_coinbase_invalid():
    gh = genesis_header()
    prev = bytes.fromhex("aa" * 32)
    tx, _, _ = _tx_0x01_with_fee(prev, 2_140_400)
    root = _wtxid_root_for([tx])
    cb = make_coinbase(1, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)], root)
    txs = (tx, cb)
    txids = [compute_txid(serialize_tx_body(t), FP) for t in txs]
    header = BlockHeader(1, header_hash(gh), T0 + 30, 2**224, 0,
                         compute_tx_root(txids, FP), b"")
    res = validate_block(Block(header, txs), gh, 2**224)
    assert res.valid is False and "first transaction" in res.reason


def test_duplicate_txid_invalid_f128():
    gh = genesis_header()
    prev = bytes.fromhex("aa" * 32)
    tx, _, spent = _tx_0x01_with_fee(prev, 2_140_400)
    # Twin with the SAME tx_body but a fresh (hedged, randomized) ML-DSA
    # signature: same txid (txid covers tx_body only), different witness
    # and wtxid. Only the txid rule fires — exactly the F128 case.
    from qam_node.consensus.transaction import serialize_tx_body as _body
    from qam_node.crypto import keys as _keys
    from lane1_helpers import ml_keys as _ml_keys
    _pk, _sk = _ml_keys()
    body = _body(tx)
    sig2 = _keys.sign(_keys.ALG_ML_DSA_65, _sk,
                      _keys.CTX_TX + b"\x00" + FP + body, _keys.CTX_TX)
    assert sig2 != tx.inputs[0].signatures[0]
    twin = Transaction(1, (TxInput(prev, 0, b"", 0x01, (_pk,), (sig2,)),),
                       tx.outputs)
    assert compute_txid(_body(twin), FP) == compute_txid(body, FP)
    assert compute_wtxid(twin, FP) != compute_wtxid(tx, FP)
    b1 = _build_block(1, gh, T0 + 30, [tx, twin], 250_000_000 + 2 * 640_400)
    res = validate_block(b1, gh, 2**224, spent_outputs=spent)
    assert res.valid is False and "duplicate txid" in res.reason


def test_wtxid_root_mismatch_invalid():
    gh = genesis_header()
    prev = bytes.fromhex("aa" * 32)
    tx, _, spent = _tx_0x01_with_fee(prev, 2_140_400)
    # Build the block, then corrupt the coinbase 0xC1 root.
    b1 = _build_block(1, gh, T0 + 30, [tx], 250_000_000 + 640_400)
    cb = b1.transactions[0]
    bad_cb = Transaction(1, cb.inputs,
                         (cb.outputs[0], TxOutput(0xC1, 0, bytes(32))))
    bad = Block(b1.header, (bad_cb, tx))
    res = validate_block(bad, gh, 2**224, spent_outputs=spent)
    assert res.valid is False and "wtxid" in res.reason


# --- R-FREEZE + announce cap inside a block --------------------------------------

def test_block_at_h_end_with_0x01_tx_invalid():
    gh = genesis_header()
    parent = BlockHeader(H_END - 1, header_hash(gh), T0, 2**224, 0,
                         gh.merkle_root, b"")
    prev = bytes.fromhex("aa" * 32)
    tx, _, spent = _tx_0x01_with_fee(prev, 2_140_400)
    block = _build_block(H_END, parent, T0 + 30, [tx], 250_000_000,
                         coinbase_alg="slh", coinbase_pay_type=0x07,
                         coinbase_pay_digest=HOT_SLH_DIGEST_SYN)
    res = validate_block(block, parent, 2**224, spent_outputs=spent)
    assert res.valid is False and "R-FREEZE" in res.reason


def test_announce_cap_16_ok_17_rejected():
    gh = genesis_header()

    def revoke_tx(i):
        prev = bytes([i + 1]) * 32
        rev = bytearray(16_329)
        rev[104] = 1
        outs = [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
                TxOutput(0xB5, 0, bytes(rev))]
        tx, min_fee = make_tx_0x01(prev, 0, outs)
        spent = {(prev, 0): (1_000_000 + min_fee, 0x01)}
        return tx, min_fee, spent

    txs, fees, spent_all = [], 0, {}
    for i in range(16):
        tx, fee, spent = revoke_tx(i)
        txs.append(tx)
        fees += fee
        spent_all.update(spent)
    b16 = _build_block(1, gh, T0 + 30, txs, 250_000_000 + fees)
    r16 = validate_block(b16, gh, 2**224, spent_outputs=spent_all)
    assert r16.valid, r16.reason
    tx17, fee17, spent17 = revoke_tx(16)
    spent_all.update(spent17)
    b17 = _build_block(1, gh, T0 + 30, txs + [tx17],
                       250_000_000 + fees + fee17)
    r17 = validate_block(b17, gh, 2**224, spent_outputs=spent_all)
    assert r17.valid is False and "announcement-class" in r17.reason


# --- orphans -----------------------------------------------------------------------

def test_orphan_rejected_target_too_big():
    header = BlockHeader(5, bytes(32), 1_700_000_000, 2**228 + 1, 0,
                         bytes.fromhex("071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77"),
                         b"")
    cb = make_coinbase(5, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)],
                       bytes.fromhex("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736"))
    res = validate_block(Block(header, (cb,)), None, 2**224)
    assert res.valid is False and res.orphan is False


def test_orphan_rejected_pow_not_met():
    header = BlockHeader(5, bytes(32), 1_700_000_000, 1, 0,
                         bytes.fromhex("071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77"),
                         b"")
    cb = make_coinbase(5, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)],
                       bytes.fromhex("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736"))
    res = validate_block(Block(header, (cb,)), None, 2**224)
    assert res.valid is False and res.orphan is False


def test_orphan_accepted_with_mined_fixture():
    extra = bytes.fromhex(ORPHAN_EXTRA_HEX)
    header = BlockHeader(5, bytes(32), 1_700_000_000, 2**228, 0,
                         bytes.fromhex("071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77"),
                         extra)
    assert header_hash(header).hex() == ORPHAN_HEADER_HASH_HEX
    assert int.from_bytes(header_hash(header), "big") < 2**228
    cb = make_coinbase(5, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)],
                       bytes.fromhex("8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736"))
    res = validate_block(Block(header, (cb,)), None, 2**224)
    assert res.valid is True and res.orphan is True
