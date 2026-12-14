#!/usr/bin/env python3
"""Generate D-1 (Stage 5) golden fixtures for the Go second implementation.

Read-only against the Python node: imports qam_node + test helpers only,
never modifies Python code. Run with the Python node's venv:

    ../python/.venv/bin/python scripts/gen_d1_fixtures.py

Output (frozen fixture, the single source of truth for Go cross-checks):
    internal/crosscheck/testdata/d1-golden.json

Contents:
  golden        genesis / deterministic h1 / deterministic h2 serialization
                vectors (tx bodies, witnesses, txids, header serializations,
                header hashes, tx/wtxid roots)
  lwma_chain    real-chain LWMA targets for h=61..120 (chained prev target)
  migration     announcement_heights / check_versioned_logic /
                withdraw_effective / announcement_active / resolve_conflict /
                replacement_valid vectors
  reorg         detect_reorg vectors
  diff_blocks   whole-block differential corpus: block payload + parent
                header + spent view + python verdict + reason marker
  diff_txs      tx-level differential corpus (0x01 + 0x08): tx payload +
                spent view + versioned wiring + python verdict
  utxo_sequence UTXO snapshots after genesis / h1 / h2 (golden chain)
  gossip        Python-signed QAMGSP envelopes (tx + block payloads)

Determinism: all key material derives from the A.5 test seed
(kmac.SEED_A) via the F232 callback-injection route, and all
signatures use injected_rng with the same seed, so re-running this
script reproduces the fixture byte-for-byte. Fresh-key helpers
(lane1_helpers.ml_keys / make_coinbase) are NOT used here.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GO_ROOT = HERE.parent
PY_ROOT = GO_ROOT.parent / "python"
sys.path.insert(0, str(PY_ROOT))
sys.path.insert(0, str(PY_ROOT / "tests"))

from qam_node import config  # noqa: E402
from qam_node.consensus.header import (  # noqa: E402
    BlockHeader, header_hash, serialize_header,
)
from qam_node.consensus.transaction import (  # noqa: E402
    Transaction, TxInput, TxOutput, compute_txid, compute_wtxid,
    serialize_tx_body, serialize_witness, verify_transaction,
)
from qam_node.crypto import drbg, keys, kmac  # noqa: E402
from qam_node.crypto.address import address_digest  # noqa: E402
from qam_node.crypto.keys import H_END  # noqa: E402
from qam_node.difficulty import lwma as lwma_mod  # noqa: E402
from qam_node.p2p.gossip import (  # noqa: E402
    build_gossip_message, encode_block_payload, encode_gossip_envelope,
    encode_tx_payload, node_id_for_public_key,
)
from qam_node.reorg.detector import detect_reorg  # noqa: E402
from qam_node.utxo.apply import apply_block_to_utxo  # noqa: E402
from qam_node.utxo.set import UtxoSet  # noqa: E402
from qam_node.validation import migration as mig  # noqa: E402
from qam_node.validation import registry as reg  # noqa: E402
from qam_node.validation.block import (  # noqa: E402
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)
from lane1_helpers import FP, T0, genesis_header, genesis_tx  # noqa: E402
from stage5_lane1_helpers import (  # noqa: E402
    MINER_KEY_SEQ, MINER_KEY_TYPE, MINER_SEED, build_deterministic_coinbase,
    build_deterministic_h1_block, deterministic_miner_keypair,
)

OUT = GO_ROOT / "internal" / "crosscheck" / "testdata" / "d1-golden.json"

# ---------------------------------------------------------------- helpers

def hx(b: bytes) -> str:
    return b.hex()


def header_dict(h: BlockHeader) -> dict:
    return {
        "height": h.height,
        "prev_hash": hx(h.prev_hash),
        "timestamp": h.timestamp,
        "target": str(h.target),
        "nonce": h.nonce,
        "merkle_root": hx(h.merkle_root),
        "extra_data": hx(h.extra_data),
        "serialization": hx(serialize_header(h)),
        "header_hash": hx(header_hash(h)),
    }


def tx_dict(tx: Transaction) -> dict:
    body = serialize_tx_body(tx)
    return {
        "body": hx(body),
        "witness": hx(serialize_witness(tx)),
        "txid": hx(compute_txid(body, FP)),
        "wtxid": hx(compute_wtxid(tx, FP)),
        "txid_field": hx(tx.txid) if tx.txid else None,
    }


def det_sign_msg(sk: bytes, alg: int, ctx: bytes, msg: bytes,
                 key_type: int, seq: int) -> bytes:
    """Deterministic sign (injected RNG seeded from (seed, type, seq))."""
    sign_seed = kmac.derive_drbg_seed_from_master(
        MINER_SEED, key_type, seq)
    with drbg.injected_rng(sign_seed):
        return keys.sign(alg, sk, msg, ctx)


def det_sign(sk: bytes, ctx: bytes, msg: bytes) -> bytes:
    """Deterministic ML-DSA-65 sign (injected RNG, same seed as keypair)."""
    return det_sign_msg(sk, keys.ALG_ML_DSA_65, ctx, msg,
                        MINER_KEY_TYPE, MINER_KEY_SEQ)


def det_slh_keypair():
    """Deterministic SLH-DSA-SHAKE-192s keypair (seed A / type 0x02 / seq 0)."""
    alg, pk, sk = drbg.derive_keypair(MINER_SEED, 0x02, 0)
    assert alg == keys.ALG_SLH_DSA_SHAKE_192S
    return alg, pk, sk


def det_coinbase_slh(height: int, pay_outputs, wtxid_root: bytes) -> Transaction:
    """Deterministic SLH coinbase (ctx QAM/v6/coinbase-slh)."""
    _alg, pk, sk = det_slh_keypair()
    outs = tuple(pay_outputs) + (TxOutput(0xC1, 0, wtxid_root),)
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (), height)  # F313
    tx0 = Transaction(1, (inp,), outs)
    body = serialize_tx_body(tx0)
    sig = det_sign_msg(sk, keys.ALG_SLH_DSA_SHAKE_192S,
                       keys.CTX_COINBASE_SLH,
                       keys.CTX_COINBASE_SLH + b"\x00" + FP + body, 0x02, 0)
    inp_sig = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (sig,), height)  # F313
    return Transaction(1, (inp_sig,), outs)


def det_coinbase(height: int, pay_outputs, wtxid_root: bytes) -> Transaction:
    """Deterministic coinbase (miner keys, ML ctx QAM/v6/coinbase)."""
    _alg, pk, sk = deterministic_miner_keypair()
    outs = tuple(pay_outputs) + (TxOutput(0xC1, 0, wtxid_root),)
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (), height)  # F313
    tx0 = Transaction(1, (inp,), outs)
    body = serialize_tx_body(tx0)
    sig = det_sign(sk, keys.CTX_COINBASE,
                   keys.CTX_COINBASE + b"\x00" + FP + body)
    inp_sig = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (sig,), height)  # F313
    return Transaction(1, (inp_sig,), outs)


def det_pay_tx(prev_txid: bytes, prev_index: int, amount_in: int,
               outputs) -> tuple[Transaction, int]:
    """Deterministic 0x01 payment tx (miner keys, injected-RNG sig).

    Returns (tx, min_fee). Fee is computed from the tx0 size, which
    equals the final size (same signature length).
    """
    _alg, pk, sk = deterministic_miner_keypair()
    inp = TxInput(prev_txid, prev_index, b"", 0x01, (pk,), ())
    tx0 = Transaction(1, (inp,), tuple(outputs))
    body0 = serialize_tx_body(tx0)
    msg = keys.CTX_TX + b"\x00" + FP + body0
    sig = det_sign(sk, keys.CTX_TX, msg)
    inp_sig = TxInput(prev_txid, prev_index, b"", 0x01, (pk,), (sig,))
    tx = Transaction(1, (inp_sig,), tuple(outputs))
    size = len(serialize_tx_body(tx)) + len(serialize_witness(tx))
    return tx, 100_000 + size * 100


def wtxid_root_for(txs) -> bytes:
    wtxids = [bytes(32)] + [compute_wtxid(tx, FP) for tx in txs]
    return compute_wtxid_root(wtxids, FP)


def build_block(height: int, parent: BlockHeader, timestamp: int,
                extra_txs, coinbase_pay: int, coinbase_pay_type: int = 0x01,
                coinbase_pay_digest: bytes | None = None,
                coinbase_fn=det_coinbase) -> Block:
    root = wtxid_root_for(extra_txs)
    if coinbase_pay_digest is None:
        _alg, pk, _sk = deterministic_miner_keypair()
        coinbase_pay_digest = address_digest(0x01, pk)
    cb = coinbase_fn(height,
                     [TxOutput(coinbase_pay_type, coinbase_pay,
                               coinbase_pay_digest)], root)
    txs = (cb,) + tuple(extra_txs)
    txids = [compute_txid(serialize_tx_body(tx), FP) for tx in txs]
    tx_root = compute_tx_root(txids, FP)
    prev = header_hash(parent) if parent is not None else bytes(32)
    header = BlockHeader(height, prev, timestamp, 2**224, 0, tx_root, b"")
    return Block(header, txs)


def spent_entry(amount: int, type_byte: int, digest: bytes) -> dict:
    return {"amount": amount, "type": type_byte, "digest": hx(digest)}


# ---------------------------------------------------------------- golden chain

def build_golden():
    gh = genesis_header()
    gtx = genesis_tx()
    genesis = {
        "tx": tx_dict(gtx),
        "header": header_dict(gh),
        "tx_root": hx(compute_tx_root(
            [compute_txid(serialize_tx_body(gtx), FP)], FP)),
    }
    h1_block, h1_hash, h1_txid = build_deterministic_h1_block()
    h1_cb = h1_block.transactions[0]
    h1 = {
        "tx_coinbase": tx_dict(h1_cb),
        "header": header_dict(h1_block.header),
        "header_hash": hx(h1_hash),
        "coinbase_txid": hx(h1_txid),
        "tx_root": hx(h1_block.header.merkle_root),
        "wtxid_root": hx(compute_wtxid_root([bytes(32)], FP)),
        "block_payload": hx(encode_block_payload(h1_block)),
    }
    # h2: coinbase (det, pays R(2)) + payment tx spending h1 cb out0.
    _alg, miner_pk, _sk = deterministic_miner_keypair()
    miner_digest = address_digest(0x01, miner_pk)
    amount_in = 250_000_000  # h1 coinbase payment R(1)
    pay_tx, min_fee = det_pay_tx(
        h1_txid, 0, amount_in,
        [TxOutput(0x01, 1_000_000, miner_digest),
         TxOutput(0x01, 500_000, miner_digest)])
    assert amount_in - 1_500_000 >= min_fee, "fee too small"
    h2_block = build_block(2, h1_block.header, T0 + 60, [pay_tx],
                           250_000_000)
    h2_cb = h2_block.transactions[0]
    h2_txid = compute_txid(serialize_tx_body(h2_cb), FP)
    h2 = {
        "tx_coinbase": tx_dict(h2_cb),
        "tx_payment": tx_dict(pay_tx),
        "payment_min_fee": min_fee,
        "payment_fee_paid": amount_in - 1_500_000,
        "header": header_dict(h2_block.header),
        "header_hash": hx(header_hash(h2_block.header)),
        "coinbase_txid": hx(h2_txid),
        "payment_txid": hx(compute_txid(serialize_tx_body(pay_tx), FP)),
        "tx_root": hx(h2_block.header.merkle_root),
        "wtxid_root": hx(wtxid_root_for([pay_tx])),
        "block_payload": hx(encode_block_payload(h2_block)),
        "tx_payment_payload": hx(encode_tx_payload(pay_tx)),
    }
    return gh, h1_block, h2_block, pay_tx, {
        "genesis": genesis, "h1": h1, "h2": h2,
        "miner_public_key": hx(miner_pk),
        "miner_digest": hx(miner_digest),
        "fingerprint": hx(FP),
        "t0": T0,
        "h_end": H_END,
    }


# ---------------------------------------------------------------- LWMA chain

def build_lwma():
    # timestamps: genesis T0; blocks 1..60 +30s; 61..90 +15s; 91..120 +45s.
    times = [T0]
    for h in range(1, 121):
        step = 30 if h <= 60 else (15 if h <= 90 else 45)
        times.append(times[-1] + step)
    out = []
    prev_target = 2**224
    for h in range(61, 121):
        solve = [times[i] - times[i - 1] for i in range(h - 60, h)]
        assert len(solve) == 60
        target = lwma_mod.lwma_target(solve, prev_target)
        out.append({"height": h, "solve_times": solve,
                    "prev_target": str(prev_target),
                    "target": str(target)})
        prev_target = target
    return out


# ---------------------------------------------------------------- migration

def build_migration():
    heights = []
    for level, h_l2, single in [
            (1, 1_000, False), (1, 1_000, True),
            (2, 1_000, False), (2, 1_000, True),
            (1, 0, False), (2, 500_000, False)]:
        ah = mig.announcement_heights(level, h_l2,
                                      single_sig_emergency=single)
        heights.append({
            "level": level, "h_l2": h_l2, "single_sig_emergency": single,
            "notice_blocks": ah.notice_blocks,
            "upgrade_blocks": ah.upgrade_blocks,
            "h_start": ah.h_start, "h_end": ah.h_end, "h_cut": ah.h_cut,
            "freeze_blocks": ah.freeze_blocks})
    logic_cases = []
    for logic_id, height, activation in [
            (0x0001, 200_000, {0x0001: 126_720}),
            (0x0001, 100_000, {0x0001: 126_720}),
            (0x0001, 126_720, {0x0001: 126_720}),
            (0x0001, 200_000, None),
            (0x0002, 200_000, {0x0002: 126_720}),
            (0x0003, 200_000, {0x0003: 126_720}),
            (0x0004, 200_000, {0x0004: 126_720}),
            (0x0000, 200_000, {0x0000: 126_720})]:
        chk = mig.check_versioned_logic(
            logic_id, height, activation_heights=activation)
        valid, reason = chk.valid, chk.reason
        logic_cases.append({
            "logic_id": logic_id, "height": height,
            "activation_heights": (
                {str(k): v for k, v in activation.items()}
                if activation is not None else None),
            "valid": valid, "reason": reason})
    withdraw = [
        {"h_w": 107_560, "h_cut": 107_560, "effective": mig.withdraw_effective(107_560, 107_560)},
        {"h_w": 107_561, "h_cut": 107_560, "effective": mig.withdraw_effective(107_561, 107_560)},
        {"h_w": 0, "h_cut": 107_560, "effective": mig.withdraw_effective(0, 107_560)},
    ]
    rec = mig.AnnounceRecord(
        ann_id=bytes.fromhex("02" * 32), layer=0x01, level=1, seq=1,
        h_l2=1_000, anchor_hash=bytes(32), h_start=127_720,
        h_end=646_120, h_cut=107_560, single_sig_emergency=False,
        h_inc=1_500)
    active = [
        {"height": h, "active": mig.announcement_active(rec, h)}
        for h in (100_000, 127_720, 200_000, 646_119, 646_120)]
    a = mig.AnnounceRecord(
        ann_id=b"\x02" * 32, layer=0x01, level=1, seq=1, h_l2=1_000,
        anchor_hash=bytes(32), h_start=127_720, h_end=646_120,
        h_cut=107_560, single_sig_emergency=False, h_inc=1_500)
    b = mig.AnnounceRecord(
        ann_id=b"\x01" * 32, layer=0x01, level=1, seq=2, h_l2=1_000,
        anchor_hash=bytes(32), h_start=127_720, h_end=646_120,
        h_cut=107_560, single_sig_emergency=False, h_inc=1_500)
    c = mig.AnnounceRecord(
        ann_id=b"\x00" * 32, layer=0x01, level=1, seq=1, h_l2=1_000,
        anchor_hash=bytes(32), h_start=127_720, h_end=646_120,
        h_cut=107_560, single_sig_emergency=True, h_inc=1_500)
    winner = mig.resolve_conflict([a, b, c])
    winner2 = mig.resolve_conflict([a, c])
    late = mig.AnnounceRecord(
        ann_id=b"\x03" * 32, layer=0x01, level=1, seq=2, h_l2=1_000,
        anchor_hash=bytes(32), h_start=127_720, h_end=646_120,
        h_cut=107_560, single_sig_emergency=False, h_inc=200_000)
    ok, reason = mig.replacement_valid(b, a)
    ok_late, reason_late = mig.replacement_valid(late, a)
    return {
        "announcement_heights": heights,
        "check_versioned_logic": logic_cases,
        "withdraw_effective": withdraw,
        "announcement_active": active,
        "resolve_conflict": {
            "abc_winner_ann_id": hx(winner.ann_id),
            "ac_winner_ann_id": hx(winner2.ann_id),
            "empty_winner": mig.resolve_conflict([]) is None,
        },
        "replacement_valid": [
            {"valid": ok, "reason": reason},
            {"valid": ok_late, "reason": reason_late},
        ],
    }


# ---------------------------------------------------------------- reorg

def build_reorg():
    old_tip = bytes.fromhex("aa" * 32)
    new_tip = bytes.fromhex("bb" * 32)
    cases = []
    for fork, depth, old_cw, new_cw in [
            (100, 5, 10**6, 10**6 + 1),
            (100, 5, 10**6, 10**6),
            (100, 5, 10**6 + 1, 10**6),
            (100, 119, 10**6, 10**6 + 1),
            (100, 120, 10**6, 10**6 + 1),
            (100, 200, 10**6, 10**6 + 1),
            (0, 1, None, None)]:
        ev = detect_reorg(old_tip, new_tip, fork, depth,
                          old_chainwork=old_cw, new_chainwork=new_cw)
        cases.append({
            "fork_height": fork, "depth": depth,
            "old_chainwork": str(old_cw) if old_cw is not None else None,
            "new_chainwork": str(new_cw) if new_cw is not None else None,
            "event": None if ev is None else {
                "fork_height": ev.fork_height, "depth": ev.depth,
                "needs_alert": ev.needs_alert},
        })
    ev_same = detect_reorg(old_tip, old_tip, 100, 5,
                           old_chainwork=10**6, new_chainwork=10**6 + 1)
    cases.append({"fork_height": 100, "depth": 5,
                  "old_chainwork": str(10**6),
                  "new_chainwork": str(10**6 + 1),
                  "same_tip": True, "event": None if ev_same is None else {
                      "fork_height": ev_same.fork_height,
                      "depth": ev_same.depth,
                      "needs_alert": ev_same.needs_alert}})
    return cases


# ---------------------------------------------------------------- diff blocks

MARKERS = {
    "duplicate txid": "duplicate txid",
    "intra-block double-spend": "intra-block double-spend",
    "R-FREEZE": "R-FREEZE",
    "announcement-class outputs": "announcement-class outputs",
    "txid field": "txid field",
    "tx_root mismatch": "tx_root mismatch",
    "coinbase invalid": "coinbase invalid",
    "coinbase payment total": "coinbase payment total",
    "first transaction must be the coinbase": "first transaction must be the coinbase",
    "coinbase must be the first and only": "coinbase must be the first and only",
    "activates at height": "activates at height",
    "no L2 activation height": "no L2 activation height",
    "0x08": "0x08",
}


def marker_for(reason: str) -> str:
    for key, marker in MARKERS.items():
        if key in reason:
            return marker
    raise AssertionError(f"no reason marker for python reason: {reason!r}")


def block_case(case_id: str, desc: str, block: Block,
               parent: BlockHeader | None, expected_target: int,
               spent: dict, h_end: int | None = None,
               txid_overrides: dict | None = None) -> dict:
    kwargs: dict = {}
    if h_end is not None:
        kwargs["h_end"] = h_end
    res = validate_block(block, parent, expected_target, FP,
                         spent_outputs=spent if spent else None, **kwargs)
    spent_json = {}
    for (txid, idx), entry in (spent or {}).items():
        if len(entry) == 2:
            amount, typ = entry
            digest = None
        else:
            amount, typ, digest = entry
        spent_json[f"{hx(txid)}:{idx}"] = {
            "amount": amount, "type": typ,
            "digest": hx(digest) if digest is not None else None}
    return {
        "id": case_id, "desc": desc,
        "block_payload": hx(encode_block_payload(block)),
        "parent_header": header_dict(parent) if parent is not None else None,
        "expected_target": str(expected_target),
        "spent_outputs": spent_json,
        "h_end": h_end,
        "txid_field_overrides": txid_overrides or {},
        "python": {"valid": res.valid, "reason": res.reason,
                   "orphan": res.orphan,
                   "marker": marker_for(res.reason) if not res.valid else ""},
    }


def build_diff_blocks(gh, h1_block, h2_block, pay_tx):
    _alg, miner_pk, _sk = deterministic_miner_keypair()
    miner_digest = address_digest(0x01, miner_pk)
    h1_txid = compute_txid(serialize_tx_body(h1_block.transactions[0]), FP)
    h1_view = {(h1_txid, 0): (250_000_000, 0x01, miner_digest)}
    cases = []
    # d01: valid h1 coinbase-only.
    cases.append(block_case(
        "d01", "valid h1 coinbase-only", h1_block, gh, 2**224, {}))
    # d02: valid h2 with payment tx.
    cases.append(block_case(
        "d02", "valid h2 coinbase + payment tx spending h1 cb out0",
        h2_block, h1_block.header, 2**224, h1_view))
    # d03: F306 order — txid field mismatch AND bad coinbase wtxid root.
    pay2, _ = det_pay_tx(
        h1_txid, 0, 250_000_000,
        [TxOutput(0x01, 900_000, miner_digest),
         TxOutput(0x01, 400_000, miner_digest)])
    # The txid-field mismatch must ALSO be present on the Python side:
    # the txid field is not on the wire (block payload carries bodies
    # only), so the fixture carries it as an override AND the Python
    # block carries it in the Transaction.txid field.
    from dataclasses import replace as _replace  # noqa: E402
    wrong_txid = bytes.fromhex("ff" * 32)
    pay2 = _replace(pay2, txid=wrong_txid)
    bad_root_block = build_block(2, h1_block.header, T0 + 60, [pay2],
                                 250_000_000)
    # corrupt the coinbase 0xC1 root (last output payload -> zeros).
    cb_bad = bad_root_block.transactions[0]
    outs_bad = tuple(
        TxOutput(o.type_byte, o.amount_qunit,
                 bytes(32) if o.type_byte == 0xC1 else o.payload)
        for o in cb_bad.outputs)
    cb_bad = Transaction(1, cb_bad.inputs, outs_bad, cb_bad.txid)
    txs_bad = (cb_bad,) + bad_root_block.transactions[1:]
    txids_bad = [compute_txid(serialize_tx_body(tx), FP) for tx in txs_bad]
    hdr_bad = BlockHeader(
        2, header_hash(h1_block.header), T0 + 60, 2**224, 0,
        compute_tx_root(txids_bad, FP), b"")
    block_bad = Block(hdr_bad, txs_bad)
    cases.append(block_case(
        "d03", "F306: txid field mismatch + bad coinbase wtxid root "
               "(txid reason must win)", block_bad, h1_block.header,
        2**224, h1_view,
        txid_overrides={"1": hx(wrong_txid)}))
    # d04: announce cap 17 (fires before per-tx validation).
    ann_payload = bytes([0x01, 0x02]) + bytes(32_662)
    assert len(ann_payload) == 32_664
    syn_pk = bytes((7 * i + 1) % 256 for i in range(1952))
    def _ann_tx(n_outs: int) -> Transaction:
        inp = TxInput(bytes(32), 0, b"", 0x01, (syn_pk,), ())
        outs = tuple(TxOutput(0xB3, 0, ann_payload) for _ in range(n_outs))
        return Transaction(1, (inp,), outs)
    ann_block = build_block(2, h1_block.header, T0 + 60,
                            [_ann_tx(9), _ann_tx(8)], 250_000_000)
    cases.append(block_case(
        "d04", "announcement-class outputs 17 > 16 per block",
        ann_block, h1_block.header, 2**224, h1_view))
    # d05: F296 intra-block double-spend (two txs, same h1 cb out0).
    pay_a, _ = det_pay_tx(
        h1_txid, 0, 250_000_000,
        [TxOutput(0x01, 1_000_000, miner_digest),
         TxOutput(0x01, 500_000, miner_digest)])
    pay_b, _ = det_pay_tx(
        h1_txid, 0, 250_000_000,
        [TxOutput(0x01, 900_000, miner_digest),
         TxOutput(0x01, 400_000, miner_digest)])
    ds_block = build_block(2, h1_block.header, T0 + 60, [pay_a, pay_b],
                           250_000_000)
    cases.append(block_case(
        "d05", "F296: two txs spend the same h1 cb out0",
        ds_block, h1_block.header, 2**224, h1_view))
    # d06: duplicate txid (same payment tx twice).
    dup_block = build_block(2, h1_block.header, T0 + 60, [pay_tx, pay_tx],
                            250_000_000)
    cases.append(block_case(
        "d06", "F128: same payment tx twice in one block",
        dup_block, h1_block.header, 2**224, h1_view))
    # d07: R-FREEZE at exactly H_end (parent h=645119, SLH coinbase).
    # Deterministic SLH coinbase (seed A / type 0x02); NOT lane1
    # make_coinbase(alg="slh") (fresh keys + hedged sig = not reproducible).
    _a, slh_pk, _s = det_slh_keypair()
    hot_digest = address_digest(0x07, slh_pk)
    parent_he = BlockHeader(645_119, header_hash(gh), T0 + 645_119 * 30,
                            2**224, 0, bytes(32), b"")
    freeze_tx, _fee = det_pay_tx(
        bytes(32), 0, 10_000_000,
        [TxOutput(0x01, 1_000_000, miner_digest),
         TxOutput(0x01, 500_000, miner_digest)])
    freeze_view = {(bytes(32), 0): (10_000_000, 0x01, miner_digest)}
    root_he = wtxid_root_for([freeze_tx])
    cb_slh = det_coinbase_slh(
        645_120, [TxOutput(0x07, 250_000_000, hot_digest)], root_he)
    txs_he = (cb_slh, freeze_tx)
    txids_he = [compute_txid(serialize_tx_body(tx), FP) for tx in txs_he]
    hdr_he = BlockHeader(645_120, header_hash(parent_he),
                         T0 + 645_120 * 30, 2**224, 0,
                         compute_tx_root(txids_he, FP), b"")
    freeze_block = Block(hdr_he, txs_he)
    cases.append(block_case(
        "d07", "R-FREEZE: 0x01 tx at h == H_end (645120), SLH coinbase",
        freeze_block, parent_he, 2**224, freeze_view))
    # d08: coinbase payment cap (pays R + fees + 1).
    pay_fee = 250_000_000 - 1_500_000
    cap_block = build_block(2, h1_block.header, T0 + 60, [pay_tx],
                            250_000_000 + pay_fee + 1)
    cases.append(block_case(
        "d08", "coinbase payment total > R(h) + fees",
        cap_block, h1_block.header, 2**224, h1_view))
    # d09: coinbase wrong wtxid root.
    cb9 = h2_block.transactions[0]
    outs9 = tuple(
        TxOutput(o.type_byte, o.amount_qunit,
                 bytes(32) if o.type_byte == 0xC1 else o.payload)
        for o in cb9.outputs)
    cb9_bad = Transaction(1, cb9.inputs, outs9, cb9.txid)
    txs9 = (cb9_bad, h2_block.transactions[1])
    txids9 = [compute_txid(serialize_tx_body(tx), FP) for tx in txs9]
    hdr9 = BlockHeader(2, header_hash(h1_block.header), T0 + 60, 2**224, 0,
                       compute_tx_root(txids9, FP), b"")
    cases.append(block_case(
        "d09", "coinbase 0xC1 root != recomputed wtxid root",
        Block(hdr9, txs9), h1_block.header, 2**224, h1_view))
    # d10: tx_root mismatch (header merkle_root zeroed).
    hdr10 = BlockHeader(2, h2_block.header.prev_hash, T0 + 60, 2**224, 0,
                        bytes(32), b"")
    cases.append(block_case(
        "d10", "tx_root mismatch: header merkle_root zeroed",
        Block(hdr10, h2_block.transactions), h1_block.header, 2**224,
        h1_view))
    # d11: genesis block valid.
    cases.append(block_case(
        "d11", "genesis block valid",
        Block(gh, (genesis_tx(),)), None, 2**224, {}))
    # d12: second coinbase-shaped tx in genesis block.
    cases.append(block_case(
        "d12", "genesis block with two coinbase-shaped txs",
        Block(gh, (genesis_tx(), genesis_tx())), None, 2**224, {}))
    return cases


# ---------------------------------------------------------------- diff txs

def build_diff_txs(pay_tx, h1_txid):
    _alg, miner_pk, _sk = deterministic_miner_keypair()
    miner_digest = address_digest(0x01, miner_pk)
    cases = []

    def tx_case(case_id, desc, tx, spent, height, activation,
                vin, vout):
        res = verify_transaction(
            tx, FP, spent_outputs=spent, height=height,
            activation_heights=activation,
            versioned_inputs=vin, versioned_outputs=vout)
        spent_json = {}
        for (txid, idx), entry in (spent or {}).items():
            amount, typ, digest = entry
            spent_json[f"{hx(txid)}:{idx}"] = {
                "amount": amount, "type": typ, "digest": hx(digest)}
        cases.append({
            "id": case_id, "desc": desc,
            "tx_payload": hx(encode_tx_payload(tx)),
            "spent_outputs": spent_json,
            "height": height,
            "activation_heights": (
                {str(k): v for k, v in activation.items()}
                if activation is not None else None),
            "versioned_inputs": (
                {str(k): v for k, v in vin.items()} if vin else None),
            "versioned_outputs": (
                {str(k): v for k, v in vout.items()} if vout else None),
            "python": {"valid": res.valid, "reason": res.reason,
                       "fee_qunit": res.fee_qunit,
                       "fee_checked": res.fee_checked,
                       "marker": marker_for(res.reason)
                       if not res.valid else ""},
        })

    # t01: plain 0x01 payment tx (the golden h2 payment tx), standalone.
    tx_case("t01", "valid 0x01 payment tx (golden h2 tx)",
            pay_tx, {(h1_txid, 0): (250_000_000, 0x01, miner_digest)},
            None, None, None, None)
    # t02..t05: 0x08 logic 0x0001 (ML key material, miner keys).
    digest08 = reg.address_digest_08(0x0001, miner_pk)

    # (sign with the miner secret key; det_sign takes sk)
    def build_tx08(amount_in=10_000_000, amount_out=1_000_000):
        _a, _pk, sk = deterministic_miner_keypair()
        inp = TxInput(bytes(32), 0, b"", 0x08, (miner_pk,), ())
        tx0 = Transaction(1, (inp,),
                          (TxOutput(0x08, amount_out, digest08),))
        body = serialize_tx_body(tx0)
        msg = keys.CTX_TX + b"\x00" + FP + body
        sig = det_sign(sk, keys.CTX_TX, msg)
        inp_sig = TxInput(bytes(32), 0, b"", 0x08, (miner_pk,), (sig,))
        return Transaction(1, (inp_sig,),
                           (TxOutput(0x08, amount_out, digest08),))

    spent08 = {(bytes(32), 0): (10_000_000, 0x08, digest08)}
    tx_case("t02", "0x08 logic 0x0001 activated at 126720, h=200000",
            build_tx08(), spent08, 200_000, {0x0001: 126_720},
            {0: 0x0001}, {0: 0x0001})
    tx_case("t03", "0x08 logic 0x0001 before activation (h=100000)",
            build_tx08(), spent08, 100_000, {0x0001: 126_720},
            {0: 0x0001}, {0: 0x0001})
    tx_case("t04", "0x08 logic 0x0001, no activation heights (fail closed)",
            build_tx08(), spent08, 200_000, None,
            {0: 0x0001}, {0: 0x0001})
    tx_case("t05", "0x08 wrong logic 0x0002 for 1952 B key material",
            build_tx08(), spent08, 200_000, {0x0002: 126_720},
            {0: 0x0002}, {0: 0x0002})
    return cases


# ---------------------------------------------------------------- UTXO sequence

def build_utxo_sequence(gh, h1_block, h2_block):
    snap = UtxoSet()
    out = []
    for label, block in (("genesis", Block(gh, (genesis_tx(),))),
                         ("h1", h1_block), ("h2", h2_block)):
        apply_block_to_utxo(block, snap)
        entries = snapshot_entries(snap)
        out.append({"after": label, "height": block.header.height,
                    "count": len(entries), "entries": entries})
    return out, snap


# ---------------------------------------------------------------- gossip

def build_gossip(pay_tx, h1_block):
    _alg, pk, sk = deterministic_miner_keypair()
    node_id = node_id_for_public_key(pk)
    ts = T0 + 60
    tx_payload = encode_tx_payload(pay_tx)
    msg = build_gossip_message(FP, 0x01, node_id, 1, ts, tx_payload)
    # Deterministic signature (injected RNG): the fixture must reproduce.
    sig = det_sign(sk, b"QAM/v6/p2p", msg)
    env_tx = encode_gossip_envelope(
        chain_fingerprint=FP, msg_type=0x01, sender_node_id=node_id,
        seq=1, timestamp=ts, payload=tx_payload, signature=sig)
    block_payload = encode_block_payload(h1_block)
    msg_b = build_gossip_message(FP, 0x02, node_id, 2, ts, block_payload)
    sig_b = det_sign(sk, b"QAM/v6/p2p", msg_b)
    env_block = encode_gossip_envelope(
        chain_fingerprint=FP, msg_type=0x02, sender_node_id=node_id,
        seq=2, timestamp=ts, payload=block_payload, signature=sig_b)
    nodeid_payload = node_id
    env_nodeid = encode_gossip_envelope(
        chain_fingerprint=FP, msg_type=0x03, sender_node_id=node_id,
        seq=3, timestamp=ts, payload=nodeid_payload, signature=b"")
    return {
        "public_key": hx(pk),
        "node_id": hx(node_id),
        "tx_envelope": hx(env_tx),
        "tx_payload": hx(tx_payload),
        "block_envelope": hx(env_block),
        "block_payload": hx(block_payload),
        "nodeid_envelope": hx(env_nodeid),
        "seq_tx": 1, "seq_block": 2, "seq_nodeid": 3,
        "timestamp": ts,
    }


# ---------------------------------------------------------------- reorg sequence

def snapshot_entries(snap) -> list:
    entries = []
    for (txid, idx), u in sorted(snap.snapshot().items()):
        entries.append({"txid": hx(txid), "index": idx,
                        "amount": u.amount_qunit,
                        "type": u.type_byte,
                        "digest": hx(u.owner_digest)})
    return entries


def build_reorg_sequence(gh, h1_block, h2_block):
    """Fork switch at h2: apply h2, roll back, apply h2-alt.

    h2-alt spends the same h1 coinbase output with different amounts.
    Both Python and Go must select the same winner by chainwork (equal
    work here: same target, same height — first-seen wins, i.e. the
    reorg detector returns None for equal work; the switch itself is
    exercised via apply/rollback/apply and snapshot equality).
    """
    from qam_node.utxo.apply import rollback_block  # noqa: E402
    _alg, miner_pk, _sk = deterministic_miner_keypair()
    miner_digest = address_digest(0x01, miner_pk)
    h1_txid = compute_txid(
        serialize_tx_body(h1_block.transactions[0]), FP)
    pay_alt, _ = det_pay_tx(
        h1_txid, 0, 250_000_000,
        [TxOutput(0x01, 900_000, miner_digest),
         TxOutput(0x01, 400_000, miner_digest)])
    h2_alt = build_block(2, h1_block.header, T0 + 60, [pay_alt],
                         250_000_000)
    snap = UtxoSet()
    apply_block_to_utxo(Block(gh, (genesis_tx(),)), snap)
    apply_block_to_utxo(h1_block, snap)
    s1 = snapshot_entries(snap)
    receipt = apply_block_to_utxo(h2_block, snap)
    s2 = snapshot_entries(snap)
    rollback_block(h2_block, snap, receipt)
    s1_after_rollback = snapshot_entries(snap)
    assert s1_after_rollback == s1, "python rollback did not restore S1"
    apply_block_to_utxo(h2_alt, snap)
    s2_alt = snapshot_entries(snap)
    return {
        "h2_alt_block_payload": hx(encode_block_payload(h2_alt)),
        "h2_alt_payment_txid": hx(
            compute_txid(serialize_tx_body(pay_alt), FP)),
        "after_h1": s1,
        "after_h2": s2,
        "after_rollback_h2": s1_after_rollback,
        "after_h2_alt": s2_alt,
    }


def write_py_node_db(final_set, node_id: bytes):
    """Write the final UTXO set + one last_seq row with the PYTHON
    stores, for the Go cross-read test (Go opens py-node.db)."""
    from qam_node.p2p.replay import ReplayWindow  # noqa: E402
    from qam_node.p2p.seq_store import SeqStore  # noqa: E402
    from qam_node.utxo.store import UtxoStore  # noqa: E402
    path = OUT.parent / "py-node.db"
    if path.exists():
        path.unlink()
    store = UtxoStore(path)
    store.save_all(final_set)
    store.close()
    seq = SeqStore(path)
    window = ReplayWindow(node_id)
    window.restore(2, {1, 2})
    seq.save(node_id, FP, window)
    seq.close()
    return {"py_node_db": str(path), "last_seq": {
        "sender_node_id": hx(node_id), "highest_seq": 2,
        "seen": [1, 2]}}


# ---------------------------------------------------------------- main

def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    gh, h1_block, h2_block, pay_tx, golden = build_golden()
    h1_txid = compute_txid(
        serialize_tx_body(h1_block.transactions[0]), FP)
    utxo_seq, final_set = build_utxo_sequence(gh, h1_block, h2_block)
    _alg, _pk, _sk = deterministic_miner_keypair()
    from qam_node.p2p.gossip import node_id_for_public_key as _nid
    node_id = _nid(_pk)
    fixture = {
        "meta": {
            "generator": "scripts/gen_d1_fixtures.py",
            "draft": "v7.21 (F313 height commitment; regenerated 2026-12-11)",
            "fingerprint": hx(FP),
            "t0": T0,
            "h_end": H_END,
            "note": "All keys/signatures deterministic from kmac.SEED_A "
                    "via F232 callback injection; re-running reproduces "
                    "this file byte-for-byte.",
        },
        "golden": golden,
        "lwma_chain": build_lwma(),
        "migration": build_migration(),
        "reorg": build_reorg(),
        "diff_blocks": build_diff_blocks(gh, h1_block, h2_block, pay_tx),
        "diff_txs": build_diff_txs(pay_tx, h1_txid),
        "utxo_sequence": utxo_seq,
        "reorg_sequence": build_reorg_sequence(gh, h1_block, h2_block),
        "gossip": build_gossip(pay_tx, h1_block),
        "crossread": write_py_node_db(final_set, node_id),
    }
    OUT.write_text(json.dumps(fixture, indent=2) + "\n")
    print(f"wrote {OUT}")
    print(f"diff_blocks: {len(fixture['diff_blocks'])} cases, "
          f"diff_txs: {len(fixture['diff_txs'])} cases, "
          f"lwma: {len(fixture['lwma_chain'])} heights, "
          f"utxo snapshots: "
          f"{[s['count'] for s in fixture['utxo_sequence']]}")
    for c in fixture["diff_blocks"]:
        p = c["python"]
        print(f"  {c['id']}: valid={p['valid']} marker={p['marker']!r} "
              f"reason={p['reason'][:100]!r}")
    for c in fixture["diff_txs"]:
        p = c["python"]
        print(f"  {c['id']}: valid={p['valid']} marker={p['marker']!r} "
              f"reason={p['reason'][:100]!r}")


if __name__ == "__main__":
    main()
