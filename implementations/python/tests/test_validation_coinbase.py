"""Coinbase validation tests (lane 1).

C1–C5 reuse the Stage-1 vector file (same JSON, same md5) — no new
vectors invented here. Each vector's tx_body is parsed into a real
Transaction (pubkey + outputs) and the recorded signature is verified
through validate_coinbase_detailed (matrix reused from crypto.keys).
"""
import hashlib
import json
import struct
from pathlib import Path

from lane1_helpers import (
    FP, ML_DIGEST_SYN, genesis_tx, make_coinbase,
)
from qam_node.consensus.transaction import Transaction, TxInput, TxOutput
from qam_node.crypto import keys
from qam_node.validation.coinbase import (
    validate_coinbase, validate_coinbase_detailed,
)

REPO = Path(__file__).resolve().parents[1]
EXP3 = REPO / "tests" / "fixtures" / "exp3-coinbase-vectors.json"


def _load():
    data = EXP3.read_bytes()
    assert hashlib.md5(data).hexdigest() == "f1e65f41fe76f5d2169ab0b861d01abe"
    return json.loads(data)


def _tx_from_vector(v):
    """Parse a C-vector tx_body into a Transaction with the recorded sig."""
    body = bytes.fromhex(v["tx_body_hex"])
    assert len(body) == v["tx_body_len"]
    off = 0
    (ver,) = struct.unpack_from("<I", body, off); off += 4
    assert ver == 1
    (n_in,) = struct.unpack_from("<I", body, off); off += 4
    assert n_in == 1
    prev_txid = body[off:off + 32]; off += 32
    (prev_idx,) = struct.unpack_from("<I", body, off); off += 4
    tag = body[off]; off += 1
    assert tag == 0x00
    (pk_len,) = struct.unpack_from("<I", body, off); off += 4
    pk = body[off:off + pk_len]; off += pk_len
    (cb_height,) = struct.unpack_from("<Q", body, off); off += 8  # F313
    (n_out,) = struct.unpack_from("<I", body, off); off += 4
    outs = []
    for _ in range(n_out):
        t = body[off]; off += 1
        if t in (0x01, 0x02, 0x04, 0x07):
            digest = body[off:off + 32]; off += 32
            (amount,) = struct.unpack_from("<Q", body, off); off += 8
            outs.append(TxOutput(t, amount, digest))
        elif t == 0xC1:
            root = body[off:off + 32]; off += 32
            outs.append(TxOutput(t, 0, root))
        else:
            raise AssertionError(f"unexpected output type 0x{t:02X}")
    assert off == len(body)
    sig = bytes.fromhex(v["sig_hex"])
    inp = TxInput(prev_txid, prev_idx, b"", 0x00, (pk,), (sig,), cb_height)
    return Transaction(1, (inp,), tuple(outs)), outs[-1].payload


def test_genesis_coinbase_valid():
    res = validate_coinbase_detailed(genesis_tx(), 0, keys.H_END)
    assert res.valid, res.reason
    assert validate_coinbase(genesis_tx(), 0, keys.H_END) is True


def test_genesis_coinbase_wrong_txid_rejected():
    tx = genesis_tx()
    bad_root = TxOutput(0xC1, 0, bytes(32))
    bad = Transaction(1, tx.inputs, (bad_root,))
    assert validate_coinbase(bad, 0, keys.H_END) is False


def test_c1_transition_ml_accepted():
    doc = _load()
    tx, root = _tx_from_vector(doc["vectors"]["C1"])
    res = validate_coinbase_detailed(tx, 645_119, keys.H_END,
                                     expected_wtxid_root=root)
    assert res.valid, res.reason
    assert res.alg_id == keys.ALG_ML_DSA_65
    assert res.matrix_accept is True and res.sig_valid is True


def test_c2_h_end_slh_accepted():
    doc = _load()
    tx, root = _tx_from_vector(doc["vectors"]["C2"])
    res = validate_coinbase_detailed(tx, 645_120, keys.H_END,
                                     expected_wtxid_root=root)
    assert res.valid, res.reason
    assert res.alg_id == keys.ALG_SLH_DSA_SHAKE_192S


def test_c3_h_end_ml_matrix_rejects_despite_valid_sig():
    doc = _load()
    tx, root = _tx_from_vector(doc["vectors"]["C3"])
    res = validate_coinbase_detailed(tx, 645_120, keys.H_END,
                                     expected_wtxid_root=root)
    assert res.valid is False
    assert res.matrix_accept is False
    assert "matrix" in res.reason


def test_c4_h_start_slh_accepted():
    doc = _load()
    tx, root = _tx_from_vector(doc["vectors"]["C4"])
    res = validate_coinbase_detailed(tx, 126_720, keys.H_END,
                                     expected_wtxid_root=root)
    assert res.valid, res.reason


def test_c5_transition_slh_accepted():
    doc = _load()
    tx, root = _tx_from_vector(doc["vectors"]["C5"])
    res = validate_coinbase_detailed(tx, 645_119, keys.H_END,
                                     expected_wtxid_root=root)
    assert res.valid, res.reason


def test_coinbase_wrong_wtxid_root_rejected():
    doc = _load()
    tx, _root = _tx_from_vector(doc["vectors"]["C1"])
    res = validate_coinbase_detailed(tx, 645_119, keys.H_END,
                                     expected_wtxid_root=bytes(32))
    assert res.valid is False
    assert "wtxid root" in res.reason


def test_coinbase_with_0xB5_rejected():
    root = bytes.fromhex(
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    rev = bytearray(16_329); rev[104] = 1
    cb = make_coinbase(1, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)], root)
    bad = Transaction(1, cb.inputs,
                      cb.outputs + (TxOutput(0xB5, 0, bytes(rev)),))
    # 0xC1 must be last; appending 0xB5 after it also breaks that rule.
    assert validate_coinbase(bad, 1, keys.H_END) is False


def test_coinbase_paying_0x01_at_h_end_rejected_f63():
    root = bytes.fromhex(
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    cb = make_coinbase(keys.H_END,
                       [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)], root,
                       alg="slh")
    res = validate_coinbase_detailed(cb, keys.H_END, keys.H_END)
    assert res.valid is False
    assert "0x01" in res.reason


def test_coinbase_c1_not_last_rejected():
    root = bytes.fromhex(
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    cb = make_coinbase(1, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)], root)
    reordered = Transaction(1, cb.inputs,
                            (cb.outputs[-1], cb.outputs[0]))
    assert validate_coinbase(reordered, 1, keys.H_END) is False
