"""C1–C5 coinbase boundary vectors (F243, F283 — VERIFIED).

Vector source: tests/fixtures/exp3-coinbase-vectors.json,
md5 f1e65f41fe76f5d2169ab0b861d01abe (137,800 B), regenerated
2026-12-11 for F313 (v7.21 height commitment; supersedes the
2026-12-08 vectors md5 89c8a1a7..., same DRBG keys, bodies +8 B)
with liboqs 0.16.0 (H_START=126,720, H_END=645,120).
Miner keys come from the F232 callback route (seed A, type 0x01 / 0x07,
seq 0) — the same public keys asserted in test_drbg_recompute.py.

Each vector is checked four ways, independently of the recorded booleans:
  1. M recomputed from ctx || 0x00 || chain_fingerprint || tx_body == M_hex.
  2. txid recomputed as SHA3-256("QAM/v6/txid" || 0x00 || fingerprint ||
     tx_body) == txid (F142 unified rule).
  3. liboqs verify with the recorded public key: correct ctx True,
     wrong ctx (the other coinbase ctx) False.
  4. Matrix: coinbase_matrix_accept(height, alg) == matrix_accept, and
     == (expected == "PASS"). C3 is the R-FREEZE case: signature verifies
     but the matrix REJECTS — that is correct behaviour, not a failure.
Sizes: ml tx_body 2,087 B / witness 3,317 B (total 5,404 B); slh
tx_body 183 B / witness 16,232 B (total 16,415 B); sig lengths ML
3,309 B / SLH 16,224 B. F313: C1/C3 (and C2/C5) txids now DIFFER —
the height is inside tx_body (before F313 they were identical).
"""
import hashlib
import json
from pathlib import Path

from qam_node.crypto import keys

REPO = Path(__file__).resolve().parents[1]
EXP3 = REPO / "tests" / "fixtures" / "exp3-coinbase-vectors.json"

WRONG_CTX = {
    "ML-DSA-65": keys.CTX_COINBASE_SLH,              # SLH ctx for an ML sig
    "SLH_DSA_PURE_SHAKE_192S": keys.CTX_COINBASE,    # ML ctx for an SLH sig
}


def _load():
    data = EXP3.read_bytes()
    assert hashlib.md5(data).hexdigest() == "f1e65f41fe76f5d2169ab0b861d01abe"
    doc = json.loads(data)
    assert doc["H_START"] == 126_720 and doc["H_END"] == 645_120
    assert doc["wtxid_leaf_matches_draft_A5"] is True
    assert doc["wtxid_leaf_hex"] == (
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    return doc


def _pubkey_for(doc, vector):
    if vector["algorithm"] == "ML-DSA-65":
        return bytes.fromhex(doc["miner_ml_pk_hex"]), keys.ALG_ML_DSA_65
    return bytes.fromhex(doc["miner_slh_pk_hex"]), keys.ALG_SLH_DSA_SHAKE_192S


def test_c1_transition_ml_accepted():
    doc = _load()
    v = doc["vectors"]["C1"]
    assert v["height"] == 645_119 and v["algorithm"] == "ML-DSA-65"
    assert v["expected"] == "PASS" and v["matrix_accept"] is True
    _check_vector(doc, v)


def test_c2_h_end_slh_accepted():
    doc = _load()
    v = doc["vectors"]["C2"]
    assert v["height"] == 645_120 and v["algorithm"] == "SLH_DSA_PURE_SHAKE_192S"
    assert v["expected"] == "PASS" and v["matrix_accept"] is True
    _check_vector(doc, v)


def test_c3_h_end_ml_signature_valid_but_matrix_rejects():
    """The R-FREEZE proof: the signature itself verifies (correct ctx),
    but the matrix rejects an ML-DSA coinbase at/after H_END."""
    doc = _load()
    v = doc["vectors"]["C3"]
    assert v["height"] == 645_120 and v["algorithm"] == "ML-DSA-65"
    assert v["expected"] == "REJECT" and v["matrix_accept"] is False
    pk, alg_id = _pubkey_for(doc, v)
    msg = bytes.fromhex(v["M_hex"])
    sig = bytes.fromhex(v["sig_hex"])
    # Signature itself is VALID — this is the point of the vector.
    assert keys.verify(alg_id, pk, msg, sig, v["ctx"].encode()) is True
    assert v["verify_correct_ctx"] is True
    # ...and the matrix rejects it anyway.
    assert keys.coinbase_matrix_accept(v["height"], alg_id) is False
    _check_vector(doc, v)


def test_c4_h_start_slh_accepted():
    doc = _load()
    v = doc["vectors"]["C4"]
    assert v["height"] == 126_720 and v["algorithm"] == "SLH_DSA_PURE_SHAKE_192S"
    assert v["expected"] == "PASS" and v["matrix_accept"] is True
    _check_vector(doc, v)


def test_c5_transition_slh_accepted():
    doc = _load()
    v = doc["vectors"]["C5"]
    assert v["height"] == 645_119 and v["algorithm"] == "SLH_DSA_PURE_SHAKE_192S"
    assert v["expected"] == "PASS" and v["matrix_accept"] is True
    _check_vector(doc, v)


def _check_vector(doc, v):
    pk, alg_id = _pubkey_for(doc, v)
    tx_body = bytes.fromhex(v["tx_body_hex"])
    msg = bytes.fromhex(v["M_hex"])
    sig = bytes.fromhex(v["sig_hex"])
    ctx = v["ctx"].encode()

    # 1. M recompute: ctx || 0x00 || fingerprint || tx_body.
    assert msg == ctx + b"\x00" + keys.CHAIN_FINGERPRINT_MAINNET + tx_body
    # 2. txid recompute (F142 unified rule).
    txid = hashlib.sha3_256(b"QAM/v6/txid" + b"\x00"
                            + keys.CHAIN_FINGERPRINT_MAINNET + tx_body).hexdigest()
    assert txid == v["txid"]
    # 3. liboqs verify: correct ctx True, wrong ctx False.
    assert keys.verify(alg_id, pk, msg, sig, ctx) is True
    assert v["verify_correct_ctx"] is True
    assert keys.verify(alg_id, pk, msg, sig, WRONG_CTX[v["algorithm"]]) is False
    assert v["verify_wrong_ctx_rejected"] is True
    # 4. Matrix matches the recorded verdict.
    assert keys.coinbase_matrix_accept(v["height"], alg_id) == v["matrix_accept"]
    assert (v["expected"] == "PASS") == v["matrix_accept"]
    # Sizes.
    assert len(tx_body) == v["tx_body_len"]
    assert len(sig) == v["sig_len"] == keys.SIG_LEN[alg_id]
    assert v["witness_len"] == v["sig_len"] + 8  # uint32le count + len prefix
    if alg_id == keys.ALG_ML_DSA_65:
        assert v["tx_body_len"] == 2087 and v["witness_len"] == 3317
    else:
        assert v["tx_body_len"] == 183 and v["witness_len"] == 16232
    # F313: the committed height sits after the pubkey, = block height.
    assert v["coinbase_height_commitment"] == v["height"]
