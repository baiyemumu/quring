"""Transaction validation tests (lane 1): serialization sizes/fees,
T1-T4 txid vectors (v710), witness rules, signature paths (0x01/0x02/
0x04/0x07), output sum type (7 kinds + illegal), fee conservation,
UTXO-consistency honesty (spent_outputs present vs absent).
"""
import hashlib
import json
from pathlib import Path

from lane1_helpers import (
    FP, ML_DIGEST_SYN, ML_PK_SYN, SLH_DIGEST_SYN, SLH_PK_SYN,
    DUAL_DIGEST_SYN, HOT_SLH_DIGEST_SYN,
    make_tx_0x01, make_tx_0x04, make_tx_slh, ml_keys, slh_keys,
)
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, compute_txid,
    serialize_tx_body, serialize_witness, verify_transaction,
)
from qam_node.crypto import keys

REPO = Path(__file__).resolve().parents[1]
V710 = REPO / "tests" / "fixtures" / "v710-vectors.json"


def _pay_outs(amounts=(1_000_000, 500_000)):
    return [TxOutput(0x01, amounts[0], ML_DIGEST_SYN),
            TxOutput(0x01, amounts[1], ML_DIGEST_SYN)]


def _spent(prev_txid, amount, type_byte=0x01, digest=None):
    if digest is None:
        return {(prev_txid, 0): (amount, type_byte)}
    return {(prev_txid, 0): (amount, type_byte, digest)}


# --- txid vectors (T1-T4, v710, real liboqs-signed bodies) -------------------

def test_compute_txid_t1_t4_vectors():
    doc = json.loads(V710.read_bytes())
    vecs = doc["vectors"]
    assert vecs["T1_0x01_single"]["txid_new"] == (
        "e0f68388ad7b4c919f5c95b21575285ab16f994f688eef168bff7f8e9c7796c2")
    assert vecs["T2_0x04_dual"]["txid_new"] == (
        "6fc8a9885d605ce1ceb3d2798a05bc61340013657b61bad4277d27586794f4f7")
    assert vecs["T3_0x02_cold"]["txid_new"] == (
        "9207bafd51fe06d648a065b8860dafc332cea74cbd222a25d7bc6d4824f77576")
    assert vecs["T4_coinbase"]["txid_new"] == (
        "1d671349a6e996bd4b95ccc509b1eccacb6ca2ff1058c34ae7767cb8483568f0")
    for v in vecs.values():
        body = bytes.fromhex(v["tx_body_hex"])
        assert len(body) == v["tx_body_len"]
        assert compute_txid(body, FP).hex() == v["txid_new"]


# --- sizes / fees ------------------------------------------------------------

def test_sizes_0x01_5404_fee_640400():
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs())
    assert len(serialize_tx_body(tx)) == 2_087
    assert len(serialize_witness(tx)) == 3_317
    assert len(serialize_tx_body(tx)) + len(serialize_witness(tx)) == 5_404
    assert min_fee == 640_400  # 0.006404 QAM


def test_sizes_0x04_21684_fee_2268400():
    prev = bytes.fromhex("bb" * 32)
    outs = [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN),
            TxOutput(0x04, 500_000, DUAL_DIGEST_SYN)]
    tx, min_fee = make_tx_0x04(prev, outs)
    assert len(serialize_tx_body(tx)) == 2_139
    assert len(serialize_witness(tx)) == 19_545
    assert len(serialize_tx_body(tx)) + len(serialize_witness(tx)) == 21_684
    assert min_fee == 2_268_400  # 0.022684 QAM


def test_sizes_slh_16415_fee_1741500():
    prev = bytes.fromhex("cc" * 32)
    outs = [TxOutput(0x07, 1_000_000, HOT_SLH_DIGEST_SYN),
            TxOutput(0x07, 500_000, HOT_SLH_DIGEST_SYN)]
    tx, min_fee = make_tx_slh(prev, 0x07, outs)
    assert len(serialize_tx_body(tx)) == 183
    assert len(serialize_witness(tx)) == 16_232
    assert len(serialize_tx_body(tx)) + len(serialize_witness(tx)) == 16_415
    assert min_fee == 1_741_500  # 0.017415 QAM


# --- 0x01 valid / fee / tamper -----------------------------------------------

def test_verify_0x01_valid_exact_fee():
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs())
    total_in = 1_500_000 + min_fee
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, total_in))
    assert res.valid, res.reason
    assert res.fee_checked is True
    assert res.fee_qunit == min_fee


def test_verify_0x01_fee_short_invalid():
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs())
    res = verify_transaction(tx, FP,
                             spent_outputs=_spent(prev, 1_500_000 + min_fee - 1))
    assert res.valid is False
    assert "fee" in res.reason


def test_verify_0x01_tampered_signature_invalid():
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs())
    inp = tx.inputs[0]
    bad_sig = bytes([inp.signatures[0][0] ^ 0x01]) + inp.signatures[0][1:]
    bad = Transaction(1, (TxInput(prev, 0, b"", 0x01, inp.pubkeys, (bad_sig,)),),
                      tx.outputs)
    res = verify_transaction(bad, FP, spent_outputs=_spent(prev, 2_140_400))
    assert res.valid is False
    assert "signature" in res.reason


def test_verify_0x01_wrong_ctx_rejected_via_injection():
    """Signing M_tx with the dual ctx must not verify as a 0x01 tx:
    the injected verifier sees ctx QAM/v6/tx and the sig was made under
    QAM/v7/dual-tx, so liboqs rejects it."""
    prev = bytes.fromhex("aa" * 32)
    pk, sk = ml_keys()
    inp = TxInput(prev, 0, b"", 0x01, (pk,), ())
    tx0 = Transaction(1, (inp,), tuple(_pay_outs()))
    body = serialize_tx_body(tx0)
    m_dual = keys.CTX_DUAL_TX + b"\x00" + FP + body
    sig = keys.sign(keys.ALG_ML_DSA_65, sk, m_dual, keys.CTX_DUAL_TX)
    tx = Transaction(1, (TxInput(prev, 0, b"", 0x01, (pk,), (sig,)),),
                     tx0.outputs)
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 2_140_400))
    assert res.valid is False


def test_verify_0x01_extra_signature_invalid():
    prev = bytes.fromhex("aa" * 32)
    tx, _ = make_tx_0x01(prev, 0, _pay_outs())
    inp = tx.inputs[0]
    extra = inp.signatures + (inp.signatures[0],)
    bad = Transaction(1, (TxInput(prev, 0, b"", 0x01, inp.pubkeys, extra),),
                      tx.outputs)
    res = verify_transaction(bad, FP, spent_outputs=_spent(prev, 2_140_400))
    assert res.valid is False
    assert "witness" in res.reason


def test_verify_missing_signature_invalid():
    prev = bytes.fromhex("aa" * 32)
    tx, _ = make_tx_0x01(prev, 0, _pay_outs())
    inp = tx.inputs[0]
    bad = Transaction(1, (TxInput(prev, 0, b"", 0x01, inp.pubkeys, ()),),
                      tx.outputs)
    res = verify_transaction(bad, FP, spent_outputs=_spent(prev, 2_140_400))
    assert res.valid is False


def test_verify_version_and_empty():
    prev = bytes.fromhex("aa" * 32)
    tx, _ = make_tx_0x01(prev, 0, _pay_outs())
    assert verify_transaction(
        Transaction(2, tx.inputs, tx.outputs), FP).valid is False
    assert verify_transaction(
        Transaction(1, (), tx.outputs), FP).valid is False
    assert verify_transaction(
        Transaction(1, tx.inputs, ()), FP).valid is False


# --- 0x04 / 0x02 / 0x07 -------------------------------------------------------

def test_verify_0x04_dual_valid():
    prev = bytes.fromhex("bb" * 32)
    outs = [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN),
            TxOutput(0x04, 500_000, DUAL_DIGEST_SYN)]
    tx, min_fee = make_tx_0x04(prev, outs)
    res = verify_transaction(
        tx, FP, spent_outputs=_spent(prev, 1_500_000 + min_fee, 0x04))
    assert res.valid, res.reason
    assert res.fee_qunit == min_fee


def test_verify_0x04_single_sig_invalid():
    prev = bytes.fromhex("bb" * 32)
    outs = [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN)]
    tx, min_fee = make_tx_0x04(prev, outs)
    inp = tx.inputs[0]
    single = Transaction(1, (TxInput(prev, 0, b"", 0x04, inp.pubkeys,
                                    inp.signatures[:1]),), tx.outputs)
    res = verify_transaction(
        single, FP, spent_outputs=_spent(prev, 1_000_000 + min_fee, 0x04))
    assert res.valid is False


def test_verify_0x04_swapped_sig_order_invalid():
    prev = bytes.fromhex("bb" * 32)
    outs = [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN)]
    tx, min_fee = make_tx_0x04(prev, outs)
    inp = tx.inputs[0]
    swapped = Transaction(1, (TxInput(prev, 0, b"", 0x04, inp.pubkeys,
                                     (inp.signatures[1], inp.signatures[0])),),
                          tx.outputs)
    res = verify_transaction(
        swapped, FP, spent_outputs=_spent(prev, 1_000_000 + min_fee, 0x04))
    assert res.valid is False


def test_verify_0x02_and_0x07_valid():
    for addr_type, digest in ((0x02, SLH_DIGEST_SYN),
                              (0x07, HOT_SLH_DIGEST_SYN)):
        prev = bytes.fromhex("cc" * 32)
        outs = [TxOutput(addr_type, 1_000_000, digest)]
        tx, min_fee = make_tx_slh(prev, addr_type, outs)
        res = verify_transaction(
            tx, FP, spent_outputs=_spent(prev, 1_000_000 + min_fee, addr_type))
        assert res.valid, (addr_type, res.reason)


# --- output sum type ----------------------------------------------------------

def _base_tx_with_outputs(outputs):
    """0x01 tx whose outputs are replaced (signature becomes invalid, but
    output checks run BEFORE signature checks, so output violations are
    reported first)."""
    prev = bytes.fromhex("aa" * 32)
    tx, _ = make_tx_0x01(prev, 0, _pay_outs())
    return Transaction(1, tx.inputs, tuple(outputs)), prev


def test_output_each_data_kind_structurally_valid():
    # One tx per kind; outputs are checked before signatures, so a tx
    # carrying exactly one well-formed data output + one payment output
    # passes the OUTPUT stage (it then fails on fee/signature, which is
    # not what this test asserts — see the dedicated tests below).
    # OP_BIND: first uint32le must be 1952.
    bind_payload = (1952).to_bytes(4, "little") + bytes(5293)
    assert len(bind_payload) == 5297
    tx, prev = _base_tx_with_outputs(
        [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
         TxOutput(0xB1, 0, bind_payload)])
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
    # Output stage passes; failure (if any) must NOT be about OP_BIND.
    assert "OP_BIND" not in res.reason


def test_output_illegal_first_byte():
    tx, prev = _base_tx_with_outputs(
        [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
         TxOutput(0x09, 0, b"")])
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
    assert res.valid is False
    assert "0x09" in res.reason


def test_output_bind_bad_length():
    tx, prev = _base_tx_with_outputs(
        [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
         TxOutput(0xB1, 0, bytes(100))])
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
    assert res.valid is False and "OP_BIND" in res.reason


def test_output_withdraw_both_sizes():
    for payload_len, count in ((32_545, 2), (32_681, 1)):
        payload = bytearray(payload_len)
        payload[96] = count
        tx, prev = _base_tx_with_outputs(
            [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
             TxOutput(0xB2, 0, bytes(payload))])
        res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
        assert "OP_WITHDRAW" not in res.reason, (payload_len, res.reason)


def test_output_announce_all_four_sizes():
    for layer, payload_len, count in ((0x01, 32_664, 2), (0x02, 32_632, 2),
                                      (0x01, 32_800, 1), (0x02, 32_768, 1)):
        payload = bytearray(payload_len)
        payload[0] = layer
        payload[1] = count
        tx, prev = _base_tx_with_outputs(
            [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
             TxOutput(0xB3, 0, bytes(payload))])
        res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
        assert "OP_ANNOUNCE" not in res.reason, (payload_len, res.reason)


def test_output_rotate_and_revoke():
    rot = TxOutput(0xB4, 0, bytes([0x02]) + bytes(64))
    assert len(rot.payload) == 65
    rev1 = bytearray(16_329); rev1[104] = 1
    rev2 = bytearray(32_553); rev2[104] = 2
    for extra in (rot, TxOutput(0xB5, 0, bytes(rev1)),
                  TxOutput(0xB5, 0, bytes(rev2))):
        tx, prev = _base_tx_with_outputs(
            [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN), extra])
        res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
        assert "OP_ROTATE" not in res.reason and "OP_REVOKE" not in res.reason


def test_output_rotate_twice_invalid():
    rot = TxOutput(0xB4, 0, bytes([0x00]) + bytes(64))
    tx, prev = _base_tx_with_outputs(
        [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN), rot, rot])
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
    assert res.valid is False and "OP_ROTATE" in res.reason


def test_output_revoke_twice_invalid():
    rev = bytearray(16_329); rev[104] = 1
    tx, prev = _base_tx_with_outputs(
        [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
         TxOutput(0xB5, 0, bytes(rev)), TxOutput(0xB5, 0, bytes(rev))])
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
    assert res.valid is False and "OP_REVOKE" in res.reason


def test_output_c1_only_in_coinbase():
    tx, prev = _base_tx_with_outputs(
        [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
         TxOutput(0xC1, 0, bytes(32))])
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
    assert res.valid is False and "0xC1" in res.reason


def test_output_payment_digest_wrong_length():
    tx, prev = _base_tx_with_outputs([TxOutput(0x01, 1_000_000, b"x" * 31)])
    res = verify_transaction(tx, FP, spent_outputs=_spent(prev, 10_000_000))
    assert res.valid is False


# --- UTXO consistency / skipped checks ----------------------------------------

def test_type_consistency_wrong_type_invalid():
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs())
    res = verify_transaction(
        tx, FP, spent_outputs=_spent(prev, 1_500_000 + min_fee, 0x04))
    assert res.valid is False
    assert "address type" in res.reason


def test_type_consistency_digest_match_and_mismatch():
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs())
    pk, _ = ml_keys()
    from qam_node.crypto import address as addr
    digest = addr.address_digest(0x01, pk)
    ok = verify_transaction(
        tx, FP, spent_outputs=_spent(prev, 1_500_000 + min_fee, 0x01, digest))
    assert ok.valid, ok.reason
    bad = verify_transaction(
        tx, FP, spent_outputs=_spent(prev, 1_500_000 + min_fee, 0x01,
                                     bytes(32)))
    assert bad.valid is False and "digest" in bad.reason


def test_no_utxo_state_skips_but_does_not_pretend():
    prev = bytes.fromhex("aa" * 32)
    tx, min_fee = make_tx_0x01(prev, 0, _pay_outs())
    res = verify_transaction(tx, FP, input_amounts=(1_500_000 + min_fee,))
    assert res.valid, res.reason
    assert "type-consistency skipped (no UTXO state, Stage 3)" in res.reason
    assert res.fee_checked is True
    res2 = verify_transaction(tx, FP)
    assert res2.valid, res2.reason
    assert "fee-balance skipped" in res2.reason
    assert res2.fee_checked is False


def test_coinbase_path_skips_fee_and_sig():
    from lane1_helpers import genesis_tx
    res = verify_transaction(genesis_tx(), FP, is_coinbase=True)
    assert res.valid, res.reason
