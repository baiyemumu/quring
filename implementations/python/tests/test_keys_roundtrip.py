"""Key round-trips, ctx table, M' example, R-DUAL-04 (draft §2, §2.2).

Environment: liboqs 0.16.0 via liboqs-python 0.16.0.2, Python 3.12.
Every test below runs real liboqs calls — no mocks, no stubs.
"""
from qam_node.crypto import address as addr
from qam_node.crypto import keys

MSG = b"QAM-F233-crypto-test-message"


def test_oqs_environment():
    info = keys.oqs_info()
    assert info["oqs_version"] == "0.16.0"
    assert info["ml_dsa_65_enabled"] is True
    assert info["slh_dsa_shake_192s_enabled"] is True
    assert info["ml_dsa_65_ctx"] is True
    assert info["slh_dsa_shake_192s_ctx"] is True
    assert info["ml_dsa_65_details"]["length_public_key"] == 1952
    assert info["ml_dsa_65_details"]["length_secret_key"] == 4032
    assert info["ml_dsa_65_details"]["length_signature"] == 3309
    assert info["slh_dsa_shake_192s_details"]["length_public_key"] == 48
    assert info["slh_dsa_shake_192s_details"]["length_secret_key"] == 96
    assert info["slh_dsa_shake_192s_details"]["length_signature"] == 16224


def test_ctx_table_has_19_items_with_correct_lengths():
    assert len(keys.CTX_TABLE) == 19
    expected_lengths = {
        "tx": 9, "dual-tx": 14, "nodeid-v2": 16, "p2p-slh": 14,
        "idbind": 13, "unauth-decl": 18, "release": 14,
        # NOTE (finding, 2026-12-08): the draft annotates QAM/v7/announce
        # as 14 B (F237 changelog + §2.2 table), but the literal string
        # is 15 bytes. The string is unambiguous — the code uses it —
        # only the draft's length annotation is wrong (same class of
        # error as F70, which corrected nodeid-v2 15->16, idbind 14->13).
        # Reported in TEST-REPORT.md; the draft itself is NOT edited here.
        "announce": 15,
        "coinbase": 15, "coinbase-slh": 19, "nodeid": 13, "cold-tx": 14,
        "hot-slh-tx": 17, "keymgmt": 14, "tls-ann": 14, "decision": 15,
        "l3-signal": 16, "testnet-tx": 17, "p2p": 10,
    }
    for name, (ctx, _alg) in keys.CTX_TABLE.items():
        assert len(ctx) == expected_lengths[name], name
        assert len(ctx) <= 255


def test_mprime_worked_example_a5():
    # A.5: ctx QAM/v6/tx, M = QAM-v6-test-message.
    mprime = keys.build_mprime(b"QAM/v6/tx", b"QAM-v6-test-message")
    assert mprime.hex() == (
        "000951414d2f76362f747851414d2d76362d746573742d6d657373616765")


def test_ml_dsa_65_roundtrip_fresh_rng_key():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    assert len(pk) == 1952 and len(sk) == 4032
    sig = keys.sign(keys.ALG_ML_DSA_65, sk, MSG, keys.CTX_TX)
    assert len(sig) == 3309
    assert keys.verify(keys.ALG_ML_DSA_65, pk, MSG, sig, keys.CTX_TX) is True
    assert keys.verify(keys.ALG_ML_DSA_65, pk, MSG + b"X", sig,
                       keys.CTX_TX) is False
    # Wrong ctx must fail (domain separation, draft §2.2 item 2).
    assert keys.verify(keys.ALG_ML_DSA_65, pk, MSG, sig,
                       keys.CTX_COINBASE) is False
    # 1-byte tampered signature must fail.
    bad = bytearray(sig)
    bad[0] ^= 0x01
    assert keys.verify(keys.ALG_ML_DSA_65, pk, MSG, bytes(bad),
                       keys.CTX_TX) is False


def test_slh_dsa_shake_192s_roundtrip_fresh_rng_key():
    pk, sk = keys.generate_keypair(keys.ALG_SLH_DSA_SHAKE_192S)
    assert len(pk) == 48 and len(sk) == 96
    sig = keys.sign(keys.ALG_SLH_DSA_SHAKE_192S, sk, MSG, keys.CTX_COLD_TX)
    assert len(sig) == 16224  # FIPS 205 Table 2 (35,664 was the 192f size)
    assert keys.verify(keys.ALG_SLH_DSA_SHAKE_192S, pk, MSG, sig,
                       keys.CTX_COLD_TX) is True
    assert keys.verify(keys.ALG_SLH_DSA_SHAKE_192S, pk, MSG + b"X", sig,
                       keys.CTX_COLD_TX) is False
    assert keys.verify(keys.ALG_SLH_DSA_SHAKE_192S, pk, MSG, sig,
                       keys.CTX_HOT_SLH_TX) is False  # 0x02 vs 0x07 ctx split
    bad = bytearray(sig)
    bad[-1] ^= 0x01
    assert keys.verify(keys.ALG_SLH_DSA_SHAKE_192S, pk, MSG, bytes(bad),
                       keys.CTX_COLD_TX) is False


def test_verify_for_address_refuses_mismatched_key():
    pk_ml, sk_ml = keys.generate_keypair(keys.ALG_ML_DSA_65)
    sig = keys.sign(keys.ALG_ML_DSA_65, sk_ml, MSG, keys.CTX_TX)
    # An ML-DSA public key presented as a 0x02 address is REFUSED, not
    # passed to liboqs (draft §2.2 item 4).
    import pytest
    with pytest.raises(ValueError):
        keys.verify_for_address(keys.ALG_SLH_DSA_SHAKE_192S, MSG, sig,
                                pk_ml, keys.CTX_COLD_TX)
    assert keys.verify_for_address(keys.ALG_ML_DSA_65, MSG, sig, pk_ml,
                                   keys.CTX_TX) is True


def test_dual_0x04_sign_and_verify_r_dual_04():
    ml_pk, ml_sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    slh_pk, slh_sk = keys.generate_keypair(keys.ALG_SLH_DSA_SHAKE_192S)
    tx_body = b"\x01\x00\x00\x00" + b"QAM-dual-test-tx-body"
    m_dual = keys.dual_message(keys.CHAIN_FINGERPRINT_MAINNET, tx_body)
    assert m_dual.startswith(b"QAM/v7/dual-tx\x00")
    ml_sig = keys.sign(keys.ALG_ML_DSA_65, ml_sk, m_dual, keys.CTX_DUAL_TX)
    slh_sig = keys.sign(keys.ALG_SLH_DSA_SHAKE_192S, slh_sk, m_dual,
                        keys.CTX_DUAL_TX)
    # Commitment step ①: address digest over the two presented keys.
    digest = addr.address_digest_04(ml_pk, slh_pk)
    assert addr.address_from_digest(digest) == addr.address_04(ml_pk, slh_pk)
    # Steps ②–③: both signatures over the same M_dual, ctx dual-tx.
    assert keys.verify_dual_tx(ml_pk, slh_pk, ml_sig, slh_sig,
                               keys.CHAIN_FINGERPRINT_MAINNET, tx_body) is True
    # No single-sign path for 0x04: a dual-tx signature must NOT verify
    # as a single-sign tx signature (different ctx), and vice versa.
    assert keys.verify(keys.ALG_ML_DSA_65, ml_pk, m_dual, ml_sig,
                       keys.CTX_TX) is False
    # Swapping the two signatures (wrong order) is caught by the length
    # checks: the ML-DSA slot must be 3,309 B, the SLH-DSA slot 16,224 B.
    import pytest
    with pytest.raises(ValueError):
        keys.verify_dual_tx(ml_pk, slh_pk, slh_sig, ml_sig,
                            keys.CHAIN_FINGERPRINT_MAINNET, tx_body)


def test_coinbase_matrix_boundaries():
    # 0 < h < H_START: ML only.
    assert keys.coinbase_matrix_accept(1, keys.ALG_ML_DSA_65) is True
    assert keys.coinbase_matrix_accept(126_719, keys.ALG_SLH_DSA_SHAKE_192S) is False
    # Transition [H_START, H_END): either.
    assert keys.coinbase_matrix_accept(126_720, keys.ALG_ML_DSA_65) is True
    assert keys.coinbase_matrix_accept(645_119, keys.ALG_SLH_DSA_SHAKE_192S) is True
    # h >= H_END: SLH only — ML rejected (R-FREEZE, vector C3).
    assert keys.coinbase_matrix_accept(645_120, keys.ALG_SLH_DSA_SHAKE_192S) is True
    assert keys.coinbase_matrix_accept(645_120, keys.ALG_ML_DSA_65) is False
