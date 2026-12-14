"""数据输出内嵌签名验签测试（Stage 3 lane 2）。

用真实 liboqs SLH-DSA-SHAKE-192s 密钥签名（非伪造向量）：有效签名
通过、篡改签名拒收、缺公告公钥抛错。覆盖 0xB2 撤回、0xB3 公告
（交易层/TLS 层、双签/单签应急）、0xB5 吊销。
"""
import hashlib

import pytest

from qam_node import config
from qam_node.crypto import keys
from qam_node.validation.announce import (
    CTX_ANNOUNCE,
    CTX_KEYMGMT,
    CTX_TLS_ANN,
    build_canonical_announcement,
    build_m_release_ann,
    build_m_revoke,
    build_m_tls_ann,
    build_m_withdraw,
    build_tls_announcement,
    compute_revoke_ref,
    verify_announce,
    verify_revoke,
    verify_withdraw,
)

FP = config.CHAIN_FINGERPRINT_MAINNET
ALG = keys.ALG_SLH_DSA_SHAKE_192S
ANN_ID = bytes.fromhex("aa" * 32)


@pytest.fixture(scope="module")
def keypairs():
    main_pk, main_sk = keys.generate_keypair(ALG)
    backup_pk, backup_sk = keys.generate_keypair(ALG)
    return (main_pk, main_sk), (backup_pk, backup_sk)


def _sign(sk, msg, ctx):
    return keys.sign(ALG, sk, msg, ctx)


def _envelope(backup_sk, m_revoke):
    """单签应急信封：revoke_ref ‖ M_revoke ‖ revocation_sig。"""
    revoke_ref = compute_revoke_ref(FP, m_revoke)
    rev_sig = _sign(backup_sk, m_revoke, CTX_KEYMGMT)
    return revoke_ref + m_revoke + rev_sig, revoke_ref


def _m_revoke():
    main_fp = hashlib.sha3_256(b"main-public-key").digest()
    return build_m_revoke(FP, seq=7, revoked_fingerprint=main_fp,
                          revoke_seq=3, timestamp=1_700_000_000)


# --- 0xB2 ---

def test_withdraw_dual_valid(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    m = build_m_withdraw(FP, seq=1, ann_id=ANN_ID, timestamp=1_700_000_000)
    payload = (m + bytes([2]) + _sign(main_sk, m, CTX_KEYMGMT)
               + _sign(backup_sk, m, CTX_KEYMGMT))
    assert len(payload) == 32_545
    res = verify_withdraw(payload, chain_fingerprint=FP,
                          main_pk=main_pk, backup_pk=backup_pk)
    assert res.valid is True and res.sig_count == 2
    assert res.single_sig_emergency is False


def test_withdraw_dual_tampered_sig_rejected(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    m = build_m_withdraw(FP, seq=1, ann_id=ANN_ID, timestamp=1_700_000_000)
    sig1 = bytearray(_sign(main_sk, m, CTX_KEYMGMT))
    sig1[-1] ^= 0x01  # 篡改一个字节
    payload = m + bytes([2]) + bytes(sig1) + _sign(backup_sk, m, CTX_KEYMGMT)
    res = verify_withdraw(payload, chain_fingerprint=FP,
                          main_pk=main_pk, backup_pk=backup_pk)
    assert res.valid is False
    assert "sig_1" in res.reason


def test_withdraw_dual_missing_key_raises(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    m = build_m_withdraw(FP, seq=1, ann_id=ANN_ID, timestamp=1_700_000_000)
    payload = (m + bytes([2]) + _sign(main_sk, m, CTX_KEYMGMT)
               + _sign(backup_sk, m, CTX_KEYMGMT))
    with pytest.raises(ValueError, match="missing main"):
        verify_withdraw(payload, chain_fingerprint=FP,
                        main_pk=None, backup_pk=backup_pk)
    with pytest.raises(ValueError, match="missing backup"):
        verify_withdraw(payload, chain_fingerprint=FP,
                        main_pk=main_pk, backup_pk=None)


def test_withdraw_single_emergency_valid(keypairs):
    (_, _), (backup_pk, backup_sk) = keypairs
    m = build_m_withdraw(FP, seq=2, ann_id=ANN_ID, timestamp=1_700_000_001)
    envelope, _ = _envelope(backup_sk, _m_revoke())
    payload = m + bytes([1]) + _sign(backup_sk, m, CTX_KEYMGMT) + envelope
    assert len(payload) == 32_681
    res = verify_withdraw(payload, chain_fingerprint=FP,
                          main_pk=None, backup_pk=backup_pk)
    assert res.valid is True and res.sig_count == 1
    assert res.single_sig_emergency is True


def test_withdraw_single_bad_envelope_rejected(keypairs):
    (_, _), (backup_pk, backup_sk) = keypairs
    m = build_m_withdraw(FP, seq=2, ann_id=ANN_ID, timestamp=1_700_000_001)
    envelope, _ = _envelope(backup_sk, _m_revoke())
    bad = bytearray(envelope)
    bad[0] ^= 0x01  # 篡改 revoke_ref
    payload = m + bytes([1]) + _sign(backup_sk, m, CTX_KEYMGMT) + bytes(bad)
    res = verify_withdraw(payload, chain_fingerprint=FP,
                          main_pk=None, backup_pk=backup_pk)
    assert res.valid is False
    assert "envelope" in res.reason


def test_withdraw_wrong_chain_fingerprint_rejected(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    m = build_m_withdraw(FP, seq=1, ann_id=ANN_ID, timestamp=1_700_000_000)
    payload = (m + bytes([2]) + _sign(main_sk, m, CTX_KEYMGMT)
               + _sign(backup_sk, m, CTX_KEYMGMT))
    res = verify_withdraw(payload,
                          chain_fingerprint=bytes([0x99]) * 32,
                          main_pk=main_pk, backup_pk=backup_pk)
    assert res.valid is False
    assert "fingerprint" in res.reason


# --- 0xB3 ---

def test_announce_tx_dual_valid(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    ann = build_canonical_announcement(flags=0)
    msg = build_m_release_ann(FP, ann)
    assert len(CTX_ANNOUNCE) == 15  # 字面串实长 15 B（草案 F237 标 14 B 是笔误）
    payload = (bytes([0x01, 2]) + ann + _sign(main_sk, msg, CTX_ANNOUNCE)
               + _sign(backup_sk, msg, CTX_ANNOUNCE))
    assert len(payload) == 32_664
    res = verify_announce(payload, chain_fingerprint=FP,
                          main_pk=main_pk, backup_pk=backup_pk)
    assert res.valid is True and res.sig_count == 2


def test_announce_tx_single_emergency_valid(keypairs):
    (_, _), (backup_pk, backup_sk) = keypairs
    m_revoke = _m_revoke()
    envelope, revoke_ref = _envelope(backup_sk, m_revoke)
    ann = build_canonical_announcement(flags=1, revoke_ref=revoke_ref)
    msg = build_m_release_ann(FP, ann)
    payload = (bytes([0x01, 1]) + ann + _sign(backup_sk, msg, CTX_ANNOUNCE)
               + envelope)
    assert len(payload) == 32_800
    res = verify_announce(payload, chain_fingerprint=FP,
                          main_pk=None, backup_pk=backup_pk)
    assert res.valid is True and res.single_sig_emergency is True


def test_announce_dual_with_emergency_flag_rejected(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    ann = build_canonical_announcement(flags=1)  # 双签却置单签应急位
    msg = build_m_release_ann(FP, ann)
    payload = (bytes([0x01, 2]) + ann + _sign(main_sk, msg, CTX_ANNOUNCE)
               + _sign(backup_sk, msg, CTX_ANNOUNCE))
    res = verify_announce(payload, chain_fingerprint=FP,
                          main_pk=main_pk, backup_pk=backup_pk)
    assert res.valid is False
    assert "flags bit 0" in res.reason


def test_announce_tls_dual_valid(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    ann = build_tls_announcement(flags=0)
    msg = build_m_tls_ann(FP, ann)
    payload = (bytes([0x02, 2]) + ann + _sign(main_sk, msg, CTX_TLS_ANN)
               + _sign(backup_sk, msg, CTX_TLS_ANN))
    assert len(payload) == 32_632
    res = verify_announce(payload, chain_fingerprint=FP,
                          main_pk=main_pk, backup_pk=backup_pk)
    assert res.valid is True


def test_announce_bad_layer_rejected(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    ann = build_canonical_announcement()
    payload = bytes([0x03, 2]) + ann  # 非法 layer
    res = verify_announce(payload, chain_fingerprint=FP,
                          main_pk=main_pk, backup_pk=backup_pk)
    assert res.valid is False
    assert "layer" in res.reason


def test_announce_missing_key_raises(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    ann = build_canonical_announcement()
    msg = build_m_release_ann(FP, ann)
    payload = (bytes([0x01, 2]) + ann + _sign(main_sk, msg, CTX_ANNOUNCE)
               + _sign(backup_sk, msg, CTX_ANNOUNCE))
    with pytest.raises(ValueError, match="missing backup"):
        verify_announce(payload, chain_fingerprint=FP,
                        main_pk=main_pk, backup_pk=None)


# --- 0xB5 ---

def test_revoke_single_valid(keypairs):
    (_, _), (backup_pk, backup_sk) = keypairs
    m = _m_revoke()
    payload = m + bytes([1]) + _sign(backup_sk, m, CTX_KEYMGMT)
    assert len(payload) == 16_329
    res = verify_revoke(payload, chain_fingerprint=FP, issuer_pk=backup_pk)
    assert res.valid is True and res.sig_count == 1


def test_revoke_dual_valid(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    m = _m_revoke()
    payload = (m + bytes([2]) + _sign(backup_sk, m, CTX_KEYMGMT)
               + _sign(main_sk, m, CTX_KEYMGMT))
    assert len(payload) == 32_553
    res = verify_revoke(payload, chain_fingerprint=FP,
                        issuer_pk=backup_pk, cosigner_pk=main_pk)
    assert res.valid is True and res.sig_count == 2


def test_revoke_tampered_rejected_and_missing_key_raises(keypairs):
    (_, _), (backup_pk, backup_sk) = keypairs
    m = _m_revoke()
    sig = bytearray(_sign(backup_sk, m, CTX_KEYMGMT))
    sig[100] ^= 0xFF
    payload = m + bytes([1]) + bytes(sig)
    res = verify_revoke(payload, chain_fingerprint=FP, issuer_pk=backup_pk)
    assert res.valid is False
    good = m + bytes([1]) + _sign(backup_sk, m, CTX_KEYMGMT)
    with pytest.raises(ValueError, match="missing issuer"):
        verify_revoke(good, chain_fingerprint=FP, issuer_pk=None)


def test_revoke_dual_missing_cosigner_raises(keypairs):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    m = _m_revoke()
    payload = (m + bytes([2]) + _sign(backup_sk, m, CTX_KEYMGMT)
               + _sign(main_sk, m, CTX_KEYMGMT))
    with pytest.raises(ValueError, match="missing cosigner"):
        verify_revoke(payload, chain_fingerprint=FP,
                      issuer_pk=backup_pk, cosigner_pk=None)


def test_wrong_payload_length_rejected():
    res = verify_withdraw(b"\x00" * 100, chain_fingerprint=FP,
                          main_pk=b"\x00" * 48, backup_pk=b"\x00" * 48)
    assert res.valid is False
    res = verify_revoke(b"\x00" * 100, chain_fingerprint=FP,
                        issuer_pk=b"\x00" * 48)
    assert res.valid is False
