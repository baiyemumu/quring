"""Stage 4 lane 2 — §15 migration wiring tests.

Four points (draft v7.14 §15.4/§15.5/§15.6), each with one positive
and one rejection case (8 tests), plus one test for the conflict /
replacement / withdrawal / active-window rules that tie them together.

(a) Revocation permission (§15.6/F284): backup may revoke main, main
    may NOT revoke backup, either may revoke itself.
(b) Announcement effective-height rules (§15.4/§15.5): H_start/H_end/
    H_cut/freeze as pure functions of (level, H_L2, single-sig).
(c) L2 announcement injection: on-chain OP_ANNOUNCE (0xB3) signature
    + freshness + anchor + pure-function heights.
(d) verify_transaction 0x08 path: registry activation gating
    (F223/F225) via caller-injected L2 activation heights.

The full end-to-end migration drill (§15.7 15-9) is NOT covered here
— it is still 0%; see STAGE4-LANE2-REPORT.md.
"""
import hashlib

import pytest

from lane1_helpers import FP, ml_keys, ml_sign
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, serialize_tx_body, verify_transaction,
)
from qam_node.crypto import keys
from qam_node.validation import announce as ann
from qam_node.validation import migration as mig
from qam_node.validation import registry as reg

ALG = keys.ALG_SLH_DSA_SHAKE_192S


@pytest.fixture(scope="module")
def keypairs():
    main_pk, main_sk = keys.generate_keypair(ALG)
    backup_pk, backup_sk = keys.generate_keypair(ALG)
    return (main_pk, main_sk), (backup_pk, backup_sk)


def _fps(keypairs):
    (main_pk, _), (backup_pk, _) = keypairs
    return (mig.public_key_fingerprint(main_pk),
            mig.public_key_fingerprint(backup_pk))


# ---------------------------------------------------------------- (a)

def test_revoke_permission_backup_revokes_main_and_self(keypairs):
    main_fp, backup_fp = _fps(keypairs)
    ok, reason = mig.check_revoke_permission(
        revoked_fingerprint=main_fp, issuer_fingerprint=backup_fp,
        main_fingerprint=main_fp, backup_fingerprint=backup_fp)
    assert ok is True and reason == ""
    # Either key may revoke itself.
    for fp in (main_fp, backup_fp):
        ok, _ = mig.check_revoke_permission(
            revoked_fingerprint=fp, issuer_fingerprint=fp,
            main_fingerprint=main_fp, backup_fingerprint=backup_fp)
        assert ok is True


def test_revoke_permission_main_cannot_revoke_backup(keypairs):
    main_fp, backup_fp = _fps(keypairs)
    ok, reason = mig.check_revoke_permission(
        revoked_fingerprint=backup_fp, issuer_fingerprint=main_fp,
        main_fingerprint=main_fp, backup_fingerprint=backup_fp)
    assert ok is False
    assert "may not revoke the backup" in reason
    # Unknown issuer is refused (fail closed).
    stranger = hashlib.sha3_256(b"stranger").digest()
    ok, reason = mig.check_revoke_permission(
        revoked_fingerprint=main_fp, issuer_fingerprint=stranger,
        main_fingerprint=main_fp, backup_fingerprint=backup_fp)
    assert ok is False
    assert "neither the main nor the backup" in reason


# ---------------------------------------------------------------- (b)

def test_announcement_heights_four_combinations():
    # L2 dual: H_L2+126,720 / +645,120; H_cut H_L2+106,560; freeze 20,160.
    h = mig.announcement_heights(1, 1_000)
    assert (h.h_start, h.h_end, h.h_cut, h.freeze_blocks) == (
        127_720, 646_120, 107_560, 20_160)
    assert (h.notice_blocks, h.upgrade_blocks) == (86_400, 40_320)
    # L3 dual: H_L2+27,360 / +545,760; H_cut H_L2+20,160 (F200 fix:
    # NOT H_L2+7,200); freeze 7,200.
    h = mig.announcement_heights(2, 1_000)
    assert (h.h_start, h.h_end, h.h_cut, h.freeze_blocks) == (
        28_360, 546_760, 21_160, 7_200)
    assert (h.notice_blocks, h.upgrade_blocks) == (20_160, 7_200)
    # L2 single-sig emergency: notice doubles -> H_L2+213,120.
    h = mig.announcement_heights(1, 1_000, single_sig_emergency=True)
    assert (h.h_start, h.h_end, h.h_cut) == (214_120, 732_520, 193_960)
    # L3 single-sig emergency: H_L2+47,520; H_cut H_L2+40,320.
    h = mig.announcement_heights(2, 1_000, single_sig_emergency=True)
    assert (h.h_start, h.h_end, h.h_cut) == (48_520, 566_920, 41_320)


def test_announcement_heights_rejects_bad_level():
    with pytest.raises(ValueError, match="level must be 1"):
        mig.announcement_heights(3, 1_000)
    with pytest.raises(ValueError, match="H_L2 must be"):
        mig.announcement_heights(1, -5)


# ---------------------------------------------------------------- (c)

def _dual_announce_payload(keypairs, *, h_l2=1_000, h_start=127_720,
                           h_end=646_120, notice=86_400, upgrade=40_320,
                           anchor=None, seq=1, flags=0):
    (main_pk, main_sk), (backup_pk, backup_sk) = keypairs
    if anchor is None:
        anchor = bytes(range(32))
    announcement = ann.build_canonical_announcement(
        level=1, seq=seq, h_l2=h_l2, anchor_hash=anchor,
        h_start=h_start, h_end=h_end, notice_blocks=notice,
        upgrade_blocks=upgrade, flags=flags)
    msg = ann.build_m_release_ann(FP, announcement)
    sig1 = keys.sign(ALG, main_sk, msg, ann.CTX_ANNOUNCE)
    sig2 = keys.sign(ALG, backup_sk, msg, ann.CTX_ANNOUNCE)
    return bytes([0x01, 2]) + announcement + sig1 + sig2, announcement


def test_inject_announce_l2_dual_valid(keypairs):
    (main_pk, _), (backup_pk, _) = keypairs
    payload, announcement = _dual_announce_payload(keypairs)
    res = mig.inject_announce(
        payload, chain_fingerprint=FP, main_pk=main_pk,
        backup_pk=backup_pk, h_inc=1_500,
        anchor_hash_at_h_l2=bytes(range(32)))
    assert res.valid is True, res.reason
    assert res.record is not None
    r = res.record
    assert r.ann_id == mig.compute_ann_id(FP, announcement)
    assert (r.level, r.seq, r.h_l2, r.h_start, r.h_end, r.h_cut) == (
        1, 1, 1_000, 127_720, 646_120, 107_560)
    assert r.single_sig_emergency is False
    assert r.h_inc == 1_500
    assert mig.announcement_active(r, 200_000) is True
    assert mig.announcement_active(r, 100_000) is False  # before H_start
    assert mig.announcement_active(r, 646_120) is False  # at H_end: spent
    assert mig.withdraw_effective(107_560, r.h_cut) is True
    assert mig.withdraw_effective(107_561, r.h_cut) is False


def test_inject_announce_rejects_stale_inclusion(keypairs):
    (main_pk, _), (backup_pk, _) = keypairs
    payload, _ = _dual_announce_payload(keypairs)
    # h_inc past the freshness window [H_L2, H_L2+2,880] = [1000, 3880].
    res = mig.inject_announce(
        payload, chain_fingerprint=FP, main_pk=main_pk,
        backup_pk=backup_pk, h_inc=5_000,
        anchor_hash_at_h_l2=bytes(range(32)))
    assert res.valid is False
    assert "freshness window" in res.reason
    # Anchor mismatch is rejected too.
    res = mig.inject_announce(
        payload, chain_fingerprint=FP, main_pk=main_pk,
        backup_pk=backup_pk, h_inc=1_500,
        anchor_hash_at_h_l2=bytes(32))
    assert res.valid is False
    assert "anchor_hash" in res.reason
    # An announcement that writes its own heights is rejected even
    # though its signatures verify (heights are pure functions).
    payload2, _ = _dual_announce_payload(keypairs, h_start=127_721)
    res = mig.inject_announce(
        payload2, chain_fingerprint=FP, main_pk=main_pk,
        backup_pk=backup_pk, h_inc=1_500,
        anchor_hash_at_h_l2=bytes(range(32)))
    assert res.valid is False
    assert "h_start" in res.reason and "pure-function" in res.reason


# ---------------------------------------------------------------- (d)

def _tx_08(*, height=200_000, activation=None, logic_in=0x0001,
           logic_out=0x0001, amount_in=10_000_000, amount_out=1_000_000):
    ml_pk, ml_sk = ml_keys()
    digest = reg.address_digest_08(0x0001, ml_pk)
    prev = bytes(32)
    spent = {(prev, 0): (amount_in, 0x08, digest)}
    inp = TxInput(prev, 0, b"", 0x08, (ml_pk,), ())
    tx0 = Transaction(1, (inp,), (TxOutput(0x08, amount_out, digest),))
    body = serialize_tx_body(tx0)
    msg = keys.CTX_TX + b"\x00" + FP + body
    sig = ml_sign(ml_sk, keys.CTX_TX, msg)
    tx = Transaction(1, (TxInput(prev, 0, b"", 0x08, (ml_pk,), (sig,)),),
                     (TxOutput(0x08, amount_out, digest),))
    return verify_transaction(
        tx, FP, spent_outputs=spent, height=height,
        activation_heights=activation,
        versioned_inputs={0: logic_in},
        versioned_outputs={0: logic_out})


def test_verify_transaction_08_activated():
    res = _tx_08(activation={0x0001: 126_720})
    assert res.valid is True, res.reason


def test_verify_transaction_08_rejects_before_activation():
    # Height before the L2 activation height: registry refuses.
    res = _tx_08(height=100_000, activation={0x0001: 126_720})
    assert res.valid is False
    assert "activates at height 126720" in res.reason
    # No activation heights at all: fail closed (no default height).
    res = _tx_08(activation=None)
    assert res.valid is False
    assert "no L2 activation height" in res.reason
    # Wrong logic for the key material (0x0002 wants 48 B, got 1,952 B).
    res = _tx_08(activation={0x0002: 126_720}, logic_in=0x0002,
                 logic_out=0x0002)
    assert res.valid is False


# ------------------------------------------------- conflict / replacement

def test_conflict_and_replacement_rules():
    def rec(seq, single, ann_id):
        return mig.AnnounceRecord(
            ann_id=ann_id, layer=0x01, level=1, seq=seq, h_l2=1_000,
            anchor_hash=bytes(32), h_start=127_720, h_end=646_120,
            h_cut=107_560, single_sig_emergency=single, h_inc=1_500)
    a = rec(1, False, b"\x02" * 32)
    b = rec(2, False, b"\x01" * 32)
    c = rec(1, True, b"\x00" * 32)
    assert mig.resolve_conflict([a, b, c]) is b  # largest seq wins
    assert mig.resolve_conflict([a, c]) is a    # same seq: dual beats single
    assert mig.resolve_conflict([]) is None
    # Replacement: seq increases, on-chain before current H_start, and
    # its own H_cut <= current H_start (F240).
    ok, reason = mig.replacement_valid(b, a)
    assert ok is True, reason
    late = mig.AnnounceRecord(
        ann_id=b"\x03" * 32, layer=0x01, level=1, seq=2, h_l2=1_000,
        anchor_hash=bytes(32), h_start=127_720, h_end=646_120,
        h_cut=107_560, single_sig_emergency=False, h_inc=200_000)
    ok, reason = mig.replacement_valid(late, a)
    assert ok is False and "before current H_start" in reason
