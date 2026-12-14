"""§15 chain-state derivation + compressed drill params (2026-12-12).

Fake block lists (no mining) with real SLH-DSA release signatures:
announce/withdraw/re-announce winner derivation, late withdrawal,
forged announcement, missing release keys (fail closed),
single-sig emergency envelope target check, OP_REVOKE permission,
and the regtest-only guard for compressed height params.
"""
import hashlib
import time
from types import SimpleNamespace

import pytest

from qam_node import config
from qam_node.crypto import keys
from qam_node.nodeapp.chain import ChainState
from qam_node.nodeapp.settings import NodeSettings
from qam_node.validation import announce as ann
from qam_node.validation import migration as mig
from qam_node.validation.section15_state import derive_section15_state

FP = config.CHAIN_FINGERPRINT_REGTEST
ALG = keys.ALG_SLH_DSA_SHAKE_192S
PARAMS = mig.Section15Params(
    notice_blocks=(6, 3), upgrade_blocks=(4, 2),
    notice_blocks_single=(12, 6), h_end_span=14,
    h_cut_window=3, freshness_window=5, freeze_blocks=(3, 2))
ANCHOR = b"\x11" * 32


@pytest.fixture(scope="module")
def release_keys():
    main = keys.generate_keypair(ALG)
    backup = keys.generate_keypair(ALG)
    return main, backup


def block(height, outputs=()):
    txs = ()
    if outputs:
        txs = (SimpleNamespace(outputs=tuple(
            SimpleNamespace(type_byte=t, payload=p) for t, p in outputs)),)
    return SimpleNamespace(header=SimpleNamespace(height=height),
                           transactions=txs)


def chain_with(events):
    """events: {height: [(type, payload), ...]} -> (blocks, hashes)
    with anchor hash ANCHOR at h=1 and h=5."""
    tip = max(events) if events else 0
    blocks, hashes = [], []
    for h in range(tip + 1):
        blocks.append(block(h, events.get(h, ())))
        hashes.append(ANCHOR if h in (1, 5) else bytes([h]) * 32)
    return blocks, hashes


def announce_payload(release_keys, seq=1, h_l2=1, single=False,
                     revoke_fp=None):
    (main_pk, main_sk), (backup_pk, backup_sk) = release_keys
    heights = mig.announcement_heights(
        1, h_l2, single_sig_emergency=single, params=PARAMS)
    envelope = b""
    revoke_ref = bytes(32)
    if single:
        m_revoke = ann.build_m_revoke(
            FP, seq=7, revoked_fingerprint=revoke_fp, revoke_seq=3,
            timestamp=1_700_000_000)
        revoke_ref = ann.compute_revoke_ref(FP, m_revoke)
        envelope = (revoke_ref + m_revoke + keys.sign(
            ALG, backup_sk, m_revoke, ann.CTX_KEYMGMT))
    announcement = ann.build_canonical_announcement(
        level=1, seq=seq, h_l2=h_l2, anchor_hash=ANCHOR,
        h_start=heights.h_start, h_end=heights.h_end,
        notice_blocks=heights.notice_blocks,
        upgrade_blocks=heights.upgrade_blocks,
        flags=1 if single else 0, revoke_ref=revoke_ref)
    msg = ann.build_m_release_ann(FP, announcement)
    if single:
        payload = (bytes([0x01, 1]) + announcement
                   + keys.sign(ALG, backup_sk, msg, ann.CTX_ANNOUNCE)
                   + envelope)
    else:
        payload = (bytes([0x01, 2]) + announcement
                   + keys.sign(ALG, main_sk, msg, ann.CTX_ANNOUNCE)
                   + keys.sign(ALG, backup_sk, msg, ann.CTX_ANNOUNCE))
    return payload, mig.compute_ann_id(FP, announcement), heights


def withdraw_payload(release_keys, ann_id):
    (_main_pk, main_sk), (_backup_pk, backup_sk) = release_keys
    m = ann.build_m_withdraw(FP, seq=1, ann_id=ann_id,
                             timestamp=int(time.time()))
    return (m + bytes([2])
            + keys.sign(ALG, main_sk, m, ann.CTX_KEYMGMT)
            + keys.sign(ALG, backup_sk, m, ann.CTX_KEYMGMT))


def derive(events, release_keys, main=True, backup=True):
    (main_pk, _), (backup_pk, _) = release_keys
    blocks, hashes = chain_with(events)
    return derive_section15_state(
        blocks, hashes, chain_fingerprint=FP,
        main_pk=main_pk if main else None,
        backup_pk=backup_pk if backup else None, params=PARAMS)


def test_consensus_params_unchanged_and_compressed_heights():
    assert mig.CONSENSUS_PARAMS.is_consensus
    assert mig.CONSENSUS_PARAMS.notice_blocks == (86_400, 20_160)
    assert mig.CONSENSUS_PARAMS.upgrade_blocks == (40_320, 7_200)
    assert mig.CONSENSUS_PARAMS.h_end_span == 518_400
    h = mig.announcement_heights(1, 1_000)  # consensus default
    assert (h.h_start, h.h_end) == (127_720, 646_120)
    h = mig.announcement_heights(1, 5, params=PARAMS)
    assert (h.h_start, h.h_end, h.h_cut) == (15, 29, 12)
    assert not PARAMS.is_consensus


def test_announce_withdraw_reannounce(release_keys):
    p1, ann1, _ = announce_payload(release_keys, seq=1, h_l2=1)
    st = derive({2: [(0xB3, p1)]}, release_keys)
    assert st.winner.ann_id == ann1
    assert (st.h_start, st.h_end, st.h_cut) == (11, 25, 8)
    assert st.phase(2) == "announced"
    assert st.phase(11) == "transition"
    assert st.phase(25) == "frozen"
    assert not st.rejected

    wd = withdraw_payload(release_keys, ann1)
    st = derive({2: [(0xB3, p1)], 3: [(0xB2, wd)]}, release_keys)
    assert st.winner is None
    assert st.phase(30) == "pre-announcement"
    assert ann1 in st.withdrawn_ann_ids

    p2, ann2, _ = announce_payload(release_keys, seq=2, h_l2=5)
    st = derive({2: [(0xB3, p1)], 3: [(0xB2, wd)], 6: [(0xB3, p2)]},
                release_keys)
    assert st.winner.ann_id == ann2 and st.winner.seq == 2
    assert (st.h_start, st.h_end, st.h_cut) == (15, 29, 12)
    assert not st.rejected


def test_late_withdraw_rejected(release_keys):
    p1, ann1, _ = announce_payload(release_keys, seq=1, h_l2=1)
    wd = withdraw_payload(release_keys, ann1)
    # H_cut = 8; withdrawal at h=9 is too late.
    st = derive({2: [(0xB3, p1)], 9: [(0xB2, wd)]}, release_keys)
    assert st.winner.ann_id == ann1
    assert any("H_cut" in r.reason for r in st.rejected)


def test_forged_announce_and_missing_keys_fail_closed(release_keys):
    p1, _ann1, _ = announce_payload(release_keys, seq=1, h_l2=1)
    forged = bytearray(p1)
    forged[-1] ^= 0x01
    st = derive({2: [(0xB3, bytes(forged))]}, release_keys)
    assert st.winner is None and st.rejected
    st = derive({2: [(0xB3, p1)]}, release_keys, main=False)
    assert st.winner is None
    assert any("fail closed" in r.reason for r in st.rejected)


def test_single_sig_emergency_must_revoke_main(release_keys):
    (main_pk, _), _backup = release_keys
    main_fp = mig.public_key_fingerprint(main_pk)
    p, ann_id, heights = announce_payload(
        release_keys, seq=1, h_l2=1, single=True, revoke_fp=main_fp)
    st = derive({2: [(0xB3, p)]}, release_keys)
    assert st.winner.ann_id == ann_id
    assert st.winner.single_sig_emergency is True
    # Single-sig notice doubles: 12 + 4 = H_start at H_L2+16.
    assert heights.h_start == 17

    stranger_fp = hashlib.sha3_256(b"stranger").digest()
    p_bad, _a, _h = announce_payload(
        release_keys, seq=1, h_l2=1, single=True, revoke_fp=stranger_fp)
    st = derive({2: [(0xB3, p_bad)]}, release_keys)
    assert st.winner is None
    assert any("does not revoke the main" in r.reason
               for r in st.rejected)


def test_revoke_permission_and_min_revoke_seq(release_keys):
    (main_pk, main_sk), (backup_pk, backup_sk) = release_keys
    main_fp = mig.public_key_fingerprint(main_pk)
    backup_fp = mig.public_key_fingerprint(backup_pk)

    def revoke_payload(issuer_sk, revoked_fp, revoke_seq, seq=1):
        m = ann.build_m_revoke(FP, seq=seq, revoked_fingerprint=revoked_fp,
                               revoke_seq=revoke_seq,
                               timestamp=1_700_000_000)
        return m + bytes([1]) + keys.sign(ALG, issuer_sk, m,
                                          ann.CTX_KEYMGMT)

    # Backup revokes main twice: effective revoke_seq is the minimum.
    st = derive({2: [(0xB5, revoke_payload(backup_sk, main_fp, 9))],
                 3: [(0xB5, revoke_payload(backup_sk, main_fp, 4, seq=2))]},
                release_keys)
    assert st.revoked_fingerprints() == {main_fp: 4}
    assert not st.rejected
    # Main may not revoke backup.
    st = derive({2: [(0xB5, revoke_payload(main_sk, backup_fp, 1))]},
                release_keys)
    assert st.revoked_fingerprints() == {}
    assert any("may not revoke" in r.reason for r in st.rejected)


def test_compressed_params_regtest_only(tmp_path):
    with pytest.raises(ValueError, match="TEST-ONLY"):
        ChainState(tmp_path / "d", "testnet", section15_params=PARAMS)
    s = NodeSettings(network="testnet", s15_notice_blocks=6)
    with pytest.raises(ValueError, match="TEST-ONLY"):
        s.validate()
    s = NodeSettings(network="regtest", s15_notice_blocks=6,
                     s15_upgrade_blocks=4, s15_h_end_span=14)
    s.validate()
    assert not s.section15_params.is_consensus
    assert NodeSettings().section15_params.is_consensus
