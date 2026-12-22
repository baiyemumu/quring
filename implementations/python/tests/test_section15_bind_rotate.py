"""OP_BIND/idbind + OP_ROTATE + keymgmt seq wiring (2026-12-12 线3).

Fake block lists with real ML-DSA bind signatures and real
Transaction objects for OP_ROTATE (declare txid is computed from
the tx body): binding trust only for height < H_L2^idbind,
first-bind wins, 6-confirmation settling, L3-first downgrade,
rotated-set death at finalize/atomic + 5, finalize without
declare rejected, keymgmt seq monotonic per signer.
"""
import hashlib
import time
from types import SimpleNamespace

import pytest

from qam_node import config
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, compute_txid, serialize_tx_body)
from qam_node.crypto import keys
from qam_node.validation import announce as ann
from qam_node.validation import migration as mig
from qam_node.validation.section15_state import (
    bind_message, build_bind_payload, derive_section15_state,
    rotated_violation)

FP = config.CHAIN_FINGERPRINT_REGTEST
PARAMS = mig.Section15Params(
    notice_blocks=(6, 3), upgrade_blocks=(4, 2),
    notice_blocks_single=(12, 6), h_end_span=14,
    h_cut_window=3, freshness_window=5, freeze_blocks=(3, 2))
ANCHOR = b"\x11" * 32


@pytest.fixture(scope="module")
def release_keys():
    return (keys.generate_keypair(keys.ALG_SLH_DSA_SHAKE_192S),
            keys.generate_keypair(keys.ALG_SLH_DSA_SHAKE_192S))


@pytest.fixture(scope="module")
def identity():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = hashlib.sha3_256(bytes([0x03]) + pk).digest()
    node_id_v2 = hashlib.sha3_256(b"v2" + pk).digest()
    sig = keys.sign(keys.ALG_ML_DSA_65, sk,
                    bind_message(FP, node_id, node_id_v2),
                    b"QAM/v7/idbind")
    return pk, node_id, node_id_v2, build_bind_payload(pk, node_id_v2, sig)


def block(height, txs=()):
    return SimpleNamespace(header=SimpleNamespace(height=height),
                           transactions=tuple(txs))


def fake_tx(outputs):
    return SimpleNamespace(outputs=tuple(
        SimpleNamespace(type_byte=t, payload=p) for t, p in outputs))


def announce_payload(release_keys, level=1, seq=1, h_l2=5):
    (main_pk, main_sk), (backup_pk, backup_sk) = release_keys
    heights = mig.announcement_heights(level, h_l2, params=PARAMS)
    announcement = ann.build_canonical_announcement(
        level=level, seq=seq, h_l2=h_l2, anchor_hash=ANCHOR,
        h_start=heights.h_start, h_end=heights.h_end,
        notice_blocks=heights.notice_blocks,
        upgrade_blocks=heights.upgrade_blocks, flags=0)
    msg = ann.build_m_release_ann(FP, announcement)
    payload = (bytes([0x01, 2]) + announcement
               + keys.sign(keys.ALG_SLH_DSA_SHAKE_192S, main_sk, msg,
                           ann.CTX_ANNOUNCE)
               + keys.sign(keys.ALG_SLH_DSA_SHAKE_192S, backup_sk, msg,
                           ann.CTX_ANNOUNCE))
    return payload


def derive(events, release_keys, tip=None):
    (main_pk, _), (backup_pk, _) = release_keys
    top = tip if tip is not None else max(events)
    blocks, hashes = [], []
    for h in range(top + 1):
        blocks.append(block(h, events.get(h, ())))
        hashes.append(ANCHOR if h == 5 else bytes([h % 251]) * 32)
    return derive_section15_state(
        blocks, hashes, chain_fingerprint=FP, main_pk=main_pk,
        backup_pk=backup_pk, params=PARAMS)


def test_bind_trusted_only_before_h_l2_and_settled(
        release_keys, identity):
    _pk, node_id, node_id_v2, payload = identity
    ann_payload = announce_payload(release_keys, level=1, h_l2=5)
    # Bind at h=2 (< H_L2=5), announce included h=6, tip 7:
    # binding has 6 confirmations (7 >= 2+5) -> TRUSTED.
    st = derive({2: [fake_tx([(0xB1, payload)])],
                 6: [fake_tx([(0xB3, ann_payload)])]},
                release_keys, tip=7)
    assert st.bindings[node_id].node_id_v2 == node_id_v2
    assert st.first_announce_h_l2 == 5
    assert st.binding_trust(node_id) == "TRUSTED"
    # Same bind, tip 6 (< 2+5): provisional.
    st = derive({2: [fake_tx([(0xB1, payload)])],
                 6: [fake_tx([(0xB3, ann_payload)])]},
                release_keys, tip=6)
    assert st.binding_trust(node_id) == "PROVISIONAL"
    # Bind at h=5 (= H_L2): never trusted.
    st = derive({5: [fake_tx([(0xB1, payload)])],
                 6: [fake_tx([(0xB3, ann_payload)])]},
                release_keys, tip=12)
    assert st.binding_trust(node_id) == "UNTRUSTED-LATE-BIND"
    # No announcement yet: recorded, not trustable.
    st = derive({2: [fake_tx([(0xB1, payload)])]}, release_keys, tip=9)
    assert st.binding_trust(node_id) == "PRE-ANNOUNCEMENT"


def test_bind_first_wins_and_bad_sig_rejected(release_keys, identity):
    pk, node_id, node_id_v2, payload = identity
    other_v2 = hashlib.sha3_256(b"other").digest()
    _p, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    # Second binding same id_pk, different v2, validly signed by a
    # different key -> sig won't verify under id_pk anyway; and
    # first-bind-wins rejects before that.
    sig2 = keys.sign(keys.ALG_ML_DSA_65, sk,
                     bind_message(FP, node_id, other_v2), b"QAM/v7/idbind")
    payload2 = build_bind_payload(pk, other_v2, sig2)
    st = derive({1: [fake_tx([(0xB1, payload)])],
                 2: [fake_tx([(0xB1, payload2)])]},
                release_keys, tip=3)
    assert st.bindings[node_id].node_id_v2 == node_id_v2
    assert any(r.kind == "bind" for r in st.rejected)
    # Bad signature alone: no binding recorded.
    st = derive({1: [fake_tx([(0xB1, payload2)])]}, release_keys, tip=2)
    assert node_id not in st.bindings
    assert any("bind_sig" in r.reason for r in st.rejected)


def test_l3_first_downgrades_bindings(release_keys, identity):
    _pk, node_id, _v2, payload = identity
    l3 = announce_payload(release_keys, level=2, h_l2=5)
    st = derive({2: [fake_tx([(0xB1, payload)])],
                 6: [fake_tx([(0xB3, l3)])]},
                release_keys, tip=12)
    assert st.l3_first
    assert st.binding_trust(node_id) == "UNTRUSTED-L3"


def _rotate_tx(phase, old, third, owner_pk=None):
    from qam_node.crypto import address as addr_mod
    pk = owner_pk if owner_pk is not None else b"\x00" * 1952
    payload = bytes([phase]) + old + third
    return Transaction(1, (TxInput(bytes(32), 0, b"", 0x01,
                                   (pk,), ()),),
                       (TxOutput(0xB4, 0, payload),))


def test_rotate_atomic_death_and_violation(release_keys):
    from qam_node.crypto import address as addr_mod
    owner_pk = b"\x01" * 1952
    old = addr_mod.address_digest(0x01, owner_pk)
    new = b"\xbb" * 32
    tx = _rotate_tx(0x02, old, new, owner_pk=owner_pk)
    st = derive({3: [tx]}, release_keys, tip=9)
    assert st.rotated_dead() == {old: 8}  # h=3 + 5 (6 confirmations)
    pay = SimpleNamespace(outputs=(SimpleNamespace(
        type_byte=0x01, payload=old),))
    assert rotated_violation(pay, 7, st.rotated_dead()) is None
    assert "rotated-dead" in rotated_violation(pay, 8, st.rotated_dead())
    spend = SimpleNamespace(outputs=())
    assert rotated_violation(spend, 8, st.rotated_dead(), [old])
    assert rotated_violation(spend, 8, st.rotated_dead(), [new]) is None


def test_rotate_unauthorized_third_party_cannot_freeze_victim(release_keys):
    """P0-1 regression: an attacker spending their own key must NOT freeze victim old_digest."""
    attacker_pk = b"\x02" * 1952
    victim_digest = b"\xee" * 32
    tx = _rotate_tx(0x02, victim_digest, b"\xff" * 32, owner_pk=attacker_pk)
    st = derive({3: [tx]}, release_keys, tip=10)
    assert st.rotated_dead() == {}
    assert any("unauthorized" in r.reason for r in st.rejected)


def test_rotate_finalize_needs_declare(release_keys):
    from qam_node.crypto import address as addr_mod
    owner_pk = b"\x03" * 1952
    old = addr_mod.address_digest(0x01, owner_pk)
    new = b"\xdd" * 32
    declare = _rotate_tx(0x00, old, new, owner_pk=owner_pk)
    declare_txid = compute_txid(serialize_tx_body(declare), FP)
    finalize = _rotate_tx(0x01, old, declare_txid, owner_pk=owner_pk)
    st = derive({2: [declare], 4: [finalize]}, release_keys, tip=10)
    assert st.rotated_dead() == {old: 9}
    # Finalize without declare: rejected, no death.
    st = derive({4: [finalize]}, release_keys, tip=10)
    assert st.rotated_dead() == {}
    assert any("declare" in r.reason for r in st.rejected)


def test_keymgmt_seq_monotonic_per_signer(release_keys):
    (main_pk, _main_sk), (backup_pk, backup_sk) = release_keys
    main_fp = mig.public_key_fingerprint(main_pk)

    def revoke(seq, revoke_seq):
        m = ann.build_m_revoke(FP, seq=seq,
                               revoked_fingerprint=main_fp,
                               revoke_seq=revoke_seq,
                               timestamp=int(time.time()))
        return (m + bytes([1]) + keys.sign(
            keys.ALG_SLH_DSA_SHAKE_192S, backup_sk, m, ann.CTX_KEYMGMT))

    st = derive({1: [fake_tx([(0xB5, revoke(seq=5, revoke_seq=5))])],
                 2: [fake_tx([(0xB5, revoke(seq=5, revoke_seq=6))])],
                 3: [fake_tx([(0xB5, revoke(seq=6, revoke_seq=7))])]},
                release_keys, tip=4)
    # seq 5 accepted, replayed seq 5 rejected, seq 6 accepted.
    assert [r.seq for r in st.revocations] == [5, 6]
    assert any("not monotonic" in r.reason for r in st.rejected)
