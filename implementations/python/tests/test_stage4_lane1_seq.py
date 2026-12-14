"""Stage 4 lane-1 tests: last_seq persistence (item 4).

Draft: v7.14 §2.2 item 6 -- last_seq persisted per (sender, chain),
valid across sessions and restarts; highest_seq + 10,000 seen-window
receive rules unchanged.
"""
import hashlib

import pytest

from qam_node import config
from qam_node.p2p.replay import ReplayWindow
from qam_node.p2p.seq_store import SeqStore

FP = config.CHAIN_FINGERPRINT_MAINNET
OTHER_FP = hashlib.sha3_256(b"QAM/testnet/v6").digest()
SENDER = bytes([0xAB]) * 32
OTHER_SENDER = bytes([0xCD]) * 32
NOW = 1_798_761_600


def _window_with_seqs(seqs):
    w = ReplayWindow(SENDER)
    for i, seq in enumerate(seqs):
        assert w.accept(seq, NOW + i, NOW + i) is True
    return w


def test_save_load_restores_window_and_replay_still_rejected(tmp_path):
    db = tmp_path / "node.db"
    w = _window_with_seqs([5, 6, 7])
    assert w.highest_seq == 7 and w.seen == frozenset({5, 6, 7})
    store = SeqStore(db)
    store.save(SENDER, FP, w)
    store.close()

    # Simulated restart: new store object on the same file.
    store2 = SeqStore(db)
    restored = store2.load(SENDER, FP)
    assert restored is not None
    assert restored.highest_seq == 7
    assert restored.seen == frozenset({5, 6, 7})
    # Old seq replay still refused; new seq still accepted.
    assert restored.accept(6, NOW + 10, NOW + 10) is False
    assert restored.accept(5, NOW + 10, NOW + 10) is False
    assert restored.accept(8, NOW + 10, NOW + 10) is True
    assert restored.highest_seq == 8
    store2.close()


def test_load_unknown_sender_returns_none(tmp_path):
    store = SeqStore(tmp_path / "node.db")
    assert store.load(SENDER, FP) is None
    store.close()


def test_last_seq_keyed_by_sender_and_chain(tmp_path):
    # Same sender on a different chain is an independent window
    # (draft: last_seq per (sender, chain)).
    db = tmp_path / "node.db"
    store = SeqStore(db)
    store.save(SENDER, FP, _window_with_seqs([42]))
    assert store.load(SENDER, OTHER_FP) is None
    assert store.load(OTHER_SENDER, FP) is None
    assert store.load(SENDER, FP).highest_seq == 42
    store.close()


def test_save_never_contacted_window_writes_nothing(tmp_path):
    store = SeqStore(tmp_path / "node.db")
    w = ReplayWindow(SENDER)
    assert w.highest_seq is None
    store.save(SENDER, FP, w)  # no row: nothing to persist
    assert store.load(SENDER, FP) is None
    store.close()


def test_seen_window_pruned_on_restore(tmp_path):
    # A window whose seen set was saved with stale entries outside the
    # live interval is restored pruned to [highest-9999, highest].
    db = tmp_path / "node.db"
    store = SeqStore(db)
    w = ReplayWindow(SENDER)
    w.restore(20_000, set(range(0, 20_001)))  # restore() prunes already
    assert w.seen == frozenset(range(10_001, 20_001))
    store.save(SENDER, FP, w)
    store.close()
    restored = SeqStore(db).load(SENDER, FP)
    assert restored.highest_seq == 20_000
    assert restored.seen == frozenset(range(10_001, 20_001))
    assert len(restored.seen) == 10_000


def test_corrupt_seen_blob_fails_closed(tmp_path):
    db = tmp_path / "node.db"
    store = SeqStore(db)
    w = _window_with_seqs([1, 2])
    store.save(SENDER, FP, w)
    store._conn.execute(
        "UPDATE last_seq SET seen = ? WHERE sender = ?",
        (b"\x01\x02\x03", SENDER))  # 3 bytes: not a multiple of 8
    store._conn.commit()
    with pytest.raises(ValueError, match="not a multiple of 8"):
        store.load(SENDER, FP)
    store.close()
