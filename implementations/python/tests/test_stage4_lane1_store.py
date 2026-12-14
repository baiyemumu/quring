"""Stage 4 lane-1 tests: SQLite persistence backend + prune physical
delete (item 3).

Backend selection (see qam_node/utxo/store.py docstring): SQLite
(stdlib sqlite3, zero external deps) over LevelDB (extra C-extension
dependency; not installed in this .venv). Tests assert behaviour of
the chosen backend only -- the selection rationale lives in the module
docstring and the lane report, not in a test that would break if the
environment later gained an unrelated package.
"""
import pytest

from qam_node.utxo.pruning import PruneRefusal
from qam_node.utxo.set import Utxo, UtxoSet
from qam_node.utxo.store import UtxoStore, prune_physical
from stage4_lane1_helpers import make_chain
from qam_node.utxo.apply import apply_block_to_utxo, snapshot_utxo_set


def _utxo(byte: int, index: int = 0, amount: int = 1_000_000,
          type_byte: int = 0x01) -> Utxo:
    return Utxo(bytes([byte]) * 32, index, amount, type_byte,
                bytes([byte + 1]) * 32)


def _clean_prune_kwargs(up_to_height=10, **over):
    kw = {
        "up_to_height": up_to_height,
        "rotated_utxo_heights": {50, 60},
        "revoke_heights": {70},
        "prunable_bytes_by_height": {h: 100 for h in range(10)},
    }
    kw.update(over)
    return kw


# --- save / reopen / rebuild -------------------------------------------------

def test_save_all_reopen_rebuild_key_by_key(tmp_path):
    _, h1, h2, _ = make_chain()
    s = UtxoSet()
    apply_block_to_utxo(h1, s)
    apply_block_to_utxo(h2, s)
    assert len(s) == 3

    db = tmp_path / "node.db"
    store = UtxoStore(db)
    store.save_all(s)
    assert len(store) == 3
    store.close()

    # Simulated restart: new store object on the same file.
    store2 = UtxoStore(db)
    rebuilt = store2.load_set()
    assert snapshot_utxo_set(rebuilt) == snapshot_utxo_set(s)
    store2.close()


def test_save_single_utxo_roundtrip(tmp_path):
    db = tmp_path / "node.db"
    store = UtxoStore(db)
    u = _utxo(0x11)
    store.save_utxo(u)
    assert store.get(u.txid, u.index) == u
    assert store.get(bytes(32), 9) is None
    store.close()
    assert UtxoStore(db).load_all() == {(u.txid, u.index): u}


def test_save_duplicate_key_rejected(tmp_path):
    store = UtxoStore(tmp_path / "node.db")
    store.save_utxo(_utxo(0x11))
    with pytest.raises(ValueError, match="already exists"):
        store.save_utxo(_utxo(0x11))
    assert len(store) == 1
    store.close()


def test_empty_set_persists_and_rebuilds_empty(tmp_path):
    db = tmp_path / "node.db"
    store = UtxoStore(db)
    store.save_all(UtxoSet())
    assert len(store) == 0
    store.close()
    assert len(UtxoStore(db).load_set()) == 0


# --- 0xB5 hard veto on the persistence path ----------------------------------

def test_revoke_output_rejected_on_persist_path(tmp_path):
    store = UtxoStore(tmp_path / "node.db")
    bad = _utxo(0x11, type_byte=0xB5)
    with pytest.raises(ValueError, match="0xB5"):
        store.save_utxo(bad)
    assert len(store) == 0
    s = UtxoSet()
    s.create(_utxo(0x22))
    # A set can never hold a 0xB5 entry (create vetoes it), so save_all
    # cannot smuggle one in; prove the veto fires even if a caller
    # hand-builds the row: direct SQL insert then load_set must fail.
    store.save_all(s)
    store._conn.execute(
        "INSERT INTO utxo (txid, idx, amount, type, digest) "
        "VALUES (?, ?, ?, ?, ?)",
        (bytes([0x33]) * 32, 0, 0, 0xB5, bytes(32)))
    store._conn.commit()
    with pytest.raises(ValueError, match="0xB5"):
        store.load_set()
    store.close()


# --- prune physical delete ----------------------------------------------------

def test_prune_physical_deletes_rows_others_intact(tmp_path):
    db = tmp_path / "node.db"
    store = UtxoStore(db)
    keep = _utxo(0x11)
    drop1 = _utxo(0x22)
    drop2 = _utxo(0x33, index=1)
    for u in (keep, drop1, drop2):
        store.save_utxo(u)
    assert len(store) == 3

    n_bytes, deleted = prune_physical(
        store, [(drop1.txid, drop1.index), (drop2.txid, drop2.index)],
        key_heights={(drop1.txid, drop1.index): 2,
                     (drop2.txid, drop2.index): 5,
                     (keep.txid, keep.index): 1},
        **_clean_prune_kwargs(up_to_height=10))
    assert (n_bytes, deleted) == (1_000, 2)
    assert store.get(drop1.txid, drop1.index) is None
    assert store.get(drop2.txid, drop2.index) is None
    assert store.get(keep.txid, keep.index) == keep
    store.close()

    # Reopen: the deleted rows are really gone from disk, not flagged.
    assert UtxoStore(db).load_all() == {(keep.txid, keep.index): keep}


def test_prune_physical_refuses_protected_height(tmp_path):
    store = UtxoStore(tmp_path / "node.db")
    u = _utxo(0x11)
    store.save_utxo(u)
    with pytest.raises(PruneRefusal, match="protected heights"):
        prune_physical(store, [(u.txid, u.index)],
                       key_heights={(u.txid, u.index): 5},
                       **_clean_prune_kwargs(
                           up_to_height=10, revoke_heights={5, 70}))
    assert store.get(u.txid, u.index) == u  # nothing deleted
    store.close()


def test_prune_physical_missing_height_fails_closed(tmp_path):
    store = UtxoStore(tmp_path / "node.db")
    u = _utxo(0x11)
    store.save_utxo(u)
    with pytest.raises(ValueError, match="no height recorded"):
        prune_physical(store, [(u.txid, u.index)], key_heights={},
                       **_clean_prune_kwargs(up_to_height=10))
    assert store.get(u.txid, u.index) == u
    store.close()


def test_prune_physical_missing_protection_data_fails_closed(tmp_path):
    store = UtxoStore(tmp_path / "node.db")
    u = _utxo(0x11)
    store.save_utxo(u)
    with pytest.raises(PruneRefusal, match="protection data missing"):
        prune_physical(store, [(u.txid, u.index)],
                       key_heights={(u.txid, u.index): 1},
                       up_to_height=10, rotated_utxo_heights={50},
                       revoke_heights={70},
                       prunable_bytes_by_height=None)
    assert store.get(u.txid, u.index) == u
    store.close()
