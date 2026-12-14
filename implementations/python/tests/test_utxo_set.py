"""UTXO 集测试（Stage 3 lane 2）。

覆盖 set.UtxoSet：创建/查找/花费、重复创建拒收、0xB5 创建拒收
（F284）、花费不存在抛 KeyError、查找不存在返回 None。
"""
import pytest

from qam_node.utxo.set import TAG_REVOKE, Utxo, UtxoSet


def _utxo(txid_byte: int = 0x11, index: int = 0, amount: int = 1_000_000,
          type_byte: int = 0x01) -> Utxo:
    return Utxo(bytes([txid_byte]) * 32, index, amount, type_byte,
                bytes([0x22]) * 32)


def test_create_lookup_spend_roundtrip():
    s = UtxoSet()
    u = _utxo()
    assert s.lookup(u.txid, u.index) is None
    s.create(u)
    assert len(s) == 1
    assert s.lookup(u.txid, u.index) == u
    s.spend(u.txid, u.index)
    assert len(s) == 0
    assert s.lookup(u.txid, u.index) is None


def test_create_duplicate_rejected():
    s = UtxoSet()
    s.create(_utxo())
    with pytest.raises(ValueError, match="already exists"):
        s.create(_utxo())


def test_create_revoke_output_rejected():
    s = UtxoSet()
    with pytest.raises(ValueError, match="0xB5"):
        s.create(_utxo(type_byte=TAG_REVOKE))
    assert len(s) == 0


def test_spend_missing_raises_keyerror():
    s = UtxoSet()
    with pytest.raises(KeyError):
        s.spend(bytes(32), 0)


def test_create_validates_shape():
    s = UtxoSet()
    with pytest.raises(ValueError, match="32 bytes"):
        s.create(Utxo(b"\x11" * 31, 0, 1, 0x01, bytes(32)))
    with pytest.raises(ValueError, match=">= 0"):
        s.create(Utxo(bytes(32), -1, 1, 0x01, bytes(32)))
    with pytest.raises(ValueError, match=">= 0"):
        s.create(Utxo(bytes(32), 0, -1, 0x01, bytes(32)))


def test_multiple_outputs_same_txid_independent():
    s = UtxoSet()
    s.create(_utxo(index=0))
    s.create(_utxo(index=1))
    assert len(s) == 2
    s.spend(_utxo().txid, 0)
    assert s.lookup(_utxo().txid, 1) is not None
