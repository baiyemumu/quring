"""剪枝否决测试（Stage 3 lane 2）。

两道硬否决必过：① keep_rotated_set=False 直接拒（F219）；
② 剪枝范围触及 rotated set 内 UTXO 或含 0xB5 的高度拒（§15.6）。
另覆盖保护数据缺失时 fail closed，以及干净剪枝返回字节数。
"""
import pytest

from qam_node.utxo.pruning import PruneRefusal, prune


def _clean_kwargs(**over):
    kw = {
        "up_to_height": 10,
        "rotated_utxo_heights": {50, 60},
        "revoke_heights": {70},
        "prunable_bytes_by_height": {h: 100 for h in range(10)},
    }
    kw.update(over)
    return kw


def test_keep_rotated_set_false_refused():
    with pytest.raises(PruneRefusal, match="F219"):
        prune(up_to_height=10, keep_rotated_set=False)


def test_missing_protection_data_fail_closed():
    with pytest.raises(PruneRefusal, match="protection data missing"):
        prune(up_to_height=10, rotated_utxo_heights={50},
              revoke_heights={70}, prunable_bytes_by_height=None)
    with pytest.raises(PruneRefusal, match="protection data missing"):
        prune(up_to_height=10, rotated_utxo_heights=None,
              revoke_heights={70},
              prunable_bytes_by_height={h: 1 for h in range(10)})
    with pytest.raises(PruneRefusal, match="protection data missing"):
        prune(up_to_height=10, rotated_utxo_heights={50},
              revoke_heights=None,
              prunable_bytes_by_height={h: 1 for h in range(10)})


def test_protected_rotated_height_refused():
    with pytest.raises(PruneRefusal, match="protected heights"):
        prune(**_clean_kwargs(rotated_utxo_heights={5, 50}))


def test_protected_revoke_height_refused():
    with pytest.raises(PruneRefusal, match="protected heights"):
        prune(**_clean_kwargs(revoke_heights={9, 70}))


def test_clean_prune_returns_bytes():
    assert prune(**_clean_kwargs()) == 1_000
    # 缺失高度按 0 字节计；范围外高度不计入。
    assert prune(**_clean_kwargs(
        prunable_bytes_by_height={0: 7, 3: 11})) == 18


def test_empty_range_prunes_zero():
    assert prune(up_to_height=0, rotated_utxo_heights=set(),
                 revoke_heights=set(),
                 prunable_bytes_by_height={}) == 0


def test_negative_height_rejected():
    with pytest.raises(ValueError, match=">= 0"):
        prune(up_to_height=-1, rotated_utxo_heights=set(),
              revoke_heights=set(), prunable_bytes_by_height={})
