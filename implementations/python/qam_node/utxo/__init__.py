"""UTXO 集模块（F233 ⑥）——Stage 3 已实现（lane 2）。

对应草案：v7.13 §2.1（UTXO 模型）、§15.6（OP_REVOKE 输出不进 UTXO 集；
剪枝不得丢弃含 0xB5 输出的区块头与吊销记录）、F219（rotated set
不得被剪枝）、§11.3（满载年增长 2,102.4 GB/年——存储压力背景）。

子模块：set（UTXO 集索引与花费/创建，内存 dict 后端）、pruning（剪枝，
两道否决 + 保护数据缺失时 fail closed）、apply（Stage 4：区块落盘
与回滚，落盘/回滚语义规则见其 docstring R1–R8）、store（Stage 4：
SQLite 持久化后端选型 + 最小可用实现 + prune 物理删除）。

未实现：LevelDB 后端（选型已否决，见 store.py）、并发写保护、
增量写盘的生产级写路径（见 store.py 诚实边界）。
"""

from qam_node.utxo.apply import (
    BlockApplyReceipt,
    apply_block_to_utxo,
    apply_validated_block,
    ibd_apply_fn,
    rollback_block,
    snapshot_utxo_set,
    spent_outputs_view,
)
from qam_node.utxo.pruning import PruneRefusal, prune
from qam_node.utxo.set import Utxo, UtxoSet
from qam_node.utxo.store import UtxoStore, prune_physical

__all__ = [
    "BlockApplyReceipt",
    "PruneRefusal",
    "Utxo",
    "UtxoSet",
    "UtxoStore",
    "apply_block_to_utxo",
    "apply_validated_block",
    "ibd_apply_fn",
    "prune",
    "prune_physical",
    "rollback_block",
    "snapshot_utxo_set",
    "spent_outputs_view",
]
