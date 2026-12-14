"""链同步模块（F233 ④）——骨架 / 未实现。

对应草案：v7.13 §15.4（迟到节点只按链上状态判定）、§11.3（IBD 成本：
满载年增长 2,102.4 GB/年，100 Mbps 纯传输约 46.7 小时，带宽是 IBD 瓶颈）、
§2.1 H-HEIGHT（同步过程中的高度连续性检查）。

子模块：ibd（初始区块下载）、late_node（迟到节点判定）。

全部函数/方法为占位：调用即抛 ``NotImplementedError``（标注 ``STAGE-2``）。
"""

from qam_node.sync.ibd import sync_bodies, sync_headers, verify_state
from qam_node.sync.late_node import LateNodeVerdict, classify_late_node

__all__ = [
    "LateNodeVerdict",
    "classify_late_node",
    "sync_bodies",
    "sync_headers",
    "verify_state",
]
