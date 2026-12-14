"""重组模块（F233 ⑦）——骨架 / 未实现。

对应草案：v7.13 §14.4（重组：120 块告警阈值，只告警、不拦截；
深重组人工复核）、§2.1（链选择：最大累计工作量链；等工作量先见者胜，
F102）、§16.2 D-3 ⑥（重组告警一致是本地策略对照项，非共识对照项）。

子模块：detector（重组检测与告警）、review（深重组人工复核）。

全部函数为占位：调用即抛 ``NotImplementedError``（标注 ``STAGE-2``）。
"""

from qam_node.reorg.detector import ReorgEvent, detect_reorg
from qam_node.reorg.review import request_manual_review

__all__ = [
    "ReorgEvent",
    "detect_reorg",
    "request_manual_review",
]
