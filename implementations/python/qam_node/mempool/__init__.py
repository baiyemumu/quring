"""mempool 模块（F233 ③）——Stage 3 已实现（lane 2，T4 除外）。

对应草案：v7.13 §2.1（交易结构与费用）、§15.2（轮换 mempool 窗口协议、
T4 轮换费率溢价）、D-3 ④（mempool 准入规则一致：费率、尺寸、双签格式）。

子模块：admission（交易准入：费用 → 尺寸 → 双花检查，先确认者胜）、
eviction（逐出策略：费率升序、同费率 txid 升序，原地更新池）、
fees（费率算术；``rotation_fee_premium``（T4）仍占位，无实测数据不编造）。

未实现：``rotation_fee_premium``（T4，须 mempool 实测后定，草案 :2697）。
"""

from qam_node.mempool.admission import AdmissionResult, admit
from qam_node.mempool.eviction import evict
from qam_node.mempool.fees import min_fee_rate, rotation_fee_premium

__all__ = [
    "AdmissionResult",
    "admit",
    "evict",
    "min_fee_rate",
    "rotation_fee_premium",
]
