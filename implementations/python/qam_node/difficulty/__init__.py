"""难度调整执行模块（F233 ⑧）——Stage 2 已实现。

对应草案：v7.13 §14.3（LWMA，S-A–S-D；Monte Carlo 先行，F246）、
§1.4（初始窗口：h = 1…60 target 冻结 2^224，F141）、F31（LWMA 钳制
[1, 180] 秒）、附录 A.5（LWMA 向量：h=1/2/59/60 冻结 2^224、
h=61 target 2^223；稳态对照 s_i 全 30 秒 target 不变、全 180 秒每块翻倍、
全 1 秒每块减半）。

子模块：lwma（LWMA 计算）、initial_window（初始窗口冻结）、
monte_carlo（Monte Carlo 仿真，F246，仿真先行于实现）。

Monte Carlo 仿真已跑（1,000 次/场景，种子 20261208，结论见
``monte_carlo/README.md`` 与 ``monte_carlo/monte_carlo_results.json``；
模拟结果、非实网实测；S-D 孤块率未做）。LWMA 与初始窗口均为真实实现，
全程整数运算（不许用浮点数算难度，见 ``lwma.py``）。
"""

from qam_node.difficulty.initial_window import target_for_height
from qam_node.difficulty.lwma import lwma_target

__all__ = [
    "lwma_target",
    "target_for_height",
]
