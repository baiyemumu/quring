"""初始窗口冻结（F233 ⑧ 难度调整 / 初始窗口部分）——已实现。

对应草案：v7.13 §1.4（初始窗口规则，F141）、§14.3（窗口定义）、
附录 A.5（LWMA 初始窗口向量，F165）。

规则摘要（共识规则，F141）：
- h = 1…60 target 冻结为 target_initial = 2^224；
- TARGET-CHECK 在 h ≤ 60 时只校验 ``header.target == 2^224``；
- h = 61 起 LWMA 正常计算（窗口为块 1…60，s_1 = t_1 − t_0，
  t_0 为创世块时间戳，存在；s_0 永不使用）；
- 向量：h = 1、2、59、60 的 target 均为 2^224；h = 61 为 2^223
  （示例时间戳 T0 = 1798761600，块 1…60 每 15 秒一块）；
- v7.8 的“h < 60 时用已有全部块，N′ = h”作废——它要求用不存在的
  窗口前一块时间戳算 s_0。

签名变更（Stage 2，见 ``difficulty/MODULE.md``）：骨架签名只有
``height`` 一个参数，h ≥ 61 的 LWMA 计算须传入前 60 块解题间隔，
签名本身不够；现为 ``target_for_height(height, solve_times=None)``，
h ≥ 61 时 ``solve_times`` 为必填（缺失即 ``ValueError``）。
h ≤ 60 分支此前骨架“不返回已实现的值”的硬规则随实现解除：
本函数现为真实实现。

h > 61 的口径（写清，不藏）：本函数以 ``target_initial``（2^224）
为上一块 target 调 LWMA——该值只在 h = 61 精确（h = 61 的上一块
即冻结期最后一块，target 确为 2^224）。h > 61 时真实上一块 target
须取自链上父块，调用方须直接调
:func:`qam_node.difficulty.lwma.lwma_target` 并传入真实
``prev_target``；本函数 h > 61 的返回值只在“上一块 target 仍为
2^224”的假设下成立。
"""

from __future__ import annotations

from qam_node import config
from qam_node.difficulty.lwma import lwma_target


def target_for_height(height: int, solve_times: list[int] | None = None) -> int:
    """高度 ``height`` 的 target：h ≤ 60 返回 2^224（冻结）；
    h ≥ 61 返回 LWMA 计算值（须传入前 60 块解题间隔 ``solve_times``，
    按时间顺序，最旧在前；见 :func:`qam_node.difficulty.lwma.lwma_target`）。

    校验：``height`` 须为 ≥ 1 的整数；h = 0（创世块）不走本函数
    （创世块 target 由草案 §1.2 定，不参与 LWMA），传入即 ``ValueError``；
    h ≥ 61 时 ``solve_times`` 为必填，缺失或长度 ≠ 60 即 ``ValueError``。
    h ≤ 60 时 ``solve_times`` 被忽略。
    """
    if isinstance(height, bool) or not isinstance(height, int):
        raise TypeError(f"height must be an int, got {type(height).__name__}")
    if height < 1:
        raise ValueError(
            f"height must be >= 1 (genesis h=0 does not use this function), got {height}"
        )
    if height <= config.INITIAL_WINDOW_END_HEIGHT:
        return config.TARGET_INITIAL
    if solve_times is None:
        raise ValueError(
            "solve_times is required for height >= 61 (LWMA needs the previous "
            "60 solve times)"
        )
    return lwma_target(solve_times, config.TARGET_INITIAL)


# 供自测引用的冻结常量重导出（值见 qam_node.config，来源见其 docstring）。
TARGET_INITIAL: int = config.TARGET_INITIAL
INITIAL_WINDOW_END_HEIGHT: int = config.INITIAL_WINDOW_END_HEIGHT
