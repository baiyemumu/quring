"""LWMA 难度计算（F233 ⑧ 难度调整 / LWMA 部分）——已实现。

对应草案：v7.25 §1.4（LWMA 公式全文、舍入方向、单块上限；F322 mean-target）、
§14.3（LWMA，S-A–S-D）、F31（钳制 [1, 180] 秒）、F141（初始窗口）、
F246（Monte Carlo 先行——仿真已跑，见 ``monte_carlo/``，结论落盘后
才写本实现）、F102（chainwork 整数公式，取整口径参照）、附录 A.5
（LWMA 向量）。

规则（共识规则，全程整数运算，一律向下取整）：
- 窗口 N = 60 块（高度 h 的前 60 块，即 h−60 … h−1）；
- ``solve_times`` 按时间顺序排列：``solve_times[0]`` 为最旧块的解题
  间隔 s_1（权重 1），``solve_times[59]`` 为最新块的解题间隔 s_60
  （权重 60）；权重和 W = 1,830；
- s_i 先钳制到 [1, 180] 秒再参与计算；
- avg_target = floor(Σ target_i / 60)（窗口 60 块 target 均值，F322）；
- target_new_raw = floor(avg_target × Σ(i × s_i) / (1,830 × 30))
  （单次 floor，不先 floor t_avg，F322）；
- target_new = clamp(raw, max(1, floor(target_prev / 2)), target_prev × 2)；
- target_new = min(target_new, 2^228)。

**不许用浮点数算难度**（草案 §1.4 明文：浮点舍入差异会导致共识分叉）。
本文件只用整数运算（``//`` 向下取整除法），``tests/test_lwma.py`` 用
AST 检查钉死（无浮点常量、无真除法）。

向量（示例时间戳 T0 = 1798761600，块 1…60 每 15 秒一块）：
h = 61 时 t_avg = 15 秒，target = 2^223；稳态对照 s_i 全 30 秒 target
不变（2^224），全 180 秒每块翻倍，全 1 秒每块减半。
"""

from __future__ import annotations

from qam_node import config


def lwma_target(
    solve_times: list[int],
    prev_target: int,
    window_targets: list[int] | None = None,
    *,
    window: int = config.LWMA_WINDOW,
) -> int:
    """LWMA 计算：输入前 ``window`` 块的解题间隔 ``solve_times``（秒，
    s_i = t_i − t_{i−1}，按时间顺序，最旧在前）与上一块 target，
    返回新 target（整数，向下取整）。

    前置条件：h ≤ 60 时不得调用本函数，应调用
    :func:`qam_node.difficulty.initial_window.target_for_height`。
    h ≤ 60 时 LWMA 不计算（F141）。

    ``window_targets`` 为窗口 60 块（h−60…h−1）各自的 target，
    按时间顺序，最旧在前（F322 mean-target 基数）；共识调用方
    （nodeapp chain）必须传入真实窗口 target。缺省 ``None`` 时按
    窗口 target 全等于 ``prev_target`` 计算——只在该假设成立时
    （如 h = 61 冻结窗口、单元向量）结果才与共识一致。

    校验：``solve_times`` 长度须等于 ``window``（默认 60），不足/超长
    即 ``ValueError``；元素须为整数（秒）；``prev_target`` 与
    ``window_targets`` 元素须为 ≥ 1 的整数（target = 0 的头无效，
    见 TARGET-CHECK）。
    """
    if isinstance(window, bool) or not isinstance(window, int) or window < 1:
        raise ValueError(f"window must be a positive int, got {window!r}")
    if len(solve_times) != window:
        raise ValueError(
            f"LWMA window must be {window} solve times, got {len(solve_times)}"
        )
    if isinstance(prev_target, bool) or not isinstance(prev_target, int):
        raise TypeError(f"prev_target must be an int, got {type(prev_target).__name__}")
    if prev_target < 1:
        raise ValueError(f"prev_target must be >= 1, got {prev_target}")
    clamped: list[int] = []
    for s in solve_times:
        if isinstance(s, bool) or not isinstance(s, int):
            raise TypeError(f"solve_times must be ints (seconds), got {type(s).__name__}")
        if s < config.LWMA_CLAMP_MIN_SECONDS:
            clamped.append(config.LWMA_CLAMP_MIN_SECONDS)
        elif s > config.LWMA_CLAMP_MAX_SECONDS:
            clamped.append(config.LWMA_CLAMP_MAX_SECONDS)
        else:
            clamped.append(s)
    if window_targets is None:
        window_targets = [prev_target] * window
    if len(window_targets) != window:
        raise ValueError(
            f"LWMA window must be {window} targets, got {len(window_targets)}"
        )
    for t in window_targets:
        if isinstance(t, bool) or not isinstance(t, int):
            raise TypeError(f"window_targets must be ints, got {type(t).__name__}")
        if t < 1:
            raise ValueError(f"window_targets must be >= 1, got {t}")
    avg_target = sum(window_targets) // window
    weight_sum = window * (window + 1) // 2  # 默认窗口 60 时为 1,830
    total = 0
    for i, s in enumerate(clamped, start=1):
        total += i * s
    raw = (avg_target * total) // (weight_sum * config.BLOCK_TIME_TARGET_SECONDS)
    lo = prev_target // 2
    if lo < 1:
        lo = 1
    hi = prev_target * 2
    new_target = raw
    if new_target < lo:
        new_target = lo
    elif new_target > hi:
        new_target = hi
    if new_target > config.TARGET_MAX:
        new_target = config.TARGET_MAX
    return new_target


# 供自测引用的冻结常量重导出（值见 qam_node.config，来源见其 docstring）。
LWMA_WINDOW: int = config.LWMA_WINDOW
LWMA_WEIGHT_SUM: int = config.LWMA_WEIGHT_SUM
LWMA_CLAMP_MIN_SECONDS: int = config.LWMA_CLAMP_MIN_SECONDS
LWMA_CLAMP_MAX_SECONDS: int = config.LWMA_CLAMP_MAX_SECONDS
