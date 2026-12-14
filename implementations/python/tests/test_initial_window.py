"""初始窗口测试（草案 v7.13 §1.4、附录 A.5；F141）。

向量来源：草案附录 A.5（LWMA 初始窗口向量：h=1、2、59、60 的 target
均为 2^224；h=61 为 2^223，示例时间戳 T0 = 1798761600，块 1…60
每 15 秒一块）；原始计算见 ``internal computation script (not included)``（F141 一节）。

签名变更（Stage 2）：骨架签名只有 ``height`` 一个参数，h ≥ 61 的
LWMA 计算须传入前 60 块解题间隔，签名本身不够；现为
``target_for_height(height, solve_times=None)``，h ≥ 61 时
``solve_times`` 为必填（缺失即 ValueError），见 ``difficulty/MODULE.md``。
"""

import pytest

from qam_node.difficulty.initial_window import target_for_height

T_INIT = 2**224


@pytest.mark.parametrize("height", [1, 2, 59, 60])
def test_frozen_window_heights(height):
    """A.5 向量：h=1、2、59、60 的 target 均为 2^224（冻结）。"""
    assert target_for_height(height) == T_INIT


def test_frozen_window_ignores_solve_times():
    """h ≤ 60 时 solve_times 被忽略（冻结分支不走 LWMA）。"""
    assert target_for_height(60, [15] * 60) == T_INIT
    assert target_for_height(1, [180] * 60) == T_INIT


def test_h61_lwma_value():
    """A.5 向量：h=61（块 1…60 每 15 秒一块）→ target=2^223，须传 solve_times。"""
    assert target_for_height(61, [15] * 60) == 2**223


def test_h61_without_solve_times_raises():
    """h ≥ 61 时 solve_times 为必填，缺失即 ValueError。"""
    with pytest.raises(ValueError):
        target_for_height(61)
    with pytest.raises(ValueError):
        target_for_height(100)


def test_h61_wrong_length_solve_times_raises():
    """h ≥ 61 时 solve_times 长度 ≠ 60 即 ValueError（LWMA 窗口 N=60）。"""
    with pytest.raises(ValueError):
        target_for_height(61, [15] * 59)
    with pytest.raises(ValueError):
        target_for_height(61, [15] * 61)


def test_h0_raises():
    """h=0 抛错：创世块 target 由草案 §1.2 定，不走本函数。"""
    with pytest.raises(ValueError):
        target_for_height(0)
    with pytest.raises(ValueError):
        target_for_height(-1)


def test_h62_uses_target_initial_as_prev():
    """h > 61 的口径：本函数以 2^224 为上一块 target 调 LWMA——该值只在
    h=61 精确；h>61 的真实上一块 target 须取自链上父块（见模块 docstring）。
    本用例钉死当前行为（[15]*60 → 2^223），防止口径被静默改动。"""
    assert target_for_height(62, [15] * 60) == 2**223
