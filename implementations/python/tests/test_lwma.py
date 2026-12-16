"""LWMA 难度计算测试（草案 v7.13 §1.4、§14.3、附录 A.5；F31/F141/F246）。

向量来源：草案附录 A.5（LWMA 初始窗口向量）与 §1.4 公式、§14.3 钳制拉偏
重算表（S-C：59×30 秒 + 1×180 秒 → 共识 t_avg = 34 秒）；原始计算见
``qam-v7/v79-compute.py``（F141 一节：h=61 t_avg=15、target=2^223，
稳态 30 秒不变、全 180 秒翻倍、全 1 秒减半）。

全程整数运算断言方法：AST 检查——解析 ``lwma.py`` /
``initial_window.py`` 源码，断言无浮点常量、无真除法（``/``）运算符；
另以整数边界值（2^223/2^224/2^225/2^228、prev=1）覆盖钳制分支。
仿真侧公式交叉核对：``monte_carlo.simulate`` 的 LWMA 递推与本实现在
200 组固定种子随机整数窗口上逐值一致。
"""

import ast
import random
from pathlib import Path

import pytest

from qam_node import config
from qam_node.difficulty.lwma import lwma_target
from qam_node.difficulty.monte_carlo.simulate import (
    lwma_step_from_tavg,
    lwma_tavg,
)

T_INIT = 2**224
T_MAX = 2**228
REPO = Path(__file__).resolve().parents[1]


def test_a5_vector_h61_15s():
    """A.5 向量：块 1…60 每 15 秒一块 → h=61 时 t_avg=15、target=2^223。"""
    assert lwma_target([15] * 60, T_INIT) == 2**223


def test_steady_state_30s_unchanged():
    """稳态对照：s_i 全 30 秒 → target 不变 2^224。"""
    assert lwma_target([30] * 60, T_INIT) == 2**224


def test_all_180s_doubles_with_clamp():
    """全 180 秒 → 每块翻倍：raw 本应为 6×2^224，钳制后取 prev×2 = 2^225。

    本用例同时证明上界钳制生效（若无钳制会得 6×2^224）。
    """
    assert lwma_target([180] * 60, T_INIT) == 2**225
    assert (T_INIT * 180) // 30 == 6 * T_INIT  # 无钳制时的 raw，对照用


def test_all_1s_halves_with_clamp():
    """全 1 秒 → 每块减半：raw = floor(2^224/30)，钳制后取 prev//2 = 2^223。"""
    assert lwma_target([1] * 60, T_INIT) == 2**223
    assert (T_INIT * 1) // 30 < T_INIT // 2  # 无钳制时的 raw 在下界之下，对照用


def test_sc_single_block_clamped_to_180():
    """S-C（§14.3）：59×30 秒 + 最新块 180 秒（F322 单次 floor）。

    Σ(i·s_i) = 1770×30 + 60×180 = 63900；窗口 target 全 T_INIT 时
    avg_target = T_INIT，raw = floor(T_INIT×63900/(1830×30))，
    该值在钳制区间 [2^223, 2^225] 内，钳制未触发。
    """
    expected = (T_INIT * 63900) // (1830 * 30)
    assert lwma_target([30] * 59 + [180], T_INIT) == expected
    assert 2**223 < expected < 2**225


def test_mean_target_divergence_from_prev_scaling():
    """F322 分叉点：窗口 target 全 2^224、prev=2^225、s_i 全 30 秒。

    新公式 raw = avg_target = 2^224，钳制区间 [2^224, 2^226]，
    target_new = 2^224；旧公式（缩放 prev）得 2^225。
    """
    got = lwma_target([30] * 60, 2**225, [2**224] * 60)
    assert got == 2**224


def test_order_oldest_first_newest_last():
    """顺序：solve_times[0] 最旧（权重 1）、solve_times[59] 最新（权重 60）。

    180 秒放最旧（权重 1）时 Σ(i·s_i) = 180 + 30×1829 = 55050，
    raw = floor(T_INIT×55050/(1830×30))（F322 单次 floor，不再恰
    等于 T_INIT）；放最新（权重 60）时 Σ = 63900，raw 更大。
    """
    assert lwma_target([180] + [30] * 59, T_INIT) == (T_INIT * 55050) // (1830 * 30)
    assert lwma_target([30] * 59 + [180], T_INIT) != 2**224


def test_clamp_bounds():
    """target 钳制上下界：raw 超上界取 prev×2、超下界取 max(1, prev//2)。"""
    # 上界：全 180 秒，raw = 6×prev → prev×2。
    assert lwma_target([180] * 60, T_INIT) == T_INIT * 2
    # 下界：全 1 秒，raw = floor(prev/30) → prev//2。
    assert lwma_target([1] * 60, T_INIT) == T_INIT // 2


def test_prev_target_1_lower_bound_is_1_not_0():
    """prev=1 时下界为 max(1, floor(1/2)) = 1，不为 0（target=0 永不接受）。"""
    assert lwma_target([1] * 60, 1) == 1
    assert lwma_target([30] * 60, 1) == 1  # raw = 1×30//30 = 1，亦为 1


def test_target_max_cap():
    """target_max 2^228 上限：prev 已到顶时再翻倍仍为 2^228；prev=2^227 翻倍到顶。"""
    assert lwma_target([180] * 60, 2**228) == 2**228
    assert lwma_target([180] * 60, 2**227) == 2**228
    assert lwma_target([30] * 60, 2**228) == 2**228  # 稳态亦不超顶


def test_solve_time_clamping():
    """s_i 先钳制到 [1, 180]：0/负数按 1 秒计，>180 按 180 秒计。"""
    assert lwma_target([0] * 60, T_INIT) == lwma_target([1] * 60, T_INIT)
    assert lwma_target([-5] * 60, T_INIT) == lwma_target([1] * 60, T_INIT)
    assert lwma_target([10000] * 60, T_INIT) == lwma_target([180] * 60, T_INIT)
    assert lwma_target([7200] * 60, T_INIT) == lwma_target([180] * 60, T_INIT)


def test_solve_times_length_must_be_60():
    """solve_times 长度 ≠ 60 拒收（不足/超长均为 ValueError）。"""
    for bad in ([], [30] * 59, [30] * 61, [30] * 120):
        with pytest.raises(ValueError):
            lwma_target(bad, T_INIT)


def test_invalid_inputs_rejected():
    """非法输入拒收：prev_target < 1；非整数解题时间；非整数 prev_target。"""
    with pytest.raises(ValueError):
        lwma_target([30] * 60, 0)
    with pytest.raises(ValueError):
        lwma_target([30] * 60, -2**224)
    with pytest.raises(TypeError):
        lwma_target([30.5] * 60, T_INIT)
    with pytest.raises(TypeError):
        lwma_target(["30"] * 60, T_INIT)
    with pytest.raises(TypeError):
        lwma_target([30] * 60, float(T_INIT))


def test_no_floating_point_in_implementation():
    """全程无浮点：AST 检查 lwma.py 与 initial_window.py——无浮点常量、
    无真除法（``/``）运算符。方法写清：只检查语法树中的常量与运算符，
    docstring 文本中的数字不受影响（字符串常量不是浮点常量）。"""
    for name in ("lwma.py", "initial_window.py"):
        tree = ast.parse((REPO / "qam_node" / "difficulty" / name).read_text())
        float_consts = [
            n for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, float)
        ]
        true_divs = [
            n for n in ast.walk(tree)
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div)
        ]
        assert float_consts == [], f"{name} has float constants: {float_consts}"
        assert true_divs == [], f"{name} has true-division operators"


def test_frozen_constants_match_config():
    """冻结常量与 config 一致（值抄草案，不许私自改写）。"""
    assert config.LWMA_WINDOW == 60
    assert config.LWMA_WEIGHT_SUM == 1830
    assert config.LWMA_CLAMP_MIN_SECONDS == 1
    assert config.LWMA_CLAMP_MAX_SECONDS == 180
    assert config.TARGET_INITIAL == 2**224
    assert config.TARGET_MAX == 2**228
    assert config.BLOCK_TIME_TARGET_SECONDS == 30


def test_simulation_step_agrees_with_implementation():
    """仿真侧 LWMA 递推（monte_carlo.simulate）与实现在 200 组固定种子
    随机整数窗口上逐值一致（F246 仿真先行、实现后交叉核对）。"""
    rng = random.Random(20261208)
    for _ in range(200):
        window = [rng.randint(0, 250) for _ in range(60)]
        prev = rng.choice([1, 2, 100, 2**224, 2**227, 2**228])
        t_avg = lwma_tavg([float(x) for x in window])
        assert lwma_target(window, prev) == lwma_step_from_tavg(t_avg, prev)
