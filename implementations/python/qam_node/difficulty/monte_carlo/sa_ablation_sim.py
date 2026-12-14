#!/usr/bin/env python3
"""S-A 消融仿真 Lane 1（2026-12-09）：消融 / S-B / S-C 三组。

只读约束：绝不修改 simulate.py、两个基线结果 JSON、草案 v7.17。
本文件从 simulate.py import 通用 helper（clamp 常量、expected_block_time、
work_of_target、summarize、percentile、_longest_run、_blocks_to_run、
_segment_stats、_direction_reversals），并把 lwma_tavg / lwma_step_from_tavg
写成带参数的新函数：

- lwma_tavg_p(solve_times, window_n, floor_lo)：t_avg = floor(sum(i*s_i)/sum(1..N))，
  i=1 最旧；solve time 先钳到 [floor_lo, 180] 秒。
- lwma_step_p(t_avg, prev, up_mult, down_mult)：raw = prev*t_avg//30；
  lo = max(1, floor(prev/up_mult))（难度上涨上限 = target 每块最多除以 up_mult）；
  hi = floor(prev*down_mult)（难度下跌上限 = target 每块最多乘以 down_mult）；
  再 min 2^228。

等价性：window_n=60、up_mult=2、down_mult=2、floor_lo=1 时，新函数与既有
lwma_tavg / lwma_step_from_tavg 在同一随机流下逐 draw、逐块、逐试验结果
完全相等（见 equivalence_check()，G1/G2 各 200 试验逐项比对）。

种子：SEED=20261208；偏移 G1=10、G2=11、G3=12（现有偏移 0-5 已占用）。
同一参数组内各对照子组共用同一随机流种子（paired 对照）：每试验 i 用
Random(SEED + offset*1_000_000 + i)，各臂从同一 per-trial 种子重建随机流
（common random numbers）。

判据不放宽：“站稳”= 拉回点起连续 30 块 E[T] 在 [15, 60] 秒。

Credit 上限定义（G3，精确定义）：
- OFF（关）= 无下限钳制：claimed solve time 钳到 [0, 180] 秒，
  谎报的 0.01 秒按 0.01 秒参与 t_avg。
- ON（开）= 快块 credit 上限 T/32 = 30/32 = 0.9375 秒：低于 0.9375 秒的
  claimed 时间按 0.9375 秒计，钳到 [0.9375, 180] 秒。
- 现行（v7.17）= 既有钳制 [1, 180] 秒：低于 1 秒按 1 秒计。
  注意：现行 1 秒下限与 T/32=0.9375 秒在数值上几乎相同，现行钳制
  事实上已经起到了 credit 上限的作用（G3 会量化三者差异）。

用法（在 qam-node/ 仓库根目录下）::

    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.sa_ablation_sim --group g1
    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.sa_ablation_sim --group all

结果 JSON 写到本目录 sa-ablation-20261209-g1/g2/g3.json，不含 wall-clock 时间戳。
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from fractions import Fraction
from pathlib import Path

# 直接跑脚本时也能 import 同包的 simulate（不依赖安装与 cwd）。
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from qam_node.difficulty.monte_carlo import simulate as S
from qam_node.difficulty.monte_carlo.simulate import (
    CLAMP_MAX_SECONDS,
    H_FOUNDER,
    H_TOTAL_SA,
    SEED,
    TARGET_INITIAL,
    TARGET_MAX,
    TARGET_TIME_SECONDS,
    TRIALS,
    _blocks_to_run,
    _direction_reversals,
    _longest_run,
    _segment_stats,
    expected_block_time,
    summarize,
    work_of_target,
)

HERE = Path(__file__).resolve().parent

SEED_OFFSET_G1 = 10
SEED_OFFSET_G2 = 11
SEED_OFFSET_G3 = 12
LONG_WINDOW_BLOCKS = 300
CREDIT_FLOOR = TARGET_TIME_SECONDS / 32.0  # T/32 = 0.9375 秒
CLAIMED_FAST = 0.01  # G3 攻击者谎报的极快块 claimed solve time（秒）
ATTACK_BLOCKS = 30  # G3 每试验攻击者连续谎报快块的块数
SB_CAP_BLOCKS = 300


# ---------------------------------------------------------------------------
# 参数化 LWMA（公式与既有实现逐项一致，只改参数）
# ---------------------------------------------------------------------------
def clamp_floor(s: float, floor_lo: float) -> float:
    """solve time 先钳到 [floor_lo, 180] 秒再参与计算。"""
    return min(max(s, floor_lo), CLAMP_MAX_SECONDS)


def lwma_tavg_p(solve_times: list[float], window_n: int, floor_lo: float = 1) -> int:
    """t_avg = floor(sum(i*s_i)/sum(1..N))，i=1 最旧、i=N 最新。"""
    if len(solve_times) != window_n:
        raise ValueError(f"LWMA window must be {window_n}, got {len(solve_times)}")
    wsum = window_n * (window_n + 1) // 2
    total = 0.0
    for i, s in enumerate(solve_times, start=1):
        total += i * clamp_floor(s, floor_lo)
    return int(total // wsum)


def lwma_step_p(t_avg: int, prev_target: int, up_mult, down_mult) -> int:
    """target_new = clamp(floor(prev*t_avg/30), max(1, floor(prev/up)),
    floor(prev*down))，再 min 2^228。

    up_mult = 难度上涨上限倍数（target 下限）；down_mult = 难度下跌上限
    倍数（target 上限）。up=2、down=2 时与既有 lwma_step_from_tavg 同式。
    """
    raw = (prev_target * t_avg) // 30
    lo = max(1, int(prev_target / Fraction(str(up_mult))))
    hi = int(prev_target * Fraction(str(down_mult)))
    return min(max(raw, lo), hi, TARGET_MAX)


def trial_seed(offset: int, i: int) -> int:
    """paired 对照的 per-trial 种子：各臂同一试验 i 共用同一种子。"""
    return SEED + offset * 1_000_000 + i


# ---------------------------------------------------------------------------
# 等价性验证：基线参数下新函数 vs 既有函数，同一随机流逐项相等
# ---------------------------------------------------------------------------
def equivalence_check(trials: int = 200) -> dict:
    """G1：my sim vs simulate.simulate_sa_long_window；G2：my sim vs
    simulate.simulate_sa_sb；各 trials 次，单条共享随机流，逐项比对。"""
    out: dict = {}
    # G1
    rng1 = random.Random(SEED + S.SEED_OFFSET_SA_LONG_WINDOW)
    rng2 = random.Random(SEED + S.SEED_OFFSET_SA_LONG_WINDOW)
    g1_mismatch = 0
    g1_first: str | None = None
    for _ in range(trials):
        a = S.simulate_sa_long_window(rng1, LONG_WINDOW_BLOCKS)
        b = sim_g1_trial(rng2, 60, 2, 2, LONG_WINDOW_BLOCKS)
        if a != b:
            g1_mismatch += 1
            if g1_first is None:
                diffs = [k for k in a if a[k] != b.get(k)]
                g1_first = f"keys differ: {diffs[:5]}"
    out["g1"] = {
        "trials": trials,
        "mismatched_trials": g1_mismatch,
        "first_mismatch": g1_first,
        "pass": g1_mismatch == 0,
    }
    # G2
    rng1 = random.Random(SEED + S.SEED_OFFSET_SA_SB)
    rng2 = random.Random(SEED + S.SEED_OFFSET_SA_SB)
    g2_mismatch = 0
    g2_first: str | None = None
    for _ in range(trials):
        a = S.simulate_sa_sb(rng1)
        b = sim_g2_trial(rng2, 60, 2, 2)
        if a != b:
            g2_mismatch += 1
            if g2_first is None:
                diffs = [k for k in a if a[k] != b.get(k)]
                g2_first = f"keys differ: {diffs[:5]}"
    out["g2"] = {
        "trials": trials,
        "mismatched_trials": g2_mismatch,
        "first_mismatch": g2_first,
        "pass": g2_mismatch == 0,
    }
    return out


# ---------------------------------------------------------------------------
# G1：S-A 长窗消融（simulate_sa_long_window 的参数化逐行镜像）
# ---------------------------------------------------------------------------
def sim_g1_trial(
    rng: random.Random,
    window_n: int,
    up_mult,
    down_mult,
    blocks: int = LONG_WINDOW_BLOCKS,
    floor_lo: float = 1,
) -> dict:
    # ---- S-A 前缀：与 simulate_sa_sb / simulate_sa_long_window 逐 draw 相同 ----
    freeze = [rng.expovariate(1.0 / TARGET_TIME_SECONDS) for _ in range(60)]
    window: list[float] = freeze[-window_n:]
    target = TARGET_INITIAL
    wall = 0.0
    blocks_exp: int | None = None
    wall_exp: float | None = None
    for block in range(1, 301):
        mean = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / mean)
        wall += dt
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, window_n, floor_lo)
        target = lwma_step_p(t_avg, target, up_mult, down_mult)
        mean_next = expected_block_time(target, H_TOTAL_SA)
        if 15 <= mean_next <= 60:
            blocks_exp, wall_exp = block, wall
            break
    assert blocks_exp is not None
    target_at_recovery = target
    # ---- 长窗：同一随机流、同一规则、同一算力，继续 blocks 块 ----
    in_range: list[bool] = []
    targets: list[int] = [target_at_recovery]
    ets: list[float] = []
    for _ in range(blocks):
        m = expected_block_time(target, H_TOTAL_SA)
        d = rng.expovariate(1.0 / m)
        window.append(d)
        window.pop(0)
        t_avg = lwma_tavg_p(window, window_n, floor_lo)
        target = lwma_step_p(t_avg, target, up_mult, down_mult)
        m_next = expected_block_time(target, H_TOTAL_SA)
        in_range.append(15 <= m_next <= 60)
        targets.append(target)
        ets.append(m_next)
    n = len(in_range)
    longest = _longest_run(in_range)
    to30 = _blocks_to_run(in_range, 30)
    status = [True] + in_range
    crossings = sum(1 for a, b in zip(status, status[1:]) if a != b)
    t_min_all = min(targets)
    t_max_all = max(targets)
    third = blocks // 3
    segments = [
        _segment_stats(in_range, targets[1:], ets, 0, third),
        _segment_stats(in_range, targets[1:], ets, third, 2 * third),
        _segment_stats(in_range, targets[1:], ets, 2 * third, blocks),
    ]
    return {
        "blocks_to_expected_in_range": blocks_exp,
        "wall_to_expected_in_range_s": wall_exp,
        "target_ratio_to_initial_at_recovery": target_at_recovery / TARGET_INITIAL,
        "fraction_in_range_30": sum(1 for f in in_range[:30] if f) / 30,
        "fraction_in_range_60": sum(1 for f in in_range[:60] if f) / 60,
        "fraction_in_range_120": sum(1 for f in in_range[:120] if f) / 120,
        "fraction_in_range_300": sum(1 for f in in_range if f) / n,
        "longest_run_in_range_300": longest,
        "blocks_to_30_consecutive": to30,
        "target_direction_reversals_300": _direction_reversals(targets),
        "et_range_crossings_300": crossings,
        "target_min_ratio_to_initial_300": t_min_all / TARGET_INITIAL,
        "target_max_ratio_to_initial_300": t_max_all / TARGET_INITIAL,
        "target_max_min_ratio_300": t_max_all / t_min_all if t_min_all else None,
        "et_min_s_300": min(ets),
        "et_max_s_300": max(ets),
        "end_target_ratio_to_initial": targets[-1] / TARGET_INITIAL,
        "segments": segments,
    }


G1_ARMS = [
    ("baseline_up2_N60", 60, 2, 2),
    ("a_up4_N60", 60, 4, 2),
    ("b_up8_N60", 60, 8, 2),
    ("c_up2_N30", 30, 2, 2),
    ("d_up2_N45", 45, 2, 2),
    ("e_up4_N30", 30, 4, 2),
    ("e_up4_N45", 45, 4, 2),
    ("e_up8_N30", 30, 8, 2),
    ("e_up8_N45", 45, 8, 2),
]


def run_g1(trials: int = TRIALS) -> dict:
    arms: dict = {}
    for label, window_n, up_mult, down_mult in G1_ARMS:
        rows = [
            sim_g1_trial(
                random.Random(trial_seed(SEED_OFFSET_G1, i)),
                window_n,
                up_mult,
                down_mult,
            )
            for i in range(trials)
        ]
        achieved = [
            r["blocks_to_30_consecutive"]
            for r in rows
            if r["blocks_to_30_consecutive"] is not None
        ]
        arms[label] = {
            "params": {
                "lwma_window_n": window_n,
                "up_mult_difficulty_up_max": up_mult,
                "down_mult_difficulty_down_max": down_mult,
                "solve_time_clamp_s": [1, 180],
            },
            "trials": trials,
            "achieved_trials": len(achieved),
            "never_within_300_trials": trials - len(achieved),
            "achieved_fraction_300": len(achieved) / trials,
            "blocks_to_30_consecutive": summarize([float(x) for x in achieved]),
            "blocks_to_expected_in_range": summarize(
                [float(r["blocks_to_expected_in_range"]) for r in rows]
            ),
            "fraction_in_range_30": summarize([r["fraction_in_range_30"] for r in rows]),
            "fraction_in_range_300": summarize([r["fraction_in_range_300"] for r in rows]),
            "longest_run_in_range_300": summarize(
                [float(r["longest_run_in_range_300"]) for r in rows]
            ),
            "target_direction_reversals_300": summarize(
                [float(r["target_direction_reversals_300"]) for r in rows]
            ),
            "et_range_crossings_300": summarize(
                [float(r["et_range_crossings_300"]) for r in rows]
            ),
            "target_max_min_ratio_300": summarize(
                [r["target_max_min_ratio_300"] for r in rows]
            ),
            "et_min_s_300": summarize([r["et_min_s_300"] for r in rows]),
            "et_max_s_300": summarize([r["et_max_s_300"] for r in rows]),
        }
    return arms


# ---------------------------------------------------------------------------
# G2：S-A + S-B 链式（simulate_sa_sb 的参数化逐行镜像，含 30 块稳定性观测
# 的随机流消耗，以保证基线参数下与既有函数逐项相等）
# ---------------------------------------------------------------------------
def sim_g2_trial(
    rng: random.Random,
    window_n: int,
    up_mult,
    down_mult,
    floor_lo: float = 1,
) -> dict:
    # ---- S-A ----
    freeze = [rng.expovariate(1.0 / TARGET_TIME_SECONDS) for _ in range(60)]
    window: list[float] = freeze[-window_n:]
    target = TARGET_INITIAL
    wall = 0.0
    blocks_tavg: int | None = None
    wall_tavg: float | None = None
    blocks_exp: int | None = None
    wall_exp: float | None = None
    trailing10: list[float] = []
    realized10_at_recovery: float | None = None
    stability_in_range = 0
    stability_total = 0
    snapshot_window: list[float] | None = None
    snapshot_target: int | None = None
    end_target_after_stability: int | None = None
    for block in range(1, 301):
        mean = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / mean)
        wall += dt
        window.append(dt)
        window.pop(0)
        trailing10.append(dt)
        if len(trailing10) > 10:
            trailing10.pop(0)
        t_avg = lwma_tavg_p(window, window_n, floor_lo)
        target = lwma_step_p(t_avg, target, up_mult, down_mult)
        mean_next = expected_block_time(target, H_TOTAL_SA)
        if blocks_tavg is None and 15 <= t_avg <= 60:
            blocks_tavg, wall_tavg = block, wall
        if blocks_exp is None and 15 <= mean_next <= 60:
            blocks_exp, wall_exp = block, wall
            realized10_at_recovery = sum(trailing10) / len(trailing10)
            snapshot_window = list(window)
            snapshot_target = target
            w_copy = list(window)
            t_copy = target
            for _ in range(30):
                m2 = expected_block_time(t_copy, H_TOTAL_SA)
                d2 = rng.expovariate(1.0 / m2)
                w_copy.append(d2)
                w_copy.pop(0)
                t2 = lwma_tavg_p(w_copy, window_n, floor_lo)
                t_copy = lwma_step_p(t2, t_copy, up_mult, down_mult)
                m2_next = expected_block_time(t_copy, H_TOTAL_SA)
                stability_total += 1
                if 15 <= m2_next <= 60:
                    stability_in_range += 1
            end_target_after_stability = t_copy
            break
    assert snapshot_window is not None and snapshot_target is not None
    sa = {
        "blocks_to_tavg_in_range": blocks_tavg,
        "wall_to_tavg_in_range_s": wall_tavg,
        "blocks_to_expected_in_range": blocks_exp,
        "wall_to_expected_in_range_s": wall_exp,
        "realized_trailing10_mean_at_recovery_s": realized10_at_recovery,
        "stability_next30_blocks_in_range": stability_in_range,
        "stability_next30_blocks_total": stability_total,
        "end_target": snapshot_target,
        "end_window": snapshot_window,
        "end_target_after_stability": end_target_after_stability,
    }
    # ---- S-B：自 S-A 拉回点起，ASIC 撤出，只剩创始人算力 ----
    window = list(sa["end_window"])
    target = sa["end_target"]
    wall_b = 0.0
    blocks_b: int | None = None
    for block in range(1, SB_CAP_BLOCKS + 1):
        mean = expected_block_time(target, H_FOUNDER)
        dt = rng.expovariate(1.0 / mean)
        wall_b += dt
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, window_n, floor_lo)
        target = lwma_step_p(t_avg, target, up_mult, down_mult)
        mean_next = expected_block_time(target, H_FOUNDER)
        if 15 <= mean_next <= 60:
            blocks_b = block
            break
    sa["sb_blocks_to_recovery"] = blocks_b
    sa["sb_wall_to_recovery_s"] = wall_b if blocks_b is not None else None
    return sa


G2_ARMS = [
    ("baseline_up2_down2_N60", 60, 2, 2),
    ("up4_down2_N60", 60, 4, 2),
    ("up8_down2_N60", 60, 8, 2),
    ("up4_down1.5_N60", 60, 4, 1.5),
    ("up8_down1.5_N60", 60, 8, 1.5),
    ("up4_down2_N30", 30, 4, 2),
    ("up8_down2_N30", 30, 8, 2),
    ("up4_down1.5_N30", 30, 4, 1.5),
    ("up8_down1.5_N30", 30, 8, 1.5),
]


def run_g2(trials: int = TRIALS) -> dict:
    arms: dict = {}
    for label, window_n, up_mult, down_mult in G2_ARMS:
        rows = [
            sim_g2_trial(
                random.Random(trial_seed(SEED_OFFSET_G2, i)),
                window_n,
                up_mult,
                down_mult,
            )
            for i in range(trials)
        ]
        sb_b = [r["sb_blocks_to_recovery"] for r in rows]
        sb_w = [r["sb_wall_to_recovery_s"] for r in rows]
        arms[label] = {
            "params": {
                "lwma_window_n": window_n,
                "up_mult_difficulty_up_max": up_mult,
                "down_mult_difficulty_down_max": down_mult,
                "solve_time_clamp_s": [1, 180],
            },
            "trials": trials,
            "sa_blocks_to_expected_in_range": summarize(
                [float(r["blocks_to_expected_in_range"]) for r in rows]
            ),
            "sb_blocks_to_recovery": summarize([float(x) for x in sb_b if x is not None]),
            "sb_wall_to_recovery_s": summarize([x for x in sb_w if x is not None]),
            "sb_never_within_300_trials": sum(1 for x in sb_b if x is None),
            "sb_frac_wall_gt_24h": sum(1 for x in sb_w if x is not None and x > 86400.0)
            / trials,
            "sb_frac_wall_gt_1h": sum(1 for x in sb_w if x is not None and x > 3600.0)
            / trials,
        }
    return arms


# ---------------------------------------------------------------------------
# G3：快块时间戳操纵
# 场景：攻击者（创始人 + E9 Pro 全网算力 H_TOTAL_SA）连续挖 ATTACK_BLOCKS=30 块，
# 每块谎报 claimed solve time = 0.01 秒（真实解题时间仍按当前 target 的
# Exp(E[T]) 抽样）；随后撤走，只剩创始人算力 H_FOUNDER 的诚实链从被顶高的
# 难度起恢复。诚实对照用解析期望值：稳态诚实链期望出块 1 块/30 秒、期望链
# 工作量 = wall_a * H_TOTAL_SA（期望哈希数）；稳态模拟的 chainwork_rate
# ≈ 1 验证该期望。逐块模拟对照链不可行：wall_a 可达 1e6-1e7 秒，对应诚实链
# 数万块/试验，见分报告 §G3 方法。
# ---------------------------------------------------------------------------
def sim_g3_trial(
    seed_i: int,
    window_n: int,
    up_mult,
    down_mult,
    floor_lo: float,
    attack_blocks: int = ATTACK_BLOCKS,
    claimed_fast: float = CLAIMED_FAST,
) -> dict:
    # ---- Phase A：攻击者连续谎报快块 ----
    rng = random.Random(seed_i)
    window: list[float] = [30.0] * window_n
    target = TARGET_INITIAL
    wall_a = 0.0
    cw_a = 0
    difficulty_mult_at = {}
    for j in range(1, attack_blocks + 1):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        wall_a += dt
        cw_a += work_of_target(target)
        window.append(claimed_fast)
        window.pop(0)
        t_avg = lwma_tavg_p(window, window_n, floor_lo)
        target = lwma_step_p(t_avg, target, up_mult, down_mult)
        if j in (10, 15, 20, 30):
            difficulty_mult_at[j] = TARGET_INITIAL / target
    end_target = target
    et_founder_at_end = expected_block_time(target, H_FOUNDER)
    difficulty_mult = TARGET_INITIAL / target
    # ---- 诚实对照（解析期望值，不逐块模拟）----
    # 诚实链在同一算力、同一墙钟内处于稳态：期望出块 1 块/30 秒，期望链工作量
    # = wall_a * H_TOTAL_SA（期望哈希数）；稳态模拟（sim_g3_steady_trial 的
    # chainwork_rate_vs_hashrate ≈ 1）验证该期望成立。逐块模拟对照链不可行：
    # wall_a 可达 1e6-1e7 秒，对应诚实链数万块/试验。
    cw_h_expected = wall_a * H_TOTAL_SA
    n_h_expected = wall_a / TARGET_TIME_SECONDS
    # ---- Phase B：攻击者撤走，创始人算力诚实链从被顶高的难度恢复 ----
    wall_b = 0.0
    blocks_b: int | None = None
    for block in range(1, SB_CAP_BLOCKS + 1):
        m = expected_block_time(target, H_FOUNDER)
        dt = rng.expovariate(1.0 / m)
        wall_b += dt
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, window_n, floor_lo)
        target = lwma_step_p(t_avg, target, up_mult, down_mult)
        m_next = expected_block_time(target, H_FOUNDER)
        if 15 <= m_next <= 60:
            blocks_b = block
            break
    return {
        "phase_a_wall_s": wall_a,
        "phase_a_attacker_blocks": attack_blocks,
        "phase_a_attacker_chainwork": cw_a,
        "honest_expected_blocks_same_wall": n_h_expected,
        "honest_expected_chainwork_same_wall": cw_h_expected,
        "extra_blocks_vs_honest_expected": attack_blocks - n_h_expected,
        "chainwork_ratio_att_over_hon_expected": (cw_a / cw_h_expected) if cw_h_expected else None,
        "difficulty_mult_at_attack_block_10": difficulty_mult_at.get(10),
        "difficulty_mult_at_attack_block_15": difficulty_mult_at.get(15),
        "difficulty_mult_at_attack_block_20": difficulty_mult_at.get(20),
        "difficulty_mult_at_attack_block_30": difficulty_mult_at.get(30),
        "end_target_ratio_to_initial": end_target / TARGET_INITIAL,
        "difficulty_mult_at_end_a": difficulty_mult,
        "et_founder_s_at_end_a": et_founder_at_end,
        "phase_b_blocks_to_recovery": blocks_b,
        "phase_b_wall_to_recovery_s": wall_b if blocks_b is not None else None,
    }


def sim_g3_steady_trial(
    rng: random.Random,
    window_n: int,
    up_mult,
    down_mult,
    floor_lo: float,
    blocks: int = 300,
) -> dict:
    """诚实稳态对照：恒定算力 H_TOTAL_SA、诚实时间戳、无阶跃。
    起始 target 取该算力下的均衡值 target_eq = (2^256/H)/30（取整），
    起始窗口 60/30 块均为 30.0 秒。报 E[T] 与真实出块时间的中位数。"""
    target_eq = int((2**256 / H_TOTAL_SA) / TARGET_TIME_SECONDS)
    window: list[float] = [30.0] * window_n
    target = target_eq
    ets: list[float] = []
    dts: list[float] = []
    cw = 0
    for _ in range(blocks):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        dts.append(dt)
        cw += work_of_target(target)
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, window_n, floor_lo)
        target = lwma_step_p(t_avg, target, up_mult, down_mult)
        ets.append(expected_block_time(target, H_TOTAL_SA))
    total_wall = sum(dts)
    return {
        "et_median_s": statistics.median(ets),
        "realized_dt_median_s": statistics.median(dts),
        "et_mean_s": statistics.mean(ets),
        "realized_dt_mean_s": statistics.mean(dts),
        # 诚实链工作量率 / 算力：稳态下应 ≈ 1，验证 G3 解析诚实对照成立。
        "chainwork_rate_vs_hashrate": (cw / total_wall) / H_TOTAL_SA if total_wall else None,
    }


# floor 标签：(标签, floor_lo)。OFF=0 不设下限；ON=T/32=0.9375；现行=1。
G3_FLOORS = [
    ("credit_OFF_floor0", 0.0),
    ("credit_ON_floorT32", CREDIT_FLOOR),
    ("current_floor1", 1.0),
]

G3_ARMS = [
    # (标签, N, up, down, floor标签)
    ("up2_N60_credit_OFF", 60, 2, 2, "credit_OFF_floor0"),
    ("up2_N60_credit_ON", 60, 2, 2, "credit_ON_floorT32"),
    ("up2_N60_current", 60, 2, 2, "current_floor1"),
    ("up4_N60_credit_OFF", 60, 4, 2, "credit_OFF_floor0"),
    ("up4_N60_credit_ON", 60, 4, 2, "credit_ON_floorT32"),
    ("up4_N60_current", 60, 4, 2, "current_floor1"),
    ("up8_N60_credit_OFF", 60, 8, 2, "credit_OFF_floor0"),
    ("up8_N60_credit_ON", 60, 8, 2, "credit_ON_floorT32"),
    ("up8_N60_current", 60, 8, 2, "current_floor1"),
    ("up4_N30_credit_OFF", 30, 4, 2, "credit_OFF_floor0"),
    ("up4_N30_credit_ON", 30, 4, 2, "credit_ON_floorT32"),
    ("up8_N30_credit_OFF", 30, 8, 2, "credit_OFF_floor0"),
    ("up8_N30_credit_ON", 30, 8, 2, "credit_ON_floorT32"),
]

G3_STEADY_ARMS = [
    ("steady_up2_N60_credit_OFF", 60, 2, 2, "credit_OFF_floor0"),
    ("steady_up2_N60_credit_ON", 60, 2, 2, "credit_ON_floorT32"),
    ("steady_up2_N60_current", 60, 2, 2, "current_floor1"),
    ("steady_up2_N30_credit_OFF", 30, 2, 2, "credit_OFF_floor0"),
    ("steady_up2_N30_credit_ON", 30, 2, 2, "credit_ON_floorT32"),
    ("steady_up2_N30_current", 30, 2, 2, "current_floor1"),
    ("steady_up4_N60_credit_OFF", 60, 4, 2, "credit_OFF_floor0"),
    ("steady_up4_N60_credit_ON", 60, 4, 2, "credit_ON_floorT32"),
    ("steady_up8_N60_credit_OFF", 60, 8, 2, "credit_OFF_floor0"),
    ("steady_up8_N60_credit_ON", 60, 8, 2, "credit_ON_floorT32"),
]


def run_g3(trials: int = TRIALS) -> dict:
    floor_map = dict(G3_FLOORS)
    arms: dict = {}
    for label, window_n, up_mult, down_mult, floor_label in G3_ARMS:
        floor_lo = floor_map[floor_label]
        rows = [
            sim_g3_trial(
                trial_seed(SEED_OFFSET_G3, i),
                window_n,
                up_mult,
                down_mult,
                floor_lo,
            )
            for i in range(trials)
        ]
        b_blocks = [r["phase_b_blocks_to_recovery"] for r in rows]
        b_wall = [r["phase_b_wall_to_recovery_s"] for r in rows]
        arms[label] = {
            "params": {
                "lwma_window_n": window_n,
                "up_mult_difficulty_up_max": up_mult,
                "down_mult_difficulty_down_max": down_mult,
                "credit_floor_label": floor_label,
                "credit_floor_s": floor_lo,
                "solve_time_clamp_s": [floor_lo, 180],
                "attack_blocks": ATTACK_BLOCKS,
                "claimed_fast_s": CLAIMED_FAST,
                "attacker_hashrate_h_per_s": H_TOTAL_SA,
                "honest_after_withdrawal_h_per_s": H_FOUNDER,
            },
            "trials": trials,
            "phase_a_wall_s": summarize([r["phase_a_wall_s"] for r in rows]),
            "extra_blocks_vs_honest_expected": summarize(
                [float(r["extra_blocks_vs_honest_expected"]) for r in rows]
            ),
            "chainwork_ratio_att_over_hon_expected": summarize(
                [r["chainwork_ratio_att_over_hon_expected"] for r in rows]
            ),
            "difficulty_mult_at_attack_block_10": summarize(
                [r["difficulty_mult_at_attack_block_10"] for r in rows]
            ),
            "difficulty_mult_at_attack_block_15": summarize(
                [r["difficulty_mult_at_attack_block_15"] for r in rows]
            ),
            "difficulty_mult_at_attack_block_20": summarize(
                [r["difficulty_mult_at_attack_block_20"] for r in rows]
            ),
            "difficulty_mult_at_end_a": summarize(
                [r["difficulty_mult_at_end_a"] for r in rows]
            ),
            "et_founder_s_at_end_a": summarize(
                [r["et_founder_s_at_end_a"] for r in rows]
            ),
            "phase_b_blocks_to_recovery": summarize(
                [float(x) for x in b_blocks if x is not None]
            ),
            "phase_b_wall_to_recovery_s": summarize(
                [x for x in b_wall if x is not None]
            ),
            "phase_b_never_within_300_trials": sum(
                1 for x in b_blocks if x is None
            ),
        }
    steady: dict = {}
    for label, window_n, up_mult, down_mult, floor_label in G3_STEADY_ARMS:
        floor_lo = floor_map[floor_label]
        ets, dts, rates = [], [], []
        for i in range(trials):
            r = sim_g3_steady_trial(
                random.Random(trial_seed(SEED_OFFSET_G3, i)),
                window_n,
                up_mult,
                down_mult,
                floor_lo,
            )
            ets.append(r["et_median_s"])
            dts.append(r["realized_dt_median_s"])
            rates.append(r["chainwork_rate_vs_hashrate"])
        steady[label] = {
            "params": {
                "lwma_window_n": window_n,
                "up_mult_difficulty_up_max": up_mult,
                "down_mult_difficulty_down_max": down_mult,
                "credit_floor_label": floor_label,
                "credit_floor_s": floor_lo,
                "solve_time_clamp_s": [floor_lo, 180],
                "blocks_per_trial": 300,
                "hashrate_h_per_s": H_TOTAL_SA,
            },
            "trials": trials,
            "et_median_s_across_trials": summarize(ets),
            "realized_dt_median_s_across_trials": summarize(dts),
            "chainwork_rate_vs_hashrate_across_trials": summarize(rates),
        }
    return {"manipulation_arms": arms, "honest_steady_state": steady}


# ---------------------------------------------------------------------------
# JSON 组装与 CLI
# ---------------------------------------------------------------------------
def build_g1(trials: int = TRIALS) -> dict:
    return {
        "schema_version": 1,
        "scenario": "S-A-ablation-G1",
        "seed": SEED,
        "seed_offset": SEED_OFFSET_G1,
        "trials": trials,
        "window_blocks": LONG_WINDOW_BLOCKS,
        "engine": {
            "module": "qam_node.difficulty.monte_carlo.sa_ablation_sim",
            "functions": ["sim_g1_trial", "lwma_tavg_p", "lwma_step_p"],
            "random_source": (
                "paired 对照：每试验 i 各臂共用 Random(SEED + 10*1_000_000 + i)"
                "（common random numbers）；基线臂用同一 per-trial 种子。"
            ),
        },
        "definitions": {
            "in_range": "E[T]（target 蕴含的期望出块时间）在 [15, 60] 秒内",
            "steady": "拉回点起连续 30 块 E[T] 留在 [15, 60] 秒（草案定义，不放宽）",
            "blocks_to_30_consecutive": "首次出现连续 30 块在区间内时该段结束块的块序（1-based）；300 块内达不到记为 never_within_300",
            "achieved_fraction_300": "300 块内达标（连续 30 块在区间）的试验占比",
            "up_mult": "难度上涨上限倍数：target 每块最多除以该倍数（现行 2）",
            "down_mult": "难度下跌上限倍数：target 每块最多乘以该倍数（现行 2）",
        },
        "baseline_reference_published": {
            "source": "sa_long_window_results.json（种子 20261208，偏移 5，单流 1,000 次）",
            "achieved_fraction_300": 0.631,
            "blocks_to_30_consecutive_median": 150.0,
            "blocks_to_30_consecutive_mean": 159.15372424722662,
            "blocks_to_30_consecutive_p90": 264.0,
            "fraction_in_range_30_median": 0.23333333333333334,
            "fraction_in_range_300_median": 0.41333333333333333,
            "longest_run_in_range_300_median": 36.0,
            "note": "本组基线臂（baseline_up2_N60）用 paired per-trial 种子重跑，"
            "是同一数据生成过程的新样本，分布应接近但不必逐数等于已发表值；"
            "组间比较以本组基线臂为准。",
        },
        "equivalence_check": None,  # 由 main 填入
        "arms": run_g1(trials),
    }


def build_g2(trials: int = TRIALS) -> dict:
    return {
        "schema_version": 1,
        "scenario": "S-B-rerun-G2",
        "seed": SEED,
        "seed_offset": SEED_OFFSET_G2,
        "trials": trials,
        "engine": {
            "module": "qam_node.difficulty.monte_carlo.sa_ablation_sim",
            "functions": ["sim_g2_trial", "lwma_tavg_p", "lwma_step_p"],
            "random_source": (
                "paired 对照：每试验 i 各臂共用 Random(SEED + 11*1_000_000 + i)；"
                "S-A 前缀与 S-B 在同一试验内链式衔接（S-B 起点 = 该参数组下"
                "S-A 的 E[T] 拉回点快照）。"
            ),
        },
        "definitions": {
            "sb_recovery": "S-B：自 S-A 拉回点起算力撤出（只剩创始人算力）后，"
            "E[T] 回到 [15, 60] 秒所需块数与墙钟时间（上限 300 块）",
            "down_1.5_fail_rule": "恢复墙钟时间中位数比基线 3,747 秒恶化超 20%"
            "（即 > 4,496.9 秒）则该组下跌收紧判为不通过",
        },
        "baseline_reference_published": {
            "source": "monte_carlo_results.json S-B（种子 20261208，偏移 0，1,000 次）",
            "sb_wall_to_recovery_s_median": 3747.389779890973,
            "sb_wall_to_recovery_s_p90": 6220.187757032703,
            "sb_wall_to_recovery_s_max": 15619.63796337292,
            "sb_blocks_to_recovery_median": 10.0,
            "frac_wall_gt_24h": 0.0,
            "note": "组间比较以本组基线臂（baseline_up2_down2_N60，paired 种子重跑）为准；"
            "已发表值作参考。",
        },
        "equivalence_check": None,
        "arms": run_g2(trials),
    }


def build_g3(trials: int = TRIALS) -> dict:
    res = run_g3(trials)
    return {
        "schema_version": 1,
        "scenario": "S-C-fast-block-manipulation-G3",
        "seed": SEED,
        "seed_offset": SEED_OFFSET_G3,
        "trials": trials,
        "engine": {
            "module": "qam_node.difficulty.monte_carlo.sa_ablation_sim",
            "functions": ["sim_g3_trial", "sim_g3_steady_trial", "lwma_tavg_p", "lwma_step_p"],
            "random_source": (
                "paired 对照：每试验 i 各臂共用 Random(SEED + 12*1_000_000 + i)；"
                "诚实对照用解析期望值（稳态速率 1 块/30 秒、期望链工作量 = 墙钟 × 算力），"
                "由稳态模拟的 chainwork_rate_vs_hashrate ≈ 1 验证。"
            ),
        },
        "definitions": {
            "credit_OFF": "关：claimed solve time 钳到 [0, 180] 秒，谎报的 0.01 秒按 0.01 秒参与 t_avg",
            "credit_ON": "开：快块 credit 上限 T/32 = 0.9375 秒，低于 0.9375 秒的 claimed 时间按 0.9375 秒计，钳到 [0.9375, 180] 秒",
            "current_floor1": "现行 v7.17：solve time 钳到 [1, 180] 秒，低于 1 秒按 1 秒计（数值上 ≈ ON）",
            "attack": "攻击者（创始人 + E9 Pro，H_TOTAL_SA）连续挖 30 块，每块谎报 claimed solve time 0.01 秒；随后撤走",
            "extra_blocks_vs_honest_expected": "攻击者在 Phase A 挖的块数（30）减去稳态诚实链在同一墙钟内的期望块数（wall_a/30 秒）",
            "chainwork_ratio_att_over_hon_expected": "Phase A 攻击者链工作量 / 稳态诚实链同一墙钟内期望链工作量（= wall_a × H_TOTAL_SA；>1 表示操纵者链工作量占优）",
            "difficulty_mult_at_attack_block_K": "第 K 个谎报快块后难度相对起始的倍数（target 起始/当时），K=10/15/20/30（剂量-反应）",
            "phase_b_recovery": "撤走后只剩创始人算力的诚实链从被顶高的难度起，E[T] 回到 [15, 60] 秒所需块数与墙钟（上限 300 块）",
            "honest_steady_state": "恒定算力、无阶跃、诚实时间戳下 300 块的 E[T] 中位数与真实出块时间中位数（credit 上限误伤检查）；chainwork_rate_vs_hashrate ≈ 1 验证解析诚实对照",
        },
        "note": "本组 S-C 与已发表 S-C 不同：已发表 S-C 是单块 +180 秒慢块顶钳位"
        "（t_avg 均值 34.45 秒）；本组是持续 30 块谎报极快块（0.01 秒）顶高难度"
        "后撤走。两者测的是时间戳操纵的两个方向，不可直接比数。",
        "manipulation_arms": res["manipulation_arms"],
        "honest_steady_state": res["honest_steady_state"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S-A 消融仿真 Lane 1（G1/G2/G3）")
    parser.add_argument("--group", choices=["g1", "g2", "g3", "all"], default="all")
    parser.add_argument("--trials", type=int, default=TRIALS)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--check-only", action="store_true",
                        help="只跑等价性验证，不跑仿真")
    parser.add_argument("--equivalence-trials", type=int, default=200)
    args = parser.parse_args(argv)
    if args.trials < 1000 and not args.check_only:
        print(f"拒绝：试验次数 {args.trials} < F246 下限 1,000 次/场景。", file=sys.stderr)
        return 2
    if args.seed != SEED:
        print(f"拒绝：种子须为 {SEED}，不接受 {args.seed}。", file=sys.stderr)
        return 2
    eq = equivalence_check(args.equivalence_trials)
    print(f"等价性验证（{args.equivalence_trials} 试验/组，基线参数，同一随机流）："
          f" G1 错配 {eq['g1']['mismatched_trials']}，"
          f"G2 错配 {eq['g2']['mismatched_trials']}")
    if not (eq["g1"]["pass"] and eq["g2"]["pass"]):
        print(f"等价性验证失败：{eq}", file=sys.stderr)
        return 3
    if args.check_only:
        print("等价性验证通过。")
        return 0
    if args.group in ("g1", "all"):
        d = build_g1(args.trials)
        d["equivalence_check"] = eq
        out = HERE / "sa-ablation-20261209-g1.json"
        out.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"G1 -> {out}")
        for label, a in d["arms"].items():
            b = a["blocks_to_30_consecutive"]
            print(f"  {label}: 达标 {a['achieved_fraction_300']:.3f}，"
                  f"达标中位数 {b['median']} 块（均值 {b['mean']:.1f}，p90 {b['p90']}），"
                  f"在区间占比中位数 30块 {a['fraction_in_range_30']['median']:.3f} / "
                  f"300块 {a['fraction_in_range_300']['median']:.3f}，"
                  f"最长连续段中位数 {a['longest_run_in_range_300']['median']:.0f} 块")
    if args.group in ("g2", "all"):
        d = build_g2(args.trials)
        d["equivalence_check"] = eq
        out = HERE / "sa-ablation-20261209-g2.json"
        out.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"G2 -> {out}")
        for label, a in d["arms"].items():
            w = a["sb_wall_to_recovery_s"]
            print(f"  {label}: 恢复墙钟中位数 {w['median']:.0f}s（p90 {w['p90']:.0f}，max {w['max']:.0f}），"
                  f"恢复块数中位数 {a['sb_blocks_to_recovery']['median']:.0f}")
    if args.group in ("g3", "all"):
        d = build_g3(args.trials)
        out = HERE / "sa-ablation-20261209-g3.json"
        out.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"G3 -> {out}")
        for label, a in d["manipulation_arms"].items():
            w = a["phase_b_wall_to_recovery_s"]
            print(f"  {label}: 多得块数(期望)中位数 {a['extra_blocks_vs_honest_expected']['median']:.0f}，"
                  f"链工作量比中位数 {a['chainwork_ratio_att_over_hon_expected']['median']:.3f}，"
                  f"难度倍数中位数 {a['difficulty_mult_at_end_a']['median']:.2f}，"
                  f"撤走后恢复墙钟中位数 {w['median']:.0f}s")
        for label, a in d["honest_steady_state"].items():
            print(f"  {label}: 稳态 E[T] 中位数 {a['et_median_s_across_trials']['median']:.2f}s，"
                  f"真实出块中位数 {a['realized_dt_median_s_across_trials']['median']:.2f}s，"
                  f"链工作量率/算力 {a['chainwork_rate_vs_hashrate_across_trials']['median']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
