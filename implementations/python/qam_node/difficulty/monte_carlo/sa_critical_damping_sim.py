#!/usr/bin/env python3
"""S-A 临界阻尼探路仿真（2026-12-09）：临界阻尼 / 小阻尼 / 对照 / 稳态。

只读扩展，绝不改 simulate.py、基线 JSON、草案。
本文件从 simulate.py import 既有函数（lwma_tavg、lwma_step_from_tavg、
expected_block_time、summarize、_longest_run、_blocks_to_run、
_segment_stats、_direction_reversals），并在 LWMA 输出之后加一道
后置阻尼（post-LWMA log-space lag）。N=60、±2 倍钳、[1,180] 秒、
目标 30 秒全部不变。

----------------------------------------------------------------
阻尼实现（写清公式、加在哪一步、改了什么）
----------------------------------------------------------------
既有 LWMA 每块两步（simulate.py，未改动）：
  (1) t_avg = lwma_tavg(window)            # 60 块线性加权平均，s_i 钳 [1,180]
  (2) target_raw = lwma_step_from_tavg(t_avg, prev_target)
      # = clamp(floor(prev*t_avg/30), prev//2, prev*2)，再 min 2^228

本仿真新增第 (3) 步（只加在这一步，(1)(2) 原样调用）：
  (3) target_new = damped(prev_target, target_raw, alpha)
      log(target_new) = log(prev) + alpha * (log(target_raw) - log(prev))
      即在 log-target 空间里从 prev 向 target_raw 走 alpha 的路程。
      alpha = 1 时 target_new = target_raw（对照组，走精确返回分支，
      不经过浮点，保证与既有函数逐项相等）。

各臂的 alpha 定义：
  - control_none（对照）：alpha = 1（无阻尼）。
  - crit_dt（临界阻尼，主臂）：alpha_b = 1 - exp(-dt_b / tau)，
    tau = T/pi = 30/pi ≈ 9.5493 秒，dt_b = 该块的真实解题时间
    （Exp 抽样值，不钳制）。依据：Braidpool 临界阻尼是连续时间
    轨迹 x(t) = x0 + (x1-x0)*exp(-pi*t/T)*cos(pi*t/T)，时间常数
    tau = T/pi；把它译成离散每块的等效形式，就是“经过 dt 秒、
    以时间常数 tau 向平衡值指数趋近”，即每块纠正剩余偏差的
    1-exp(-dt/tau)。cos 项是无阻尼参考轨迹的振荡部分，不抄进
    离散步进（抄 cos 等于人为注入振荡）；只取阻尼包络
    exp(-t/tau) 定义的速率。注意：Braidpool 是 DAG 协议、不是
    LWMA，全网没有“给 LWMA 加 Braidpool 阻尼”的标准做法；
    本臂是上述翻译的明确构造，不是 Braidpool 原代码的复现。
    推论：快块时 dt 小、alpha 小（阶跃后 dt≈1.16 秒时 alpha≈0.11，
    每块只走 11%）；慢块时 alpha→1。该规则本质上是墙钟时间
    上的 slew-rate 限制（log-target 变化率上限约 1/tau ≈ 0.105/秒），
    不是按块计的固定比例。
  - crit_fixed（临界阻尼·名义间隔诊断臂）：alpha = 1 - exp(-T/tau)
    = 1 - exp(-pi) ≈ 0.95683 常数（即把 dt 换成名义块间隔 T=30 秒）。
    用于检验“tau 按名义间隔理解”这一读法；预期近乎无作用。
  - damp_half（小阻尼 1/2）：alpha = 1/2 常数。
  - damp_quarter（小阻尼 1/4）：alpha = 1/4 常数。
  “每块纠 1/2、1/4 偏差”中的偏差指 log(target_raw/prev)。

整数精度：
  - alpha=1/2 用精确整数几何平均 isqrt(prev*raw)；
    alpha=1/4 用 isqrt(isqrt(prev**3 * raw))（= floor((prev^3*raw)^(1/4))）。
  - 连续 alpha（crit_dt / crit_fixed）用浮点 log 空间：
    ratio = raw/prev（float，∈[0.5, 2]，正确舍入），
    factor = exp(alpha*log(ratio))，new = int(prev*factor)，
    再钳回 [min(prev,raw), max(prev,raw)] ∩ [1, 2^228]。
    相对误差约 2^-53（~1e-16），对 Monte Carlo 分布无影响；
    --verify 里用随机 target 对照浮点路径与精确路径在 alpha=1/2
    时的相对差（须 < 1e-12）。
  - 既有大整数精度坑（prev/2 走 float 丢精度，G5 验证中已发现）
    本文件不踩：alpha=1/2、1/4 走整数路径；连续 alpha 只对
    [0.5, 2] 内的比值取 log，不对 2^224 量级的绝对值取 float。

种子（现有偏移 0-5 simulate.py、10-15 消融已占用，新偏移）：
  S-A 组偏移 16，稳态组偏移 17。组内各臂 paired：每试验 i 各臂
  共用 Random(SEED + offset*1_000_000 + i)（common random numbers，
  与消融 Lane 1 同法）。注意：前缀拉回块数随臂而异，故长窗部分的
  随机流位置在臂间不对齐（与 Lane 1 相同局限）；组间比较以本组
  对照臂为准，已发表基线只作参考。

判据不放宽：“站稳”= 拉回点起连续 30 块 E[T] 在 [15, 60] 秒。

主导周期测量（与 G5 同法）：log2(target/2^224) 序列（拉回后 300 块），
去线性趋势后每试验 rfft；平均周期图峰值（k>=2，略过 DC 与最长波）
-> 周期 = 300/k；另报每试验主导周期（同法逐试验取峰）中位数，
与去均值序列自相关 lag 0..30 的试验均值。

用法（在 qam-node/ 仓库根目录下，系统 python3 有 numpy）::
    python3 qam_node/difficulty/monte_carlo/sa_critical_damping_sim.py --check-only
    python3 qam_node/difficulty/monte_carlo/sa_critical_damping_sim.py --group sa
    python3 qam_node/difficulty/monte_carlo/sa_critical_damping_sim.py --group steady
    python3 qam_node/difficulty/monte_carlo/sa_critical_damping_sim.py --group all

结果 JSON 写到本目录 sa-critical-damping-20261209.json，不含 wall-clock 时间戳。
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from qam_node.difficulty.monte_carlo import simulate as sim

SEED = sim.SEED
TRIALS = sim.TRIALS
BLOCKS = sim.LONG_WINDOW_BLOCKS  # 300
OFFSET_CD_SA = 16
OFFSET_CD_STEADY = 17

TARGET_TIME = sim.TARGET_TIME_SECONDS  # 30.0
TAU_CRIT = TARGET_TIME / math.pi  # 30/pi ≈ 9.5493 秒
ALPHA_CRIT_FIXED = 1.0 - math.exp(-math.pi)  # 1 - e^-pi ≈ 0.95683

HERE = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# 后置阻尼（新增函数；既有 lwma_tavg / lwma_step_from_tavg 原样调用）
# ---------------------------------------------------------------------------
def damped_target(prev_target: int, raw_target: int, alpha: float) -> int:
    """log 空间后置阻尼：从 prev 向 raw 走 alpha 的路程。

    alpha >= 1：精确返回 raw（对照组，不经过浮点）。
    alpha == 0.5 / 0.25：精确整数路径（几何平均 / 四次方根）。
    其他 alpha：浮点 log 空间，相对误差 ~1e-16，再钳回区间。
    """
    if raw_target == prev_target:
        return prev_target
    if alpha >= 1.0:
        return raw_target
    if alpha == 0.5:
        return math.isqrt(prev_target * raw_target)
    if alpha == 0.25:
        return math.isqrt(math.isqrt(prev_target ** 3 * raw_target))
    ratio = raw_target / prev_target  # float，∈ [0.5, 2]
    factor = math.exp(alpha * math.log(ratio))
    new = int(prev_target * factor)
    lo = min(prev_target, raw_target)
    hi = max(prev_target, raw_target)
    return min(max(new, lo), hi, sim.TARGET_MAX)


def alpha_for_block(mode: str, dt: float) -> float:
    """该块的阻尼系数。dt 为该块真实解题时间（Exp 抽样值，不钳制）。"""
    if mode == "control_none":
        return 1.0
    if mode == "crit_dt":
        return 1.0 - math.exp(-dt / TAU_CRIT)
    if mode == "crit_fixed":
        return ALPHA_CRIT_FIXED
    if mode == "damp_half":
        return 0.5
    if mode == "damp_quarter":
        return 0.25
    raise ValueError(f"unknown mode {mode!r}")


def trial_seed(offset: int, i: int) -> int:
    """paired 对照的 per-trial 种子：各臂同一试验 i 共用同一种子。"""
    return SEED + offset * 1_000_000 + i


# ---------------------------------------------------------------------------
# S-A 长窗试验（simulate_sa_long_window 的逐行镜像 + 第 (3) 步阻尼）
# 返回 (result_dict, seq_dict)：result_dict 与既有函数键/值完全一致
# （对照组下须逐项相等，见 equivalence_check）；seq_dict 供频谱分析。
# ---------------------------------------------------------------------------
def sim_cd_trial(rng: random.Random, mode: str, blocks: int = BLOCKS,
                 capture: bool = False):
    window: list[float] = [rng.expovariate(1.0 / TARGET_TIME) for _ in range(sim.LWMA_WINDOW)]
    target = sim.TARGET_INITIAL
    wall = 0.0
    blocks_exp: int | None = None
    wall_exp: float | None = None
    for block in range(1, 301):
        mean = sim.expected_block_time(target, sim.H_TOTAL_SA)
        dt = rng.expovariate(1.0 / mean)
        wall += dt
        window.append(dt)
        window.pop(0)
        t_avg = sim.lwma_tavg(window)
        raw = sim.lwma_step_from_tavg(t_avg, target)
        target = damped_target(target, raw, alpha_for_block(mode, dt))
        mean_next = sim.expected_block_time(target, sim.H_TOTAL_SA)
        if 15 <= mean_next <= 60:
            blocks_exp, wall_exp = block, wall
            break
    assert blocks_exp is not None
    target_at_recovery = target
    in_range: list[bool] = []
    targets: list[int] = [target_at_recovery]
    ets: list[float] = []
    sat_up = 0
    sat_down = 0
    for _ in range(blocks):
        m = sim.expected_block_time(target, sim.H_TOTAL_SA)
        d = rng.expovariate(1.0 / m)
        window.append(d)
        window.pop(0)
        t_avg = sim.lwma_tavg(window)
        raw_pre = (target * t_avg) // 30
        if raw_pre >= target * 2:
            sat_up += 1
        if raw_pre <= target // 2:
            sat_down += 1
        raw = sim.lwma_step_from_tavg(t_avg, target)
        target = damped_target(target, raw, alpha_for_block(mode, d))
        m_next = sim.expected_block_time(target, sim.H_TOTAL_SA)
        in_range.append(15 <= m_next <= 60)
        targets.append(target)
        ets.append(m_next)
    n = len(in_range)
    longest = sim._longest_run(in_range)
    to30 = sim._blocks_to_run(in_range, 30)
    status = [True] + in_range
    crossings = sum(1 for a, b in zip(status, status[1:]) if a != b)
    t_min_all = min(targets)
    t_max_all = max(targets)
    third = blocks // 3
    segments = [
        sim._segment_stats(in_range, targets[1:], ets, 0, third),
        sim._segment_stats(in_range, targets[1:], ets, third, 2 * third),
        sim._segment_stats(in_range, targets[1:], ets, 2 * third, blocks),
    ]
    result = {
        "blocks_to_expected_in_range": blocks_exp,
        "wall_to_expected_in_range_s": wall_exp,
        "target_ratio_to_initial_at_recovery": target_at_recovery / sim.TARGET_INITIAL,
        "fraction_in_range_30": sum(1 for f in in_range[:30] if f) / 30,
        "fraction_in_range_60": sum(1 for f in in_range[:60] if f) / 60,
        "fraction_in_range_120": sum(1 for f in in_range[:120] if f) / 120,
        "fraction_in_range_300": sum(1 for f in in_range if f) / n,
        "longest_run_in_range_300": longest,
        "blocks_to_30_consecutive": to30,
        "target_direction_reversals_300": sim._direction_reversals(targets),
        "et_range_crossings_300": crossings,
        "target_min_ratio_to_initial_300": t_min_all / sim.TARGET_INITIAL,
        "target_max_ratio_to_initial_300": t_max_all / sim.TARGET_INITIAL,
        "target_max_min_ratio_300": t_max_all / t_min_all if t_min_all else None,
        "et_min_s_300": min(ets),
        "et_max_s_300": max(ets),
        "end_target_ratio_to_initial": targets[-1] / sim.TARGET_INITIAL,
        "segments": segments,
        "sat_up_fraction_300": sat_up / blocks,
        "sat_down_fraction_300": sat_down / blocks,
    }
    seq = None
    if capture:
        seq = {
            "log_target": [math.log2(t / sim.TARGET_INITIAL) for t in targets[1:]],
            "ets": ets,
        }
    return result, seq


# ---------------------------------------------------------------------------
# 稳态试验（G6 镜像：无阶跃、恒定创始人算力、target 初值 2^224）
# ---------------------------------------------------------------------------
def sim_steady_trial(rng: random.Random, mode: str, blocks: int = BLOCKS) -> dict:
    window: list[float] = [rng.expovariate(1.0 / TARGET_TIME) for _ in range(sim.LWMA_WINDOW)]
    target = sim.TARGET_INITIAL
    dts: list[float] = []
    ets: list[float] = []
    targets: list[int] = [target]
    for _ in range(blocks):
        m = sim.expected_block_time(target, sim.H_FOUNDER)
        d = rng.expovariate(1.0 / m)
        dts.append(d)
        window.append(d)
        window.pop(0)
        t_avg = sim.lwma_tavg(window)
        raw = sim.lwma_step_from_tavg(t_avg, target)
        target = damped_target(target, raw, alpha_for_block(mode, d))
        ets.append(sim.expected_block_time(target, sim.H_FOUNDER))
        targets.append(target)
    return {
        "dt_mean_s": statistics.mean(dts),
        "dt_median_s": statistics.median(dts),
        "dt_variance": statistics.pvariance(dts),
        "dt_sd_s": statistics.pstdev(dts),
        "et_variance": statistics.pvariance(ets),
        "et_sd_s": statistics.pstdev(ets),
        "et_mean_s": statistics.mean(ets),
        "et_median_s": statistics.median(ets),
        "log_target_sd": statistics.pstdev([math.log2(t) for t in targets]),
        "target_max_min_ratio_300": max(targets) / min(targets),
        "target_min_ratio_to_initial_300": min(targets) / sim.TARGET_INITIAL,
        "target_max_ratio_to_initial_300": max(targets) / sim.TARGET_INITIAL,
    }


# ---------------------------------------------------------------------------
# 频谱 / 自相关（G5 同法）
# ---------------------------------------------------------------------------
def spectral(seqs: list[list[float]]):
    import numpy as np
    arrs = [np.array(s, dtype=float) for s in seqs]
    ac: dict = {}
    for lag in range(0, 31):
        vals = []
        for x in arrs:
            xc = x - x.mean()
            denom = float(np.dot(xc, xc))
            if denom == 0:
                continue
            vals.append(float(np.dot(xc[:-lag or None], xc[lag:]) / denom) if lag else 1.0)
        ac[f"lag_{lag}"] = {"mean": float(np.mean(vals)), "median": float(np.median(vals)),
                            "sd": float(np.std(vals)), "n": len(vals)}
    n = len(arrs[0])
    specs = []
    dom_periods = []
    for x in arrs:
        xc = x - np.linspace(x[0], x[-1], n)
        xc = xc - xc.mean()
        p = np.abs(np.fft.rfft(xc)) ** 2
        specs.append(p)
        k = int(np.argmax(p[2:]) + 2) if len(p) > 2 else 1
        dom_periods.append(n / k if k else None)
    avg_spec = np.mean(specs, axis=0)
    k_peak = int(np.argmax(avg_spec[2:]) + 2)
    freqs = np.fft.rfftfreq(n, d=1.0)
    return {
        "autocorr_log_target_mean_by_lag": ac,
        "avg_periodogram_peak": {
            "k": k_peak,
            "period_blocks": float(n / k_peak) if k_peak else None,
            "freq_per_block": float(freqs[k_peak]) if k_peak else None,
            "peak_power_over_median_power": float(avg_spec[k_peak] / float(np.median(avg_spec[1:]))) if k_peak else None,
        },
        "dominant_period_per_trial_blocks": sim.summarize([float(x) for x in dom_periods if x]),
    }


# ---------------------------------------------------------------------------
# 等价性验证
# ---------------------------------------------------------------------------
def equivalence_check(trials: int = 200) -> dict:
    """对照组（mode=control_none）vs 既有 simulate_sa_long_window：
    同一随机流（偏移 5）逐试验比较全部共有键，须逐项相等。
    另：浮点阻尼路径 vs 精确整数路径在 alpha=1/2 时的相对差须 < 1e-12。"""
    rng_old = random.Random(SEED + sim.SEED_OFFSET_SA_LONG_WINDOW)
    rng_new = random.Random(SEED + sim.SEED_OFFSET_SA_LONG_WINDOW)
    mism = 0
    first: str | None = None
    for _ in range(trials):
        old = sim.simulate_sa_long_window(rng_old, BLOCKS)
        new, _ = sim_cd_trial(rng_new, "control_none", BLOCKS)
        for k in old:
            if old[k] != new[k]:
                mism += 1
                if first is None:
                    first = f"trial key {k}: old={old[k]!r} new={new[k]!r}"
                break
    rng = random.Random(999)
    max_rel = 0.0
    for _ in range(2000):
        prev = rng.randint(2**200, 2**228)
        raw = rng.randint(max(1, prev // 2), min(prev * 2, sim.TARGET_MAX))
        exact = damped_target(prev, raw, 0.5)
        ratio = raw / prev
        approx = int(prev * math.exp(0.5 * math.log(ratio)))
        rel = abs(approx - exact) / exact if exact else 0.0
        max_rel = max(max_rel, rel)
    return {
        "trials": trials,
        "mismatched_trials": mism,
        "first_mismatch": first,
        "pass": mism == 0,
        "float_vs_exact_alpha_half_max_rel_diff": max_rel,
        "float_vs_exact_pass": max_rel < 1e-12,
        "tau_crit_s": TAU_CRIT,
        "alpha_crit_fixed": ALPHA_CRIT_FIXED,
    }


# ---------------------------------------------------------------------------
# 各组
# ---------------------------------------------------------------------------
SA_ARMS = [
    ("control_none", "对照：无阻尼 alpha=1（N=60、±2 倍）"),
    ("crit_dt", "临界阻尼 tau=T/pi，alpha=1-exp(-dt/tau)，dt 为该块真实解题时间"),
    ("crit_fixed", "临界阻尼·名义间隔诊断：alpha=1-exp(-pi)≈0.95683 常数"),
    ("damp_half", "小阻尼：每块纠 1/2 偏差，alpha=1/2 常数"),
    ("damp_quarter", "小阻尼：每块纠 1/4 偏差，alpha=1/4 常数"),
]


def _summarize_sa(rows: list[dict], label: str) -> dict:
    achieved = [r["blocks_to_30_consecutive"] for r in rows
                if r["blocks_to_30_consecutive"] is not None]
    out: dict = {"label": label, "trials": len(rows)}
    for k in ["fraction_in_range_30", "fraction_in_range_60", "fraction_in_range_120",
              "fraction_in_range_300", "longest_run_in_range_300",
              "target_direction_reversals_300", "et_range_crossings_300",
              "target_max_min_ratio_300", "et_min_s_300", "et_max_s_300",
              "end_target_ratio_to_initial", "sat_up_fraction_300",
              "sat_down_fraction_300", "blocks_to_expected_in_range",
              "wall_to_expected_in_range_s"]:
        out[k] = sim.summarize([float(r[k]) for r in rows])
    out["blocks_to_30_consecutive"] = sim.summarize([float(x) for x in achieved]) if achieved else None
    out["blocks_to_30_consecutive_achieved_trials"] = len(achieved)
    out["never_within_300_trials"] = len(rows) - len(achieved)
    out["never_within_300_fraction"] = (len(rows) - len(achieved)) / len(rows)
    out["frac_longest_run_ge_30"] = sum(1 for r in rows if r["longest_run_in_range_300"] >= 30) / len(rows)
    seg_keys = ["fraction_in_range", "target_max_min_ratio", "target_direction_reversals",
                "et_range_crossings", "et_min_s", "et_max_s"]
    out["segments"] = []
    for si in range(3):
        entry: dict = {"blocks": rows[0]["segments"][si]["blocks"]}
        for k in seg_keys:
            entry[k] = sim.summarize([float(r["segments"][si][k]) for r in rows])
        out["segments"].append(entry)
    return out


def run_sa(trials: int = TRIALS) -> dict:
    arms: dict = {}
    for mode, desc in SA_ARMS:
        rows, seqs = [], []
        for i in range(trials):
            r, s = sim_cd_trial(random.Random(trial_seed(OFFSET_CD_SA, i)), mode,
                                BLOCKS, capture=True)
            rows.append(r)
            seqs.append(s["log_target"])
        entry = _summarize_sa(rows, mode)
        entry["params"] = {"mode": mode, "description": desc, "lwma_window_n": 60,
                           "up_mult": 2, "down_mult": 2, "solve_time_clamp_s": [1, 180]}
        entry["spectral"] = spectral(seqs)
        arms[mode] = entry
        b = entry["blocks_to_30_consecutive"]
        print(f"SA {mode}: achieved={entry['blocks_to_30_consecutive_achieved_trials']} "
              f"median_to30={b['median'] if b else None} "
              f"seg_ranges med={[round(s['target_max_min_ratio']['median'], 2) for s in entry['segments']]} "
              f"dom_period={entry['spectral']['avg_periodogram_peak']['period_blocks']}")
    return arms


def run_steady(trials: int = TRIALS) -> dict:
    arms: dict = {}
    for mode, desc in SA_ARMS:
        rows = [sim_steady_trial(random.Random(trial_seed(OFFSET_CD_STEADY, i)), mode)
                for i in range(trials)]
        entry: dict = {"label": mode, "trials": len(rows),
                       "params": {"mode": mode, "description": desc, "lwma_window_n": 60,
                                  "up_mult": 2, "down_mult": 2, "solve_time_clamp_s": [1, 180]}}
        for k in ["dt_mean_s", "dt_median_s", "dt_variance", "dt_sd_s",
                  "et_variance", "et_sd_s", "et_mean_s", "et_median_s",
                  "log_target_sd", "target_max_min_ratio_300"]:
            entry[k] = sim.summarize([float(r[k]) for r in rows])
        arms[mode] = entry
        print(f"STEADY {mode}: dt_var med={entry['dt_variance']['median']:.1f} "
              f"et_var med={entry['et_variance']['median']:.1f} "
              f"dt_median med={entry['dt_median_s']['median']:.2f} "
              f"log_target_sd med={entry['log_target_sd']['median']:.3f}")
    return arms


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="S-A 临界阻尼探路仿真")
    ap.add_argument("--group", choices=["sa", "steady", "all"], default="all")
    ap.add_argument("--trials", type=int, default=TRIALS)
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--equivalence-trials", type=int, default=200)
    args = ap.parse_args(argv)
    if args.trials < 1000 and not args.check_only:
        print(f"拒绝：试验次数 {args.trials} < F246 下限 1,000 次/场景。", file=sys.stderr)
        return 2
    if args.seed != SEED:
        print(f"拒绝：种子须为 {SEED}，不接受 {args.seed}。", file=sys.stderr)
        return 2
    eq = equivalence_check(args.equivalence_trials)
    print(f"等价性验证（{args.equivalence_trials} 试验，基线参数，同一随机流）："
          f" 错配 {eq['mismatched_trials']}；"
          f" 浮点 vs 精确 alpha=1/2 最大相对差 {eq['float_vs_exact_alpha_half_max_rel_diff']:.2e}")
    if not (eq["pass"] and eq["float_vs_exact_pass"]):
        print(f"等价性验证失败：{eq}", file=sys.stderr)
        return 3
    if args.check_only:
        print("等价性验证通过。")
        return 0
    out: dict = {
        "schema_version": 1,
        "scenario": "S-A-critical-damping",
        "seed": SEED,
        "seed_offset_sa": OFFSET_CD_SA,
        "seed_offset_steady": OFFSET_CD_STEADY,
        "trials": args.trials,
        "window_blocks": BLOCKS,
        "implementation": {
            "module": "qam_node.difficulty.monte_carlo.sa_critical_damping_sim",
            "new_functions": ["damped_target", "alpha_for_block", "sim_cd_trial",
                              "sim_steady_trial", "spectral"],
            "untouched": "simulate.py 未改动；既有 lwma_tavg / lwma_step_from_tavg 原样调用",
            "tau_crit_s": TAU_CRIT,
            "tau_formula": "tau = T/pi，T=30 秒",
            "damping_step": "LWMA 输出后：log(target_new) = log(prev) + alpha*(log(target_raw)-log(prev))；"
                            "target_raw = lwma_step_from_tavg(t_avg, prev)（含 ±2 倍钳）",
            "alpha_crit_dt": "alpha_b = 1 - exp(-dt_b/tau)，dt_b 为该块真实解题时间（Exp 抽样值，不钳制）",
            "alpha_crit_fixed": "alpha = 1 - exp(-pi) ≈ 0.95683 常数（名义间隔诊断臂）",
            "alpha_half_quarter": "alpha = 1/2、1/4 常数；偏差指 log(target_raw/prev)；"
                                 "精确整数路径：1/2 用 isqrt(prev*raw)，1/4 用 isqrt(isqrt(prev^3*raw))",
            "braidpool_note": "Braidpool 原式 x(t)=x0+(x1-x0)*exp(-pi*t/T)*cos(pi*t/T) 是连续时间"
                             "临界阻尼轨迹；本仿真只取其阻尼包络 exp(-t/tau) 定义速率，cos 项不抄入"
                             "离散步进；Braidpool 是 DAG 协议、不是 LWMA，无标准 LWMA 译法，本臂为"
                             "上述明确构造，不是 Braidpool 原代码复现",
            "random_source": "paired：每试验 i 各臂共用 Random(SEED + offset*1_000_000 + i)；"
                            "S-A 偏移 16，稳态偏移 17",
        },
        "definitions": {
            "in_range": "E[T]（target 蕴含的期望出块时间）在 [15, 60] 秒内",
            "steady": "拉回点起连续 30 块 E[T] 留在 [15, 60] 秒（草案定义，不放宽）",
            "blocks_to_30_consecutive": "首次出现连续 30 块在区间内时该段结束块的块序（1-based）；300 块内达不到记为 never_within_300",
            "dominant_period": "log2(target/2^224) 序列（拉回后 300 块）去线性趋势后 rfft："
                              "平均周期图峰值（k>=2）周期 = 300/k；另报逐试验主导周期中位数",
            "segments": "300 块分三段各 100 块（1-100 / 101-200 / 201-300）；"
                       "段内 target 极差 = 段内 target 最大/最小比值",
            "steady_state": "无阶跃、恒定创始人算力 143.433 MH/s，target 初值 2^224（E[T]=30 秒），300 块",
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
            "segments_target_max_min_ratio_median": [119.34186575645754, 43.512259434852936, 40.73343093643834],
            "note": "组间比较以本组对照臂（control_none，paired 种子重跑）为准；已发表值作参考。",
        },
        "baseline_reference_g5_paired_control": {
            "source": "sa-ablation-20261209-g5.json paired_control_offset14（N60/±2，同一随机流）",
            "achieved_trials": 623,
            "segments_target_max_min_ratio_median": [132.7, 43.9, 40.5],
            "dominant_period_avg_periodogram_blocks": 50.0,
            "dominant_period_per_trial_median_blocks": 42.857142857142854,
        },
        "baseline_reference_g6_steady": {
            "source": "sa-ablation-20261209-g6.json N60_pm2_baseline（恒定创始人算力，300 块）",
            "dt_variance_median": 2931,
            "et_variance_median": 968,
            "target_max_min_ratio_median": 78.0,
            "dt_mean_median": 33.56,
            "dt_median_of_medians": 14.38,
        },
        "equivalence_check": eq,
    }
    if args.group in ("sa", "all"):
        out["sa_arms"] = run_sa(args.trials)
    if args.group in ("steady", "all"):
        out["steady_arms"] = run_steady(args.trials)
    out_path = HERE / "sa-critical-damping-20261209.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
