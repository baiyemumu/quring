#!/usr/bin/env python3
"""S-A 仿真②号 lane：开关挖矿（G4）、极限环成因（G5）、稳态对照（G6）。

只读扩展，绝不改 simulate.py / 基线 JSON / 草案。
参数化 LWMA：窗口 N、上张倍数 up、下跌倍数 down 可调，公式与既有
simulate.lwma_tavg / lwma_step_from_tavg 逐项一致，只改参数：
  t_avg = floor(sum(i*s_i) / (1+...+N))，i=1 最旧、i=N 最新，s_i 钳 [1,180]
  target_new = clamp(floor(prev*t_avg/30), max(1, floor(prev/down)), prev*up)，再 min 2^228
等价性：N=60、up=down=2 时与既有函数逐项相等（见 --verify：随机窗口
1,000 个 + 同一随机流整试验逐块 target/E[T] 对照）。

种子：SEED=20261208；G4 偏移 13、G5 偏移 14（G5a 基线复刻另用偏移 5，
与 sa_long_window_results.json 同一随机流）、G6 偏移 15。
同一参数组内各对照子组共用同一随机流种子：每子组都从
random.Random(SEED+offset) 重新起流，且每试验消耗的抽样次数与 N 无关
（初始窗恒 60 次 Exp(30)，之后每块 1 次），故各子组逐试验逐 draw 配对。
结果 JSON 不含 wall-clock 时间戳。

用法（在 qam-node/ 仓库根目录下，系统 python3 有 numpy）::
    python3 qam_node/difficulty/monte_carlo/sa_ablation_sim2.py --verify
    python3 qam_node/difficulty/monte_carlo/sa_ablation_sim2.py --group g4
    python3 qam_node/difficulty/monte_carlo/sa_ablation_sim2.py --group g5
    python3 qam_node/difficulty/monte_carlo/sa_ablation_sim2.py --group g6
    python3 qam_node/difficulty/monte_carlo/sa_ablation_sim2.py --group all
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from qam_node.difficulty.monte_carlo import simulate as sim

SEED = sim.SEED
TRIALS = sim.TRIALS
BLOCKS = sim.LONG_WINDOW_BLOCKS  # 300
OFFSET_G4 = 13
OFFSET_G5 = 14
OFFSET_G5_BASELINE = sim.SEED_OFFSET_SA_LONG_WINDOW  # 5，复刻基线同一随机流
OFFSET_G6 = 15

H_LOW = sim.H_FOUNDER            # 开关挖矿低算力 = 创始人 143.433 MH/s
H_HIGH = 10.0 * H_LOW            # 开关挖矿高算力 = 10x 低算力
H_SWITCHER = H_HIGH - H_LOW      # 切换矿工算力 = 9x 创始人
SWITCH_PERIOD = 50               # 每 50 块进出一次（50 高 + 50 低交替）

HERE = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# 参数化 LWMA（与既有函数逐项一致，只改 N / up / down）
# ---------------------------------------------------------------------------
def lwma_tavg_n(solve_times: list[float], n: int) -> int:
    """t_avg = floor(sum(i*s_i)/(1+...+n))，i=1 最旧。n=60 时 = simulate.lwma_tavg。"""
    if len(solve_times) != n:
        raise ValueError(f"LWMA window must be {n}, got {len(solve_times)}")
    total = 0.0
    for i, s in enumerate(solve_times, start=1):
        total += i * sim.clamp_solve_time(s)
    return int(total // (n * (n + 1) // 2))


def lwma_step_param(t_avg: int, prev_target: int, up: float, down: float) -> tuple[int, bool, bool]:
    """target_new 与既有 lwma_step_from_tavg 同式，只改钳倍数。

    raw = (prev*t_avg)//30；lo = max(1, floor(prev/down))；hi = prev*up
    （up/down 为整数时 hi/lo 与既有整数运算一致；down=1.5 时 lo=floor(prev/1.5)）。
    返回 (new_target, up_saturated, down_saturated)，饱和指 raw 顶到钳
    （raw >= hi / raw <= lo）；另 target 顶到 2^228 上限时记 cap（调用方判）。
    """
    raw = (prev_target * t_avg) // 30
    # 精确整数运算：prev_target ~2^224，绝不能走 float（prev/2 会丢精度）。
    # lo = floor(prev/down)；本仿真只用 down=2（prev//2）与 down=1.5（(prev*2)//3），
    # 均精确；其他值走 Fraction 兜底（慢，仅验证用）。
    if down == 2:
        lo = max(1, prev_target // 2)
    elif down == 1.5:
        lo = max(1, (prev_target * 2) // 3)
    else:
        lo = max(1, int(Fraction(prev_target, 1) / Fraction(down)))
    hi = int(prev_target * up)
    sat_up = raw >= hi
    sat_down = raw <= lo
    return min(max(raw, lo), hi, sim.TARGET_MAX), sat_up, sat_down


def _longest_run(flags: list[bool]) -> int:
    best = cur = 0
    for f in flags:
        cur = cur + 1 if f else 0
        best = max(best, cur)
    return best


def _blocks_to_run(flags: list[bool], run_len: int) -> int | None:
    cur = 0
    for i, f in enumerate(flags, start=1):
        cur = cur + 1 if f else 0
        if cur >= run_len:
            return i
    return None


def _direction_reversals(values: list[int]) -> int:
    prev_sign = 0
    rev = 0
    for a, b in zip(values, values[1:]):
        d = b - a
        s = 0 if d == 0 else (1 if d > 0 else -1)
        if s == 0:
            continue
        if prev_sign != 0 and s != prev_sign:
            rev += 1
        prev_sign = s
    return rev


def _segment_stats(in_range, targets, ets, start, end):
    seg_flags = in_range[start:end]
    seg_targets = targets[start:end]
    seg_ets = ets[start:end]
    t_min, t_max = min(seg_targets), max(seg_targets)
    return {
        "blocks": [start + 1, end],
        "fraction_in_range": sum(1 for f in seg_flags if f) / max(1, len(seg_flags)),
        "target_min_ratio_to_initial": t_min / sim.TARGET_INITIAL,
        "target_max_ratio_to_initial": t_max / sim.TARGET_INITIAL,
        "target_max_min_ratio": t_max / t_min if t_min else None,
        "et_min_s": min(seg_ets),
        "et_max_s": max(seg_ets),
        "target_direction_reversals": _direction_reversals(seg_targets),
        "et_range_crossings": sum(1 for a, b in zip(seg_flags, seg_flags[1:]) if a != b),
    }


def _summ(rows, key, fn=lambda r: r):
    return sim.summarize([float(fn(r)) for r in rows])


# ---------------------------------------------------------------------------
# 通用单试验：初始窗恒 60 次 Exp(30)（创始人稳态），target=2^224
#  - prefix="sa": S-A 前缀（H_TOTAL_SA 下跑到 E[T] 首次进 [15,60]，<=300 块），
#    之后 300 块按 hashrate_fn 跑（S-A 长窗：恒 H_TOTAL_SA）。
#  - prefix="none": 无前缀，直接跑 300 块（稳态 / 开关挖矿）。
# window 内部恒长 60，t_avg 只取最后 N 块 —— 每试验抽样次数与 N 无关，
# 各子组逐 draw 配对。
# ---------------------------------------------------------------------------
def simulate_trial(rng, n, up, down, hashrate_fn, prefix="sa", blocks=BLOCKS,
                   capture=False):
    window: list[float] = [rng.expovariate(1.0 / sim.TARGET_TIME_SECONDS)
                           for _ in range(sim.LWMA_WINDOW)]
    target = sim.TARGET_INITIAL
    blocks_to_recovery = None
    if prefix == "sa":
        for block in range(1, 301):
            mean = sim.expected_block_time(target, sim.H_TOTAL_SA)
            dt = rng.expovariate(1.0 / mean)
            window.append(dt)
            window.pop(0)
            t_avg = lwma_tavg_n(window[-n:], n)
            target, _, _ = lwma_step_param(t_avg, target, up, down)
            if 15 <= sim.expected_block_time(target, sim.H_TOTAL_SA) <= 60:
                blocks_to_recovery = block
                break
        assert blocks_to_recovery is not None
    target_at_start = target
    in_range, targets, ets, dts = [], [target], [], []
    ets_founder = []          # target 蕴含的 E[T]（按创始人算力折算，纯难度度量）
    sat_up_flags, sat_down_flags, cap_flags = [], [], []
    wall_high = wall_low = 0.0
    blocks_high = blocks_low = 0
    dt_high, dt_low = [], []
    for b in range(1, blocks + 1):
        h = hashrate_fn(b)
        mean = sim.expected_block_time(target, h)
        dt = rng.expovariate(1.0 / mean)
        dts.append(dt)
        if h == H_HIGH:
            wall_high += dt
            blocks_high += 1
            dt_high.append(dt)
        elif h == H_LOW and prefix == "none" and hashrate_fn is not _const_founder:
            pass
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_n(window[-n:], n)
        new_target, sat_up, sat_down = lwma_step_param(t_avg, target, up, down)
        target = new_target
        sat_up_flags.append(sat_up)
        sat_down_flags.append(sat_down)
        cap_flags.append(target >= sim.TARGET_MAX)
        m_next = sim.expected_block_time(target, h)
        ets.append(m_next)
        ets_founder.append(sim.expected_block_time(target, sim.H_FOUNDER))
        in_range.append(15 <= m_next <= 60)
        targets.append(target)
    # 开关挖矿：按“高算力期”重新统计墙钟/块数（hashrate_fn 决定相位）
    if prefix == "none":
        wall_high = wall_low = 0.0
        blocks_high = blocks_low = 0
        dt_high, dt_low = [], []
        for b, dt in enumerate(dts, start=1):
            if hashrate_fn(b) == H_HIGH:
                wall_high += dt
                blocks_high += 1
                dt_high.append(dt)
            else:
                wall_low += dt
                blocks_low += 1
                dt_low.append(dt)
    status = [True] + in_range if prefix == "sa" else in_range
    longest = _longest_run(in_range)
    to30 = _blocks_to_run(in_range, 30)
    third = blocks // 3
    segments = [
        _segment_stats(in_range, targets[1:], ets, 0, third),
        _segment_stats(in_range, targets[1:], ets, third, 2 * third),
        _segment_stats(in_range, targets[1:], ets, 2 * third, blocks),
    ]
    out = {
        "blocks_to_recovery": blocks_to_recovery,
        "target_ratio_at_start": target_at_start / sim.TARGET_INITIAL,
        "fraction_in_range_30": sum(1 for f in in_range[:30] if f) / 30,
        "fraction_in_range_300": sum(1 for f in in_range if f) / len(in_range),
        "longest_run_in_range_300": longest,
        "blocks_to_30_consecutive": to30,
        "target_direction_reversals_300": _direction_reversals(targets),
        "et_range_crossings_300": sum(1 for a, b in zip(status, status[1:]) if a != b),
        "target_min_ratio_to_initial_300": min(targets) / sim.TARGET_INITIAL,
        "target_max_ratio_to_initial_300": max(targets) / sim.TARGET_INITIAL,
        "target_max_min_ratio_300": max(targets) / min(targets),
        "et_min_s_300": min(ets),
        "et_max_s_300": max(ets),
        "end_target_ratio_to_initial": targets[-1] / sim.TARGET_INITIAL,
        "dt_mean_s": statistics.mean(dts),
        "dt_median_s": statistics.median(dts),
        "dt_variance": statistics.pvariance(dts),
        "dt_sd_s": statistics.pstdev(dts),
        "et_variance": statistics.pvariance(ets),
        "et_sd_s": statistics.pstdev(ets),
        "et_founder_mean_s": statistics.mean(ets_founder),
        "et_founder_variance": statistics.pvariance(ets_founder),
        "et_founder_sd_s": statistics.pstdev(ets_founder),
        "log_target_sd": statistics.pstdev([math.log2(t) for t in targets]),
        "sat_up_fraction": sum(1 for f in sat_up_flags if f) / len(sat_up_flags),
        "sat_down_fraction": sum(1 for f in sat_down_flags if f) / len(sat_down_flags),
        "sat_any_fraction": sum(1 for a, b in zip(sat_up_flags, sat_down_flags) if a or b) / len(sat_up_flags),
        "cap_fraction": sum(1 for f in cap_flags if f) / len(cap_flags),
        "segments": segments,
        # 开关挖矿专用
        "wall_high_s": wall_high,
        "wall_low_s": wall_low,
        "blocks_high": blocks_high,
        "blocks_low": blocks_low,
        "dt_high_mean_s": statistics.mean(dt_high) if dt_high else None,
        "dt_low_mean_s": statistics.mean(dt_low) if dt_low else None,
        "dt_high_variance": statistics.pvariance(dt_high) if len(dt_high) > 1 else None,
        "dt_low_variance": statistics.pvariance(dt_low) if len(dt_low) > 1 else None,
    }
    if capture:
        out["_seq"] = {
            "targets": targets,
            "ets": ets,
            "dts": dts,
            "in_range": in_range,
            "sat_up": sat_up_flags,
            "sat_down": sat_down_flags,
            "log_target": [math.log2(t / sim.TARGET_INITIAL) for t in targets[1:]],
        }
    return out


def _const_founder(b):
    return H_LOW


def _const_sa(b):
    return sim.H_TOTAL_SA


def _switch(b):
    # b=1..50 高，51..100 低，101..150 高……每 50 块进出一次
    return H_HIGH if ((b - 1) // SWITCH_PERIOD) % 2 == 0 else H_LOW


def run_subgroup(seed, offset, n, up, down, hashrate_fn, prefix, capture=False):
    rng = random.Random(seed + offset)
    rows = [simulate_trial(rng, n, up, down, hashrate_fn, prefix=prefix, capture=capture)
            for _ in range(TRIALS)]
    return rows


def summarize_rows(rows, label):
    """每试验标量汇总（与 simulate.summarize 同格式）。"""
    achieved = [r["blocks_to_30_consecutive"] for r in rows
                if r["blocks_to_30_consecutive"] is not None]
    keys = ["fraction_in_range_30", "fraction_in_range_300", "longest_run_in_range_300",
            "target_direction_reversals_300", "et_range_crossings_300",
            "target_max_min_ratio_300", "et_min_s_300", "et_max_s_300",
            "end_target_ratio_to_initial", "dt_mean_s", "dt_median_s", "dt_variance",
            "dt_sd_s", "et_variance", "et_sd_s", "et_founder_mean_s",
            "et_founder_variance", "et_founder_sd_s", "log_target_sd",
            "sat_up_fraction", "sat_down_fraction", "sat_any_fraction", "cap_fraction"]
    out = {"label": label, "trials": len(rows)}
    for k in keys:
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
        entry = {"blocks": rows[0]["segments"][si]["blocks"]}
        for k in seg_keys:
            entry[k] = sim.summarize([float(r["segments"][si][k]) for r in rows])
        out["segments"].append(entry)
    return out


# ---------------------------------------------------------------------------
# G4 开关挖矿：套利度量
# 切换矿工：算力 H_SWITCHER=9x 创始人，只在高算力期（50 块/周期）在场；
# 高期每块以 9/10 概率归切换矿工，低期 0。期望得块 = 0.9*B_high。
# 公平基准（按算力×在场墙钟占比）：fair = 300 * (H_sw*T_high)/(H_f*T_total+H_sw*T_high)。
# 超额 = 期望得块 - fair；另报单位算力时间收益比（切换矿工 / 创始人）。
# ---------------------------------------------------------------------------
def arbitrage(rows):
    exps, fairs, excesses, ratios = [], [], [], []
    for r in rows:
        t_total = r["wall_high_s"] + r["wall_low_s"]
        exp_sw = 0.9 * r["blocks_high"]
        fair = 300.0 * (H_SWITCHER * r["wall_high_s"]) / (
            H_LOW * t_total + H_SWITCHER * r["wall_high_s"]) if t_total else 0.0
        founder_blocks = 0.1 * r["blocks_high"] + r["blocks_low"]
        rew_sw = exp_sw / (H_SWITCHER * r["wall_high_s"]) if r["wall_high_s"] else 0.0
        rew_f = founder_blocks / (H_LOW * t_total) if t_total else 0.0
        exps.append(exp_sw)
        fairs.append(fair)
        excesses.append(exp_sw - fair)
        ratios.append(rew_sw / rew_f if rew_f else 0.0)
    return {
        "switcher_expected_blocks": sim.summarize(exps),
        "switcher_fair_blocks_hash_time_share": sim.summarize(fairs),
        "switcher_excess_blocks_over_fair": sim.summarize(excesses),
        "switcher_excess_over_fair_fraction_of_fair": sim.summarize(
            [e / f if f else 0.0 for e, f in zip(excesses, fairs)]),
        "reward_per_hash_time_ratio_switcher_over_founder": sim.summarize(ratios),
        "wall_high_s": sim.summarize([r["wall_high_s"] for r in rows]),
        "wall_low_s": sim.summarize([r["wall_low_s"] for r in rows]),
        "blocks_high": sim.summarize([float(r["blocks_high"]) for r in rows]),
        "blocks_low": sim.summarize([float(r["blocks_low"]) for r in rows]),
        "dt_high_mean_s": sim.summarize([r["dt_high_mean_s"] for r in rows]),
        "dt_low_mean_s": sim.summarize([r["dt_low_mean_s"] for r in rows]),
        "dt_high_variance": sim.summarize([r["dt_high_variance"] for r in rows]),
        "dt_low_variance": sim.summarize([r["dt_low_variance"] for r in rows]),
    }


# ---------------------------------------------------------------------------
# G5 频谱 / 自相关 / 钳饱和（纯 numpy，供 G5a 与宽钳对照共用）
# ---------------------------------------------------------------------------
def spectral(rows):
    import numpy as np
    seqs = [np.array(r["_seq"]["log_target"], dtype=float) for r in rows]
    # 去均值后平均自相关（lag 0..30）
    ac = {}
    for lag in range(0, 31):
        vals = []
        for x in seqs:
            xc = x - x.mean()
            denom = float(np.dot(xc, xc))
            if denom == 0:
                continue
            vals.append(float(np.dot(xc[:-lag or None], xc[lag:]) / denom) if lag else 1.0)
        ac[f"lag_{lag}"] = {"mean": float(np.mean(vals)), "median": float(np.median(vals)),
                            "sd": float(np.std(vals)), "n": len(vals)}
    # 平均周期图（每试验 rfft 功率谱再平均；去均值、去线性趋势）
    n = len(seqs[0])
    specs = []
    dom_periods = []
    for x in seqs:
        xc = x - np.linspace(x[0], x[-1], n)  # 去线性趋势
        xc = xc - xc.mean()
        p = np.abs(np.fft.rfft(xc)) ** 2
        specs.append(p)
        k = int(np.argmax(p[2:]) + 2) if len(p) > 2 else 1  # 略过 DC 与最长波
        dom_periods.append(n / k if k else None)
    avg_spec = np.mean(specs, axis=0)
    k_peak = int(np.argmax(avg_spec[2:]) + 2)
    freqs = np.fft.rfftfreq(n, d=1.0)
    # 钳饱和：连续顶格段长度分布
    run_lens_up, run_lens_down, run_lens_any = [], [], []
    sat_up_in_et = {"below_15": 0, "in_15_60": 0, "above_60": 0, "total": 0}
    sat_down_in_et = {"below_15": 0, "in_15_60": 0, "above_60": 0, "total": 0}

    def _runs(flags, out_list):
        cur = 0
        for f in flags:
            if f:
                cur += 1
            elif cur:
                out_list.append(cur)
                cur = 0
        if cur:
            out_list.append(cur)

    for r in rows:
        s = r["_seq"]
        _runs(s["sat_up"], run_lens_up)
        _runs(s["sat_down"], run_lens_down)
        _runs([a or b for a, b in zip(s["sat_up"], s["sat_down"])], run_lens_any)
        for sat, et, bucket in ((s["sat_up"], s["ets"], sat_up_in_et),
                                (s["sat_down"], s["ets"], sat_down_in_et)):
            for flag, e in zip(sat, et):
                if not flag:
                    continue
                bucket["total"] += 1
                if e < 15:
                    bucket["below_15"] += 1
                elif e <= 60:
                    bucket["in_15_60"] += 1
                else:
                    bucket["above_60"] += 1
    for b in (sat_up_in_et, sat_down_in_et):
        t = b["total"]
        b["frac_below_15"] = b["below_15"] / t if t else None
        b["frac_in_15_60"] = b["in_15_60"] / t if t else None
        b["frac_above_60"] = b["above_60"] / t if t else None
    return {
        "autocorr_log_target_mean_by_lag": ac,
        "avg_periodogram_peak": {
            "k": k_peak,
            "period_blocks": float(n / k_peak) if k_peak else None,
            "freq_per_block": float(freqs[k_peak]) if k_peak else None,
            "peak_power_over_median_power": float(avg_spec[k_peak] / float(np.median(avg_spec[1:]))) if k_peak else None,
        },
        "dominant_period_per_trial_blocks": sim.summarize([float(x) for x in dom_periods if x]),
        "clamp_run_lengths_up": sim.summarize([float(x) for x in run_lens_up]),
        "clamp_run_lengths_down": sim.summarize([float(x) for x in run_lens_down]),
        "clamp_run_lengths_any": sim.summarize([float(x) for x in run_lens_any]),
        "frac_trials_with_up_run_ge_3": sum(1 for r in rows if _longest_run(r["_seq"]["sat_up"]) >= 3) / len(rows),
        "frac_trials_with_down_run_ge_3": sum(1 for r in rows if _longest_run(r["_seq"]["sat_down"]) >= 3) / len(rows),
        "frac_trials_with_any_run_ge_5": sum(1 for r in rows if _longest_run([a or b for a, b in zip(r["_seq"]["sat_up"], r["_seq"]["sat_down"])]) >= 5) / len(rows),
        "sat_up_blocks_by_next_et": sat_up_in_et,
        "sat_down_blocks_by_next_et": sat_down_in_et,
    }


def pearson(xs, ys):
    mx, my = statistics.mean(xs), statistics.mean(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = math.sqrt(sum((x - mx) ** 2 for x in xs) * sum((y - my) ** 2 for y in ys))
    return num / den if den else None


# ---------------------------------------------------------------------------
# 等价性验证：N=60、±2 时新函数 vs 既有函数
# ---------------------------------------------------------------------------
def verify():
    rng = random.Random(12345)
    bad = 0
    for _ in range(1000):
        w = [rng.random() * 200 for _ in range(60)]
        if lwma_tavg_n(w, 60) != sim.lwma_tavg(w):
            bad += 1
        t = rng.randint(1, 2**228)
        ta = rng.randint(0, 200)
        new, _, _ = lwma_step_param(ta, t, 2, 2)
        if new != sim.lwma_step_from_tavg(ta, t):
            bad += 1
    # 整试验对照：同一随机流，旧 simulate_sa_long_window vs 新参数化试验
    rng_old = random.Random(SEED + OFFSET_G5_BASELINE)
    rng_new = random.Random(SEED + OFFSET_G5_BASELINE)
    mism = 0
    checked = 0
    for _ in range(20):
        old = sim.simulate_sa_long_window(rng_old, BLOCKS)
        new = simulate_trial(rng_new, 60, 2, 2, _const_sa, prefix="sa")
        checked += 1
        if (old["blocks_to_expected_in_range"] != new["blocks_to_recovery"]
                or abs(old["fraction_in_range_300"] - new["fraction_in_range_300"]) > 1e-12
                or old["longest_run_in_range_300"] != new["longest_run_in_range_300"]
                or old["target_max_min_ratio_300"] != new["target_max_min_ratio_300"]):
            mism += 1
            print("MISMATCH trial", checked, old["blocks_to_expected_in_range"],
                  new["blocks_to_recovery"], old["fraction_in_range_300"],
                  new["fraction_in_range_300"])
    print(f"verify: random-window mismatches={bad}/2000, "
          f"full-trial mismatches={mism}/{checked}")
    return bad == 0 and mism == 0


# ---------------------------------------------------------------------------
# 各组
# ---------------------------------------------------------------------------
def group_g4():
    subs = {}
    for label, n, up, down in [
        ("N60_pm2_baseline", 60, 2, 2),
        ("N45_pm2", 45, 2, 2),
        ("N30_pm2", 30, 2, 2),
        ("N30_up4", 30, 4, 2),
    ]:
        rows = run_subgroup(SEED, OFFSET_G4, n, up, down, _switch, prefix="none")
        entry = summarize_rows(rows, label)
        entry["params"] = {"N": n, "up_mult": up, "down_mult": down}
        entry["arbitrage"] = arbitrage(rows)
        # 开关挖矿下“站稳”无 S-A 前缀意义：in_range 以当前相位 E[T] 计，
        # 仅作振荡参考，不作达标判据（见分报告）。
        subs[label] = entry
        print(f"G4 {label}: dt_var med={entry['dt_variance']['median']:.1f} "
              f"et_founder_var med={entry['et_founder_variance']['median']:.1f} "
              f"excess med={entry['arbitrage']['switcher_excess_blocks_over_fair']['median']:.2f} "
              f"reward_ratio med={entry['arbitrage']['reward_per_hash_time_ratio_switcher_over_founder']['median']:.3f}")
    return {
        "schema_version": 1, "scenario": "G4-switching-mining", "seed": SEED,
        "seed_offset": OFFSET_G4, "trials": TRIALS, "window_blocks": BLOCKS,
        "definitions": {
            "switching": "算力每 50 块进出一次：50 块高算力（10x 创始人）+ 50 块低算力（创始人）交替，300 块 = 3 个完整周期",
            "hashrate_low_h_per_s": H_LOW, "hashrate_high_h_per_s": H_HIGH,
            "switcher_hashrate_h_per_s": H_SWITCHER,
            "switcher_expected_blocks": "切换矿工期望得块 = 0.9 * 高算力期块数（高期每块以 9/10 概率归切换矿工）",
            "switcher_fair_blocks": "公平基准 = 300 * (H_switcher*T_high)/(H_founder*T_total + H_switcher*T_high)，按算力×在场墙钟占比",
            "switcher_excess_blocks": "期望得块 - 公平基准；>0 为套利超额",
            "reward_per_hash_time_ratio": "单位算力时间收益比（切换矿工/创始人）；>1 为切换矿工单位投入多得块",
            "paired": "各子组共用同一随机流种子（SEED+13），每试验抽样次数与 N 无关，逐 draw 配对",
            "in_range_note": "开关挖矿下 E[T] 在区间占比仅作振荡参考：相位切换本身使 E[T] 跳变，不作“站稳”达标判据",
        },
        "subgroups": subs,
    }


def group_g5():
    # (a) 基线复刻：偏移 5，同一随机流，逐块序列
    rows_base = run_subgroup(SEED, OFFSET_G5_BASELINE, 60, 2, 2, _const_sa,
                             prefix="sa", capture=True)
    base = summarize_rows(rows_base, "N60_pm2_baseline_offset5_replay")
    base["params"] = {"N": 60, "up_mult": 2, "down_mult": 2}
    spec_base = spectral(rows_base)
    # 钳饱和率 vs 振荡幅度的跨试验相关
    spec_base["corr_sat_any_vs_target_range"] = pearson(
        [r["sat_any_fraction"] for r in rows_base],
        [math.log10(r["target_max_min_ratio_300"]) for r in rows_base])
    spec_base["corr_sat_any_vs_reversals"] = pearson(
        [r["sat_any_fraction"] for r in rows_base],
        [r["target_direction_reversals_300"] for r in rows_base])
    spec_base["corr_sat_up_vs_target_range"] = pearson(
        [r["sat_up_fraction"] for r in rows_base],
        [math.log10(r["target_max_min_ratio_300"]) for r in rows_base])
    # (b) 宽钳诊断：同一随机流（偏移 14 配对流内另起——注：与基线流不同种子，
    # 故与基线比分布；另在 (c) 内用偏移 14 的 N60 对照作同流配对）
    rows_wide = run_subgroup(SEED, OFFSET_G5, 60, 32, 32, _const_sa,
                             prefix="sa", capture=True)
    wide = summarize_rows(rows_wide, "N60_clamp32_diagnostic")
    wide["params"] = {"N": 60, "up_mult": 32, "down_mult": 32}
    spec_wide = spectral(rows_wide)
    # 同流配对对照：偏移 14 的 N60 ±2（与宽钳、A+B 同一随机流）
    rows_c = run_subgroup(SEED, OFFSET_G5, 60, 2, 2, _const_sa, prefix="sa", capture=True)
    ctrl = summarize_rows(rows_c, "N60_pm2_offset14_paired_control")
    ctrl["params"] = {"N": 60, "up_mult": 2, "down_mult": 2}
    spec_ctrl = spectral(rows_c)
    # (c) A+B 两组（①号 lane 未回，先按两组各跑一遍；不含快块 credit 上限——
    # 诚实时间戳仿真里 credit 上限只影响 s_i<0.94s 的钳，与本组问题正交）
    ab = {}
    for label, n, up, down in [("AB_up4_N30", 30, 4, 2), ("AB_up8_N45", 45, 8, 2)]:
        rows = run_subgroup(SEED, OFFSET_G5, n, up, down, _const_sa, prefix="sa", capture=True)
        entry = summarize_rows(rows, label)
        entry["params"] = {"N": n, "up_mult": up, "down_mult": down}
        entry["spectral"] = spectral(rows)
        ab[label] = entry
        print(f"G5 {label}: achieved={entry['blocks_to_30_consecutive_achieved_trials']} "
              f"seg3_range med={entry['segments'][2]['target_max_min_ratio']['median']:.2f}")
    print(f"G5 baseline replay: achieved={base['blocks_to_30_consecutive_achieved_trials']} "
          f"sat_up med={base['sat_up_fraction']['median']:.4f} "
          f"sat_down med={base['sat_down_fraction']['median']:.4f}")
    print(f"G5 wide-clamp32: achieved={wide['blocks_to_30_consecutive_achieved_trials']} "
          f"seg3_range med={wide['segments'][2]['target_max_min_ratio']['median']:.2f}")
    return {
        "schema_version": 1, "scenario": "G5-limit-cycle", "seed": SEED,
        "seed_offset": OFFSET_G5, "seed_offset_baseline_replay": OFFSET_G5_BASELINE,
        "trials": TRIALS, "window_blocks": BLOCKS,
        "definitions": {
            "spectral": "log2(target/2^224) 序列（拉回后 300 块）：去线性趋势后每试验 rfft 平均周期图；自相关为去均值序列 lag 0..30 的试验均值",
            "clamp_saturation": "某块 raw=(prev*t_avg)//30 顶到上涨钳（raw>=prev*up）或下跌钳（raw<=floor(prev/down)）即饱和；run 为连续饱和块段",
            "wide_clamp_diagnostic": "钳放宽到 32 倍（t_avg 在 [1,180] 内 raw 倍率至多 6 倍，故 32 倍钳永不触发，等于无钳；2^228 上限仍在）——若振荡依旧，则极限环非钳饱和造成",
            "paired_control": "偏移 14 的 N60 ±2 与宽钳、A+B 两组同一随机流，可逐分布配对比较；基线复刻（偏移 5）与已发布基线 JSON 同流",
            "ab_note": "A+B 两组均不含快块 credit 上限（诚实时间戳下与本组问题正交，见分报告）；①号 lane 未回，两组各跑一遍",
        },
        "baseline_replay_offset5": base,
        "baseline_replay_spectral": spec_base,
        "wide_clamp32": wide,
        "wide_clamp32_spectral": spec_wide,
        "paired_control_offset14": ctrl,
        "paired_control_spectral": spec_ctrl,
        "ab": ab,
    }


def group_g6():
    subs = {}
    for label, n, up, down in [
        ("N60_pm2_baseline", 60, 2, 2),
        ("N45_pm2", 45, 2, 2),
        ("N30_pm2", 30, 2, 2),
        ("N30_up4", 30, 4, 2),
    ]:
        rows = run_subgroup(SEED, OFFSET_G6, n, up, down, _const_founder, prefix="none")
        entry = summarize_rows(rows, label)
        entry["params"] = {"N": n, "up_mult": up, "down_mult": down}
        subs[label] = entry
        print(f"G6 {label}: dt med={entry['dt_median_s']['median']:.2f} "
              f"dt_var med={entry['dt_variance']['median']:.1f} "
              f"log_target_sd med={entry['log_target_sd']['median']:.3f}")
    return {
        "schema_version": 1, "scenario": "G6-steady-state", "seed": SEED,
        "seed_offset": OFFSET_G6, "trials": TRIALS, "window_blocks": BLOCKS,
        "definitions": {
            "steady": "无阶跃、恒定算力创始人 143.433 MH/s，target 初值 2^224 已是稳态（E[T]=30s），300 块",
            "paired": "各子组共用同一随机流种子（SEED+15），每试验抽样次数与 N 无关，逐 draw 配对",
            "dt_median_note": "出块时间中位数应仍在 30 秒附近（Exp(30) 中位数理论值 30*ln2≈20.8 秒——注意：指数分布中位数不是均值；此处报的是每试验 300 块 dt 样本的中位数，其理论值 ≈20.8 秒，跨 N 对照看漂移，不与 30 比）",
        },
        "subgroups": subs,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--group", choices=["g4", "g5", "g6", "all"], default="all")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    if args.verify:
        ok = verify()
        print("verify:", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    if args.group in ("g4", "all"):
        res = group_g4()
        (HERE / "sa-ablation-20261209-g4.json").write_text(
            json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("wrote sa-ablation-20261209-g4.json")
    if args.group in ("g5", "all"):
        res = group_g5()
        (HERE / "sa-ablation-20261209-g5.json").write_text(
            json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("wrote sa-ablation-20261209-g5.json")
    if args.group in ("g6", "all"):
        res = group_g6()
        (HERE / "sa-ablation-20261209-g6.json").write_text(
            json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("wrote sa-ablation-20261209-g6.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
