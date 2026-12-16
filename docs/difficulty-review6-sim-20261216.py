#!/usr/bin/env python3
"""Quring difficulty oscillation reproduction simulation (review issue #2).

Independent simulation script (stdlib only, fixed seeds, rerunnable).
Does NOT modify consensus code or the draft. Writes JSON results and
prints a summary table.

Rules compared
--------------
(a) current      : t_avg = floor(sum(i*s_i_clamped)/1830), i=1 oldest..60 newest
                   raw = floor(target_prev * t_avg / 30)
                   target_new = clamp(raw, max(1, target_prev//2), target_prev*2)
                   target_new = min(target_new, 2**228)
(b) mean_target  : avg_target = floor(mean of the 60 window block targets)
                   raw = floor(avg_target * t_avg / 30), rest identical to (a)
                   (clamp still relative to target_prev, cap identical).
    mean_target_nofloor (sensitivity, main step scenario + drift only):
                   raw = avg_target * sum(i*s_i_clamped) // (1830*30)
                   i.e. t_avg is NOT floored first; avg_target is still the
                   floored mean (assumption, see model notes in JSON).
(c) asert        : floating-point model, NOT a consensus integer formula.
                   target_next = anchor_target *
                                 2**((elapsed - 30*blocks_since_anchor)/1800)
                   elapsed = ts_of_latest_block - anchor_ts (integer ts),
                   anchor established before the step (block 0, ts 0) and
                   never reset at the step. anchor_target = initial target
                   (= T0 when pre-step ratio is 1, = floor(T0/25.7) for the
                   step_down_large scenario whose pre-step steady state is
                   at ratio 25.7). Cap 2**228, floor 1.0. No per-block
                   [prev/2, 2*prev] clamp.

Time model (reviewer-style integer timestamps)
---------------------------------------------
real time accumulates Exp(mean) draws; ts = max(prev_ts+1, int(real)).
Expected block time (mining mean) E = 30 * (T0/target) / hashrate_ratio,
T0 = 2**224. s_i = ts_i - ts_{i-1}, clamped to [1, 180] inside LWMA.
E recorded for a block is the mining mean of that block (target it was
mined at, ratio in force for that block). Post-step block numbering is
1-based: post block 1 is the first block mined at the new ratio, with the
target computed from the pre-step state.

Initial state: window solve times all 30 s, window targets all initial
target, prev_ts = 0, real = 0. Pre-period then runs at the pre-step ratio.

Common random numbers: within a scenario, all rules share the same
per-trial seed, and every block consumes the same number of uniform draws
under every rule, so trials are paired across rules.

Usage: python3 difficulty-review6-sim-20261216.py [--serial] [--workers N]
Output JSON: difficulty-review6-results-20261216.json (same directory).
"""

from __future__ import annotations

import argparse
import json
import math
import multiprocessing as mp
import os
import random
import statistics
import sys
import time

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
SEED_BASE = 20261216
T0 = 2**224
CAP = 2**228
CAP_F = float(CAP)
N_WIN = 60
W_SUM = 1830  # 1+...+60
BLOCK_TIME = 30.0
ASERT_HALF_LIFE = 1800.0
BAND_LO, BAND_HI = 15.0, 60.0

RULES_MAIN = ["current", "mean_target", "asert"]


# --------------------------------------------------------------------------
# Small statistics helpers
# --------------------------------------------------------------------------
def percentile(sorted_vals, q):
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def summarize(values):
    """Distribution summary; empty -> n=0 and None fields (strict JSON)."""
    vals = [float(v) for v in values if v is not None]
    if not vals:
        return {"n": 0, "mean": None, "median": None, "sd": None,
                "min": None, "max": None, "p5": None, "p90": None, "p95": None}
    s = sorted(vals)
    return {
        "n": len(vals),
        "mean": statistics.mean(vals),
        "median": statistics.median(vals),
        "sd": statistics.pstdev(vals) if len(vals) > 1 else 0.0,
        "min": min(vals),
        "max": max(vals),
        "p5": percentile(s, 0.05),
        "p90": percentile(s, 0.90),
        "p95": percentile(s, 0.95),
    }


def in_band(e):
    return BAND_LO <= e <= BAND_HI


def first_in_band(es):
    for i, e in enumerate(es, start=1):
        if in_band(e):
            return i
    return None


def stable_start(es, run_len=30):
    """Start index (1-based) of first run of >=run_len consecutive in-band
    values; None if no such run completes inside the horizon (censored)."""
    start = None
    length = 0
    for i, e in enumerate(es, start=1):
        if in_band(e):
            if length == 0:
                start = i
            length += 1
            if length >= run_len:
                return start
        else:
            length = 0
            start = None
    return None


# --------------------------------------------------------------------------
# Naive reference implementations (self-checks only; hot loop is incremental)
# --------------------------------------------------------------------------
def naive_current(solve_times, prev_target):
    clamped = [min(max(s, 1), 180) for s in solve_times]
    t_avg = sum((i + 1) * s for i, s in enumerate(clamped)) // W_SUM
    raw = (prev_target * t_avg) // 30
    return min(max(raw, max(1, prev_target // 2)), prev_target * 2, CAP)


def naive_mean(solve_times, window_targets, prev_target, nofloor=False):
    clamped = [min(max(s, 1), 180) for s in solve_times]
    weighted = sum((i + 1) * s for i, s in enumerate(clamped))
    avg = sum(window_targets) // N_WIN
    if nofloor:
        raw = (avg * weighted) // (W_SUM * 30)
    else:
        raw = (avg * (weighted // W_SUM)) // 30
    return min(max(raw, max(1, prev_target // 2)), prev_target * 2, CAP)


def self_checks():
    checks = {}
    checks["weight_sum_1_to_60"] = sum(range(1, 61))
    assert checks["weight_sum_1_to_60"] == 1830
    checks["current_all30_unchanged"] = naive_current([30] * 60, T0) == T0
    checks["current_all15_halves"] = naive_current([15] * 60, T0) == T0 // 2
    checks["current_all180_doubles_clamp"] = naive_current([180] * 60, T0) == 2 * T0
    checks["current_all1_halves_clamp"] = naive_current([1] * 60, T0) == T0 // 2
    checks["mean_all30_unchanged"] = naive_mean([30] * 60, [T0] * 60, T0) == T0
    checks["mean_avg2T0_s30_doubles_clamp"] = (
        naive_mean([30] * 60, [2 * T0] * 60, T0) == 2 * T0)
    checks["mean_nofloor_all30_unchanged"] = (
        naive_mean([30] * 60, [T0] * 60, T0, nofloor=True) == T0)
    # ASERT anchor identities
    checks["asert_on_schedule_equals_anchor"] = (
        float(T0) * 2.0 ** ((30 * 100 - 30 * 100) / 1800.0) == float(T0))
    checks["asert_plus_1800s_doubles"] = (
        float(T0) * 2.0 ** (1800.0 / 1800.0) == 2.0 * float(T0))
    # Expected-time formula spot values
    checks["E_at_T0_ratio1"] = 30.0 * (T0 / T0) / 1.0
    checks["E_at_T0_ratio25_7"] = 30.0 * (T0 / T0) / 25.7
    checks["E_at_T0_over_25_7_ratio1"] = 30.0 * (T0 / (T0 * 10 // 257)) / 1.0
    # Incremental weighted-sum update vs naive recomputation
    rng = random.Random(424242)
    buf = [30] * N_WIN
    window_sum = 30 * N_WIN
    weighted = 30 * W_SUM
    ptr = 0
    ok = True
    for _ in range(2000):
        s_new = rng.randint(1, 180)
        weighted = weighted - window_sum + 60 * s_new
        window_sum += s_new - buf[ptr]
        buf[ptr] = s_new
        ptr = (ptr + 1) % N_WIN
        ordered = buf[ptr:] + buf[:ptr]  # oldest -> newest
        naive_w = sum((i + 1) * s for i, s in enumerate(ordered))
        if naive_w != weighted or sum(ordered) != window_sum:
            ok = False
            break
    checks["incremental_weighted_sum_matches_naive"] = ok
    assert all(v is True for k, v in checks.items()
               if isinstance(v, bool)), checks
    return checks


# --------------------------------------------------------------------------
# Core trial simulation
# --------------------------------------------------------------------------
def simulate_trial(cfg, rule, trial_index):
    """One trial. cfg keys: kind, pre, post, ratio_pre, ratio_post,
    init_target, delay, attacker_f, attacker_strategy, meas_last, seed."""
    rng = random.Random(cfg["seed"] + trial_index)
    rand = rng.random
    log = math.log
    pre = cfg["pre"]
    post = cfg["post"]
    total = pre + post
    delay = cfg.get("delay", 0.0)
    is_false = cfg["kind"] == "false"
    att_f = cfg.get("attacker_f", 0.0)
    att_min = cfg.get("attacker_strategy") == "min"
    meas_last = cfg.get("meas_last", post)
    diag_start_post = post - meas_last if cfg["kind"] in (
        "steady", "false", "delay_steady") else 0
    factor_pre = BLOCK_TIME / cfg["ratio_pre"]
    factor_post = BLOCK_TIME / cfg["ratio_post"]
    is_mean = rule in ("mean_target", "mean_target_nofloor")
    is_asert = rule == "asert"
    nofloor = rule == "mean_target_nofloor"

    init_target = cfg["init_target"]
    target = float(init_target) if is_asert else int(init_target)
    anchor_target = float(init_target)

    solve_buf = [30] * N_WIN
    window_sum = 30 * N_WIN
    weighted = 30 * W_SUM
    targets_buf = [int(init_target)] * N_WIN if is_mean else None
    targets_sum = int(init_target) * N_WIN if is_mean else 0
    ptr = 0
    prev_ts = 0
    real = 0.0
    real_step_start = None
    ts_hist11 = [-30 * k for k in range(10, -1, -1)]  # -300..0 step 30

    e_post = []
    wall_post = []
    # diagnostics over diag window (post blocks with post_idx >= diag_start)
    d_n = d_s_gt180 = d_s_lt1 = 0
    d_att = d_honest_mtp_viol = d_att_mtp_viol = 0
    d_raw_clamp = d_cap = 0
    att_offsets = []

    for idx in range(total):
        in_post = idx >= pre
        post_idx = idx - pre
        factor = factor_post if in_post else factor_pre
        e_mean = factor * (T0 / target)
        dt = -e_mean * log(1.0 - rand())
        real += delay + dt

        if is_false:
            is_att = rand() < att_f
            mtp = sorted(ts_hist11)[5]
            if is_att:
                if att_min:
                    ts = int(real) - 900
                    if ts < mtp + 1:
                        ts = mtp + 1
                else:
                    ts = int(real) + 1800
            else:
                ts = int(real)  # honest ts = real (floor); no monotonic fix
        else:
            is_att = False
            ts = int(real)
            if ts <= prev_ts:
                ts = prev_ts + 1

        s_raw = ts - prev_ts
        if s_raw < 1:
            s_clamped = 1
        elif s_raw > 180:
            s_clamped = 180
        else:
            s_clamped = s_raw

        in_diag = in_post and post_idx >= diag_start_post
        if in_diag:
            d_n += 1
            if s_raw > 180:
                d_s_gt180 += 1
            if s_raw < 1:
                d_s_lt1 += 1
            if is_false:
                if is_att:
                    d_att += 1
                    att_offsets.append(ts - real)
                    if ts <= mtp:
                        d_att_mtp_viol += 1
                elif ts <= mtp:
                    d_honest_mtp_viol += 1

        if in_post:
            e_post.append(e_mean)
            wall_post.append(real - real_step_start)
        if idx == pre - 1:
            real_step_start = real

        # --- update LWMA window (incremental, O(1)) ---
        weighted = weighted - window_sum + 60 * s_clamped
        window_sum += s_clamped - solve_buf[ptr]
        solve_buf[ptr] = s_clamped
        if is_mean:
            targets_sum += target - targets_buf[ptr]
            targets_buf[ptr] = target
        ptr += 1
        if ptr == N_WIN:
            ptr = 0

        # --- compute next target ---
        if is_asert:
            blocks_mined = idx + 1
            exponent = (ts - BLOCK_TIME * blocks_mined) / ASERT_HALF_LIFE
            if exponent > 30.0:
                exponent = 30.0
            elif exponent < -200.0:
                exponent = -200.0
            new_target = anchor_target * (2.0 ** exponent)
            if new_target > CAP_F:
                new_target = CAP_F
                if in_diag:
                    d_cap += 1
            elif new_target < 1.0:
                new_target = 1.0
        else:
            if rule == "current":
                t_avg = weighted // W_SUM
                raw = (target * t_avg) // 30
            elif nofloor:
                avg_target = targets_sum // N_WIN
                raw = (avg_target * weighted) // (W_SUM * 30)
            else:  # mean_target
                t_avg = weighted // W_SUM
                avg_target = targets_sum // N_WIN
                raw = (avg_target * t_avg) // 30
            lo = target // 2
            if lo < 1:
                lo = 1
            hi = target * 2
            if raw < lo:
                new_target = lo
                if in_diag:
                    d_raw_clamp += 1
            elif raw > hi:
                new_target = hi
                if in_diag:
                    d_raw_clamp += 1
            else:
                new_target = raw
            if new_target > CAP:
                new_target = CAP
                if in_diag:
                    d_cap += 1
        target = new_target
        prev_ts = ts
        if is_false:
            ts_hist11.pop(0)
            ts_hist11.append(ts)

    # ---------------- per-trial scalar metrics ----------------
    out = {
        "d_n": d_n, "d_s_gt180": d_s_gt180, "d_s_lt1": d_s_lt1,
        "d_att": d_att, "d_honest_mtp_viol": d_honest_mtp_viol,
        "d_att_mtp_viol": d_att_mtp_viol,
        "d_raw_clamp": d_raw_clamp, "d_cap": d_cap,
        "att_offset_median": (statistics.median(att_offsets)
                              if att_offsets else None),
    }
    kind = cfg["kind"]
    if kind in ("steady", "false", "delay_steady"):
        meas = e_post[-meas_last:]
        s_meas = sorted(meas)
        out["e_meas_median"] = statistics.median(meas)
        out["e_meas_p5"] = percentile(s_meas, 0.05)
        out["e_meas_p95"] = percentile(s_meas, 0.95)
        out["e_meas_min"] = min(meas)
        out["e_meas_max"] = max(meas)
        out["e_meas_sum"] = sum(meas)
        out["inband_meas_count"] = sum(1 for e in meas if in_band(e))
        out["meas_n"] = len(meas)
        ratio_meas = cfg["ratio_post"]
        logs = [math.log2(BLOCK_TIME / (e * ratio_meas)) for e in meas]
        out["log2_target_ratio_sd"] = statistics.pstdev(logs)
        out["log2_target_ratio_mean"] = statistics.mean(logs)
        if delay > 0:
            out["inband_wall_meas_count"] = sum(
                1 for e in meas if in_band(e + delay))
    else:  # step kinds
        fib = first_in_band(e_post)
        stb = stable_start(e_post, 30)
        out["first_in_band"] = fib
        out["wall_to_first"] = wall_post[fib - 1] if fib else None
        out["stable_start"] = stb
        out["wall_to_stable_start"] = wall_post[stb - 1] if stb else None
        out["wall_to_stable_end"] = wall_post[stb + 28] if stb else None
        out["inband_post_count"] = sum(1 for e in e_post if in_band(e))
        out["post_n"] = len(e_post)
        seg = e_post[300:600]
        out["inband_301_600_count"] = sum(1 for e in seg if in_band(e))
        out["seg_301_600_n"] = len(seg)
        last300 = e_post[-300:]
        out["inband_last300_count"] = sum(1 for e in last300 if in_band(e))
        out["e_last300_median"] = statistics.median(last300)
        out["e_post_min"] = min(e_post)
        out["e_post_max"] = max(e_post)
        if delay > 0:
            e_wall = [e + delay for e in e_post]
            out["first_in_band_wall"] = first_in_band(e_wall)
            out["stable_start_wall"] = stable_start(e_wall, 30)
            out["inband_wall_post_count"] = sum(
                1 for e in e_wall if in_band(e))
    return out


def run_chunk(args):
    cfg, rule, start, count = args
    return [simulate_trial(cfg, rule, start + i) for i in range(count)]


# --------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------
def pooled_frac(trials, count_key, n_key):
    n = sum(t[n_key] for t in trials)
    c = sum(t[count_key] for t in trials)
    return (c / n) if n else None


def aggregate(cfg, trials):
    n_trials = len(trials)
    kind = cfg["kind"]
    delay = cfg.get("delay", 0.0)
    agg = {"trials": n_trials}
    # diagnostics (diag window: meas window for steady-like, post for step)
    d_n = sum(t["d_n"] for t in trials)
    agg["diag_blocks_total"] = d_n
    agg["s_raw_gt180_frac_diag"] = (
        sum(t["d_s_gt180"] for t in trials) / d_n if d_n else None)
    agg["s_raw_lt1_frac_diag"] = (
        sum(t["d_s_lt1"] for t in trials) / d_n if d_n else None)
    agg["raw_clamp_frac_diag"] = (
        sum(t["d_raw_clamp"] for t in trials) / d_n if d_n else None)
    agg["cap_hit_frac_diag"] = (
        sum(t["d_cap"] for t in trials) / d_n if d_n else None)

    if kind in ("steady", "false", "delay_steady"):
        agg["meas_blocks_per_trial"] = cfg.get("meas_last", cfg["post"])
        agg["E_trial_median"] = summarize([t["e_meas_median"] for t in trials])
        agg["E_trial_p5"] = summarize([t["e_meas_p5"] for t in trials])
        agg["E_trial_p95"] = summarize([t["e_meas_p95"] for t in trials])
        agg["E_trial_min"] = summarize([t["e_meas_min"] for t in trials])
        agg["E_trial_max"] = summarize([t["e_meas_max"] for t in trials])
        total_meas = sum(t["meas_n"] for t in trials)
        agg["E_pooled_mean"] = sum(t["e_meas_sum"] for t in trials) / total_meas
        agg["inband_pooled_frac"] = pooled_frac(
            trials, "inband_meas_count", "meas_n")
        agg["inband_trial_frac"] = summarize(
            [t["inband_meas_count"] / t["meas_n"] for t in trials])
        agg["log2_target_over_T0_sd_trial"] = summarize(
            [t["log2_target_ratio_sd"] for t in trials])
        agg["log2_target_over_T0_mean_trial"] = summarize(
            [t["log2_target_ratio_mean"] for t in trials])
        med = agg["E_trial_median"]["median"]
        agg["median_E_offset_vs_30"] = med - 30.0
        agg["median_E_ratio_vs_30"] = med / 30.0
        if delay > 0:
            agg["E_wall_trial_median"] = summarize(
                [t["e_meas_median"] + delay for t in trials])
            agg["inband_wall_pooled_frac"] = pooled_frac(
                trials, "inband_wall_meas_count", "meas_n")
        if kind == "false":
            att_total = sum(t["d_att"] for t in trials)
            honest_total = d_n - att_total
            agg["attacker_frac_realized_diag"] = att_total / d_n if d_n else None
            agg["honest_mtp_violation_frac_of_honest"] = (
                sum(t["d_honest_mtp_viol"] for t in trials) / honest_total
                if honest_total else None)
            agg["attacker_mtp_violation_frac_of_attacker"] = (
                sum(t["d_att_mtp_viol"] for t in trials) / att_total
                if att_total else None)
            agg["attacker_ts_offset_s_trial_median"] = summarize(
                [t["att_offset_median"] for t in trials])
    else:
        for key, label in [
                ("first_in_band", "first_in_band_blocks"),
                ("wall_to_first", "wall_to_first_in_band_s"),
                ("stable_start", "stable_start_blocks"),
                ("wall_to_stable_start", "wall_to_stable_start_s"),
                ("wall_to_stable_end", "wall_to_stable_end_s")]:
            vals = [t[key] for t in trials if t[key] is not None]
            agg[label] = summarize(vals)
            agg[label + "_censored_frac"] = 1.0 - len(vals) / n_trials
        agg["inband_post_pooled_frac"] = pooled_frac(
            trials, "inband_post_count", "post_n")
        agg["inband_post_trial_frac"] = summarize(
            [t["inband_post_count"] / t["post_n"] for t in trials])
        agg["inband_blocks301_600_pooled_frac"] = pooled_frac(
            trials, "inband_301_600_count", "seg_301_600_n")
        agg["inband_last300_pooled_frac"] = (
            sum(t["inband_last300_count"] for t in trials)
            / (300 * n_trials))
        agg["E_last300_trial_median"] = summarize(
            [t["e_last300_median"] for t in trials])
        agg["E_post_trial_min"] = summarize([t["e_post_min"] for t in trials])
        agg["E_post_trial_max"] = summarize([t["e_post_max"] for t in trials])
        if delay > 0:
            for key, label in [
                    ("first_in_band_wall", "first_in_band_wall_blocks"),
                    ("stable_start_wall", "stable_start_wall_blocks")]:
                vals = [t[key] for t in trials if t[key] is not None]
                agg[label] = summarize(vals)
                agg[label + "_censored_frac"] = 1.0 - len(vals) / n_trials
            agg["inband_wall_post_pooled_frac"] = pooled_frac(
                trials, "inband_wall_post_count", "post_n")
    return agg


# --------------------------------------------------------------------------
# Deterministic integer-drift experiments
# --------------------------------------------------------------------------
def drift_run(rule, teq, init_factor, mode, s_const=None, blocks=5000):
    """mode='open': solve time imposed constant s_const (open loop).
    mode='closed': deterministic mean-field, dt = 30*Teq/target each block,
    integer ts = max(prev+1, int(real)), s = ts diff (closed loop).
    Teq = equilibrium target scale (dt=30 when target=Teq). Cap = 16*Teq
    (equals 2**228 when Teq=T0; scaled otherwise, labelled in output)."""
    cap = 16 * teq
    if rule == "asert":
        init_target = float(teq) * init_factor
        target = init_target
        anchor = init_target
    else:
        # exact integer init for the factors used (1.1, 0.9, 1.0)
        if init_factor == 1.1:
            init_target = teq * 11 // 10
        elif init_factor == 0.9:
            init_target = teq * 9 // 10
        else:
            init_target = int(teq)
        target = init_target
    is_mean = rule in ("mean_target", "mean_target_nofloor")
    nofloor = rule == "mean_target_nofloor"
    solve_buf = [30] * N_WIN
    window_sum = 30 * N_WIN
    weighted = 30 * W_SUM
    targets_buf = [int(init_target)] * N_WIN if is_mean else None
    targets_sum = int(init_target) * N_WIN if is_mean else 0
    ptr = 0
    prev_ts = 0
    real = 0.0
    snapshots = {}
    ratios_last1000 = []
    dts_last1000 = []
    raw_clamp_hits = 0
    cap_hits = 0
    first_cap_block = None

    for blk in range(1, blocks + 1):
        if mode == "open":
            s_raw = s_const
            ts = prev_ts + s_const
            dt = float(s_const)
        else:
            dt = BLOCK_TIME * (teq / target)
            real += dt
            ts = int(real)
            if ts <= prev_ts:
                ts = prev_ts + 1
            s_raw = ts - prev_ts
        s_clamped = min(max(s_raw, 1), 180)
        weighted = weighted - window_sum + 60 * s_clamped
        window_sum += s_clamped - solve_buf[ptr]
        solve_buf[ptr] = s_clamped
        if is_mean:
            targets_sum += int(target) - targets_buf[ptr]
            targets_buf[ptr] = int(target)
        ptr = (ptr + 1) % N_WIN

        if rule == "asert":
            exponent = (ts - BLOCK_TIME * blk) / ASERT_HALF_LIFE
            exponent = max(min(exponent, 30.0), -200.0)
            new_target = anchor * (2.0 ** exponent)
            if new_target > float(cap):
                new_target = float(cap)
                cap_hits += 1
                if first_cap_block is None:
                    first_cap_block = blk
            elif new_target < 1.0:
                new_target = 1.0
        else:
            if rule == "current":
                raw = (target * (weighted // W_SUM)) // 30
            elif nofloor:
                raw = ((targets_sum // N_WIN) * weighted) // (W_SUM * 30)
            else:
                raw = ((targets_sum // N_WIN) * (weighted // W_SUM)) // 30
            lo = max(1, target // 2)
            hi = target * 2
            if raw < lo:
                new_target = lo
                raw_clamp_hits += 1
            elif raw > hi:
                new_target = hi
                raw_clamp_hits += 1
            else:
                new_target = raw
            if new_target > cap:
                new_target = cap
                cap_hits += 1
                if first_cap_block is None:
                    first_cap_block = blk
        target = new_target
        prev_ts = ts
        if blk in (60, 300, 1000, 5000):
            snapshots[str(blk)] = target / teq
        if blk > blocks - 1000:
            ratios_last1000.append(target / teq)
            dts_last1000.append(dt)

    final_ratio = target / teq
    init_ratio = (float(init_target) / teq)
    return {
        "rule": rule, "mode": mode, "s_const": s_const,
        "teq_log2": math.log2(teq) if teq > 1 else 0.0,
        "teq_is_T0": teq == T0,
        "init_factor": init_factor,
        "blocks": blocks,
        "init_target_over_teq": init_ratio,
        "final_target_over_teq": final_ratio,
        "final_log2_target_over_teq": (
            math.log2(target) - math.log2(teq) if target > 0 else None),
        "snapshots_target_over_teq_after_blocks": snapshots,
        "last1000_target_over_teq_min": min(ratios_last1000),
        "last1000_target_over_teq_max": max(ratios_last1000),
        "last1000_log2_amplitude": (
            math.log2(max(ratios_last1000)) - math.log2(min(ratios_last1000))
            if min(ratios_last1000) > 0 else None),
        "last1000_dt_mean": statistics.mean(dts_last1000),
        "last1000_dt_min": min(dts_last1000),
        "last1000_dt_max": max(dts_last1000),
        "raw_clamp_hits": raw_clamp_hits,
        "cap_hits": cap_hits,
        "first_cap_block": first_cap_block,
        "final_target_is_1": bool(target == 1),
    }


def run_drift():
    cases = []
    open_cases = [
        # (label, teq, init_factor, s_const)
        ("open_s30_init1.1_T0", T0, 1.1, 30),
        ("open_s30_init0.9_T0", T0, 0.9, 30),
        ("open_s30_init1.0_2pow100", 2**100, 1.0, 30),
        ("open_s30_init1.1_2pow100", 2**100, 1.1, 30),
        ("open_s29_init1.0_T0", T0, 1.0, 29),
        ("open_s31_init1.0_T0", T0, 1.0, 31),
        ("open_s29_init1.0_teq100_scaled", 100, 1.0, 29),
        ("open_s31_init1.0_teq100_scaled", 100, 1.0, 31),
    ]
    closed_cases = [
        ("closed_init1.1_T0", T0, 1.1),
        ("closed_init0.9_T0", T0, 0.9),
        ("closed_init1.0_T0", T0, 1.0),
        ("closed_init1.1_2pow100", 2**100, 1.1),
        ("closed_init0.9_2pow100", 2**100, 0.9),
        ("closed_init1.1_teq1000_scaled", 1000, 1.1),
        ("closed_init1.1_teq100_scaled", 100, 1.1),
        ("closed_init1.1_teq10_scaled", 10, 1.1),
        ("closed_init0.9_teq10_scaled", 10, 0.9),
    ]
    rules = ["current", "mean_target", "mean_target_nofloor", "asert"]
    for label, teq, factor, s_const in open_cases:
        for rule in rules:
            r = drift_run(rule, teq, factor, "open", s_const=s_const)
            r["case"] = label
            cases.append(r)
    for label, teq, factor in closed_cases:
        for rule in rules:
            r = drift_run(rule, teq, factor, "closed")
            r["case"] = label
            cases.append(r)
    return cases


# --------------------------------------------------------------------------
# Scenario definitions
# --------------------------------------------------------------------------
def scenario_defs():
    """Returns list of (name, cfg, trials, rules). Seed spacing 100000."""
    defs = []
    idx = [0]

    def add(name, cfg, trials, rules=RULES_MAIN):
        cfg = dict(cfg)
        cfg["seed"] = SEED_BASE + idx[0] * 100000
        idx[0] += 1
        defs.append((name, cfg, trials, rules))

    add("steady",
        {"kind": "steady", "pre": 300, "post": 600, "meas_last": 300,
         "ratio_pre": 1.0, "ratio_post": 1.0, "init_target": T0},
        2000)
    add("step_up_25_7",
        {"kind": "step", "pre": 300, "post": 600,
         "ratio_pre": 1.0, "ratio_post": 25.7, "init_target": T0},
        2000,
        rules=["current", "mean_target", "mean_target_nofloor", "asert"])
    add("step_down_large",
        {"kind": "step", "pre": 300, "post": 900,
         "ratio_pre": 25.7, "ratio_post": 1.0,
         "init_target": T0 * 10 // 257},
        1000)
    add("step_down_half",
        {"kind": "step", "pre": 300, "post": 600,
         "ratio_pre": 1.0, "ratio_post": 0.5, "init_target": T0},
        1000)
    add("step_up_2x",
        {"kind": "step", "pre": 300, "post": 600,
         "ratio_pre": 1.0, "ratio_post": 2.0, "init_target": T0},
        1000)
    for f in (0.3, 0.5):
        for strat in ("min", "max"):
            add(f"false_ts_f{f}_{strat}",
                {"kind": "false", "pre": 300, "post": 300, "meas_last": 300,
                 "ratio_pre": 1.0, "ratio_post": 1.0, "init_target": T0,
                 "attacker_f": f, "attacker_strategy": strat},
                1000)
    for d in (5.0, 15.0):
        add(f"delay_steady_d{int(d)}",
            {"kind": "delay_steady", "pre": 300, "post": 600,
             "meas_last": 300, "ratio_pre": 1.0, "ratio_post": 1.0,
             "init_target": T0, "delay": d},
            1000)
    for d in (5.0, 15.0):
        add(f"delay_step_up_25_7_d{int(d)}",
            {"kind": "step", "pre": 300, "post": 600,
             "ratio_pre": 1.0, "ratio_post": 25.7, "init_target": T0,
             "delay": d},
            1000)
    return defs


MODEL_NOTES = [
    "Integer-timestamp model (reviewer-style): real time accumulates "
    "Exp(mean) draws, ts = max(prev_ts+1, int(real)); s_i = ts_i - ts_{i-1} "
    "clamped to [1,180] inside LWMA. Exception: false-timestamp scenario "
    "honest ts = int(real) with no monotonic fix (per task spec).",
    "Expected block time E = 30*(T0/target)/hashrate_ratio, T0=2^224. "
    "E recorded per block uses the target that block was mined at and the "
    "ratio in force for that block. Band = [15,60] s = 0.5x-2x of 30 s.",
    "Initial state every trial: window solve times all 30 s, window targets "
    "all initial target, prev_ts=0, real=0, ASERT anchor at block 0/ts 0. "
    "Pre-period runs at pre-step ratio; step applies from post block 1.",
    "current: t_avg=floor(sum i*s_i_clamped/1830) i=1 oldest..60 newest; "
    "raw=floor(prev*t_avg/30); clamp [max(1,prev//2), prev*2]; cap 2^228.",
    "mean_target: avg_target=floor(mean of last 60 block targets, including "
    "the just-mined block); raw=floor(avg_target*t_avg/30); clamp still "
    "relative to prev target; cap 2^228. mean_target_nofloor sensitivity: "
    "raw=avg_target*sum(i*s_i_clamped)//(1830*30) (avg_target still floored; "
    "only the t_avg floor is removed) - assumption about reviewer code.",
    "asert: FLOAT model, not consensus integer formula. "
    "target_next=anchor_target*2^((ts_latest-30*blocks_since_anchor)/1800), "
    "cap 2^228, floor 1.0, no per-block clamp. Anchor established pre-step "
    "and never reset. anchor_target=initial target: T0 when pre ratio=1; "
    "floor(T0/25.7) for step_down_large (pre-step steady state at ratio "
    "25.7), generalising the T0-anchored formula in the task.",
    "step_down_large initial target = floor(T0/25.7)=T0*10//257, window "
    "solve times 30 s, pre ratio 25.7 (E~30), then ratio 1 (96.1% hashrate "
    "loss). Post horizon 900 blocks.",
    "Recovery metrics: first_in_band = first post block with E in [15,60] "
    "(for step-up this equals first E>=15 unless E jumps over the band, "
    "which the [prev/2,2prev] clamp prevents for LWMA rules; ASERT checked "
    "empirically). stable_start = start block of first run of 30 consecutive "
    "in-band E values; censored if no such run completes within post "
    "horizon. Wall times measured from completion of last pre block.",
    "false timestamps SIMPLIFIED model: each block's miner is attacker with "
    "prob f (independent thinning). Attacker min strategy: "
    "ts=max(MTP+1, int(real)-900), MTP=median of previous 11 timestamps. "
    "Attacker max strategy: ts=int(real)+1800. Honest ts=int(real). "
    "Honest-block MTP validity is NOT enforced (violations counted as "
    "diagnostic); attacker ts may be <= prev_ts (negative s clamped to 1). "
    "Attack runs from block 1; first 300 blocks burn-in, last 300 measured. "
    "No orphan/reorg/network-adjusted-time modelling.",
    "network delay model CHOSEN: each block cycle = idle propagation delay "
    "d + Exp(E) mining; real time and ts include the idle d, so observed "
    "solve time s approx d + true mining time. E_mine (difficulty-implied) "
    "is primary metric; E_wall=E_mine+d reported secondarily. Delay applies "
    "in pre-period too. No orphan blocks modelled explicitly.",
    "Common random numbers: same per-trial seed across rules within a "
    "scenario; identical draw count per block under every rule, so trials "
    "are paired. Scenario seed = 20261216 + scenario_index*100000, "
    "trial seed = scenario seed + trial_index.",
    "integer_drift: open-loop = solve time imposed constant (target cannot "
    "influence it); closed-loop = deterministic mean-field dt=30*Teq/target "
    "with integer timestamps. Teq=equilibrium target scale; cap=16*Teq "
    "(=2^228 at Teq=T0, scaled for small-Teq sensitivity cases). ASERT "
    "anchor=initial target in drift runs. 5000 blocks, deterministic.",
    "Percentiles: linear interpolation. sd: population sd. Trial-median "
    "summaries are distributions over trials of within-trial statistics; "
    "pooled fractions aggregate all blocks.",
]


def fmt(x, nd=3):
    if x is None:
        return "None"
    if isinstance(x, float):
        return f"{x:.{nd}f}"
    return str(x)


def print_summary(results):
    print("\n=== SUMMARY (raw values; E = expected mining time, band [15,60]) ===")
    for name, scen in results["scenarios"].items():
        print(f"\n[{name}] trials/rule={scen['trials_per_rule']} "
              f"pre={scen['config']['pre']} post={scen['config']['post']} "
              f"ratio {scen['config']['ratio_pre']}->{scen['config']['ratio_post']}")
        for rule, agg in scen["rules"].items():
            if "E_trial_median" in agg:
                line = (
                    f"  {rule:22s} E_med={fmt(agg['E_trial_median']['median'],2)} "
                    f"(trial p5med={fmt(agg['E_trial_p5']['median'],2)} "
                    f"p95med={fmt(agg['E_trial_p95']['median'],2)} "
                    f"minmed={fmt(agg['E_trial_min']['median'],2)} "
                    f"maxmed={fmt(agg['E_trial_max']['median'],2)}) "
                    f"inband={fmt(agg['inband_pooled_frac'],4)} "
                    f"log2sd_med={fmt(agg['log2_target_over_T0_sd_trial']['median'],3)} "
                    f"Epoolmean={fmt(agg['E_pooled_mean'],2)}")
                if "inband_wall_pooled_frac" in agg:
                    line += (f" Ewall_med={fmt(agg['E_wall_trial_median']['median'],2)}"
                             f" inband_wall={fmt(agg['inband_wall_pooled_frac'],4)}")
                if "attacker_frac_realized_diag" in agg:
                    line += (
                        f" attfrac={fmt(agg['attacker_frac_realized_diag'],3)}"
                        f" s>180={fmt(agg['s_raw_gt180_frac_diag'],4)}"
                        f" s<1={fmt(agg['s_raw_lt1_frac_diag'],4)}"
                        f" honMTPviol={fmt(agg['honest_mtp_violation_frac_of_honest'],4)}")
                print(line)
            else:
                line = (
                    f"  {rule:22s} first={fmt(agg['first_in_band_blocks']['median'],1)}"
                    f"/p90={fmt(agg['first_in_band_blocks']['p90'],1)} "
                    f"stable={fmt(agg['stable_start_blocks']['median'],1)}"
                    f"/p90={fmt(agg['stable_start_blocks']['p90'],1)}"
                    f" cens={fmt(agg['stable_start_blocks_censored_frac'],3)} "
                    f"wall_first_med={fmt(agg['wall_to_first_in_band_s']['median'],1)}s "
                    f"inband_post={fmt(agg['inband_post_pooled_frac'],4)} "
                    f"inband301-600={fmt(agg['inband_blocks301_600_pooled_frac'],4)} "
                    f"Elast300med={fmt(agg['E_last300_trial_median']['median'],2)} "
                    f"Emin_med={fmt(agg['E_post_trial_min']['median'],2)} "
                    f"Emax_med={fmt(agg['E_post_trial_max']['median'],2)} "
                    f"s>180={fmt(agg['s_raw_gt180_frac_diag'],4)}")
                if "inband_wall_post_pooled_frac" in agg:
                    line += (f" inband_wall={fmt(agg['inband_wall_post_pooled_frac'],4)}"
                             f" stable_wall={fmt(agg['stable_start_wall_blocks']['median'],1)}")
                print(line)
    print("\n[integer_drift] deterministic, 5000 blocks")
    for r in results["integer_drift"]:
        print(f"  {r['case']:34s} {r['rule']:22s} "
              f"final/teq={fmt(r['final_target_over_teq'],6)} "
              f"log2final={fmt(r['final_log2_target_over_teq'],4)} "
              f"last1000_range=[{fmt(r['last1000_target_over_teq_min'],4)},"
              f"{fmt(r['last1000_target_over_teq_max'],4)}] "
              f"dt_mean_last1000={fmt(r['last1000_dt_mean'],3)} "
              f"clamp_hits={r['raw_clamp_hits']} cap_hits={r['cap_hits']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", action="store_true")
    ap.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "difficulty-review6-results-20261216.json"))
    args = ap.parse_args()

    t_start = time.time()
    checks = self_checks()
    print(f"self-checks passed: {checks}")

    defs = scenario_defs()
    # Build all chunk tasks: (scenario_name, cfg, rule, start, count)
    chunk = 100
    tasks = []
    for name, cfg, trials, rules in defs:
        for rule in rules:
            start = 0
            while start < trials:
                count = min(chunk, trials - start)
                tasks.append((name, cfg, rule, start, count))
                start += count
    print(f"scenarios={len(defs)} chunk_tasks={len(tasks)} "
          f"workers={1 if args.serial else args.workers}")

    collected = {}  # (name, rule) -> list of trial dicts (order preserved)
    if args.serial or args.workers <= 1:
        for name, cfg, rule, start, count in tasks:
            collected.setdefault((name, rule), []).extend(
                run_chunk((cfg, rule, start, count)))
    else:
        with mp.Pool(args.workers) as pool:
            # imap preserves task order -> deterministic assembly
            payloads = [(cfg, rule, start, count)
                        for (_n, cfg, rule, start, count) in tasks]
            for (name, _cfg, rule, _s, _c), trial_list in zip(
                    tasks, pool.imap(run_chunk, payloads)):
                collected.setdefault((name, rule), []).extend(trial_list)

    scenarios = {}
    for name, cfg, trials, rules in defs:
        scen = {
            "trials_per_rule": trials,
            "config": {k: v for k, v in cfg.items() if k != "init_target"},
            "init_target_log2": math.log2(cfg["init_target"]),
            "rules": {},
        }
        for rule in rules:
            trial_list = collected[(name, rule)]
            assert len(trial_list) == trials, (name, rule, len(trial_list))
            scen["rules"][rule] = aggregate(cfg, trial_list)
        scenarios[name] = scen
        print(f"done {name} ({time.time() - t_start:.1f}s elapsed)")

    drift = run_drift()
    print(f"done integer_drift ({time.time() - t_start:.1f}s elapsed)")

    results = {
        "meta": {
            "script": "difficulty-review6-sim-20261216.py",
            "date": "2026-12-16",
            "seed_base": SEED_BASE,
            "T0": "2^224",
            "cap": "2^228",
            "window_N": N_WIN,
            "weight_sum_W": W_SUM,
            "block_time_target_s": 30,
            "band_s": [BAND_LO, BAND_HI],
            "asert_half_life_s": ASERT_HALF_LIFE,
            "model_notes": MODEL_NOTES,
            "self_checks": checks,
        },
        "scenarios": scenarios,
        "integer_drift": drift,
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, allow_nan=False)
        fh.write("\n")
    print(f"\nwrote {args.out} ({os.path.getsize(args.out)} bytes) "
          f"in {time.time() - t_start:.1f}s")
    print_summary(results)
    return 0


if __name__ == "__main__":
    sys.exit(main())
