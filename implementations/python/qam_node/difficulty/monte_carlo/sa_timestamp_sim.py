#!/usr/bin/env python3
"""S-C 时间戳防护仿真 · 第二段（2026-12-09）。

只做仿真，不改草案、不改节点代码、不动服务器、不跑 Tamarin。
只读现有引擎：绝不修改 simulate.py、sa_ablation_sim.py、任何已有结果 JSON。
本文件新增时间戳感知的试验函数，LWMA 递推复用
sa_ablation_sim.lwma_tavg_p / lwma_step_p（N=60、up=2、down=2、钳 [1,180]），
与 G3 同式。

种子：SEED=20261208；新偏移 19（已用：G1 10、G2 11、G3 12、G4 13、G5 14、
G6 15、临界阻尼 16、复现 18）；每组 1,000 次；配对随机流：
同一试验 i 各臂共用 Random(SEED + 19*1_000_000 + i) 作 dt 流，
另用 Random(同一试验种子 + 777_000_000) 作时钟偏差 δ 流
（K 组；δ 用 gauss 逐块抽取，臂间同一种子，首次分歧后按 G1-G6 惯例
接受流位置差异——配对指同一种子，不指分歧后逐 draw 相同）。

时间戳模型（本仿真新增的建模口径，写清以便复核）：
- 起点：tip 时间戳 0，真实时间 0；初始 60 块窗口均为 30.0 秒，
  其时间戳为 -1800, -1770, ..., -30（步长 30 秒）。
- 每块：先抽真实解题时间 dt ~ Exp(E[T])，真实时间 += dt；
  候选时间戳 ts 由攻击/诚实模式给定（快：ts += claimed；
  慢：ts += 180；交替：奇块 ts += 180，偶块 ts 置回 real_time + 1；
  稳态诚实：ts = real_time + δ，δ ~ N(0, σ) 逐块独立）。
- 接受检查（按此顺序，首个触发者记为截停规则；现行规则恒开）：
  1. MTP：ts 须 > 前 11 块时间戳的上中位数（第 6 小，0-index 5）。
  2. (a) 单调递增（仅 (a)/(c) 臂）：ts 须 > 上一块时间戳。
  3. FTL：ts - 验证节点本地时间 <= FTL 上限（现行 7200 秒；
     (b)/(c) 臂 1800 秒）。验证节点本地时间 = 真实时间（时钟正确；
     验证节点自身时钟偏移不在本次任务范围内，未测）。
  4. (d1) 过去滞后上限（仅 D/K-d1 臂）：验证节点本地时间 - ts <= X。
- 被拒的块即截停攻击（记录截停块数与当时难度），不得静默跳过被拒块
  继续算难度。截停时 Phase A 墙钟只计已接受块的 dt 之和；
  被拒那次尝试的 dt 单列为 trunc_rejected_dt_s（中位数），不计入
  wall_a——接受链建成于最后一次接受块被找到的时刻，被拒尝试发生在
  其后（见报告 §方法）。
- Phase B（快方向截停/跑满后）：创始人算力诚实链，claimed = 真实 dt，
  时间戳 = 真实时间（无时钟偏差，MTP/FTL/滞后恒通过，不再检查），
  E[T] 回到 [15, 60] 秒即恢复，上限 300 块。

分组（任务书）：
- S-C2-0 复刻基线：现行规则 × S-C 快方向（claimed 0.01 秒，30 块）。
- A/B/C：(a)/(b)/(c) × S-C 快方向。
- D：(d1) X=900/1800/3600 秒 × S-C 快方向。
- E：慢方向持续 +180 秒 × (a)/(b)/(c)/现行（无新规则）四组，上限 100 块；
  “预挖领先块数”= FTL 首次拒收前已接受的块数（脉冲长度）；
  (b)/(c) 臂另报恢复等待时间 = 截停时领先 + 180 - 上限（即再发一块 +180 秒
  块而不触发 FTL 须等的秒数，下一块真实耗时 ~0.15 秒可忽略）。
- F：快慢交替 × (a) vs 现行两组，上限 60 块；另附参考臂
  slow_ref_noftl_60（持续 +180、无 FTL、无新规则、60 块），
  仅用于对照交替与持续慢攻击在同块数下的难度路径。
- G：谎报幅度 5/10/15 秒 × 现行规则（claimed 参数 sweep）。
- K：稳态误伤：基线（现行）/(a)/(d1 X=1800 秒）× σ=0.05/1/2/5 秒；
  每试验 300 个已接受块或 1500 次尝试上限。被拒块不进窗口、不计
  chainwork，真实时间照常推进（被拒尝试消耗的时间计入总墙钟），
  下一次尝试重新抽 dt 与 δ。指标：合法块被拒率（被拒/尝试）、
  E[T] 中位数/均值、真实出块（已接受块 dt）中位数/均值、
  链工作量率 = 已接受 chainwork / 总墙钟 / H_TOTAL；
  偏移判据用配对差分：同一试验 i 基线臂与规则臂逐试验相对差
  (rule-base)/base 的中位数/均值。

用法（在 qam-node/ 仓库根目录下）::

    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.sa_timestamp_sim --group all
    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.sa_timestamp_sim --group k --trials 1000

结果写到本目录 sa-timestamp-sim-20261209.json，不含 wall-clock 时间戳。
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from qam_node.difficulty.monte_carlo import simulate as S
from qam_node.difficulty.monte_carlo.sa_ablation_sim import (
    ATTACK_BLOCKS,
    CLAIMED_FAST,
    H_FOUNDER,
    H_TOTAL_SA,
    SB_CAP_BLOCKS,
    SEED,
    TARGET_INITIAL,
    TARGET_TIME_SECONDS,
    TRIALS,
    expected_block_time,
    lwma_step_p,
    lwma_tavg_p,
    summarize,
    trial_seed,
    work_of_target,
)

HERE = Path(__file__).resolve().parent
SEED_OFFSET_TS = 19
DELTA_SEED_GAP = 777_000_000

FTL_CURRENT_S = 7200.0
FTL_TIGHT_S = 1800.0
MTP_N = 11


def upper_median(ts_list: list[float]) -> float:
    """11 个时间戳的上中位数（第 6 小）。"""
    s = sorted(ts_list)
    return s[len(s) // 2]


def _check_ts(
    ts: float,
    prev_ts: float,
    mtp_hist: list[float],
    validator_time: float,
    monotonic: bool,
    ftl_s: float,
    lag_cap_s: float | None,
) -> str | None:
    """返回触发的规则名，未触发返回 None。检查顺序：单调、MTP、FTL、滞后。"""
    if monotonic and not (ts > prev_ts):
        return "monotonic_a"
    if not (ts > upper_median(mtp_hist)):
        return "mtp_current"
    if ts - validator_time > ftl_s:
        return "ftl_b" if ftl_s == FTL_TIGHT_S else "ftl_current"
    if lag_cap_s is not None and validator_time - ts > lag_cap_s:
        return "lag_d1"
    return None


# ---------------------------------------------------------------------------
# 快方向：G3 时间戳感知版（S-C2-0 / A / B / C / D / G 共用）
# ---------------------------------------------------------------------------
def sim_fast_trial2(
    seed_i: int,
    claimed: float = CLAIMED_FAST,
    attack_blocks: int = ATTACK_BLOCKS,
    monotonic: bool = False,
    ftl_s: float = FTL_CURRENT_S,
    lag_cap_s: float | None = None,
) -> dict:
    rng = random.Random(seed_i)
    window: list[float] = [30.0] * 60
    ts_hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    target = TARGET_INITIAL
    wall_a = 0.0
    cw_a = 0
    difficulty_mult_at: dict[int, float] = {}
    accepted = 0
    trunc_rule: str | None = None
    trunc_rejected_dt: float | None = None
    for j in range(1, attack_blocks + 1):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        real_time = wall_a + dt
        ts = tip_ts + claimed
        rule = _check_ts(
            ts, tip_ts, ts_hist[-MTP_N:], real_time,
            monotonic, ftl_s, lag_cap_s,
        )
        if rule is not None:
            trunc_rule = rule
            trunc_rejected_dt = dt
            break
        wall_a = real_time
        tip_ts = ts
        ts_hist.append(ts)
        cw_a += work_of_target(target)
        window.append(claimed)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
        accepted = j
        if j in (10, 15, 20, 30):
            difficulty_mult_at[j] = TARGET_INITIAL / target
    end_target = target
    et_founder_at_end = expected_block_time(target, H_FOUNDER)
    difficulty_mult = TARGET_INITIAL / target
    cw_h_expected = wall_a * H_TOTAL_SA
    n_h_expected = wall_a / TARGET_TIME_SECONDS
    wall_b = 0.0
    blocks_b: int | None = None
    for block in range(1, SB_CAP_BLOCKS + 1):
        m = expected_block_time(target, H_FOUNDER)
        dt = rng.expovariate(1.0 / m)
        wall_b += dt
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
        m_next = expected_block_time(target, H_FOUNDER)
        if 15 <= m_next <= 60:
            blocks_b = block
            break
    return {
        "phase_a_wall_s": wall_a,
        "phase_a_accepted_blocks": accepted,
        "phase_a_attacker_chainwork": cw_a,
        "honest_expected_blocks_same_wall": n_h_expected,
        "honest_expected_chainwork_same_wall": cw_h_expected,
        "extra_blocks_vs_honest_expected": accepted - n_h_expected,
        "chainwork_ratio_att_over_hon_expected": (cw_a / cw_h_expected) if cw_h_expected else None,
        "difficulty_mult_at_attack_block_10": difficulty_mult_at.get(10),
        "difficulty_mult_at_attack_block_15": difficulty_mult_at.get(15),
        "difficulty_mult_at_attack_block_20": difficulty_mult_at.get(20),
        "difficulty_mult_at_attack_block_30": difficulty_mult_at.get(30),
        "difficulty_mult_at_end_a": difficulty_mult,
        "et_founder_s_at_end_a": et_founder_at_end,
        "truncated": trunc_rule is not None,
        "trunc_rule": trunc_rule,
        "trunc_rejected_dt_s": trunc_rejected_dt,
        "phase_b_blocks_to_recovery": blocks_b,
        "phase_b_wall_to_recovery_s": wall_b if blocks_b is not None else None,
    }


# ---------------------------------------------------------------------------
# 慢方向：持续 +180 秒（E 组）
# ---------------------------------------------------------------------------
def sim_slow_trial(
    seed_i: int,
    monotonic: bool = False,
    ftl_s: float = FTL_CURRENT_S,
    lag_cap_s: float | None = None,
    max_blocks: int = 100,
    claimed: float = 180.0,
) -> dict:
    rng = random.Random(seed_i)
    window: list[float] = [30.0] * 60
    ts_hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    target = TARGET_INITIAL
    wall = 0.0
    accepted = 0
    trunc_rule: str | None = None
    lead_at_10: float | None = None
    lead_at_41: float | None = None
    lead_final: float | None = None
    difficulty_mult_at: dict[int, float] = {}
    for j in range(1, max_blocks + 1):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        real_time = wall + dt
        ts = tip_ts + claimed
        rule = _check_ts(
            ts, tip_ts, ts_hist[-MTP_N:], real_time,
            monotonic, ftl_s, lag_cap_s,
        )
        if rule is not None:
            trunc_rule = rule
            lead_final = tip_ts - wall  # 截停前 tip 的领先（被拒块不计）
            break
        wall = real_time
        tip_ts = ts
        ts_hist.append(ts)
        window.append(claimed)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
        accepted = j
        lead_final = tip_ts - wall
        if j == 10:
            lead_at_10 = lead_final
            difficulty_mult_at[10] = TARGET_INITIAL / target
        if j == 41:
            lead_at_41 = lead_final
            difficulty_mult_at[41] = TARGET_INITIAL / target
        if j in (60, 100):
            difficulty_mult_at[j] = TARGET_INITIAL / target
    wait_to_resume_s = None
    if trunc_rule is not None and lead_final is not None:
        # 截停后攻击者要等多久才能再发一块 +180 秒块而不触发 FTL：
        # 下一块的领先 = lead_final + 180 - 已等待时间，须 <= ftl_s，
        # 故等待 = lead_final + 180 - ftl_s（下一块的真实耗时 ~0.15 秒可忽略）。
        wait_to_resume_s = lead_final + claimed - ftl_s
    return {
        "accepted_blocks_before_first_stop": accepted,
        "truncated": trunc_rule is not None,
        "trunc_rule": trunc_rule,
        "lead_at_block_10_s": lead_at_10,
        "lead_at_block_41_s": lead_at_41,
        "lead_final_s": lead_final,
        "wait_to_resume_s": wait_to_resume_s,
        "difficulty_mult_at_end": TARGET_INITIAL / target,
        "target_ratio_to_initial_at_end": target / TARGET_INITIAL,
        "difficulty_mult_at_block_10": difficulty_mult_at.get(10),
        "difficulty_mult_at_block_41": difficulty_mult_at.get(41),
        "difficulty_mult_at_block_60": difficulty_mult_at.get(60),
        "difficulty_mult_at_block_100": difficulty_mult_at.get(100),
        "wall_s": wall,
    }


# ---------------------------------------------------------------------------
# 快慢交替 time-warp（F 组）
# 奇块 ts += 180；偶块 ts 置回 real_time + 1（倒退块，LWMA s_i 为负→钳 1）。
# ---------------------------------------------------------------------------
def sim_alt_trial(
    seed_i: int,
    monotonic: bool = False,
    ftl_s: float = FTL_CURRENT_S,
    max_blocks: int = 60,
) -> dict:
    rng = random.Random(seed_i)
    window: list[float] = [30.0] * 60
    ts_hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    target = TARGET_INITIAL
    wall = 0.0
    accepted = 0
    trunc_rule: str | None = None
    trunc_block: int | None = None
    backward_blocks_seen = 0
    for j in range(1, max_blocks + 1):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        real_time = wall + dt
        if j % 2 == 1:
            ts = tip_ts + 180.0
            claimed_s = 180.0
        else:
            ts = real_time + 1.0
            claimed_s = ts - tip_ts  # 负数，LWMA 钳到 1 秒
            backward_blocks_seen += 1
        rule = _check_ts(
            ts, tip_ts, ts_hist[-MTP_N:], real_time,
            monotonic, ftl_s, None,
        )
        if rule is not None:
            trunc_rule = rule
            trunc_block = j
            break
        wall = real_time
        tip_ts = ts
        ts_hist.append(ts)
        window.append(claimed_s)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
        accepted = j
    return {
        "accepted_blocks": accepted,
        "truncated": trunc_rule is not None,
        "trunc_rule": trunc_rule,
        "trunc_block": trunc_block,
        "backward_blocks_accepted": backward_blocks_seen if trunc_rule is None else backward_blocks_seen - 1,
        "difficulty_mult_at_end": TARGET_INITIAL / target,
        "target_ratio_to_initial_at_end": target / TARGET_INITIAL,
        "lead_final_s": tip_ts - wall,
        "wall_s": wall,
    }


# ---------------------------------------------------------------------------
# 稳态误伤（K 组）
# ---------------------------------------------------------------------------
def sim_steady_ts_trial(
    seed_i: int,
    sigma: float,
    monotonic: bool = False,
    lag_cap_s: float | None = None,
    blocks: int = 300,
    max_attempts: int = 1500,
) -> dict:
    rng = random.Random(seed_i)
    drng = random.Random(seed_i + DELTA_SEED_GAP)
    target_eq = int((2**256 / H_TOTAL_SA) / TARGET_TIME_SECONDS)
    window: list[float] = [30.0] * 60
    ts_hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    target = target_eq
    wall = 0.0
    ets: list[float] = []
    dts_accepted: list[float] = []
    cw = 0
    attempts = 0
    rejected = 0
    rejected_by_rule: dict[str, int] = {}
    accepted = 0
    while accepted < blocks and attempts < max_attempts:
        attempts += 1
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        real_time = wall + dt
        delta = drng.gauss(0.0, sigma)
        ts = real_time + delta
        rule = _check_ts(
            ts, tip_ts, ts_hist[-MTP_N:], real_time,
            monotonic, FTL_CURRENT_S, lag_cap_s,
        )
        if rule is not None:
            # 被拒：不进窗口、不计 chainwork；真实时间照常推进。
            rejected += 1
            rejected_by_rule[rule] = rejected_by_rule.get(rule, 0) + 1
            wall = real_time
            continue
        wall = real_time
        tip_ts = ts
        ts_hist.append(ts)
        dts_accepted.append(dt)
        cw += work_of_target(target)
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
        ets.append(expected_block_time(target, H_TOTAL_SA))
        accepted += 1
    return {
        "accepted_blocks": accepted,
        "attempts": attempts,
        "rejected_blocks": rejected,
        "rejection_rate": (rejected / attempts) if attempts else None,
        "rejected_by_rule": rejected_by_rule,
        "et_median_s": statistics.median(ets) if ets else None,
        "et_mean_s": statistics.mean(ets) if ets else None,
        "realized_dt_median_s": statistics.median(dts_accepted) if dts_accepted else None,
        "realized_dt_mean_s": statistics.mean(dts_accepted) if dts_accepted else None,
        "chainwork_rate_vs_hashrate": ((cw / wall) / H_TOTAL_SA) if wall else None,
        "wall_s": wall,
    }


# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------
def _summarize_fast(rows: list[dict]) -> dict:
    def s(key, cast=float):
        vals = [cast(r[key]) for r in rows if r.get(key) is not None]
        return summarize(vals)

    b_wall = [r["phase_b_wall_to_recovery_s"] for r in rows]
    return {
        "trials": len(rows),
        "phase_a_wall_s": s("phase_a_wall_s"),
        "phase_a_accepted_blocks": s("phase_a_accepted_blocks"),
        "extra_blocks_vs_honest_expected": s("extra_blocks_vs_honest_expected"),
        "chainwork_ratio_att_over_hon_expected": s("chainwork_ratio_att_over_hon_expected"),
        "difficulty_mult_at_attack_block_10": s("difficulty_mult_at_attack_block_10"),
        "difficulty_mult_at_attack_block_15": s("difficulty_mult_at_attack_block_15"),
        "difficulty_mult_at_attack_block_20": s("difficulty_mult_at_attack_block_20"),
        "difficulty_mult_at_attack_block_30": s("difficulty_mult_at_attack_block_30"),
        "difficulty_mult_at_end_a": s("difficulty_mult_at_end_a"),
        "et_founder_s_at_end_a": s("et_founder_s_at_end_a"),
        "truncated_trials": sum(1 for r in rows if r["truncated"]),
        "trunc_rule_counts": _count_rules(rows),
        "trunc_rejected_dt_s": s("trunc_rejected_dt_s"),
        "phase_b_blocks_to_recovery": s("phase_b_blocks_to_recovery"),
        "phase_b_wall_to_recovery_s": summarize([x for x in b_wall if x is not None]),
        "phase_b_wall_to_recovery_years_median": (
            (statistics.median([x for x in b_wall if x is not None]) / 31_557_600)
            if any(x is not None for x in b_wall) else None
        ),
        "phase_b_never_within_300_trials": sum(
            1 for r in rows if r["phase_b_blocks_to_recovery"] is None
        ),
    }


def _count_rules(rows: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for r in rows:
        if r.get("trunc_rule"):
            counts[r["trunc_rule"]] = counts.get(r["trunc_rule"], 0) + 1
    return counts


def _summarize_slow(rows: list[dict]) -> dict:
    def s(key):
        vals = [r[key] for r in rows if r.get(key) is not None]
        return summarize([float(v) for v in vals])

    return {
        "trials": len(rows),
        "accepted_blocks_before_first_stop": s("accepted_blocks_before_first_stop"),
        "truncated_trials": sum(1 for r in rows if r["truncated"]),
        "trunc_rule_counts": _count_rules(rows),
        "lead_at_block_10_s": s("lead_at_block_10_s"),
        "lead_at_block_41_s": s("lead_at_block_41_s"),
        "lead_final_s": s("lead_final_s"),
        "wait_to_resume_s": s("wait_to_resume_s"),
        "difficulty_mult_at_end": s("difficulty_mult_at_end"),
        "difficulty_mult_at_block_10": s("difficulty_mult_at_block_10"),
        "difficulty_mult_at_block_41": s("difficulty_mult_at_block_41"),
        "difficulty_mult_at_block_60": s("difficulty_mult_at_block_60"),
        "wall_s": s("wall_s"),
    }


def _summarize_alt(rows: list[dict]) -> dict:
    def s(key):
        vals = [r[key] for r in rows if r.get(key) is not None]
        return summarize([float(v) for v in vals])

    return {
        "trials": len(rows),
        "accepted_blocks": s("accepted_blocks"),
        "truncated_trials": sum(1 for r in rows if r["truncated"]),
        "trunc_rule_counts": _count_rules(rows),
        "trunc_block": s("trunc_block"),
        "difficulty_mult_at_end": s("difficulty_mult_at_end"),
        "target_ratio_to_initial_at_end": s("target_ratio_to_initial_at_end"),
        "lead_final_s": s("lead_final_s"),
        "wall_s": s("wall_s"),
    }


def _paired_rel_diff(base_rows: list[dict], rule_rows: list[dict], key: str) -> dict:
    diffs = []
    for b, r in zip(base_rows, rule_rows):
        bv, rv = b.get(key), r.get(key)
        if bv is None or rv is None or bv == 0:
            continue
        diffs.append((rv - bv) / bv)
    return summarize(diffs)


def run_fast_arm(label, trials, **kw) -> tuple[dict, list[dict]]:
    rows = [
        sim_fast_trial2(trial_seed(SEED_OFFSET_TS, i), **kw)
        for i in range(trials)
    ]
    return _summarize_fast(rows), rows


def run_slow_arm(trials, **kw) -> tuple[dict, list[dict]]:
    rows = [sim_slow_trial(trial_seed(SEED_OFFSET_TS, i), **kw) for i in range(trials)]
    return _summarize_slow(rows), rows


def run_alt_arm(trials, **kw) -> tuple[dict, list[dict]]:
    rows = [sim_alt_trial(trial_seed(SEED_OFFSET_TS, i), **kw) for i in range(trials)]
    return _summarize_alt(rows), rows


def run_steady_arm(trials, sigma, **kw) -> tuple[dict, list[dict]]:
    rows = [
        sim_steady_ts_trial(trial_seed(SEED_OFFSET_TS, i), sigma, **kw)
        for i in range(trials)
    ]
    summ = {
        "trials": len(rows),
        "params": {"sigma_s": sigma, **{k: v for k, v in kw.items()}},
        "rejection_rate": summarize([r["rejection_rate"] for r in rows]),
        "rejected_blocks_total": sum(r["rejected_blocks"] for r in rows),
        "attempts_total": sum(r["attempts"] for r in rows),
        "pooled_rejection_rate": (
            sum(r["rejected_blocks"] for r in rows) / sum(r["attempts"] for r in rows)
        ),
        "rejected_by_rule_pooled": _pool_reject_rules(rows),
        "et_median_s": summarize([r["et_median_s"] for r in rows]),
        "et_mean_s": summarize([r["et_mean_s"] for r in rows]),
        "realized_dt_median_s": summarize([r["realized_dt_median_s"] for r in rows]),
        "realized_dt_mean_s": summarize([r["realized_dt_mean_s"] for r in rows]),
        "chainwork_rate_vs_hashrate": summarize(
            [r["chainwork_rate_vs_hashrate"] for r in rows]
        ),
    }
    return summ, rows


def _pool_reject_rules(rows: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for r in rows:
        for k, v in r["rejected_by_rule"].items():
            counts[k] = counts.get(k, 0) + v
    return counts


FAST_ARMS = [
    ("sc2_0_baseline_current", dict()),
    ("sc2_a_monotonic", dict(monotonic=True)),
    ("sc2_b_ftl30min", dict(ftl_s=FTL_TIGHT_S)),
    ("sc2_c_mono_ftl30min", dict(monotonic=True, ftl_s=FTL_TIGHT_S)),
    ("sc2_d1_lag15min", dict(lag_cap_s=900.0)),
    ("sc2_d1_lag30min", dict(lag_cap_s=1800.0)),
    ("sc2_d1_lag60min", dict(lag_cap_s=3600.0)),
]

SLOW_ARMS = [
    ("e_none_current_ftl2h", dict()),
    ("e_a_monotonic", dict(monotonic=True)),
    ("e_b_ftl30min", dict(ftl_s=FTL_TIGHT_S)),
    ("e_c_mono_ftl30min", dict(monotonic=True, ftl_s=FTL_TIGHT_S)),
]

ALT_ARMS = [
    ("f_none_current_ftl2h", dict()),
    ("f_a_monotonic", dict(monotonic=True)),
]

AMP_ARMS = [
    ("g_claimed_5s", dict(claimed=5.0)),
    ("g_claimed_10s", dict(claimed=10.0)),
    ("g_claimed_15s", dict(claimed=15.0)),
]

SIGMAS = [0.05, 1.0, 2.0, 5.0]


def build(trials: int = TRIALS, groups: str = "all") -> dict:
    out: dict = {
        "schema_version": 1,
        "scenario": "S-C-timestamp-protection-sim-SC2",
        "seed": SEED,
        "seed_offset": SEED_OFFSET_TS,
        "trials": trials,
        "engine": {
            "module": "qam_node.difficulty.monte_carlo.sa_timestamp_sim",
            "functions": [
                "sim_fast_trial2", "sim_slow_trial", "sim_alt_trial",
                "sim_steady_ts_trial", "lwma_tavg_p", "lwma_step_p",
            ],
            "random_source": (
                "paired：每试验 i 各臂共用 Random(SEED + 19*1_000_000 + i) 作 dt 流；"
                "K 组另用 Random(同一试验种子 + 777_000_000) 作时钟偏差 δ 流。"
            ),
            "baseline_reference": {
                "source": "sa-ablation-20261209-g3.json（种子 20261208，偏移 12，1,000 次）",
                "arm": "up2_N60_current",
                "difficulty_mult_at_end_a_median": 2634059.736022204,
                "extra_blocks_median": -85906.5035349709,
                "chainwork_ratio_median": 1.1477397860833367,
                "phase_b_wall_median_s": 1867485742.3583746,
                "phase_b_wall_median_years": 59.18,
                "note": "S-C2-0 用新偏移 19，是同一数据生成过程的新样本："
                "确定性量（难度倍数）须逐数一致，随机量（墙钟中位数等）"
                "只要求在抽样噪声内一致，不要求字节相同。",
            },
        },
        "definitions": {
            "truncation": "被时间戳规则拒收的块即截停攻击，记录截停块数与当时难度，不静默跳过",
            "premined_lead_blocks": "慢方向：FTL 首次拒收前已接受的块数（脉冲长度）",
            "rejection_rate_steady": "稳态：被拒块数 / 尝试块数（已接受+被拒）；被拒块不进窗口、不计 chainwork",
            "paired_diff": "K 组偏移判据：同一试验 i 基线臂与规则臂逐试验相对差 (rule-base)/base",
        },
    }
    if groups in ("fast", "all"):
        fast = {}
        for label, kw in FAST_ARMS:
            summ, _ = run_fast_arm(label, trials, **kw)
            fast[label] = {"params": {"lwma_window_n": 60, "up_mult": 2, "down_mult": 2,
                                       "solve_time_clamp_s": [1, 180], **kw},
                           **summ}
            print(f"  fast {label}: 接受 {summ['phase_a_accepted_blocks']['median']:.0f} 块，"
                  f"难度 {summ['difficulty_mult_at_end_a']['median']:.3g}，"
                  f"恢复中位数 {summ['phase_b_wall_to_recovery_s']['median']:.0f}s，"
                  f"截停 {summ['truncated_trials']} 试验", flush=True)
        out["fast_direction"] = fast
    if groups in ("slow", "all"):
        slow = {}
        for label, kw in SLOW_ARMS:
            summ, _ = run_slow_arm(trials, **kw)
            slow[label] = {"params": {"claimed_s": 180.0, "max_blocks": 100, **kw}, **summ}
            print(f"  slow {label}: 接受 {summ['accepted_blocks_before_first_stop']['median']:.0f} 块，"
                  f"截停 {summ['truncated_trials']} 试验", flush=True)
        out["slow_direction"] = slow
    if groups in ("alt", "all"):
        alt = {}
        for label, kw in ALT_ARMS:
            summ, _ = run_alt_arm(trials, **kw)
            alt[label] = {"params": {"max_blocks": 60, **kw}, **summ}
            print(f"  alt {label}: 接受 {summ['accepted_blocks']['median']:.0f} 块，"
                  f"截停 {summ['truncated_trials']} 试验", flush=True)
        # 参考臂：持续慢攻击、无 FTL、无新规则、60 块（难度路径对照）。
        ref_rows = [
            sim_slow_trial(trial_seed(SEED_OFFSET_TS, i), ftl_s=float("inf"), max_blocks=60)
            for i in range(trials)
        ]
        ref_summ, _ = _summarize_slow(ref_rows), ref_rows
        alt["slow_ref_noftl_60"] = {
            "params": {"claimed_s": 180.0, "max_blocks": 60, "ftl_s": None,
                       "note": "参考臂：持续慢攻击且无 FTL，仅用于对照交替模式同块数难度路径"},
            **ref_summ,
        }
        print(f"  alt slow_ref_noftl_60: 接受 {ref_summ['accepted_blocks_before_first_stop']['median']:.0f} 块", flush=True)
        out["alternating_timewarp"] = alt
    if groups in ("amp", "all"):
        amp = {}
        for label, kw in AMP_ARMS:
            summ, _ = run_fast_arm(label, trials, **kw)
            amp[label] = {"params": {"lwma_window_n": 60, "up_mult": 2, "down_mult": 2,
                                      "solve_time_clamp_s": [1, 180], **kw},
                          **summ}
            print(f"  amp {label}: 难度 {summ['difficulty_mult_at_end_a']['median']:.3g}，"
                  f"恢复中位数 {summ['phase_b_wall_to_recovery_s']['median']:.0f}s", flush=True)
        out["amplitude_sweep"] = amp
    if groups in ("k", "all"):
        steady: dict = {}
        for sigma in SIGMAS:
            base_summ, base_rows = run_steady_arm(trials, sigma)
            steady[f"k_base_sigma{sigma}"] = base_summ
            for rule_label, kw in [
                ("a_monotonic", dict(monotonic=True)),
                ("d1_lag30min", dict(lag_cap_s=1800.0)),
            ]:
                summ, rows = run_steady_arm(trials, sigma, **kw)
                summ["paired_rel_diff_vs_base_same_sigma"] = {
                    "et_mean_s": _paired_rel_diff(base_rows, rows, "et_mean_s"),
                    "et_median_s": _paired_rel_diff(base_rows, rows, "et_median_s"),
                    "realized_dt_mean_s": _paired_rel_diff(base_rows, rows, "realized_dt_mean_s"),
                    "realized_dt_median_s": _paired_rel_diff(base_rows, rows, "realized_dt_median_s"),
                    "chainwork_rate_vs_hashrate": _paired_rel_diff(
                        base_rows, rows, "chainwork_rate_vs_hashrate"),
                }
                steady[f"k_{rule_label}_sigma{sigma}"] = summ
            print(f"  K sigma={sigma}: 基线拒率 {base_summ['pooled_rejection_rate']:.5f}，"
                  f"(a) {steady[f'k_a_monotonic_sigma{sigma}']['pooled_rejection_rate']:.5f}，"
                  f"(d1) {steady[f'k_d1_lag30min_sigma{sigma}']['pooled_rejection_rate']:.5f}",
                  flush=True)
        out["steady_misfire"] = steady
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S-C 时间戳防护仿真 第二段")
    parser.add_argument("--group", choices=["fast", "slow", "alt", "amp", "k", "all"],
                        default="all")
    parser.add_argument("--trials", type=int, default=TRIALS)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--smoke", action="store_true",
                        help="冒烟：允许 <1000 次试验（仅调试，正式结果不用）")
    args = parser.parse_args(argv)
    if args.trials < 1000 and not args.smoke:
        print(f"拒绝：试验次数 {args.trials} < F246 下限 1,000 次/场景。", file=sys.stderr)
        return 2
    if args.seed != SEED:
        print(f"拒绝：种子须为 {SEED}，不接受 {args.seed}。", file=sys.stderr)
        return 2
    d = build(args.trials, args.group)
    out = HERE / "sa-timestamp-sim-20261209.json"
    if args.smoke:
        out = HERE / "sa-timestamp-sim-smoke.json"
    out.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"-> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
