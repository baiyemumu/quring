#!/usr/bin/env python3
"""S-C 时间戳防护仿真 · 第三段：验证节点时钟偏移（2026-12-09）。

只做仿真，不改草案、不改节点代码、不动服务器、不跑 Tamarin。
只读现有引擎：绝不修改 simulate.py、sa_ablation_sim.py、sa_timestamp_sim.py、
任何已有结果 JSON。本文件新增时钟偏移试验函数，LWMA 递推与时间戳检查
复用既有实现（lwma_tavg_p / lwma_step_p / _check_ts）。

种子：SEED=20261208；新偏移 20（已用：G1 10、G2 11、G3 12、G4 13、G5 14、
G6 15、临界阻尼 16、复现 18、S-C 19）；每组 1,000 次；配对随机流：
同一试验 i 各臂共用 Random(SEED + 20*1_000_000 + i) 作 dt 流；
时钟偏差 δ 流另用 Random(同一试验种子 + 777_000_000)，与 S-C 同口径。

符号方向（写代码前先钉死，错了整个仿真白跑）：
- (d1)：validator_time - ts > X 才拒收。验证节点时钟慢
  （validator_time = 真实时间 - Δ，Δ>0 为慢的量）时，
  validator_time - ts ≈ -Δ < 0，(d1) 永不触发；
  验证节点时钟快（validator_time = 真实时间 + Δ）时，
  validator_time - ts ≈ Δ - δ，Δ > X 即触发。
  —— (d1) 咬的是时钟快的验证节点，不是慢的。
- (b) FTL：ts - validator_time > 1800 才拒收。慢节点：
  ts - validator_time ≈ Δ + δ，Δ > 1800 即触发；快节点：
  ts - validator_time ≈ -Δ + δ < 0，永不触发。
  —— (b) 咬的是时钟慢的验证节点，不是快的。
- 慢节点被 (d1) 排除的是它自己出的块（正确时钟节点审它的块时，
  validator_time - ts ≈ Δ），不是它验证别人的块。
  任务书的前提“慢 16 分钟以上自分区”方向是反的，以实测为准。

三组仿真：
1. offset（单节点偏移）：先按 K 组口径生成一条诚实主链（300 个已接受块，
   正确时钟节点验收，MTP/FTL 已通过），再把整条链逐块重放到偏移节点
   的检查里。MTP 是时钟无关的（同一条历史、同一批 ts），主链上已通过
   的块在偏移节点处 MTP 同样通过，所以偏移节点的拒收只可能来自
   FTL/(d1) 两个时钟相关检查。首个拒收 = 分区（该节点收不到后续块，
   因为后续块的父块就是它拒掉的那块）；分区后继续重放，统计“检查本
   身是否还继续拒收”（诊断量：若后续块大量通过检查，说明分区只靠父
   块链接维持，不靠规则本身持续拒收）。
2. slowminer（慢矿工的块被正确节点审）：3a 孤块——主链第 150 块后插入
   一个慢矿工出的块（ts = 真实时间 - Δ + δ），用主链历史审；
   3b 分叉链两档——(i) 从主链 tip 起链（现实口径）：第 1 块即按主链
   历史审；(ii) 自有历史（反事实口径）：先验地给定 11 个慢时间戳
   历史，再按该链自己的历史审后续块，隔离 (d1) 的边际作用。
3. network（网络级）：两条链竞争泊松过程。正确组算力 (1-f)·H_TOTAL_SA，
   偏移组算力 f·H_TOTAL_SA；每步两条链各抽一个 Exp(E[T]) 到达时间，
   先到者出块（出在自己组的 tip 上）；两组各自按自己的时钟验证，
   只有父块等于本组 tip 时才可能接受。分裂定义：窗口结束时偏移组
   tip 与正确组 tip 不同，且偏移组在分叉后自己的链至少推进了 1 块
   （存在一条活的侧链）；只分叉不推进记为“分区但侧链未活”。
   校准臂：主链到 150 块时把偏移组时钟拨正，此后每步若主链工作量
   更大则偏移组采纳主链 tip（重组），记录合流时的主链高度。

用法（在 qam-node/ 仓库根目录下）::

    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.sa_timestamp_clock_offset_sim --group all
    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.sa_timestamp_clock_offset_sim --group offset --trials 1000

结果写到本目录 sa-timestamp-clock-offset-20261209.json，不含 wall-clock 时间戳。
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

from qam_node.difficulty.monte_carlo.sa_ablation_sim import (
    H_TOTAL_SA,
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
from qam_node.difficulty.monte_carlo.sa_timestamp_sim import (
    DELTA_SEED_GAP,
    FTL_CURRENT_S,
    FTL_TIGHT_S,
    MTP_N,
    _check_ts,
)

HERE = Path(__file__).resolve().parent
SEED_OFFSET_CO = 20
SIGMA_S = 1.0  # 诚实矿工时间戳偏差 δ ~ N(0, 1 秒)，与 S-C K 组 σ=1 档同口径
MAIN_BLOCKS = 300
MAX_ATTEMPTS_GEN = 1500

LAG_X15_S = 900.0
LAG_X30_S = 1800.0

# 偏移档位（秒）：0、5、10、15、16、20、30、60 分钟
OFFSET_MAGS_S = [0, 300, 600, 900, 960, 1200, 1800, 3600]

RULE_ARMS = [
    ("current", dict(ftl_s=FTL_CURRENT_S, lag_cap_s=None)),
    ("d1_x15", dict(ftl_s=FTL_CURRENT_S, lag_cap_s=LAG_X15_S)),
    ("d1_x15_b", dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S)),
]


def _phi(x: float) -> float:
    return 0.5 * (1.0 + math.erf(x / math.sqrt(2.0)))


def analytic_p_block(delta_s: float, ftl_s: float, lag_cap_s: float | None,
                     sigma: float = SIGMA_S) -> float:
    """单块被时钟相关检查拒收的解析概率（δ ~ N(0, σ)；MTP 已通过，不计）。

    P(lag_d1) = P(δ < Δ - X) = Φ((Δ - X)/σ)；
    P(ftl) = P(δ > FTL + Δ) = 1 - Φ((FTL + Δ)/σ)。
    两者互斥（lag 要 δ 很小、ftl 要 δ 很大），直接相加。
    """
    p = 0.0
    if lag_cap_s is not None:
        p += _phi((delta_s - lag_cap_s) / sigma)
    p += 1.0 - _phi((ftl_s + delta_s) / sigma)
    return min(max(p, 0.0), 1.0)


def _count_rules(rows: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for r in rows:
        if r.get("first_reject_rule"):
            counts[r["first_reject_rule"]] = counts.get(r["first_reject_rule"], 0) + 1
    return counts


# ---------------------------------------------------------------------------
# 主链生成（K 组口径，正确时钟验收；返回已接受块的 (real_time, ts, target, work)）
# ---------------------------------------------------------------------------
def gen_honest_chain(seed_i: int, blocks: int = MAIN_BLOCKS,
                     sigma: float = SIGMA_S) -> dict:
    rng = random.Random(seed_i)
    drng = random.Random(seed_i + DELTA_SEED_GAP)
    target_eq = int((2**256 / H_TOTAL_SA) / TARGET_TIME_SECONDS)
    window: list[float] = [30.0] * 60
    ts_hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    target = target_eq
    wall = 0.0
    chain: list[tuple[float, float, int, int]] = []
    attempts = 0
    rejected = 0
    while len(chain) < blocks and attempts < MAX_ATTEMPTS_GEN:
        attempts += 1
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        real_time = wall + dt
        delta = drng.gauss(0.0, sigma)
        ts = real_time + delta
        rule = _check_ts(ts, tip_ts, ts_hist[-MTP_N:], real_time,
                         False, FTL_CURRENT_S, None)
        if rule is not None:
            rejected += 1
            wall = real_time
            continue
        wall = real_time
        work = work_of_target(target)
        chain.append((real_time, ts, target, work))
        tip_ts = ts
        ts_hist.append(ts)
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
    return {
        "chain": chain,
        "attempts": attempts,
        "rejected_during_gen": rejected,
        "wall_s": wall,
        "blocks": len(chain),
    }


# ---------------------------------------------------------------------------
# 第 1 组：单节点偏移重放
# ---------------------------------------------------------------------------
def replay_offset_trial(chain: list[tuple[float, float, int, int]],
                        delta_s: float, ftl_s: float,
                        lag_cap_s: float | None) -> dict:
    hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    first_reject_idx: int | None = None
    first_rule: str | None = None
    rejected_all = 0
    accepted_cw = 0
    accepted_wall: float | None = None
    post_pass = 0
    post_total = 0
    for idx, (real_time, ts, _target, work) in enumerate(chain):
        vt = real_time + delta_s
        rule = _check_ts(ts, tip_ts, hist[-MTP_N:], vt, False, ftl_s, lag_cap_s)
        if rule is not None:
            rejected_all += 1
        if first_reject_idx is None:
            if rule is not None:
                first_reject_idx = idx
                first_rule = rule
            else:
                tip_ts = ts
                hist.append(ts)
                accepted_cw += work
                accepted_wall = real_time
        else:
            post_total += 1
            if rule is None:
                post_pass += 1
    accepted = first_reject_idx if first_reject_idx is not None else len(chain)
    if accepted_wall is None or accepted_wall == 0:
        cw_rate = 0.0
    else:
        cw_rate = (accepted_cw / accepted_wall) / H_TOTAL_SA
    return {
        "partitioned": first_reject_idx is not None,
        "first_reject_block": (first_reject_idx + 1) if first_reject_idx is not None else None,
        "first_reject_rule": first_rule,
        "accepted_blocks_before_partition": accepted,
        "rejected_blocks_all": rejected_all,
        "rejection_rate_all": rejected_all / len(chain) if chain else None,
        "post_partition_pass_rate": (post_pass / post_total) if post_total else None,
        "post_partition_blocks": post_total,
        "chainwork_rate_vs_hashrate": cw_rate,
        "accepted_chainwork": accepted_cw,
    }


def _summarize_offset(rows: list[dict], delta_s: float, ftl_s: float,
                      lag_cap_s: float | None) -> dict:
    def s(key):
        vals = [r[key] for r in rows if r.get(key) is not None]
        return summarize([float(v) for v in vals])

    part = [r for r in rows if r["partitioned"]]
    p_block = analytic_p_block(delta_s, ftl_s, lag_cap_s)
    return {
        "trials": len(rows),
        "partitioned_trials": len(part),
        "partition_rate": len(part) / len(rows) if rows else None,
        "first_reject_block": s("first_reject_block"),
        "first_reject_rule_counts": _count_rules(rows),
        "accepted_blocks_before_partition": s("accepted_blocks_before_partition"),
        "rejection_rate_all_pooled": (
            sum(r["rejected_blocks_all"] for r in rows) / (300 * len(rows))
        ),
        "rejection_rate_all_per_trial": s("rejection_rate_all"),
        "post_partition_pass_rate": s("post_partition_pass_rate"),
        "chainwork_rate_vs_hashrate": s("chainwork_rate_vs_hashrate"),
        "analytic_p_block_reject": p_block,
        "analytic_expected_first_reject_block": (1.0 / p_block) if p_block > 0 else None,
    }


def run_offset_arm(chains: list[dict], delta_s: float, **kw) -> tuple[dict, list[dict]]:
    rows = [replay_offset_trial(c["chain"], delta_s, **kw) for c in chains]
    return _summarize_offset(rows, delta_s, kw["ftl_s"], kw.get("lag_cap_s")), rows


def _paired_rel_diff(base_rows: list[dict], rule_rows: list[dict], key: str) -> dict:
    diffs = []
    for b, r in zip(base_rows, rule_rows):
        bv, rv = b.get(key), r.get(key)
        if bv is None or rv is None or bv == 0:
            continue
        diffs.append((rv - bv) / bv)
    return summarize(diffs)


# ---------------------------------------------------------------------------
# 第 2 组：慢矿工的块被正确时钟节点审
#   3a 孤块：主链第 150 块后插入一个慢矿工块，用主链历史审。
#   3b 分叉链：慢矿工连续出 60 块成链，用该链自己的历史审。
# ---------------------------------------------------------------------------
def sim_slowminer_isolated_trial(chain: list[tuple[float, float, int, int]],
                                 seed_i: int, delta_mag_s: float,
                                 ftl_s: float, lag_cap_s: float | None) -> dict:
    idx = 149  # 第 150 块（0-based 149）
    real_time_150, tip_ts = chain[idx][0], chain[idx][1]
    hist = [-1800.0 + 30.0 * k for k in range(60)] + [c[1] for c in chain[:150]]
    brng = random.Random(seed_i + 999_000_000)
    xrng = random.Random(seed_i + 888_000_000)
    dt = brng.expovariate(1.0 / TARGET_TIME_SECONDS)
    real_time = real_time_150 + dt
    delta = xrng.gauss(0.0, SIGMA_S)
    ts = real_time - delta_mag_s + delta
    rule = _check_ts(ts, tip_ts, hist[-MTP_N:], real_time, False, ftl_s, lag_cap_s)
    return {"rejected": rule is not None, "reject_rule": rule}


def sim_slowminer_fork_trial(seed_i: int, delta_mag_s: float,
                             ftl_s: float, lag_cap_s: float | None,
                             blocks: int = 60, preroll: int = 11,
                             sigma: float = SIGMA_S) -> dict:
    """慢矿工分叉链（反事实口径）：先验地给定一条已有 preroll 个慢时间戳
    历史的分叉链（相当于慢矿工已在 MTP 宽松窗口里起链），再由正确时钟
    节点按该链自己的历史审后续块，隔离 (d1) 对慢矿工块的边际作用。
    —— 现实路径里慢链第 1 块就被 MTP 拦在主链历史之外（见
    sim_slowminer_fork_from_main_tip），(d1) 根本轮不到；本函数只回答
    “若 MTP 不拦，(d1) 在哪一档才咬得住”。预置的 preroll 块不经过
    正确节点验收，是设定的初始条件，不是仿真结论。
    """
    rng = random.Random(seed_i)
    drng = random.Random(seed_i + DELTA_SEED_GAP)
    target_eq = int((2**256 / H_TOTAL_SA) / TARGET_TIME_SECONDS)
    window: list[float] = [30.0] * 60
    ts_hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    target = target_eq
    wall = 0.0
    for _ in range(preroll):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        wall += dt
        delta = drng.gauss(0.0, sigma)
        ts = wall - delta_mag_s + delta
        tip_ts = ts
        ts_hist.append(ts)
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
    accepted = 0
    trunc_rule: str | None = None
    for _ in range(blocks):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        real_time = wall + dt
        delta = drng.gauss(0.0, sigma)
        ts = real_time - delta_mag_s + delta
        rule = _check_ts(ts, tip_ts, ts_hist[-MTP_N:], real_time,
                         False, ftl_s, lag_cap_s)
        if rule is not None:
            trunc_rule = rule
            break
        wall = real_time
        tip_ts = ts
        ts_hist.append(ts)
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
        accepted += 1
    return {
        "preroll_blocks": preroll,
        "accepted_blocks_before_first_reject": accepted,
        "rejected": trunc_rule is not None,
        "first_reject_rule": trunc_rule,
        "first_block_rejected": trunc_rule is not None and accepted == 0,
    }


def sim_slowminer_fork_from_main_tip_trial(
        seed_i: int, delta_mag_s: float, ftl_s: float,
        lag_cap_s: float | None, blocks: int = 60,
        sigma: float = SIGMA_S) -> dict:
    """慢矿工分叉链（现实口径）：慢链从主链 tip 起链，第 1 块即由正确
    时钟节点按主链历史审。预期：Δ ≳ 200 秒时第 1 块即被 MTP 拒收，
    (d1) 轮不到——与 3a 孤块同一机制，只是换成连续起链的表述。
    """
    rng = random.Random(seed_i)
    drng = random.Random(seed_i + DELTA_SEED_GAP)
    target_eq = int((2**256 / H_TOTAL_SA) / TARGET_TIME_SECONDS)
    window: list[float] = [30.0] * 60
    ts_hist: list[float] = [-1800.0 + 30.0 * k for k in range(60)]
    tip_ts = 0.0
    target = target_eq
    wall = 0.0
    accepted = 0
    trunc_rule: str | None = None
    for _ in range(blocks):
        m = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / m)
        real_time = wall + dt
        delta = drng.gauss(0.0, sigma)
        ts = real_time - delta_mag_s + delta
        rule = _check_ts(ts, tip_ts, ts_hist[-MTP_N:], real_time,
                         False, ftl_s, lag_cap_s)
        if rule is not None:
            trunc_rule = rule
            break
        wall = real_time
        tip_ts = ts
        ts_hist.append(ts)
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg_p(window, 60, 1)
        target = lwma_step_p(t_avg, target, 2, 2)
        accepted += 1
    return {
        "accepted_blocks_before_first_reject": accepted,
        "rejected": trunc_rule is not None,
        "first_reject_rule": trunc_rule,
        "first_block_rejected": trunc_rule is not None and accepted == 0,
    }


# ---------------------------------------------------------------------------
# 第 3 组：网络级两条链竞争
# ---------------------------------------------------------------------------
def _new_chain_state(target_eq: int) -> dict:
    return {
        "tip_id": 0,
        "height": 0,
        "tip_ts": 0.0,
        "hist": [-1800.0 + 30.0 * k for k in range(60)],
        "window": [30.0] * 60,
        "target": target_eq,
        "cw": 0,
    }


def sim_network_trial(seed_i: int, frac_off: float, offset_s: float,
                      ftl_s: float, lag_cap_s: float | None,
                      calib_main_height: int | None = None,
                      main_target_blocks: int = MAIN_BLOCKS,
                      max_steps: int = 5000) -> dict:
    rng = random.Random(seed_i)
    drng = random.Random(seed_i + DELTA_SEED_GAP)
    target_eq = int((2**256 / H_TOTAL_SA) / TARGET_TIME_SECONDS)
    h_main = (1.0 - frac_off) * H_TOTAL_SA
    h_off = frac_off * H_TOTAL_SA
    main = _new_chain_state(target_eq)
    off = _new_chain_state(target_eq)
    merged = False
    off_offset_now = offset_s
    next_id = 1
    real_time = 0.0
    steps = 0
    diverged = False
    first_div_main_height: int | None = None
    off_height_at_div: int | None = None
    orphans = 0
    et_heights = [10, 30, 60, 120, 300]
    main_et_at: dict[int, float] = {}
    calib_done = False
    steps_at_calib: int | None = None
    rejoined = False
    rejoin_main_height: int | None = None
    rejoin_steps_after_calib: int | None = None
    first_asym: dict | None = None
    main_s180 = 0
    main_s1 = 0
    main_accepted_blocks = 0
    main_chain_mined_by_main = 0
    main_chain_mined_by_off = 0

    def eff_hash_main() -> float:
        return H_TOTAL_SA if merged else h_main

    while main["height"] < main_target_blocks and steps < max_steps:
        steps += 1
        # 校准事件：主链到指定高度时把偏移组时钟拨正。
        if (calib_main_height is not None and not calib_done
                and main["height"] >= calib_main_height):
            calib_done = True
            steps_at_calib = steps
            off_offset_now = 0.0
        # 校准后重组：主链工作量更大时偏移组采纳主链 tip。
        if calib_done and not merged and main["tip_id"] != off["tip_id"] \
                and main["cw"] > off["cw"]:
            off = main  # 同一对象：此后两组共享同一条链
            merged = True
            rejoined = True
            rejoin_main_height = main["height"]
            rejoin_steps_after_calib = steps - steps_at_calib \
                if steps_at_calib is not None else None
        m_main = expected_block_time(main["target"], h_main)
        m_off = expected_block_time(off["target"], h_off)
        if merged:
            # 合流后只有一条链、总算力 H_TOTAL_SA：只抽一次，
            # 不能再拿两个同分布指数取最小（会把出块率算成两倍）。
            dt = rng.expovariate(1.0 / expected_block_time(main["target"], H_TOTAL_SA))
            miner, miner_off = main, 0.0
        else:
            dt_main = rng.expovariate(1.0 / m_main)
            dt_off = rng.expovariate(1.0 / m_off)
            if dt_main <= dt_off:
                miner, dt, miner_off = main, dt_main, 0.0
            else:
                miner, dt, miner_off = off, dt_off, off_offset_now
        real_time += dt
        delta = drng.gauss(0.0, SIGMA_S)
        ts = real_time + miner_off + delta
        parent_id = miner["tip_id"]
        prev_tip_ts = miner["tip_ts"]
        miner_name = "main" if miner is main else "off"
        groups = [main] if merged else [main, off]
        group_offsets = [0.0] if merged else [0.0, off_offset_now]
        group_names = ["main"] if merged else ["main", "off"]
        both_could = (not merged and parent_id == main["tip_id"]
                      and parent_id == off["tip_id"])
        accepted_any = False
        outcomes: dict[str, tuple[bool | None, str | None]] = {}
        for grp, goff, gname in zip(groups, group_offsets, group_names):
            if parent_id != grp["tip_id"]:
                outcomes[gname] = (None, None)  # 父块不是本组 tip，接不了
                continue
            rule = _check_ts(ts, grp["tip_ts"], grp["hist"][-MTP_N:],
                             real_time + goff, False, ftl_s, lag_cap_s)
            if rule is not None:
                outcomes[gname] = (False, rule)
                continue
            work = work_of_target(grp["target"])
            grp["tip_id"] = next_id
            grp["height"] += 1
            grp["tip_ts"] = ts
            grp["hist"].append(ts)
            grp["cw"] += work
            s_i = ts - prev_tip_ts
            grp["window"].append(s_i)
            grp["window"].pop(0)
            t_avg = lwma_tavg_p(grp["window"], 60, 1)
            grp["target"] = lwma_step_p(t_avg, grp["target"], 2, 2)
            accepted_any = True
            outcomes[gname] = (True, None)
            if grp is main:
                main_accepted_blocks += 1
                if miner_name == "main":
                    main_chain_mined_by_main += 1
                else:
                    main_chain_mined_by_off += 1
                if s_i >= 180.0:
                    main_s180 += 1
                elif s_i <= 1.0:
                    main_s1 += 1
                if grp["height"] in et_heights \
                        and grp["height"] not in main_et_at:
                    main_et_at[grp["height"]] = expected_block_time(
                        grp["target"], eff_hash_main())
        next_id += 1
        if not accepted_any:
            orphans += 1
        # 首个规则层面的非对称接受：两组都能接（父块相同），但只有一组
        # 接受——这就是分叉的起点，记下是谁的块、谁接受、谁以哪条规则拒。
        if first_asym is None and both_could:
            acc = [g for g, (ok, _r) in outcomes.items() if ok is True]
            rej = [(g, r) for g, (ok, r) in outcomes.items() if ok is False]
            if len(acc) == 1 and len(rej) == 1:
                first_asym = {
                    "step": steps,
                    "miner": miner_name,
                    "miner_offset_s": miner_off,
                    "accepted_by": acc[0],
                    "rejected_by": rej[0][0],
                    "reject_rule": rej[0][1],
                    "main_height": main["height"],
                    "off_height": off["height"],
                }
        if not diverged and main["tip_id"] != off["tip_id"]:
            diverged = True
            first_div_main_height = main["height"]
            off_height_at_div = off["height"]
    off_height_final = off["height"]
    split = bool(diverged and off_height_final > (off_height_at_div or 0)
                 and main["tip_id"] != off["tip_id"])
    partitioned_stalled = bool(diverged and not split
                               and main["tip_id"] != off["tip_id"])
    return {
        "steps": steps,
        "wall_s": real_time,
        "main_height_final": main["height"],
        "off_height_final": off_height_final,
        "off_height_at_divergence": off_height_at_div,
        "first_divergence_main_height": first_div_main_height,
        "diverged": diverged,
        "split": split,
        "partitioned_stalled_no_sidechain": partitioned_stalled,
        "off_chainwork_ratio_to_main": (
            (off["cw"] / main["cw"]) if main["cw"] else None),
        "main_et_at_heights": main_et_at,
        "main_et_final_s": expected_block_time(main["target"], eff_hash_main()),
        "off_et_final_s": expected_block_time(off["target"], h_off),
        "orphaned_blocks": orphans,
        "first_asym": first_asym,
        "main_s180_blocks": main_s180,
        "main_s1_blocks": main_s1,
        "main_accepted_blocks": main_accepted_blocks,
        "main_s180_frac": (main_s180 / main_accepted_blocks) if main_accepted_blocks else None,
        "main_s1_frac": (main_s1 / main_accepted_blocks) if main_accepted_blocks else None,
        "main_chain_mined_by_main": main_chain_mined_by_main,
        "main_chain_mined_by_off": main_chain_mined_by_off,
        "main_chain_miner_main_frac": (
            (main_chain_mined_by_main / main_accepted_blocks)
            if main_accepted_blocks else None),
        "calibrated": calib_done,
        "rejoined": rejoined if calib_done else None,
        "rejoin_main_height": rejoin_main_height,
        "rejoin_steps_after_calib": rejoin_steps_after_calib,
        "persistent_split_at_end": bool(
            calib_done and diverged and not rejoined
            and main["tip_id"] != off["tip_id"]),
        "capped": steps >= max_steps and main["height"] < main_target_blocks,
    }


def _count_first_asym(rows: list[dict], key: str) -> dict:
    counts: dict[str, int] = {}
    for r in rows:
        fa = r.get("first_asym")
        if fa is not None and fa.get(key) is not None:
            v = str(fa[key])
            counts[v] = counts.get(v, 0) + 1
    return counts


def _summarize_network(rows: list[dict]) -> dict:
    def s(key):
        vals = [r[key] for r in rows if r.get(key) is not None]
        return summarize([float(v) for v in vals])

    et_at: dict[str, dict] = {}
    for h in (10, 30, 60, 120, 300):
        vals = [r["main_et_at_heights"].get(h) for r in rows
                if r["main_et_at_heights"].get(h) is not None]
        et_at[f"main_height_{h}"] = summarize([float(v) for v in vals])
    return {
        "trials": len(rows),
        "diverged_trials": sum(1 for r in rows if r["diverged"]),
        "divergence_rate": sum(1 for r in rows if r["diverged"]) / len(rows),
        "split_trials": sum(1 for r in rows if r["split"]),
        "split_rate": sum(1 for r in rows if r["split"]) / len(rows),
        "partitioned_stalled_trials": sum(
            1 for r in rows if r["partitioned_stalled_no_sidechain"]),
        "first_divergence_main_height": s("first_divergence_main_height"),
        "main_height_final": s("main_height_final"),
        "off_height_final": s("off_height_final"),
        "off_height_at_divergence": s("off_height_at_divergence"),
        "off_chainwork_ratio_to_main": s("off_chainwork_ratio_to_main"),
        "main_et_at_heights": et_at,
        "main_et_final_s": s("main_et_final_s"),
        "off_et_final_s": s("off_et_final_s"),
        "wall_s": s("wall_s"),
        "orphaned_blocks": s("orphaned_blocks"),
        "steps": s("steps"),
        "main_s180_frac": s("main_s180_frac"),
        "main_s1_frac": s("main_s1_frac"),
        "main_accepted_blocks": s("main_accepted_blocks"),
        "first_asym_miner_counts": _count_first_asym(rows, "miner"),
        "first_asym_accepted_by_counts": _count_first_asym(rows, "accepted_by"),
        "first_asym_rejected_by_counts": _count_first_asym(rows, "rejected_by"),
        "first_asym_reject_rule_counts": _count_first_asym(rows, "reject_rule"),
        "first_asym_main_height": summarize([
            float(r["first_asym"]["main_height"]) for r in rows
            if r.get("first_asym") is not None]),
        "main_chain_miner_main_frac": s("main_chain_miner_main_frac"),
        "split_trials_off_height_final": summarize([
            float(r["off_height_final"]) for r in rows if r["split"]]),
        "split_trials_off_chainwork_ratio_to_main": summarize([
            float(r["off_chainwork_ratio_to_main"]) for r in rows
            if r["split"] and r["off_chainwork_ratio_to_main"] is not None]),
        "split_trials_main_chain_miner_main_frac": summarize([
            float(r["main_chain_miner_main_frac"]) for r in rows
            if r["split"] and r["main_chain_miner_main_frac"] is not None]),
        "nondiverged_trials_main_chain_miner_main_frac": summarize([
            float(r["main_chain_miner_main_frac"]) for r in rows
            if not r["diverged"] and r["main_chain_miner_main_frac"] is not None]),
        "capped_trials": sum(1 for r in rows if r["capped"]),
        "rejoined_trials": sum(1 for r in rows if r.get("rejoined") is True),
        "rejoin_rate_among_calibrated": (
            (sum(1 for r in rows if r.get("rejoined") is True)
             / sum(1 for r in rows if r.get("calibrated")))
            if any(r.get("calibrated") for r in rows) else None),
        "rejoin_main_height": s("rejoin_main_height"),
        "rejoin_steps_after_calib": s("rejoin_steps_after_calib"),
        "persistent_split_trials": sum(
            1 for r in rows if r.get("persistent_split_at_end")),
    }


# ---------------------------------------------------------------------------
# 汇总与入口
# ---------------------------------------------------------------------------
NETWORK_ARMS = [
    # (label, frac_off, offset_s, rules, calib_main_height)
    ("net_slow16_f05", 0.05, -960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_slow16_f20", 0.20, -960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_slow16_f50", 0.50, -960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_fast16_f05", 0.05, 960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_fast16_f20", 0.20, 960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_fast16_f50", 0.50, 960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_slow30_f20", 0.20, -1800, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_fast30_f20", 0.20, 1800, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), None),
    ("net_slow16_f20_current", 0.20, -960, dict(ftl_s=FTL_CURRENT_S, lag_cap_s=None), None),
    ("net_fast16_f20_current", 0.20, 960, dict(ftl_s=FTL_CURRENT_S, lag_cap_s=None), None),
    ("net_fast16_f20_calib150", 0.20, 960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), 150),
    ("net_fast16_f50_calib150", 0.50, 960, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), 150),
    ("net_slow30_f20_calib150", 0.20, -1800, dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S), 150),
]


def build(trials: int = TRIALS, groups: str = "all") -> dict:
    out: dict = {
        "schema_version": 1,
        "scenario": "S-C-timestamp-clock-offset-sim",
        "seed": SEED,
        "seed_offset": SEED_OFFSET_CO,
        "trials": trials,
        "sigma_s": SIGMA_S,
        "engine": {
            "module": "qam_node.difficulty.monte_carlo.sa_timestamp_clock_offset_sim",
            "functions": [
                "gen_honest_chain", "replay_offset_trial",
                "sim_slowminer_isolated_trial", "sim_slowminer_fork_trial",
                "sim_slowminer_fork_from_main_tip_trial",
                "sim_network_trial", "_check_ts", "lwma_tavg_p", "lwma_step_p",
            ],
            "random_source": (
                "配对：每试验 i 各臂共用 Random(SEED + 20*1_000_000 + i) 作 dt 流；"
                "时钟偏差 δ 流另用 Random(同一试验种子 + 777_000_000)，与 S-C 同口径；"
                "3a 孤块的 dt/δ 另用 Random(种子 + 999_000_000 / + 888_000_000)。"
            ),
            "baseline_reference": {
                "source": "S-C 仿真 sa-timestamp-sim-20261209.json（种子 20261208，偏移 19）",
                "note": "本组主链生成与 S-C K 组同口径（均衡 target、LWMA N=60、"
                "up/down 2 倍、s_i 钳 [1,180]、δ ~ N(0,1 秒)）；偏移 20 为新样本。",
            },
        },
        "definitions": {
            "partition_single_node": "单节点：重放主链时首个被时间戳规则拒收的块即分区；"
            "分区后该节点收不到后续块（后续块的父块就是它拒掉的那块），"
            "分区持续到时钟拨正为止，模型内无自愈。",
            "rejection_rate_all": "单节点：300 个主链块逐块独立过检查的被拒比例"
            "（忽略父块链接，K 组 pooled 被拒率的对应量）；解析值见 analytic_p_block。",
            "post_partition_pass_rate": "分区后继续重放的块里检查本身通过的比例"
            "（诊断量：若高，说明分区只靠父块链接维持，不靠规则持续拒收）。",
            "split_network": "网络级分裂：窗口结束时偏移组 tip 与正确组 tip 不同，"
            "且偏移组在分叉后自己的链至少推进了 1 块（存在一条活的侧链）。",
            "partitioned_stalled_network": "网络级分区但侧链未活：分叉了，"
            "但偏移组自己的链在分叉后一动不动。",
            "rejoin": "校准臂：时钟拨正后，偏移组在主链工作量更大时采纳主链 tip；"
            "合流块数 = 校准后到采纳时新出的主链块数（模型内同步即时，"
            "同步延迟未建模）。",
            "main_chain_miner_main_frac": "主链已接受块里由正确组矿工出的"
            "比例（其余由偏移组矿工出——分叉前偏移矿工的块也可进主链）。"
            "非分叉试验里该比例≈0 即主链被偏移矿工的块主导，"
            "是 MTP 快块吸收态的诊断量。",
            "split_trials_*": "只在分裂试验里汇总的侧链高度/工作量比/"
            "主链矿工构成（全量中位数含未分叉试验，会把侧链比值拉向 1.0）。",
        },
        "sign_analysis": {
            "lag_d1_rule": "validator_time - ts > X 才拒收",
            "slow_validator_lag": "validator_time - ts ≈ -Δ < 0，(d1) 永不触发",
            "fast_validator_lag": "validator_time - ts ≈ Δ - δ，Δ > X 即触发",
            "slow_validator_ftl_b": "ts - validator_time ≈ Δ + δ，Δ > 1800 秒即触发",
            "fast_validator_ftl_b": "ts - validator_time ≈ -Δ + δ < 0，永不触发",
            "conclusion": "(d1) 咬时钟快的验证节点；(b) 咬时钟慢的验证节点；"
            "慢节点被 (d1) 排除的是它自己出的块，不是它验证别人的块。",
        },
    }
    chains: list[dict] | None = None
    if groups in ("offset", "slowminer", "all"):
        print("  生成 1000 条诚实主链（K 组口径）...", flush=True)
        chains = [gen_honest_chain(trial_seed(SEED_OFFSET_CO, i))
                  for i in range(trials)]
        gen_summ = {
            "trials": len(chains),
            "blocks_per_chain": summarize([c["blocks"] for c in chains]),
            "attempts": summarize([c["attempts"] for c in chains]),
            "rejected_during_gen_total": sum(c["rejected_during_gen"] for c in chains),
            "attempts_total": sum(c["attempts"] for c in chains),
            "pooled_rejection_rate_during_gen": (
                sum(c["rejected_during_gen"] for c in chains)
                / sum(c["attempts"] for c in chains)),
            "wall_s": summarize([c["wall_s"] for c in chains]),
        }
        out["main_chain_generation"] = gen_summ
        print(f"    主链生成完毕：每链 {gen_summ['blocks_per_chain']['median']:.0f} 块，"
              f"生成期 pooled 被拒率 "
              f"{gen_summ['pooled_rejection_rate_during_gen']:.5f}", flush=True)
    if groups in ("offset", "all"):
        assert chains is not None
        offset: dict = {}
        for direction, mags in (("slow", OFFSET_MAGS_S), ("fast", OFFSET_MAGS_S)):
            for mag in mags:
                delta_s = -mag if direction == "slow" else mag
                for rule_label, kw in RULE_ARMS:
                    label = f"off_{direction}_{mag}s_{rule_label}"
                    summ, rows = run_offset_arm(
                        chains, delta_s, **kw)
                    summ["params"] = {"delta_s": delta_s,
                                      "direction": direction,
                                      "offset_mag_s": mag, **kw}
                    offset[label] = summ
                    print(f"  offset {label}: 分区率 "
                          f"{summ['partition_rate']:.3f}，首拒块中位数 "
                          f"{summ['first_reject_block']['median']}", flush=True)
        out["single_node_offset"] = offset
    if groups in ("slowminer", "all"):
        assert chains is not None
        iso: dict = {}
        fork: dict = {}
        fork_tip: dict = {}
        for mag in OFFSET_MAGS_S:
            for rule_label, kw in [("current", dict(ftl_s=FTL_CURRENT_S, lag_cap_s=None)),
                                   ("d1_x15_b", dict(ftl_s=FTL_TIGHT_S, lag_cap_s=LAG_X15_S))]:
                rows_iso = [
                    sim_slowminer_isolated_trial(
                        chains[i]["chain"], trial_seed(SEED_OFFSET_CO, i),
                        float(mag), **kw)
                    for i in range(trials)
                ]
                rej = sum(1 for r in rows_iso if r["rejected"])
                rule_counts: dict[str, int] = {}
                for r in rows_iso:
                    if r["reject_rule"]:
                        rule_counts[r["reject_rule"]] = rule_counts.get(r["reject_rule"], 0) + 1
                iso[f"slowminer_iso_{mag}s_{rule_label}"] = {
                    "trials": trials,
                    "params": {"delta_mag_s": float(mag), **kw},
                    "rejected_trials": rej,
                    "rejection_rate": rej / trials,
                    "reject_rule_counts": rule_counts,
                }
                for variant, fn in (
                    ("ownhist", sim_slowminer_fork_trial),
                    ("from_main_tip", sim_slowminer_fork_from_main_tip_trial),
                ):
                    rows_fork = [
                        fn(trial_seed(SEED_OFFSET_CO, i), float(mag), **kw)
                        for i in range(trials)
                    ]
                    entry = {
                        "trials": trials,
                        "params": {"delta_mag_s": float(mag), **kw},
                        "rejected_trials": sum(1 for r in rows_fork if r["rejected"]),
                        "rejection_rate": (
                            sum(1 for r in rows_fork if r["rejected"]) / trials),
                        "first_block_rejected_trials": sum(
                            1 for r in rows_fork if r["first_block_rejected"]),
                        "accepted_blocks_before_first_reject": summarize(
                            [float(r["accepted_blocks_before_first_reject"]) for r in rows_fork]),
                        "first_reject_rule_counts": _count_rules(rows_fork),
                    }
                    if variant == "ownhist":
                        fork[f"slowminer_fork_ownhist_{mag}s_{rule_label}"] = entry
                    else:
                        fork_tip[f"slowminer_fork_from_main_tip_{mag}s_{rule_label}"] = entry
                print(f"  slowminer {mag}s {rule_label}: 孤块拒率 "
                      f"{iso[f'slowminer_iso_{mag}s_{rule_label}']['rejection_rate']:.3f}，"
                      f"分叉链(自有历史)拒率 "
                      f"{fork[f'slowminer_fork_ownhist_{mag}s_{rule_label}']['rejection_rate']:.3f}，"
                      f"分叉链(从主链起)拒率 "
                      f"{fork_tip[f'slowminer_fork_from_main_tip_{mag}s_{rule_label}']['rejection_rate']:.3f}",
                      flush=True)
        out["slow_miner_isolated"] = iso
        out["slow_miner_fork_chain_own_history"] = fork
        out["slow_miner_fork_chain_from_main_tip"] = fork_tip
    if groups in ("network", "all"):
        net: dict = {}
        for label, frac_off, offset_s, kw, calib in NETWORK_ARMS:
            rows = [
                sim_network_trial(trial_seed(SEED_OFFSET_CO, i), frac_off,
                                  float(offset_s), calib_main_height=calib, **kw)
                for i in range(trials)
            ]
            summ = _summarize_network(rows)
            summ["params"] = {"frac_off": frac_off, "offset_s": float(offset_s),
                              "calib_main_height": calib, **kw}
            net[label] = summ
            print(f"  network {label}: 分裂率 {summ['split_rate']:.3f}，"
                  f"分叉率 {summ['divergence_rate']:.3f}，主链 E[T] 终值 "
                  f"{summ['main_et_final_s']['median']:.1f}s，"
                  f"合流 {summ['rejoined_trials']}/{trials}", flush=True)
        out["network"] = net
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S-C 时钟偏移补仿真")
    parser.add_argument("--group", choices=["offset", "slowminer", "network", "all"],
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
    out = HERE / "sa-timestamp-clock-offset-20261209.json"
    if args.smoke:
        out = HERE / "sa-timestamp-clock-offset-smoke.json"
    out.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"-> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
