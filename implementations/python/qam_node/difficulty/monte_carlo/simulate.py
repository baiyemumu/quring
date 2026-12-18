"""LWMA Monte Carlo 仿真引擎（F246，§14.3 S-A–S-D，§15.7 15-9 ⑪）。

本模块是**仿真**，不是共识实现：

- 仿真先行于实现（F246 顺序铁律）。本模块内的 LWMA 递推是草案 §1.4
  公式的仿真侧副本（连续时间、浮点加权平均后向下取整）；共识实现见
  ``qam_node.difficulty.lwma``（全程整数运算），两者一致性由
  ``tests/test_lwma.py`` 在整数窗口上交叉核对。
- 结论一律是“模拟结果、非实网实测”。模型假设见 ``README.md`` 与
  ``run_monte_carlo.py`` 写进结果 JSON 的 ``model`` 字段。
- 确定性可重跑：固定种子 ``SEED = 20261208``，每个场景用独立的
  ``random.Random`` 流（种子 = ``SEED + 场景偏移``，见 ``run_all``），
  结果 JSON 不含 wall-clock 时间戳——重跑得字节相同的 JSON。

不许把本模块的输出读成实网结论；S-D（孤块率）本阶段未做，见 README。
"""

from __future__ import annotations

import math
import random
import statistics

# ---------------------------------------------------------------------------
# 固定参数（写进结果 JSON；改动任一值即改动仿真口径，须同步改 README）
# ---------------------------------------------------------------------------
SEED: int = 20261208
TRIALS: int = 1000  # F246 下限：每场景 >= 1,000 次试验

TARGET_INITIAL: int = 2**224  # h = 1..60 冻结值（草案 §1.4，F141）
TARGET_MAX: int = 2**228  # target 上限（草案 §1.4）
TARGET_TIME_SECONDS: float = 30.0  # 目标出块间隔 T_target
LWMA_WINDOW: int = 60
LWMA_WEIGHT_SUM: int = 1830  # 1+...+60
CLAMP_MIN_SECONDS: int = 1
CLAMP_MAX_SECONDS: int = 180  # s_i 钳制 [1, 180]（草案 §1.4，F31）

H_FOUNDER: float = 143_433_000.0  # 创始人 4 卡参照 GPU 实测均值（草案 §3.6）
H_E9_PRO: float = 3_680_000_000.0  # 单台 E9 Pro 3.68 GH/s
H_TOTAL_SA: float = H_FOUNDER + H_E9_PRO  # S-A 接入后全网算力
# S-A 阶跃倍数（相对创始人）：H_TOTAL_SA / H_FOUNDER = 26.66；E9 单台 /
# 创始人 = 25.66，草案 S-A 表写 25.7 倍（E9 单台口径），见 README。
H_TOTAL_F156: float = 2**32 / 30.0  # F156 设定：总算力使 30 秒/块（v79）
F156_WINDOW_SECONDS: float = 3600.0  # F156 对照窗（草案 §1.4，T = 3600 秒）

# 场景种子偏移（每个场景独立随机流，种子写死、可重跑）。
SEED_OFFSET_SA_SB: int = 0
SEED_OFFSET_SC: int = 1
SEED_OFFSET_F156_60: int = 2
SEED_OFFSET_F156_40: int = 3
SEED_OFFSET_F156_40_CONTROL: int = 4
SEED_OFFSET_SA_LONG_WINDOW: int = 5  # S-A 长窗收敛仿真（F294/T10），2026-12-09
LONG_WINDOW_BLOCKS: int = 300  # 长窗主窗口块数
SA_LONG_WINDOW_VERSION: str = "1.0"  # 长窗扩展引擎版本（simulate.py 内）


# ---------------------------------------------------------------------------
# LWMA 递推（仿真侧副本；整数窗口上的值须与实现一致，见测试交叉核对）
# ---------------------------------------------------------------------------
def clamp_solve_time(s: float) -> float:
    """s_i 先钳制到 [1, 180] 秒再参与计算（草案 §1.4，F31）。"""
    return min(max(s, CLAMP_MIN_SECONDS), CLAMP_MAX_SECONDS)


def lwma_tavg(solve_times: list[float]) -> int:
    """共识 t_avg = floor(sum(i*s_i)/1830)，i=1 最旧、i=60 最新。

    仿真侧用连续解题时间（浮点加权平均后向下取整）；链上时间戳为整秒，
    两者每块差异 < 1 秒，对分布结论无影响（见 README）。
    """
    if len(solve_times) != LWMA_WINDOW:
        raise ValueError(f"LWMA window must be {LWMA_WINDOW}, got {len(solve_times)}")
    total = 0.0
    for i, s in enumerate(solve_times, start=1):
        total += i * clamp_solve_time(s)
    return int(total // LWMA_WEIGHT_SUM)


def lwma_step_from_tavg(t_avg: int, prev_target: int) -> int:
    """target_new = clamp(floor(prev*t_avg/30), max(1, prev//2), prev*2)，再 min 2^228。

    全程整数运算，与 ``qam_node.difficulty.lwma.lwma_target`` 同式。
    """
    raw = (prev_target * t_avg) // 30
    lo = max(1, prev_target // 2)
    hi = prev_target * 2
    return min(max(raw, lo), hi, TARGET_MAX)


def work_of_target(target: int) -> int:
    """单块工作量 work = floor(2^256 / target)（草案 §2.1，F102）。"""
    return (2**256) // target


def expected_block_time(target: int, hashrate: float) -> float:
    """期望解题时间 = (2^256/target)/H（秒）。"""
    return (2**256 / target) / hashrate


# ---------------------------------------------------------------------------
# 统计 helper
# ---------------------------------------------------------------------------
def percentile(sorted_values: list[float], q: float) -> float | None:
    """线性插值百分位（q in [0, 1]）；输入须已排序；空列返回 None。"""
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    pos = (len(sorted_values) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_values[lo])
    frac = pos - lo
    return float(sorted_values[lo] * (1.0 - frac) + sorted_values[hi] * frac)


def summarize(values: list[float]) -> dict:
    """分布摘要：n / mean / median / sd（总体）/ min / max / p5 / p90 / p95。

    空列时数值字段一律为 None（不用 NaN：结果 JSON 须为严格 JSON，
    ``json.loads`` 不依赖 ``allow_nan`` 也能读）。
    """
    if not values:
        return {
            "n": 0,
            "mean": None,
            "median": None,
            "sd": None,
            "min": None,
            "max": None,
            "p5": None,
            "p90": None,
            "p95": None,
        }
    s = sorted(values)
    return {
        "n": len(values),
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "sd": statistics.pstdev(values) if len(values) > 1 else 0.0,
        "min": min(values),
        "max": max(values),
        "p5": percentile(s, 0.05),
        "p90": percentile(s, 0.90),
        "p95": percentile(s, 0.95),
    }


# ---------------------------------------------------------------------------
# S-A / S-B（链式：S-B 起点 = S-A 每次试验的 E[T] 拉回点）
# ---------------------------------------------------------------------------
def simulate_sa_sb(rng: random.Random) -> dict:
    """一次 S-A + S-B 链式试验。

    S-A：h=61 起 E9 接入（全网算力创始人 + E9）；初始窗口 60 块为冻结期
    创始人单机稳态（每块 Exp(30)）；目标 2^224。记录 t_avg 首次进
    [15, 60] 的块数（注：初值已在区间内，该数为平凡值 1，见 README）
    与 E[T]（target 蕴含的期望出块时间）首次进 [15, 60] 的块数/墙钟。
    拉回点状态（窗口 + target）做快照：S-B 自该快照链式衔接；
    稳定性观测（拉回后继续 30 块，E[T] 留在 [15, 60] 内的占比）在
    快照的副本上跑，不影响 S-B 起点——LWMA 阶跃后会振荡，拉回后
    30 块的 target 相位是任意的，不能拿它当 S-B 起点。
    S-B：自 S-A 的 E[T] 拉回点起 ASIC 撤出，只剩创始人 4 卡；记录
    E[T] 回到 [15, 60] 所需的块数与墙钟时间。
    上限 300 块未拉回记为 None（本批仿真中未触发，见结果 JSON）。
    """
    # ---- S-A ----
    window: list[float] = [rng.expovariate(1.0 / TARGET_TIME_SECONDS) for _ in range(LWMA_WINDOW)]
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
    for block in range(1, 301):
        mean = expected_block_time(target, H_TOTAL_SA)
        dt = rng.expovariate(1.0 / mean)
        wall += dt
        window.append(dt)
        window.pop(0)
        trailing10.append(dt)
        if len(trailing10) > 10:
            trailing10.pop(0)
        t_avg = lwma_tavg(window)
        target = lwma_step_from_tavg(t_avg, target)
        mean_next = expected_block_time(target, H_TOTAL_SA)
        if blocks_tavg is None and 15 <= t_avg <= 60:
            blocks_tavg, wall_tavg = block, wall
        if blocks_exp is None and 15 <= mean_next <= 60:
            blocks_exp, wall_exp = block, wall
            realized10_at_recovery = sum(trailing10) / len(trailing10)
            # 拉回点快照（S-B 起点）；稳定性观测在副本上跑。
            snapshot_window = list(window)
            snapshot_target = target
            w_copy = list(window)
            t_copy = target
            # 拉回后继续 30 块，看 E[T] 是否留在 [15, 60]（稳定性）。
            for _ in range(30):
                m2 = expected_block_time(t_copy, H_TOTAL_SA)
                d2 = rng.expovariate(1.0 / m2)
                w_copy.append(d2)
                w_copy.pop(0)
                t2 = lwma_tavg(w_copy)
                t_copy = lwma_step_from_tavg(t2, t_copy)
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
    # ---- S-B：自 S-A 拉回点起，ASIC 撤出 ----
    window = list(sa["end_window"])
    target = sa["end_target"]
    wall_b = 0.0
    blocks_b: int | None = None
    for block in range(1, 301):
        mean = expected_block_time(target, H_FOUNDER)
        dt = rng.expovariate(1.0 / mean)
        wall_b += dt
        window.append(dt)
        window.pop(0)
        t_avg = lwma_tavg(window)
        target = lwma_step_from_tavg(t_avg, target)
        mean_next = expected_block_time(target, H_FOUNDER)
        if 15 <= mean_next <= 60:
            blocks_b = block
            break
    sa["sb_blocks_to_recovery"] = blocks_b
    sa["sb_wall_to_recovery_s"] = wall_b if blocks_b is not None else None
    return sa


# ---------------------------------------------------------------------------
# S-C：单块时间戳 +180 秒顶到钳位（最新块，权重 60），其余 59 块 Exp(30)
# ---------------------------------------------------------------------------
def simulate_sc(rng: random.Random) -> int:
    """一次 S-C 试验，返回共识 t_avg（整数秒）。"""
    solve_times = [rng.expovariate(1.0 / TARGET_TIME_SECONDS) for _ in range(59)]
    solve_times.append(180.0)  # 最新块（i=60）被顶到钳位
    return lwma_tavg(solve_times)


def sc_deterministic() -> int:
    """S-C 确定性对照：59 块恰 30 秒 + 1 块 180 秒 → 草案推导值 34 秒。"""
    return lwma_tavg([30.0] * 59 + [180.0])


# ---------------------------------------------------------------------------
# F156：时间戳操纵链工作量率复核（60% / 40% 攻击者，窗 T = 3600 秒）
# ---------------------------------------------------------------------------
def _chain_events(
    rng: random.Random,
    hashrate: float,
    claimed_per_block: float,
    window_seconds: float,
) -> tuple[list[tuple[float, int]], int, int | None]:
    """模拟一条链在窗口内的出块事件。

    返回 (事件表 [(时刻, 该时刻累计 chainwork)], 出块数, 首次到顶 2^228 的块序)。
    攻击链：claimed 时间戳每块 +180 秒（LWMA 钳制上限），真实解题时间
    Exp((2^256/target)/H)；诚实链：claimed +30 秒，target 恒 2^224。
    未在窗口内完成的块不计入（不计部分工作量）。
    """
    window: list[float] = [30.0] * LWMA_WINDOW
    target = TARGET_INITIAL
    t = 0.0
    cw = 0
    events: list[tuple[float, int]] = []
    n_blocks = 0
    climb_to_cap: int | None = None
    while True:
        mean = expected_block_time(target, hashrate)
        dt = rng.expovariate(1.0 / mean)
        if t + dt > window_seconds:
            break
        t += dt
        n_blocks += 1
        cw += work_of_target(target)
        events.append((t, cw))
        window.append(claimed_per_block)
        window.pop(0)
        t_avg = lwma_tavg(window)
        target = lwma_step_from_tavg(t_avg, target)
        if climb_to_cap is None and target == TARGET_MAX:
            climb_to_cap = n_blocks
    return events, n_blocks, climb_to_cap


def simulate_f156(
    rng: random.Random,
    attacker_share: float,
    window_seconds: float = F156_WINDOW_SECONDS,
    manipulated: bool = True,
) -> dict:
    """一次 F156 试验。

    攻击链时间戳每块 +180 秒（manipulated=False 的对照组为 +30 秒，即
    无操纵）；诚实链每块 +30 秒。返回终态链工作量比值、终态超车标志、
    领先翻转（诚实链先领先后攻击链重新领先）的首次时刻、窗内最大
    比值 cw_att/cw_hon 及其时刻、到顶块序。
    """
    h_att = attacker_share * H_TOTAL_F156
    h_hon = (1.0 - attacker_share) * H_TOTAL_F156
    claimed_att = 180.0 if manipulated else 30.0
    att_events, n_att, climb = _chain_events(rng, h_att, claimed_att, window_seconds)
    hon_events, n_hon, _ = _chain_events(rng, h_hon, 30.0, window_seconds)
    cw_att = att_events[-1][1] if att_events else 0
    cw_hon = hon_events[-1][1] if hon_events else 0
    ratio = (cw_att / cw_hon) if cw_hon else float("nan")
    end_overtake = bool(cw_att > cw_hon)
    # 合并时间线，跟踪领先翻转：诚实链领先过之后，攻击链重新领先的首次时刻。
    merged = sorted(
        [(t, "a", cw) for t, cw in att_events] + [(t, "h", cw) for t, cw in hon_events]
    )
    cur_att = 0
    cur_hon = 0
    honest_has_led = False
    first_reovertake_time: float | None = None
    max_ratio = 0.0
    max_ratio_time: float | None = None
    for t, side, cw in merged:
        if side == "a":
            cur_att = cw
        else:
            cur_hon = cw
        if cur_hon > 0:
            r = cur_att / cur_hon
            if r > max_ratio:
                max_ratio, max_ratio_time = r, t
        if cur_hon > cur_att:
            honest_has_led = True
        elif honest_has_led and cur_att > cur_hon and first_reovertake_time is None:
            first_reovertake_time = t
    return {
        "chainwork_attacker": cw_att,
        "chainwork_honest": cw_hon,
        "ratio": ratio,
        "end_overtake": end_overtake,
        "first_reovertake_time_s": first_reovertake_time,
        "max_ratio": max_ratio,
        "max_ratio_time_s": max_ratio_time,
        "attacker_blocks": n_att,
        "honest_blocks": n_hon,
        "climb_to_cap_block": climb,
    }


# ---------------------------------------------------------------------------
# 全量汇总（纯函数，不做 I/O；CLI 见 run_monte_carlo.py）
# ---------------------------------------------------------------------------
def run_all(seed: int = SEED, trials: int = TRIALS) -> dict:
    """跑全部场景，返回结果字典（可直接写 JSON）。"""
    # S-A / S-B（链式）
    rng_sa = random.Random(seed + SEED_OFFSET_SA_SB)
    sa_b_tavg, sa_w_tavg, sa_b_exp, sa_w_exp, sa_real10, sa_stab = [], [], [], [], [], []
    sb_b, sb_w = [], []
    sa_end_targets: list[int] = []
    sa_end_targets_after_stability: list[int] = []
    for _ in range(trials):
        r = simulate_sa_sb(rng_sa)
        sa_b_tavg.append(r["blocks_to_tavg_in_range"])
        sa_w_tavg.append(r["wall_to_tavg_in_range_s"])
        sa_b_exp.append(r["blocks_to_expected_in_range"])
        sa_w_exp.append(r["wall_to_expected_in_range_s"])
        sa_real10.append(r["realized_trailing10_mean_at_recovery_s"])
        sa_stab.append(
            r["stability_next30_blocks_in_range"] / max(1, r["stability_next30_blocks_total"])
        )
        sb_b.append(r["sb_blocks_to_recovery"])
        sb_w.append(r["sb_wall_to_recovery_s"])
        sa_end_targets.append(r["end_target"])
        sa_end_targets_after_stability.append(r["end_target_after_stability"])
    sa = {
        "trials": trials,
        "blocks_to_tavg_in_range": summarize([float(x) for x in sa_b_tavg]),
        "wall_to_tavg_in_range_s": summarize(sa_w_tavg),
        "blocks_to_expected_in_range": summarize([float(x) for x in sa_b_exp]),
        "wall_to_expected_in_range_s": summarize(sa_w_exp),
        "realized_trailing10_mean_at_recovery_s": summarize(sa_real10),
        "stability_next30_fraction_in_range": summarize(sa_stab),
        "end_target_ratio_to_initial_at_recovery": summarize(
            [t / TARGET_INITIAL for t in sa_end_targets]
        ),
        "end_target_ratio_to_initial_after_stability_30_blocks": summarize(
            [t / TARGET_INITIAL for t in sa_end_targets_after_stability]
        ),
        "frac_blocks_to_expected_gt_60": sum(1 for x in sa_b_exp if x > 60) / trials,
        "frac_wall_to_expected_gt_1800s": sum(1 for x in sa_w_exp if x > 1800.0) / trials,
        "criterion": "E[T]（target 蕴含的期望出块时间）在 <= 60 块内回到 [15, 60] 秒",
        "pass": max(sa_b_exp) <= 60,
    }
    sb = {
        "trials": trials,
        "blocks_to_recovery": summarize([float(x) for x in sb_b]),
        "wall_to_recovery_s": summarize(sb_w),
        "frac_wall_gt_24h": sum(1 for x in sb_w if x > 86400.0) / trials,
        "frac_wall_gt_1h": sum(1 for x in sb_w if x > 3600.0) / trials,
        "criterion": "恢复时间（E[T] 回到 [15, 60] 秒所需墙钟）< 24 小时；记录 > 24h 占比",
        "pass": max(sb_w) < 86400.0,
    }
    # S-C
    rng_sc = random.Random(seed + SEED_OFFSET_SC)
    sc_vals = [simulate_sc(rng_sc) for _ in range(trials)]
    sc_det = sc_deterministic()
    sc_mean = statistics.mean(sc_vals)
    sc_median = statistics.median(sc_vals)
    sc = {
        "trials": trials,
        "t_avg": summarize([float(x) for x in sc_vals]),
        "deterministic_t_avg": sc_det,
        "expected_t_avg": 34,
        "mean_deviation_from_34": (sc_mean - 34) / 34,
        "median_deviation_from_34": (sc_median - 34) / 34,
        "frac_deviation_gt_10pct": sum(1 for x in sc_vals if abs(x - 34) / 34 > 0.1) / trials,
        "frac_t_avg_eq_34": sum(1 for x in sc_vals if x == 34) / trials,
        "criterion": "中心值（均值/中位数）与推导值 34 秒偏差 <= 10%；单窗超阈占比另行报告并查原因",
        "pass": abs(sc_mean - 34) / 34 <= 0.10 and abs(sc_median - 34) / 34 <= 0.10,
    }
    # F156
    f156: dict = {}
    for label, share, offset, manipulated in [
        ("f156_attacker_60pct", 0.6, SEED_OFFSET_F156_60, True),
        ("f156_attacker_40pct", 0.4, SEED_OFFSET_F156_40, True),
        ("f156_attacker_40pct_no_manipulation_control", 0.4, SEED_OFFSET_F156_40_CONTROL, False),
    ]:
        rng_f = random.Random(seed + offset)
        ratios, climbs, re_times, max_ratios = [], [], [], []
        end_over = 0
        re_count = 0
        n_att_list, n_hon_list = [], []
        for _ in range(trials):
            r = simulate_f156(rng_f, share, F156_WINDOW_SECONDS, manipulated)
            ratios.append(r["ratio"])
            climbs.append(r["climb_to_cap_block"])
            n_att_list.append(r["attacker_blocks"])
            n_hon_list.append(r["honest_blocks"])
            if r["end_overtake"]:
                end_over += 1
            if r["first_reovertake_time_s"] is not None:
                re_count += 1
                re_times.append(r["first_reovertake_time_s"])
            max_ratios.append(r["max_ratio"])
        expected_ratio = share / (1.0 - share)
        med = statistics.median(ratios)
        entry = {
            "trials": trials,
            "attacker_share": share,
            "manipulated": manipulated,
            "window_seconds": F156_WINDOW_SECONDS,
            "ratio": summarize(ratios),
            "expected_ratio": expected_ratio,
            "median_deviation_from_expected": (med - expected_ratio) / expected_ratio,
            "frac_ratio_deviation_gt_10pct": sum(
                1 for x in ratios if abs(x - expected_ratio) / expected_ratio > 0.1
            )
            / trials,
            "end_overtake_trials": end_over,
            "end_overtake_fraction": end_over / trials,
            "lead_change_reovertake_trials": re_count,
            "lead_change_reovertake_fraction": re_count / trials,
            "first_reovertake_time_s": summarize(re_times) if re_times else None,
            "max_ratio": summarize(max_ratios),
            "attacker_blocks": summarize([float(x) for x in n_att_list]),
            "honest_blocks": summarize([float(x) for x in n_hon_list]),
            "climb_to_cap_block": summarize([float(x) for x in climbs if x is not None]),
            "climb_to_cap_missing_trials": sum(1 for x in climbs if x is None),
        }
        if share == 0.6:
            entry["criterion"] = "链工作量率比值中位数与期望值 1.500 偏差 <= 10%"
            entry["pass"] = abs(med - 1.5) / 1.5 <= 0.10
        else:
            entry["criterion"] = (
                "比值中位数与算力比一致（0.667）；终态超车试验数如实报告，"
                "对照组用于判定超车是否由操纵引起"
            )
            entry["pass"] = abs(med - expected_ratio) / expected_ratio <= 0.10
        f156[label] = entry
    return {
        "sa": sa,
        "sb": sb,
        "sc": sc,
        "f156": f156,
        "sd_not_done": True,
    }


# ---------------------------------------------------------------------------
# S-A 长窗收敛仿真（F294/T10，v7.14 §1.4；2026-12-09 新增）
#
# 只读扩展，不改既有函数、不改 LWMA 参数、不改“站稳”定义：
# - S-A 前缀与 simulate_sa_sb 逐 draw 相同（初始 60 块 Exp(30) 冻结窗 +
#   每块一次 Exp 抽样，直至 E[T] 首次进 [15, 60] 秒）；同一随机流种子下
#   单次试验的前 30 块在区间占比与既有 stability_next30 逐块相同（已
#   用双流对照验证，见 sa-long-window 报告 §方法）；全量运行时随机流
#   在试验间的位置不同（旧函数每试验另耗 30 块稳定性 + S-B 抽样），故
#   全量分布是同一数据生成过程的新样本，统计一致、不是逐试验复刻。
# - 拉回点起继续模拟 LONG_WINDOW_BLOCKS（300）块：同一随机流、同一
#   LWMA 规则、同一算力（H_TOTAL_SA），不另起试验、不改参数。
# - “站稳”仍按草案定义：首次拉回后连续 30 块 E[T] 留在 [15, 60] 秒。
#   本函数只度量，不判定设计、不提变更建议。
# ---------------------------------------------------------------------------
def _longest_run(flags: list[bool]) -> int:
    """最长连续 True 段（块数）。"""
    best = cur = 0
    for f in flags:
        cur = cur + 1 if f else 0
        if cur > best:
            best = cur
    return best


def _blocks_to_run(flags: list[bool], run_len: int) -> int | None:
    """首次出现连续 run_len 块 True 时的块序（1-based，即该段结束块）；
    窗口内始终达不到返回 None。"""
    cur = 0
    for i, f in enumerate(flags, start=1):
        cur = cur + 1 if f else 0
        if cur >= run_len:
            return i
    return None


def _direction_reversals(values: list[int]) -> int:
    """target 逐块变化方向反转次数：相邻非零差分的符号变化计 1 次；
    差分为 0（target 不变）不计方向、不产生反转。"""
    prev_sign = 0
    reversals = 0
    for a, b in zip(values, values[1:]):
        d = b - a
        s = 0 if d == 0 else (1 if d > 0 else -1)
        if s == 0:
            continue
        if prev_sign != 0 and s != prev_sign:
            reversals += 1
        prev_sign = s
    return reversals


def _segment_stats(
    in_range: list[bool],
    targets: list[int],
    ets: list[float],
    start: int,
    end: int,
) -> dict:
    """窗口 [start, end)（0-based，下标对应块序 start+1..end）的分段统计。"""
    seg_flags = in_range[start:end]
    seg_targets = targets[start:end]
    seg_ets = ets[start:end]
    t_min = min(seg_targets)
    t_max = max(seg_targets)
    return {
        "blocks": [start + 1, end],
        "fraction_in_range": sum(1 for f in seg_flags if f) / max(1, len(seg_flags)),
        "target_min_ratio_to_initial": t_min / TARGET_INITIAL,
        "target_max_ratio_to_initial": t_max / TARGET_INITIAL,
        "target_max_min_ratio": t_max / t_min if t_min else None,
        "et_min_s": min(seg_ets),
        "et_max_s": max(seg_ets),
        "target_direction_reversals": _direction_reversals(seg_targets),
        "et_range_crossings": sum(
            1 for a, b in zip(seg_flags, seg_flags[1:]) if a != b
        ),
    }


def simulate_sa_long_window(rng: random.Random, blocks: int = LONG_WINDOW_BLOCKS) -> dict:
    """一次 S-A 长窗试验：拉回点起继续模拟 ``blocks`` 块。

    返回每试验标量 + 三段（每 100 块）分段统计。E[T] 序列为拉回后每块
    步进后的 target 蕴含期望出块时间；target 序列含拉回点 target 作第 0
    元（方向反转含拉回点→第 1 块的变化）。
    进出区间次数 ``et_range_crossings`` 含拉回点边界：拉回点本身在区间
    内（定义），第 1 块若出区间即计 1 次。
    """
    # ---- S-A 前缀：与 simulate_sa_sb 逐 draw 相同 ----
    window: list[float] = [rng.expovariate(1.0 / TARGET_TIME_SECONDS) for _ in range(LWMA_WINDOW)]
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
        t_avg = lwma_tavg(window)
        target = lwma_step_from_tavg(t_avg, target)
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
        t_avg = lwma_tavg(window)
        target = lwma_step_from_tavg(t_avg, target)
        m_next = expected_block_time(target, H_TOTAL_SA)
        in_range.append(15 <= m_next <= 60)
        targets.append(target)
        ets.append(m_next)
    n = len(in_range)
    longest = _longest_run(in_range)
    to30 = _blocks_to_run(in_range, 30)
    # 进出区间次数：状态序列 = [拉回点在区间内] + 每块状态，计相邻变化。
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


def run_sa_long_window(
    seed: int = SEED, trials: int = TRIALS, blocks: int = LONG_WINDOW_BLOCKS
) -> dict:
    """跑 S-A 长窗仿真，返回汇总字典（分布摘要格式与既有 summarize 一致）。"""
    rng = random.Random(seed + SEED_OFFSET_SA_LONG_WINDOW)
    rows = [simulate_sa_long_window(rng, blocks) for _ in range(trials)]
    achieved = [r["blocks_to_30_consecutive"] for r in rows if r["blocks_to_30_consecutive"] is not None]
    never = trials - len(achieved)
    seg_keys = [
        "fraction_in_range",
        "target_max_min_ratio",
        "target_direction_reversals",
        "et_range_crossings",
        "et_min_s",
        "et_max_s",
    ]
    segments_summary = []
    for si in range(3):
        entry: dict = {"blocks": rows[0]["segments"][si]["blocks"]}
        for k in seg_keys:
            entry[k] = summarize([float(r["segments"][si][k]) for r in rows])
        segments_summary.append(entry)
    return {
        "trials": trials,
        "window_blocks": blocks,
        "blocks_to_expected_in_range": summarize(
            [float(r["blocks_to_expected_in_range"]) for r in rows]
        ),
        "wall_to_expected_in_range_s": summarize(
            [r["wall_to_expected_in_range_s"] for r in rows]
        ),
        "fraction_in_range_30": summarize([r["fraction_in_range_30"] for r in rows]),
        "fraction_in_range_60": summarize([r["fraction_in_range_60"] for r in rows]),
        "fraction_in_range_120": summarize([r["fraction_in_range_120"] for r in rows]),
        "fraction_in_range_300": summarize([r["fraction_in_range_300"] for r in rows]),
        "longest_run_in_range_300": summarize(
            [float(r["longest_run_in_range_300"]) for r in rows]
        ),
        "blocks_to_30_consecutive": summarize([float(x) for x in achieved]),
        "blocks_to_30_consecutive_achieved_trials": len(achieved),
        "never_within_300_trials": never,
        "never_within_300_fraction": never / trials,
        "frac_longest_run_ge_30": sum(
            1 for r in rows if r["longest_run_in_range_300"] >= 30
        )
        / trials,
        "frac_longest_run_ge_60": sum(
            1 for r in rows if r["longest_run_in_range_300"] >= 60
        )
        / trials,
        "frac_longest_run_ge_120": sum(
            1 for r in rows if r["longest_run_in_range_300"] >= 120
        )
        / trials,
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
        "end_target_ratio_to_initial": summarize(
            [r["end_target_ratio_to_initial"] for r in rows]
        ),
        "segments": segments_summary,
    }
