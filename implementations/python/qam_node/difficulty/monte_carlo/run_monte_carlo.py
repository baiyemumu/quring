#!/usr/bin/env python3
"""LWMA Monte Carlo 全量仿真 CLI（F246）。

用法（在 qam-node/ 仓库根目录下）::

    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.run_monte_carlo [--trials N] [--seed S] [--out PATH]

默认试验次数 1,000/场景（F246 下限）、默认种子 20261208。结果 JSON 默认写到
``qam_node/difficulty/monte_carlo/monte_carlo_results.json``。

确定性：固定种子 + 每场景独立随机流，结果 JSON 不含 wall-clock 时间戳，
任何人用同一种子/次数重跑得字节相同的 JSON（可用 ``diff`` 验证）。
模型假设见同目录 ``README.md`` 与结果 JSON 的 ``model`` 字段；结论一律是
“模拟结果、非实网实测”。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# 直接跑脚本时也能 import 同包的 simulate（不依赖安装与 cwd）。
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from qam_node.difficulty.monte_carlo import simulate

DEFAULT_OUT = Path(__file__).resolve().parent / "monte_carlo_results.json"

MODEL_ASSUMPTIONS = [
    "出块是无记忆泊松过程：单块解题时间 ~ 指数分布，均值 = 期望解题时间 = (2^256/target)/H。",
    "除 S-C / F156 的操纵设定外，时间戳诚实（claimed 解题时间 = 真实解题时间）。"
    "S-C 中被操纵块的 claimed 时间为 +180 秒（钳制上限），其余 59 块 claimed = 真实。",
    "除 S-D 备注外不建网络传播模型（无延迟、无孤块、无分区）。",
    "算力在场景内按设定值恒定（阶跃瞬间完成，无爬坡、无波动、无掉线）。",
    "S-A 初始窗口：冻结期 60 块为创始人单机稳态，每块解题时间 ~ Exp(30 秒)；"
    "E9 在 h=61 边界瞬间接入。",
    "S-B 起点：S-A 每次试验的 E[T] 拉回点（链式衔接，见 simulate.simulate_sa_sb）。"
    "S-B 恢复判据为 E[T]（target 蕴含的期望出块时间）回到 [15, 60] 秒。",
    "S-C：被操纵块为最新块（权重 60，草案 §14.3 口径），其余 59 块 ~ Exp(30 秒)；"
    "t_avg 用连续解题时间加权平均后向下取整（链上时间戳为整秒，每块差异 < 1 秒）。",
    "F156：总算力 H_total = 2^32/30（草案 v79 口径：总算力使 30 秒/块）；"
    "对照窗 T = 3600 秒（草案 §1.4 口径）；攻击链 claimed 时间戳每块 +180 秒，"
    "诚实链每块 +30 秒；窗口内未完成的块不计入链工作量。",
    "F156-40 对照组：攻击者时间戳也 +30 秒（无操纵），用于判定超车是否由操纵引起。",
    "S-D（孤块率）：本阶段不建传播模型，未做，不编数字。",
]


def build_results(seed: int, trials: int) -> dict:
    """跑全部场景并组装结果字典（JSON 可序列化；不含时间戳，保证可重跑）。"""
    parts = simulate.run_all(seed=seed, trials=trials)
    sa, sb, sc, f156 = parts["sa"], parts["sb"], parts["sc"], parts["f156"]
    f60 = f156["f156_attacker_60pct"]
    f40 = f156["f156_attacker_40pct"]
    f40c = f156["f156_attacker_40pct_no_manipulation_control"]
    overall_pass = bool(
        sa["pass"] and sb["pass"] and sc["pass"] and f60["pass"] and f40["pass"]
    )
    caveats: list[str] = []
    if f40["end_overtake_trials"] > 0:
        caveats.append(
            "F156-40：3600 秒窗内终态超车 "
            f"{f40['end_overtake_trials']}/{trials} 次（{f40['end_overtake_fraction']:.3f}）；"
            f"无操纵对照组为 {f40c['end_overtake_trials']}/{trials} 次，"
            "超车属有限窗泊松噪声、与时间戳操纵无关（操纵组反而更低：出块数多、"
            "方差小）；草案“永不超车”只在期望值/速率意义下成立，字面“窗内零超车”"
            "不成立（见 README §结论）。"
        )
    caveats.append(
        "S-A 振荡注记：E[T] 首次拉回后并不稳定——拉回后 30 块内 E[T] 留在 "
        f"[15, 60] 秒的占比中位数 {sa['stability_next30_fraction_in_range']['median']:.2f}"
        "（均值 "
        f"{sa['stability_next30_fraction_in_range']['mean']:.2f}）；"
        "60 块窗口记忆 + 每块 ±2 倍钳制使阶跃后 target 过冲、来回振荡，收敛时间"
        "未在本仿真内度量；首次拉回判据仍按草案字面（≤ 60 块首次进入）通过。"
    )
    if sc["frac_deviation_gt_10pct"] > 0:
        caveats.append(
            "S-C：单窗 t_avg 与 34 秒偏差 > 10% 的试验占 "
            f"{sc['frac_deviation_gt_10pct']:.3f}；已查原因：指数分布单窗噪声"
            f"（实测 sd {sc['t_avg']['sd']:.2f} 秒，理论 sd 约 4.34 秒），"
            "不是公式理解错误（确定性输入精确得 34 秒，见 README）。"
        )
    caveats.append("S-D（孤块率）未做：须传播模型 + 测试网实测，不编数字。")
    if overall_pass:
        verdict = "PASS（附注：见 caveats；F156-40 有限窗超车注记须由总构建员裁决草案表述）"
    else:
        verdict = "FAIL——仿真未过，30 秒方案不得进测试网"
    conclusion = (
        "Monte Carlo（1,000 次/场景，种子 20261208，模拟结果、非实网实测）："
        f"S-A 拉回中位数 {sa['blocks_to_expected_in_range']['median']:.0f} 块"
        f"（p90 {sa['blocks_to_expected_in_range']['p90']:.0f} 块，最大 "
        f"{sa['blocks_to_expected_in_range']['max']:.0f} 块）≤ 60 块，通过；"
        f"但拉回后 30 块内 E[T] 留在区间占比中位数仅 "
        f"{sa['stability_next30_fraction_in_range']['median']:.2f}（LWMA 阶跃后振荡，见注记）；"
        f"S-B 恢复中位数 {sb['wall_to_recovery_s']['median']:.0f} 秒"
        f"（p90 {sb['wall_to_recovery_s']['p90']:.0f} 秒，最大 "
        f"{sb['wall_to_recovery_s']['max']:.0f} 秒），> 24 小时占比 "
        f"{sb['frac_wall_gt_24h']:.3f}，通过；"
        f"S-C t_avg 均值 {sc['t_avg']['mean']:.2f} 秒、中位数 "
        f"{sc['t_avg']['median']:.0f} 秒，与推导值 34 秒偏差 "
        f"{sc['mean_deviation_from_34'] * 100:.1f}%（均值）≤ 10%，通过；"
        f"F156-60 比值中位数 {f60['ratio']['median']:.4f}（期望 1.500），通过；"
        f"F156-40 比值中位数 {f40['ratio']['median']:.4f}（期望 0.667），"
        f"3600 秒窗内终态超车 {f40['end_overtake_trials']}/{trials} 次。"
        f"总体 verdict：{verdict}"
    )
    return {
        "schema_version": 1,
        "seed": seed,
        "trials_per_scenario": trials,
        "model": {
            "assumptions": MODEL_ASSUMPTIONS,
            "note": "模拟结果、非实网实测。",
        },
        "constants": {
            "target_initial": simulate.TARGET_INITIAL,
            "target_max": simulate.TARGET_MAX,
            "target_time_seconds": simulate.TARGET_TIME_SECONDS,
            "lwma_window": simulate.LWMA_WINDOW,
            "lwma_weight_sum": simulate.LWMA_WEIGHT_SUM,
            "clamp_seconds": [simulate.CLAMP_MIN_SECONDS, simulate.CLAMP_MAX_SECONDS],
            "hashrate_founder_h_per_s": simulate.H_FOUNDER,
            "hashrate_e9_pro_h_per_s": simulate.H_E9_PRO,
            "hashrate_total_sa_h_per_s": simulate.H_TOTAL_SA,
            "hashrate_total_f156_h_per_s": simulate.H_TOTAL_F156,
            "f156_window_seconds": simulate.F156_WINDOW_SECONDS,
            "seed_offsets": {
                "sa_sb": simulate.SEED_OFFSET_SA_SB,
                "sc": simulate.SEED_OFFSET_SC,
                "f156_60": simulate.SEED_OFFSET_F156_60,
                "f156_40": simulate.SEED_OFFSET_F156_40,
                "f156_40_control": simulate.SEED_OFFSET_F156_40_CONTROL,
            },
        },
        "scenarios": {
            "S-A": sa,
            "S-B": sb,
            "S-C": sc,
            "F156-60": f60,
            "F156-40": f40,
            "F156-40-control-no-manipulation": f40c,
        },
        "S-D": {
            "status": "not_done",
            "reason": "本阶段不建网络传播模型（无延迟、无孤块、无分区）；孤块率须传播模型 + 测试网实测，不编数字。",
        },
        "verdict": verdict,
        "verdict_pass": overall_pass,
        "caveats": caveats,
        "conclusion": conclusion,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LWMA Monte Carlo 全量仿真（F246）")
    parser.add_argument("--trials", type=int, default=simulate.TRIALS)
    parser.add_argument("--seed", type=int, default=simulate.SEED)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    if args.trials < 1000:
        print(f"拒绝：试验次数 {args.trials} < F246 下限 1,000 次/场景。", file=sys.stderr)
        return 2
    results = build_results(seed=args.seed, trials=args.trials)
    args.out.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"seed={args.seed} trials={args.trials} -> {args.out}")
    print()
    print(results["conclusion"])
    print()
    print("verdict:", results["verdict"])
    for c in results["caveats"]:
        print("注记：", c)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
