#!/usr/bin/env python3
"""S-A 长窗收敛仿真 CLI（F294/T10，v7.14 §1.4）。

用法（在 qam-node/ 仓库根目录下）::

    ./.venv/bin/python -m qam_node.difficulty.monte_carlo.run_sa_long_window [--trials N] [--seed S] [--out PATH]

默认试验次数 1,000 次（F246 下限）、默认种子 20261208、默认窗口 300 块。
结果 JSON 默认写到 ``qam_node/difficulty/monte_carlo/sa_long_window_results.json``，
**绝不覆盖** ``monte_carlo_results.json``。

方法：每试验复刻 S-A 前缀（冻结窗 60 块 Exp(30) + E9 在 h=61 接入，
全网 3,823.433 MH/s），自 E[T] 首次拉回点起同一随机流、同一 LWMA 规则、
同一算力继续模拟 300 块；度量最长连续在区间段、达连续 30 块所需块数、
各窗口在区间占比、target 方向反转与 E[T] 进出区间次数、三段分段对比。
结论一律是“模拟结果、非实网实测”；本 CLI 只报数据，不提设计变更建议。
确定性：固定种子 + 种子偏移 5，结果 JSON 不含 wall-clock 时间戳，
同一种子/次数重跑得字节相同的 JSON。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# 直接跑脚本时也能 import 同包的 simulate（不依赖安装与 cwd）。
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from qam_node.difficulty.monte_carlo import simulate
from qam_node.difficulty.monte_carlo.run_monte_carlo import MODEL_ASSUMPTIONS

DEFAULT_OUT = Path(__file__).resolve().parent / "sa_long_window_results.json"


def build_results(seed: int, trials: int, blocks: int = simulate.LONG_WINDOW_BLOCKS) -> dict:
    """跑 S-A 长窗仿真并组装结果字典（JSON 可序列化；不含时间戳）。"""
    res = simulate.run_sa_long_window(seed=seed, trials=trials, blocks=blocks)
    old = {
        "source": "monte_carlo_results.json（种子 20261208，每场景 1,000 次）",
        "stability_next30_fraction_in_range_median": 0.23333333333333334,
        "stability_next30_fraction_in_range_mean": 0.2563666666666667,
        "blocks_to_expected_in_range_median": 12.0,
    }
    return {
        "schema_version": 1,
        "scenario": "S-A-long-window",
        "seed": seed,
        "seed_offset": simulate.SEED_OFFSET_SA_LONG_WINDOW,
        "trials": trials,
        "window_blocks": blocks,
        "engine": {
            "module": "qam_node.difficulty.monte_carlo.simulate",
            "version": simulate.SA_LONG_WINDOW_VERSION,
            "functions": ["simulate_sa_long_window", "run_sa_long_window"],
            "random_source": (
                "random.Random(seed + seed_offset)，Mersenne Twister；"
                "每试验单条随机流：S-A 前缀（60 块冻结窗 + 至拉回点）与"
                "长窗 300 块共用同一流，不另起试验"
            ),
            "lwma": "与既有 simulate.py 相同：lwma_tavg / lwma_step_from_tavg，参数未改",
        },
        "model": {
            "assumptions": MODEL_ASSUMPTIONS[:6],
            "note": "模拟结果、非实网实测；与 S-A 相同模型假设（泊松出块、时间戳诚实、算力恒定、冻结窗 Exp(30)）。",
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
        },
        "definitions": {
            "in_range": "E[T]（target 蕴含的期望出块时间）在 [15, 60] 秒内",
            "steady": "首次拉回后连续 30 块 E[T] 留在 [15, 60] 秒（草案 v7.14 §1.4 F294 定义，不放宽）",
            "blocks_to_30_consecutive": "首次出现连续 30 块在区间内时该段结束块的块序（1-based）；300 块内达不到记为 never_within_300",
            "target_direction_reversals_300": "target 逐块变化方向反转次数：相邻非零差分的符号变化计 1 次；target 不变不计。target 序列含拉回点 target 作第 0 元",
            "et_range_crossings_300": "E[T] 进出区间次数：状态序列 = [拉回点在区间内] + 300 块每块状态，计相邻变化次数",
            "segments": "300 块分三段各 100 块（1-100 / 101-200 / 201-300）；段内 target 方向反转与 E[T] 进出次数为段内统计，不含段边界",
            "window_fractions": "fraction_in_range_W 为拉回后前 W 块内 E[T] 在区间内的占比（W=30/60/120/300）",
        },
        "results": res,
        "comparison_with_previous": {
            "old_30_block_window": old,
            "new_30_block_window_median": res["fraction_in_range_30"]["median"],
            "new_60_block_window_median": res["fraction_in_range_60"]["median"],
            "new_120_block_window_median": res["fraction_in_range_120"]["median"],
            "new_300_block_window_median": res["fraction_in_range_300"]["median"],
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S-A 长窗收敛仿真（F294/T10）")
    parser.add_argument("--trials", type=int, default=simulate.TRIALS)
    parser.add_argument("--seed", type=int, default=simulate.SEED)
    parser.add_argument("--blocks", type=int, default=simulate.LONG_WINDOW_BLOCKS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    if args.trials < 1000:
        print(f"拒绝：试验次数 {args.trials} < F246 下限 1,000 次/场景。", file=sys.stderr)
        return 2
    if args.blocks < 300:
        print(f"拒绝：窗口块数 {args.blocks} < 长窗下限 300 块。", file=sys.stderr)
        return 2
    results = build_results(seed=args.seed, trials=args.trials, blocks=args.blocks)
    args.out.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"seed={args.seed} offset={simulate.SEED_OFFSET_SA_LONG_WINDOW} trials={args.trials} blocks={args.blocks} -> {args.out}")
    r = results["results"]
    print(f"在区间占比中位数：30块 {r['fraction_in_range_30']['median']:.3f} / "
          f"60块 {r['fraction_in_range_60']['median']:.3f} / "
          f"120块 {r['fraction_in_range_120']['median']:.3f} / "
          f"300块 {r['fraction_in_range_300']['median']:.3f}")
    print(f"最长连续在区间段中位数：{r['longest_run_in_range_300']['median']:.0f} 块")
    print(f"达连续30块：{r['blocks_to_30_consecutive_achieved_trials']}/{args.trials} 次，"
          f"300块内始终达不到 never_within_300 = {r['never_within_300_trials']}/{args.trials}")
    print(f"target 方向反转中位数：{r['target_direction_reversals_300']['median']:.0f} 次/300块；"
          f"E[T] 进出区间中位数：{r['et_range_crossings_300']['median']:.0f} 次/300块")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
