"""测试网成功标准 S1–S10 统计脚本（参与计划 §5.1 口径，A8）。

本模块只做**纯统计函数**：输入是调用方提供的链上/运维记录（出块地址
列表、重组深度列表、每日在线记录、bug 报告列表），输出统计值与达标
判定。**它不产生测试网数据**——S1/S2/S3/S4/S6 须真实测试网运行
≥28 天与外部参与者，本地无法完成（见 TESTNET-S1-S10-STATUS.md）；
本模块的价值是：测试网一旦有数据，统计口径已事先写死、可复核。

口径（参与计划 §5.1，逐项注明）：
- S6：任意连续 7 天窗口内，单一地址出块占比 ≤ 33%；前 3 个地址合计
  ≤ 75%；创始人已公布地址占比 ≤ 10%（按出块地址统计；矿池地址须注
  明“矿池地址，多人共享”——本函数只算地址，不认人）。
- S4：分叉 = 两条链分叉后各自延伸 ≥ 6 块且均被不同节点接受；
  6 块以内的短重组不计为分叉，但须记录重组深度分布。
- S1：从创世块时间起算，节点可同步、可出块、可交易的天数 ≥ 28 天。
- S5：有效报告 ≥ 10 份；致命级 0 份未修复、严重级 0 份未修复；
  一般/轻微级 100% 有处理结论；重复报告只计第一份；已知问题不计入。
- S9：新节点从创世同步到最新高度的时长——目标值待首次实测后定，
  不先编数字（本模块只提供计时工具函数，不提供目标值）。
"""
from __future__ import annotations

import statistics
from collections import Counter

S6_SINGLE_MAX = 0.33
S6_TOP3_MAX = 0.75
S6_FOUNDER_MAX = 0.10
S4_FORK_MIN_BRANCH = 6
S1_MIN_DAYS = 28
S5_MIN_REPORTS = 10
REORG_ALERT_DEPTH = 120  # 草案 §14.4：只告警、不拦截


def address_shares(miner_addresses: list[str]) -> dict[str, float]:
    """出块地址占比（按地址，不按人）。空列表返回 {}。"""
    n = len(miner_addresses)
    if n == 0:
        return {}
    counts = Counter(miner_addresses)
    return {a: c / n for a, c in counts.items()}


def top_n_share(shares: dict[str, float], n: int = 3) -> float:
    """前 n 个地址合计占比。"""
    return sum(sorted(shares.values(), reverse=True)[:n])


def s6_check(miner_addresses: list[str],
             founder_addresses: set[str]) -> dict:
    """S6 算力分布检查。返回占比与三项是否达标。

    阈值比较用整数交叉相乘（count*100 <= 33*n），不用浮点比较——
    33/100 的二进制浮点略大于 0.33，浮点比较会把“恰好 33%”误判为超标。
    """
    n = len(miner_addresses)
    shares = address_shares(miner_addresses)
    counts = Counter(miner_addresses)
    single_count = max(counts.values()) if counts else 0
    top3_count = sum(sorted(counts.values(), reverse=True)[:3])
    founder_count = sum(c for a, c in counts.items() if a in founder_addresses)
    single_ok = single_count * 100 <= 33 * n
    top3_ok = top3_count * 100 <= 75 * n
    founder_ok = founder_count * 100 <= 10 * n
    return {
        "blocks": n,
        "addresses": len(shares),
        "single_max_share": max(shares.values()) if shares else 0.0,
        "top3_share": top_n_share(shares, 3),
        "founder_share": (founder_count / n) if n else 0.0,
        "single_ok": single_ok,
        "top3_ok": top3_ok,
        "founder_ok": founder_ok,
        "pass": single_ok and top3_ok and founder_ok,
    }


def reorg_depth_stats(depths: list[int]) -> dict:
    """重组深度分布（S4 的记录口径；深度 ≥ 120 块触发告警阈值）。"""
    if not depths:
        return {"n": 0, "max": 0, "median": 0, "p95": 0,
                "count_ge_6": 0, "count_ge_120_alert": 0}
    ordered = sorted(depths)
    idx = min(len(ordered) - 1, int(0.95 * len(ordered)))
    return {
        "n": len(depths),
        "max": max(depths),
        "median": statistics.median(depths),
        "p95": ordered[idx],
        "count_ge_6": sum(1 for d in depths if d >= 6),
        "count_ge_120_alert": sum(1 for d in depths if d >= REORG_ALERT_DEPTH),
    }


def is_consensus_fork(branch_a_len: int, branch_b_len: int) -> bool:
    """S4 分叉判定：两分支各自延伸 ≥ 6 块才算分叉；否则是短重组。"""
    return branch_a_len >= S4_FORK_MIN_BRANCH and branch_b_len >= S4_FORK_MIN_BRANCH


def longest_continuous_days(daily_ok: list[bool]) -> int:
    """S1：最长连续达标天数（daily_ok 按创世起每天一个布尔值）。"""
    best = cur = 0
    for ok in daily_ok:
        cur = cur + 1 if ok else 0
        best = max(best, cur)
    return best


def s1_check(daily_ok: list[bool]) -> dict:
    """S1 连续运行 ≥ 28 天检查。"""
    longest = longest_continuous_days(daily_ok)
    return {"days_recorded": len(daily_ok), "longest_run_days": longest,
            "pass": longest >= S1_MIN_DAYS}


def s5_check(reports: list[dict]) -> dict:
    """S5 bug 报告统计。

    每份报告：{"severity": "critical|high|medium|low",
    "status": "fixed|workaround_accepted|accepted|rejected|open",
    "duplicate_of": <首份报告 id 或 None>, "known_issue": bool}。
    重复报告只计第一份；已知问题（草案 §10 未修项）不计入新发现。
    """
    fresh = [r for r in reports
             if not r.get("duplicate_of") and not r.get("known_issue")]
    crit_open = [r for r in fresh if r["severity"] == "critical"
                 and r["status"] == "open"]
    high_open = [r for r in fresh if r["severity"] == "high"
                 and r["status"] == "open"]
    unresolved_minor = [r for r in fresh
                        if r["severity"] in ("medium", "low")
                        and r["status"] == "open"]
    return {
        "valid_reports": len(fresh),
        "critical_unfixed": len(crit_open),
        "high_unfixed": len(high_open),
        "minor_without_conclusion": len(unresolved_minor),
        "pass": (len(fresh) >= S5_MIN_REPORTS and not crit_open
                 and not high_open and not unresolved_minor),
    }


def estimate_hashrate(mean_block_time_s: float, target: int) -> float:
    """由平均出块时间与 target 推算全网算力（H/s）。

    H = (2**256 / target) / mean_block_time。target <= 0 或时间 <= 0 时
    抛 ValueError（不返回无意义的数字）。
    """
    if target <= 0:
        raise ValueError("target must be > 0")
    if mean_block_time_s <= 0:
        raise ValueError("mean block time must be > 0")
    return (2 ** 256 / target) / mean_block_time_s
