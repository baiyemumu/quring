"""Stage 5 lane ② — S1–S10 统计脚本（A8）单元测试 + S9 本地同步正确性。

统计函数用合成数据测边界（33%/75%/10% 的通过与刚好超标、6/6 分叉
与 5/6 短重组、28 天边界）；S9 同步测试只断言本地合成链能完整同步，
**不断言耗时**（耗时是环境相关的测量值，见 TESTNET-S1-S10-STATUS.md
§S9 的实测记录；真实网络同步时长仍待测试网实测）。
"""
import pytest

from qam_node.testnet_stats import (
    address_shares, estimate_hashrate, is_consensus_fork,
    longest_continuous_days, reorg_depth_stats, s1_check, s5_check,
    s6_check, top_n_share,
)


def test_s6_shares_and_thresholds():
    addrs = ["A"] * 30 + ["B"] * 30 + ["C"] * 20 + ["D"] * 20
    shares = address_shares(addrs)
    assert shares == {"A": 0.30, "B": 0.30, "C": 0.20, "D": 0.20}
    assert top_n_share(shares, 3) == pytest.approx(0.80)
    res = s6_check(addrs, founder_addresses={"A"})
    assert res["single_ok"] is True  # 30% ≤ 33%
    assert res["top3_ok"] is False  # 80% > 75%
    assert res["founder_ok"] is False  # 30% > 10%
    assert res["pass"] is False
    # 边界：单一地址最大值恰好 33% 通过、34% 不通过：
    ok33 = s6_check(["A"] * 33 + ["B"] * 33 + ["C"] * 33 + ["D"],
                    founder_addresses=set())
    assert ok33["single_ok"] is True
    bad34 = s6_check(["A"] * 34 + ["B"] * 33 + ["C"] * 33,
                     founder_addresses=set())
    assert bad34["single_ok"] is False
    # 创始人恰好 10% 通过：
    f10 = s6_check(["F"] * 10 + ["X"] * 90, founder_addresses={"F"})
    assert f10["founder_share"] == pytest.approx(0.10)
    assert f10["founder_ok"] is True
    assert address_shares([]) == {}
    assert s6_check([], set())["pass"] is True  # 空输入：零块、零占比


def test_reorg_depth_stats_and_fork_rule():
    stats = reorg_depth_stats([1, 1, 2, 3, 5, 6, 7, 130])
    assert stats["n"] == 8
    assert stats["max"] == 130
    assert stats["median"] == 4.0
    assert stats["count_ge_6"] == 3
    assert stats["count_ge_120_alert"] == 1
    assert reorg_depth_stats([])["n"] == 0
    assert is_consensus_fork(6, 6) is True
    assert is_consensus_fork(6, 5) is False  # 一支不足 6 块是短重组
    assert is_consensus_fork(5, 6) is False
    assert is_consensus_fork(120, 120) is True


def test_s1_longest_run_boundary():
    assert longest_continuous_days([True] * 27) == 27
    assert longest_continuous_days([True] * 28) == 28
    assert longest_continuous_days([True] * 20 + [False] + [True] * 28) == 28
    assert s1_check([True] * 27)["pass"] is False
    assert s1_check([True] * 28)["pass"] is True


def test_s5_counts_duplicates_and_known_issues_excluded():
    reports = (
        [{"severity": "medium", "status": "fixed", "duplicate_of": None,
          "known_issue": False}] * 9
        + [{"severity": "low", "status": "accepted", "duplicate_of": None,
            "known_issue": False}]
        + [{"severity": "critical", "status": "fixed", "duplicate_of": None,
            "known_issue": False}]
        + [{"severity": "medium", "status": "fixed", "duplicate_of": "r1",
            "known_issue": False}]  # 重复报告不计
        + [{"severity": "high", "status": "open", "duplicate_of": None,
            "known_issue": True}]  # 已知问题不计
    )
    res = s5_check(reports)
    assert res["valid_reports"] == 11
    assert res["pass"] is True
    bad = s5_check(
        [{"severity": "critical", "status": "open", "duplicate_of": None,
          "known_issue": False}] * 10
        + [{"severity": "high", "status": "open", "duplicate_of": None,
            "known_issue": False}])
    assert bad["pass"] is False
    assert bad["critical_unfixed"] == 10
    assert bad["high_unfixed"] == 1


def test_estimate_hashrate_known_anchor():
    # 稳态锚：target 2^224、30 秒/块 → H = 2^32/30 ≈ 143,165,576.5 H/s。
    assert estimate_hashrate(30.0, 2 ** 224) == pytest.approx(2 ** 32 / 30)
    # 到顶 target 2^228、1.87150 秒/块 → 约 143,433,000 H/s（V100 4 卡实测锚）。
    assert estimate_hashrate(2 ** 28 / 143_433_000, 2 ** 228) == pytest.approx(
        143_433_000, rel=1e-9)
    with pytest.raises(ValueError):
        estimate_hashrate(30.0, 0)
    with pytest.raises(ValueError):
        estimate_hashrate(0.0, 2 ** 224)


def test_s9_local_sync_pipeline_completes(tmp_path):
    """S9 本地部分：合成链（创世 + 300 块）经 sync_bodies 完整同步。

    只断言正确性（300/300、apply 回调 300 次）；不含 PoW 验证（非创世头
    的 PoW 接受路径本地不可行，见 sync/ibd.py 模块说明）与真实网络，
    因此**不是**测试网 S9 的达标证据，见状态文档。
    """
    from lane1_helpers import (
        FP, T0, ML_DIGEST_SYN, genesis_header, genesis_tx, make_coinbase,
        header_for_child,
    )
    from qam_node.consensus.header import header_hash
    from qam_node.consensus.transaction import (
        TxOutput, compute_txid, serialize_tx_body,
    )
    from qam_node.sync.ibd import sync_bodies
    from qam_node.validation.block import (
        Block, compute_tx_root, compute_wtxid_root,
    )
    gh = genesis_header()
    headers, blocks = [gh], [Block(gh, (genesis_tx(),))]
    parent = gh
    for h in range(1, 301):
        wroot = compute_wtxid_root([bytes(32)], FP)
        cb = make_coinbase(h, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)], wroot)
        txids = [compute_txid(serialize_tx_body(cb), FP)]
        hdr = header_for_child(parent, h, T0 + 30 * h, 2 ** 224,
                               compute_tx_root(txids, FP))
        blocks.append(Block(hdr, (cb,)))
        headers.append(hdr)
        parent = hdr
    by_hash = {header_hash(b.header): b for b in blocks}
    applied: list[int] = []
    synced = sync_bodies(headers[1:], fetch_fn=lambda hdr: by_hash.get(header_hash(hdr)),
                         apply_fn=lambda b: applied.append(b.header.height),
                         parent=gh, expected_target=2 ** 224)
    assert len(synced) == 300
    assert len(applied) == 300
    assert applied == list(range(1, 301))
