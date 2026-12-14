"""Monte Carlo 仿真产物测试（草案 v7.13 §14.3、§14.6 14-2；F246）。

本文件**只断言仿真产物存在且结论字段完整，不重跑全量仿真**——全量仿真
由 ``qam_node/difficulty/monte_carlo/run_monte_carlo.py`` 跑，结果 JSON
落盘在 ``qam_node/difficulty/monte_carlo/monte_carlo_results.json``
（种子 20261208，1,000 次/场景；重跑得字节相同的 JSON）。

结论一律是“模拟结果、非实网实测”。关键数字钉死为本次运行的实测值：
若仿真脚本、种子或参数改动导致结果变化，本文件会 loud fail，提示
同步更新 ``monte_carlo/README.md`` 与 TEST-REPORT 的 Stage 2 章节。
"""

import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RESULTS = REPO / "qam_node" / "difficulty" / "monte_carlo" / "monte_carlo_results.json"


def _load_strict():
    """严格 JSON 解析：NaN/Infinity 一律拒收（结果 JSON 不许含非严格 token）。"""
    raw = RESULTS.read_text(encoding="utf-8")
    assert "NaN" not in raw and "Infinity" not in raw
    return json.loads(raw, parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))


def test_results_file_exists_and_is_strict_json():
    assert RESULTS.is_file()
    data = _load_strict()
    assert data["schema_version"] == 1
    assert data["seed"] == 20261208
    assert data["trials_per_scenario"] == 1000


def test_all_scenarios_present_with_required_fields():
    data = _load_strict()
    for name in ("S-A", "S-B", "S-C", "F156-60", "F156-40", "F156-40-control-no-manipulation"):
        sc = data["scenarios"][name]
        assert sc["trials"] == 1000, name
        assert isinstance(sc["pass"], bool), name
        assert isinstance(sc["criterion"], str) and sc["criterion"], name
    assert data["S-D"]["status"] == "not_done"  # 孤块率未做，不编数字
    assert isinstance(data["verdict"], str) and data["verdict"]
    assert isinstance(data["verdict_pass"], bool)
    assert isinstance(data["conclusion"], str) and data["conclusion"]
    assert isinstance(data["caveats"], list) and data["caveats"]


def test_sa_key_numbers():
    """S-A 关键数字（本次运行实测值）：拉回中位数 12 块、最大 26 块 ≤ 60。"""
    sa = _load_strict()["scenarios"]["S-A"]
    assert sa["pass"] is True
    assert sa["blocks_to_expected_in_range"]["median"] == 12.0
    assert sa["blocks_to_expected_in_range"]["max"] == 26.0
    assert sa["frac_blocks_to_expected_gt_60"] == 0.0
    assert sa["frac_wall_to_expected_gt_1800s"] == 0.0


def test_sb_key_numbers():
    """S-B 关键数字（本次运行实测值）：恢复中位数 3747.39 秒，>24h 占比 0。"""
    sb = _load_strict()["scenarios"]["S-B"]
    assert sb["pass"] is True
    assert abs(sb["wall_to_recovery_s"]["median"] - 3747.389779890973) < 1e-6
    assert sb["frac_wall_gt_24h"] == 0.0
    assert sb["blocks_to_recovery"]["median"] == 10.0


def test_sc_key_numbers():
    """S-C 关键数字（本次运行实测值）：均值 34.446 秒、中位数 34 秒、确定性 34 秒。"""
    sc = _load_strict()["scenarios"]["S-C"]
    assert sc["pass"] is True
    assert sc["deterministic_t_avg"] == 34
    assert sc["t_avg"]["median"] == 34.0
    assert abs(sc["t_avg"]["mean"] - 34.446) < 1e-9
    assert abs(sc["mean_deviation_from_34"] - 0.01311764705882347) < 1e-12
    assert sc["frac_deviation_gt_10pct"] == 0.423


def test_f156_key_numbers():
    """F156 关键数字（本次运行实测值）：60% 比值中位数 1.4998；40% 0.6666，
    终态超车 2/1000；对照组 15/1000。"""
    data = _load_strict()["scenarios"]
    f60 = data["F156-60"]
    assert f60["pass"] is True
    assert abs(f60["ratio"]["median"] - 1.4997625035302602) < 1e-12
    assert f60["end_overtake_trials"] == 1000
    f40 = data["F156-40"]
    assert f40["pass"] is True
    assert abs(f40["ratio"]["median"] - 0.6666416773986656) < 1e-12
    assert f40["end_overtake_trials"] == 2
    f40c = data["F156-40-control-no-manipulation"]
    assert f40c["end_overtake_trials"] == 15
    assert f40c["manipulated"] is False


def test_overall_verdict_is_pass_with_caveats():
    """总体 verdict 为 PASS（附注）；caveats 须含 F156-40 超车与 S-A 振荡注记。"""
    data = _load_strict()
    assert data["verdict_pass"] is True
    assert data["verdict"].startswith("PASS")
    joined = "\n".join(data["caveats"])
    assert "F156-40" in joined
    assert "S-A" in joined
    assert "S-D" in joined
