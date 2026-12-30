"""GPU 矿工 M1：getmininginfo/getwork/submitwork regtest 闭环。

节点出题、矿工只找 nonce：测试里用 Ethash 轻验证逐个试 nonce
模拟 GPU 交卷（regtest target 2^254，期望约 4 次）。
"""
import pytest

from qam_node.consensus import ethash
from qam_node.nodeapp.app import NodeApp
from qam_node.nodeapp.rpc import RpcError
from qam_node.nodeapp.settings import NodeSettings


def _app(tmp_path):
    app = NodeApp(NodeSettings(
        datadir=tmp_path, network="regtest", listen_host="127.0.0.1",
        listen_port=0, rpc_port=0, mining_mode="gpu"))
    app.start()
    return app


def _find_nonce(job):
    hh = bytes.fromhex(job["header_hash_hex"])
    target = int(job["target_hex"], 16)
    cache, n_cache = ethash.get_cache(job["height"])
    for nonce in range(1_000_000):
        ok, mix, _ = ethash.verify_pow(
            hh, nonce, target, cache=cache, n_cache=n_cache,
            block_number=job["height"])
        if ok:
            return nonce, mix
    raise AssertionError("no nonce found")


def test_gpu_work_roundtrip(tmp_path):
    app = _app(tmp_path)
    try:
        info = app.rpc_dispatch("getmininginfo", {"miner_id": "rig1"})
        assert info["mining_mode"] == "gpu"
        assert info["next_height"] == 1
        assert info["template_ready"] is True
        job = app.rpc_dispatch("getwork", {"miner_id": "rig1"})
        assert job["height"] == 1
        assert job["coinbase_height"] == 1
        assert len(job["header_hash_hex"]) == 64
        # 同 miner_id 重复领任务幂等（同 job）
        job2 = app.rpc_dispatch("getwork", {"miner_id": "rig1"})
        assert job2["job_id"] == job["job_id"]
        nonce, mix = _find_nonce(job)
        res = app.rpc_dispatch("submitwork", {
            "job_id": job["job_id"], "nonce_hex": f"{nonce:016x}",
            "mix_hash_hex": mix.hex(), "miner_id": "rig1",
            "device_id": 0})
        assert res["accepted"] is True, res
        assert res["status"] == "accepted"
        assert app.chain.height == 1
        # 重复交卷 duplicate
        res2 = app.rpc_dispatch("submitwork", {
            "job_id": job["job_id"], "nonce_hex": f"{nonce:016x}"})
        assert res2["status"] == "duplicate"
        # 未知 job stale
        res3 = app.rpc_dispatch("submitwork", {
            "job_id": "00" * 16, "nonce_hex": "0000000000000000"})
        assert res3["status"] == "stale"
        # 下一高度新任务
        job3 = app.rpc_dispatch("getwork", {"miner_id": "rig1"})
        assert job3["height"] == 2
        assert job3["job_id"] != job["job_id"]
    finally:
        app.stop()


def test_gpu_work_rejects_browser_origin(tmp_path):
    app = _app(tmp_path)
    try:
        with pytest.raises(RpcError, match="browser-origin"):
            app.rpc_dispatch("getwork", {"miner_id": "rig1"},
                             headers={"origin": "https://evil.example"})
    finally:
        app.stop()


def test_gpu_work_not_configured(tmp_path):
    app = NodeApp(NodeSettings(
        datadir=tmp_path, network="regtest", listen_host="127.0.0.1",
        listen_port=0, rpc_port=0))
    app.start()
    try:
        with pytest.raises(RpcError, match="mining_not_configured"):
            app.rpc_dispatch("getwork", {"miner_id": "rig1"})
    finally:
        app.stop()


def test_getwork_min_diff_fields(tmp_path):
    """Regression (issue #20): getwork must return the F328 min-diff
    status fields, not raise NameError on a bare ``chain`` name."""
    app = _app(tmp_path)
    try:
        job = app.rpc_dispatch("getwork", {"miner_id": "rig1"})
        assert isinstance(job["min_diff_eligible"], bool)
        assert job["min_diff_seconds_until"] is None or isinstance(
            job["min_diff_seconds_until"], int)
        assert job["seconds_until"] == job["min_diff_seconds_until"]
        info = app.rpc_dispatch("getmininginfo", {"miner_id": "rig1"})
        assert job["min_diff_eligible"] == info["min_diff_eligible"]
        assert job["min_diff_seconds_until"] == info["min_diff_seconds_until"]
    finally:
        app.stop()
