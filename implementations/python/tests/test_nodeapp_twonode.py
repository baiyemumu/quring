"""双节点 loopback 同步：A regtest 挖矿，B 经种子 hello+getblocks 追赶。

带超时保护；时间戳/regtest 钩子未落地时 skip 并写明原因（不删测试）。
"""
import time

import pytest

from qam_node.nodeapp.app import NodeApp
from qam_node.nodeapp.chain import HOOKS_LANDED
from qam_node.nodeapp.settings import NodeSettings

pytestmark = pytest.mark.skipif(
    not HOOKS_LANDED,
    reason="未验证（等时间戳/regtest 钩子子 agent）：validate_header/"
           "validate_block 尚无 enforce_past_lag/regtest_target，"
           "regtest 块会被共识 TARGET-CHECK 拒绝")


def _settings(datadir, **kw):
    base = dict(datadir=datadir, network="regtest",
                listen_host="127.0.0.1", listen_port=0, rpc_port=0)
    base.update(kw)
    return NodeSettings(**base)


def test_two_node_regtest_sync(tmp_path):
    app_a = NodeApp(_settings(tmp_path / "a", mining=True,
                              regtest_block_interval_seconds=0.2))
    app_a.start()
    app_b = None
    try:
        seed = f"127.0.0.1:{app_a.settings.listen_port}"
        app_b = NodeApp(_settings(tmp_path / "b", seeds=[seed]))
        app_b.start()
        # 等 A 至少挖到 2 块、B 追上（首块含 Ethash cache 懒建，放宽超时）。
        deadline = time.time() + 180
        while time.time() < deadline:
            if app_a.chain.height >= 2 and \
                    app_b.chain.height >= app_a.chain.height:
                break
            time.sleep(0.5)
        assert app_a.chain.height >= 2, "A did not mine 2 blocks in time"
        # 停 A 矿工，等 B 追平到同一 tip。
        if app_a.miner is not None:
            app_a.miner.stop()
            app_a.miner = None
        deadline = time.time() + 60
        while time.time() < deadline and \
                app_b.chain.height < app_a.chain.height:
            time.sleep(0.5)
        assert app_b.chain.height == app_a.chain.height
        assert app_b.chain.tip_hash == app_a.chain.tip_hash
        assert app_b.peers.peer_count >= 1
    finally:
        if app_b is not None:
            app_b.stop()
        app_a.stop()
