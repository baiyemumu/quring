"""双节点 loopback 同步：A regtest 挖矿，B 经种子 hello+getblocks 追赶。

带超时保护；时间戳/regtest 钩子未落地时 skip 并写明原因（不删测试）。
"""
import time

import pytest

from qam_node.consensus import ethash_c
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
        # 先让 A 单独挖到 2 块再启动 B：本测试验的是 B 经种子
        # hello+getblocks 追赶已有链（IBD），不是边挖边 gossip。
        # B 先启动时其 TLS/gossip 线程与 A 矿工线程并发争抢
        # （C Ethash 全局 handler、chain.lock、GIL），CI 慢
        # runner 上出现过 A 高度恒 0 直到超时。不要等 B 追平
        # A 才停矿：regtest 0.2s/块时 A 产块快于 B 同步，
        # B>=A 的瞬间可能永不出现，停矿后 B 也追不平。
        deadline = time.time() + 180
        while time.time() < deadline and app_a.chain.height < 2:
            time.sleep(0.5)
        miner = app_a.miner
        assert app_a.chain.height >= 2, (
            "A did not mine 2 blocks in time: "
            f"height={app_a.chain.height} "
            f"miner_attempts={miner.attempts if miner else None} "
            f"miner_thread_alive={miner.thread_alive if miner else None} "
            f"miner_last_error={miner.last_error if miner else None} "
            f"miner_last_reject={miner.last_reject if miner else None} "
            f"ethash_backend={ethash_c.backend_name()}")
        if app_a.miner is not None:
            app_a.miner.stop()
            app_a.miner = None
        seed = f"127.0.0.1:{app_a.settings.listen_port}"
        app_b = NodeApp(_settings(tmp_path / "b", seeds=[seed]))
        app_b.start()
        deadline = time.time() + 60
        while time.time() < deadline and \
                app_b.chain.height < app_a.chain.height:
            time.sleep(0.5)
        assert app_b.chain.height == app_a.chain.height, (
            f"B did not sync: b_height={app_b.chain.height} "
            f"a_height={app_a.chain.height} "
            f"b_peers={app_b.peers.peer_count} "
            f"b_handshakes_failed={app_b.peers.handshakes_failed} "
            f"a_peers={app_a.peers.peer_count}")
        assert app_b.chain.tip_hash == app_a.chain.tip_hash
        assert app_b.peers.peer_count >= 1
    finally:
        if app_b is not None:
            app_b.stop()
        app_a.stop()
