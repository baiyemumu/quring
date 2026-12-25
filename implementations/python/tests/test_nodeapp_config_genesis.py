"""nodeapp 配置解析/覆盖、network 非法值拒绝、创世确定性。"""
import pytest

from qam_node import config
from qam_node.nodeapp.genesis import genesis_block, genesis_hash
from qam_node.nodeapp.settings import DEFAULT_REGTEST_TARGET, load_settings
from qam_node.p2p.gossip import encode_block_payload


def test_config_constants():
    assert config.CHAIN_FINGERPRINT_TESTNET[:4].hex() == "3466b0fe"
    assert config.CHAIN_ID_TESTNET.hex() == "3466b0fe"
    assert config.CHAIN_ID_REGTEST.hex() == "00e94446"
    assert config.DEFAULT_P2P_PORT == 31415
    assert config.CHAIN_FINGERPRINT_TESTNET != config.CHAIN_FINGERPRINT_REGTEST
    assert config.CHAIN_FINGERPRINT_TESTNET != config.CHAIN_FINGERPRINT_MAINNET


def test_defaults_testnet_31415():
    s = load_settings()
    assert s.network == "testnet"
    assert s.listen_port == 31415
    assert s.rpc_port == 31416
    assert s.mining is False
    assert s.effective_regtest_target is None


def test_toml_and_cli_override(tmp_path):
    cfg = tmp_path / "node.toml"
    cfg.write_text(
        '[node]\n'
        f'datadir = "{tmp_path}/data"\n'
        'listen_host = "127.0.0.1"\n'
        'listen_port = 32000\n'
        'seeds = ["127.0.0.1:31415"]\n'
        'network = "regtest"\n'
        '[mining]\n'
        'enabled = true\n'
        'miner_type = 4\n'
        'regtest_block_interval_seconds = 0.5\n'
        '[rpc]\n'
        'host = "127.0.0.1"\n'
        'port = 32001\n')
    s = load_settings(cfg)
    assert s.network == "regtest"
    assert s.listen_port == 32000
    assert s.seeds == ["127.0.0.1:31415"]
    assert s.mining is True and s.miner_type == 4
    assert s.regtest_block_interval_seconds == 0.5
    assert s.rpc_port == 32001
    assert s.effective_regtest_target == DEFAULT_REGTEST_TARGET
    # 命令行覆盖配置文件；None 不覆盖。
    s2 = load_settings(cfg, {"listen_port": 33000, "network": None})
    assert s2.listen_port == 33000
    assert s2.network == "regtest"


@pytest.mark.parametrize("bad", ["mainnet", "MAINNET", "foo", ""])
def test_illegal_network_rejected(bad):
    with pytest.raises(ValueError):
        load_settings(overrides={"network": bad})


def test_illegal_network_in_toml_rejected(tmp_path):
    cfg = tmp_path / "node.toml"
    cfg.write_text('[node]\nnetwork = "mainnet"\n')
    with pytest.raises(ValueError):
        load_settings(cfg)


def test_bad_seed_and_miner_type_rejected():
    with pytest.raises(ValueError):
        load_settings(overrides={"seeds": ["no-port"]})
    with pytest.raises(ValueError):
        load_settings(overrides={"miner_type": 2})


def test_genesis_deterministic_testnet():
    a, b = genesis_block("testnet"), genesis_block("testnet")
    assert encode_block_payload(a) == encode_block_payload(b)
    assert genesis_hash("testnet") == genesis_hash("testnet")
    assert a.header.height == 0
    assert a.header.timestamp == 1_765_411_200  # 2025-12-11T00:00:00Z
    assert a.header.target == 2**224
    assert len(a.transactions) == 1
    assert a.transactions[0].outputs[0].type_byte == 0xC1
    assert a.transactions[0].outputs[0].amount_qunit == 0


def test_genesis_regtest_differs():
    rt = DEFAULT_REGTEST_TARGET
    assert genesis_hash("regtest", rt) == genesis_hash("regtest", rt)
    assert genesis_hash("regtest", rt) != genesis_hash("testnet")
    assert genesis_block("regtest", rt).header.target == rt
    with pytest.raises(ValueError):
        genesis_block("regtest")  # 必须显式给 regtest_target
    with pytest.raises(ValueError):
        genesis_block("mainnet")


def test_direct_settings_mining_true_normalizes_to_cpu(tmp_path):
    """Regression: NodeSettings(mining=True) built directly (no TOML)
    must mine. validate() was only called by load_settings(), so
    mining_mode stayed "off" and NodeApp never created the miner;
    test_nodeapp_twonode timed out at height 0 in CI."""
    from qam_node.nodeapp.app import NodeApp
    from qam_node.nodeapp.settings import NodeSettings

    s = NodeSettings(datadir=tmp_path, network="regtest",
                     listen_host="127.0.0.1", listen_port=0, rpc_port=0,
                     mining=True)
    app = NodeApp(s)
    assert s.mining_mode == "cpu"
    app.start()
    try:
        assert app.miner is not None
    finally:
        app.stop()
