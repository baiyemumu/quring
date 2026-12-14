"""种子身份 pin 测试（2026-12-11，防首连冒充）。

覆盖：pin 语法解析（node_id / spki_hex / 两者 / TOML 表形）、
语法错误启动报错不降级、正确 pin 双节点连通、错误 pin 拒绝且
不登记 peer（peer 表为空）、无 pin 仍可连通且有醒目警告日志、
入站行为不变（无 pin 概念，NODEID+hello 双绑定登记）。
临时目录 + 随机端口（listen_port=0），regtest TEST-ONLY。
"""
import logging
import time

import pytest

from qam_node.__main__ import main as cli_main
from qam_node.crypto import keys
from qam_node.nodeapp.app import NodeApp
from qam_node.nodeapp.settings import (
    NodeSettings,
    load_settings,
    node_id_for_seed_public_key,
    parse_seed,
    parse_seed_entries,
    parse_seed_entry,
    spki_der_for_public_key,
)
from qam_node.p2p.tls_transport import TLSIdentity

PEER_LOGGER = "qam_node.nodeapp.peer"


def _identity():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    return pk, node_id_for_seed_public_key(pk), spki_der_for_public_key(pk)


def _settings(datadir, **kw):
    base = dict(datadir=datadir, network="regtest",
                listen_host="127.0.0.1", listen_port=0, rpc_port=0)
    base.update(kw)
    return NodeSettings(**base)


def _wait(pred, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.1)
    return pred()


# -- 解析单测 ---------------------------------------------------------------

def test_parse_unpinned_and_pinned_forms():
    _pk, nid, spki = _identity()
    assert len(nid) == 32 and len(spki) == 1974
    assert len(spki.hex()) == 3948
    e = parse_seed_entry("127.0.0.1:31415")
    assert (e.host, e.port, e.pinned) == ("127.0.0.1", 31415, False)
    assert parse_seed("127.0.0.1:31415") == ("127.0.0.1", 31415)
    e = parse_seed_entry(f"seed.example:31415@node_id={nid.hex()}")
    assert e.pinned and e.node_id == nid and e.spki_der is None
    e = parse_seed_entry(f"seed.example:31415@spki_hex={spki.hex()}")
    assert e.pinned and e.spki_der == spki and e.node_id is None
    # 两者同给、顺序任意、hex 大小写不敏感；canonical 归一。
    e = parse_seed_entry(
        f"seed.example:31415@spki_hex={spki.hex().upper()},"
        f"node_id={nid.hex().upper()}")
    assert e.node_id == nid and e.spki_der == spki
    assert parse_seed_entry(e.canonical()) == e
    # display 不刷整段 spki。
    assert len(e.display()) < 90
    # spki/node_id 构造与 TLS 层逐字节一致。
    pk, _sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    ident = TLSIdentity.from_raw_keypair(pk, _sk)
    assert spki_der_for_public_key(pk) == ident.spki_der
    assert node_id_for_seed_public_key(pk) == ident.node_id


def test_parse_toml_table_forms(tmp_path):
    _pk, nid, spki = _identity()
    cfg = tmp_path / "node.toml"
    cfg.write_text(
        "[node]\n"
        "seeds = [\n"
        f'  {{ host = "127.0.0.1", port = 31415, '
        f'node_id = "{nid.hex()}" }},\n'
        f'  {{ address = "127.0.0.2:31415", '
        f'spki_hex = "{spki.hex()}" }},\n'
        '  "127.0.0.3:31415",\n'
        "]\n")
    s = load_settings(cfg)
    entries = s.seed_entries
    assert [e.host for e in entries] == \
        ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
    assert entries[0].node_id == nid
    assert entries[1].spki_der == spki
    assert not entries[2].pinned
    # [[node.seeds]] 数组表形同样可读。
    cfg.write_text(
        "[[node.seeds]]\n"
        'host = "127.0.0.1"\nport = 31415\n'
        f'node_id = "{nid.hex()}"\n')
    assert load_settings(cfg).seed_entries[0].node_id == nid


@pytest.mark.parametrize("bad", [
    "127.0.0.1:31415@node_id=zz",                       # 非法 hex
    "127.0.0.1:31415@node_id=" + "00" * 31,             # 长度不对
    "127.0.0.1:31415@node_id=0x" + "00" * 32,           # 0x 前缀
    "127.0.0.1:31415@spki_hex=" + "00" * 100,           # spki 太短
    "127.0.0.1:31415@foo=" + "00" * 32,                 # 未知字段
    "127.0.0.1:31415@",                                 # 空 pin 段
    "127.0.0.1:31415@node_id",                          # 无 =
    "127.0.0.1:31415@node_id=",                         # 空值
    "127.0.0.1:31415@node_id=" + "00" * 32 + ",",       # 尾逗号
    "127.0.0.1:31415@node_id=" + "00" * 32
    + ",node_id=" + "11" * 32,                          # 重复字段
    "127.0.0.1:31415@node_id=" + "00" * 32 + "@x=1",    # 两个 @
    "127.0.0.1 :31415",                                 # 空格
    "127.0.0.1:99999",                                  # 端口越界
    ":31415",                                           # 无 host
])
def test_bad_seed_syntax_rejected(bad):
    with pytest.raises(ValueError):
        parse_seed_entry(bad)
    with pytest.raises(ValueError):
        load_settings(overrides={"seeds": [bad]})


def test_inconsistent_and_noncanonical_pins_rejected():
    _pk, nid, spki = _identity()
    _pk2, nid2, spki2 = _identity()
    # node_id 与 spki 不是同一把钥 -> 启动报错，不许二选一。
    with pytest.raises(ValueError, match="disagree"):
        parse_seed_entry(
            f"127.0.0.1:31415@node_id={nid2.hex()},"
            f"spki_hex={spki.hex()}")
    # spki 改一个 OID 字节 -> 非规范 ML-DSA-65 SPKI，拒绝。
    broken = bytearray(spki)
    broken[10] ^= 0xFF
    with pytest.raises(ValueError):
        parse_seed_entry(f"127.0.0.1:31415@spki_hex={bytes(broken).hex()}")
    # 同 endpoint 冲突 pin -> 报错；一带 pin 一不带 -> 合并为带 pin，
    # 绝不让无 pin 条目把 pin 稀释掉。
    with pytest.raises(ValueError, match="conflicting"):
        parse_seed_entries([
            f"127.0.0.1:31415@node_id={nid.hex()}",
            f"127.0.0.1:31415@node_id={nid2.hex()}"])
    with pytest.raises(ValueError, match="disagree"):
        parse_seed_entries([
            f"127.0.0.1:31415@node_id={nid2.hex()}",
            f"127.0.0.1:31415@spki_hex={spki.hex()}"])
    merged = parse_seed_entries([
        "127.0.0.1:31415", f"127.0.0.1:31415@node_id={nid.hex()}"])
    assert len(merged) == 1 and merged[0].node_id == nid


@pytest.mark.parametrize("bad_table", [
    {"host": "127.0.0.1", "port": 31415, "bogus": 1},       # 未知字段
    {"host": "127.0.0.1"},                                   # 缺 port
    {"address": "127.0.0.1:31415", "host": "127.0.0.1"},     # 两形同给
    {"host": "127.0.0.1", "port": "31415"},                  # port 类型
    {"host": "127.0.0.1", "port": True},                     # bool port
    {"host": "127.0.0.1", "port": 31415, "node_id": 123},    # pin 类型
    {"host": "127.0.0.1", "port": 31415,
     "spki": "00" * 1974},                                   # 错字段名
])
def test_bad_seed_table_rejected(bad_table):
    with pytest.raises(ValueError):
        parse_seed_entry(bad_table)


def test_pin_syntax_error_fails_startup_not_downgrade(tmp_path):
    # CLI：pin 语法错误 rc=2，不启动节点、不降级无 pin。
    assert cli_main(["--seed", "127.0.0.1:31415@node_id=zz",
                     "--datadir", str(tmp_path / "x")]) == 2
    assert cli_main(["--seed", "127.0.0.1:31415@bogus=" + "00" * 32,
                     "--datadir", str(tmp_path / "y")]) == 2
    # TOML 未知种子字段同样启动报错。
    cfg = tmp_path / "node.toml"
    cfg.write_text('[node]\nseeds = [{ host = "127.0.0.1", '
                   'port = 31415, bogus = 1 }]\n')
    with pytest.raises(ValueError):
        load_settings(cfg)
    # 直接构造 NodeSettings + validate 也抛。
    with pytest.raises(ValueError):
        _settings(tmp_path / "z",
                  seeds=["127.0.0.1:31415@node_id=zz"]).validate()


# -- 双节点集成 -------------------------------------------------------------

@pytest.fixture()
def node_a(tmp_path):
    app = NodeApp(_settings(tmp_path / "a"))
    app.start()
    yield app
    app.stop()


def _seed_for(node_a, pin_suffix=""):
    return f"127.0.0.1:{node_a.settings.listen_port}{pin_suffix}"


def _start_b(tmp_path, seed):
    app_b = NodeApp(_settings(tmp_path / "b", seeds=[seed]))
    app_b.start()
    return app_b


def test_correct_node_id_pin_connects(node_a, tmp_path, caplog):
    seed = _seed_for(node_a, f"@node_id={node_a.gossip.node_id.hex()}")
    with caplog.at_level(logging.WARNING, logger=PEER_LOGGER):
        app_b = _start_b(tmp_path, seed)
        try:
            assert _wait(lambda: node_a.peers.peer_count >= 1
                         and app_b.peers.peer_count >= 1)
            assert list(app_b.peers.peers) == [node_a.gossip.node_id]
            assert "UNPINNED SEED" not in caplog.text
        finally:
            app_b.stop()


def test_correct_spki_and_both_pins_connect(node_a, tmp_path):
    spki = spki_der_for_public_key(node_a.gossip.public_key)
    seed = _seed_for(
        node_a,
        f"@node_id={node_a.gossip.node_id.hex()},"
        f"spki_hex={spki.hex()}")
    app_b = _start_b(tmp_path, seed)
    try:
        assert _wait(lambda: node_a.peers.peer_count >= 1
                     and app_b.peers.peer_count >= 1)
        (session,) = [s for s in app_b.peers._sessions if s.registered]
        assert session.spki_der == spki
        assert session.node_id == node_a.gossip.node_id
    finally:
        app_b.stop()


def test_wrong_node_id_pin_rejected_no_peer_registered(
        node_a, tmp_path, caplog):
    _pk, stranger_nid, _spki = _identity()
    seed = _seed_for(node_a, f"@node_id={stranger_nid.hex()}")
    with caplog.at_level(logging.WARNING, logger=PEER_LOGGER):
        app_b = _start_b(tmp_path, seed)
        try:
            assert _wait(lambda: app_b.peers.handshakes_failed >= 1)
            # 给重试/对端清理留窗口后仍须双边 peer 表为空：
            # pin 不符在 NODEID/hello 登记前断开，绝不回退
            # accept-any（回退了 B 就会登记 A）。
            time.sleep(2.5)
            assert app_b.peers.peer_count == 0
            assert app_b.peers.peers == {}
            assert app_b.peers.handshakes_ok == 0
            assert node_a.peers.peer_count == 0
            assert "node_id pin mismatch" in caplog.text
            assert "no accept-any fallback" in caplog.text
        finally:
            app_b.stop()


def test_wrong_spki_pin_rejected_no_peer_registered(
        node_a, tmp_path, caplog):
    _pk, _nid, stranger_spki = _identity()
    seed = _seed_for(node_a, f"@spki_hex={stranger_spki.hex()}")
    with caplog.at_level(logging.WARNING, logger=PEER_LOGGER):
        app_b = _start_b(tmp_path, seed)
        try:
            assert _wait(lambda: app_b.peers.handshakes_failed >= 1)
            time.sleep(2.5)
            assert app_b.peers.peer_count == 0
            assert app_b.peers.peers == {}
            assert app_b.peers.handshakes_ok == 0
            assert node_a.peers.peer_count == 0
            assert "pinned seed" in caplog.text
            assert "NOT falling back to accept-any" in caplog.text
        finally:
            app_b.stop()


def test_unpinned_seed_connects_with_loud_warning(
        node_a, tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger=PEER_LOGGER):
        app_b = _start_b(tmp_path, _seed_for(node_a))
        try:
            assert _wait(lambda: node_a.peers.peer_count >= 1
                         and app_b.peers.peer_count >= 1)
            # 启动与连接两处警告（startup / connecting 各至少一条）。
            assert "UNPINNED SEED" in caplog.text
            assert "(startup)" in caplog.text
            assert "(connecting)" in caplog.text
            assert "accept-any" in caplog.text
            # 入站行为不变：A 无种子、无 pin 概念，仍经 NODEID+hello
            # 双绑定登记 B。
            assert list(node_a.peers.peers) == [app_b.gossip.node_id]
        finally:
            app_b.stop()
