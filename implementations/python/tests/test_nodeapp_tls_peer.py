"""nodeapp peer TLS 接线集成测试（2026-12-11）。

证明 nodeapp 的 peer 连接真走 TLS 1.3 + X25519MLKEM768 + ML-DSA-65
RPK（不是只测底层 transport）：双 NodeApp 经种子互连、NODEID+hello
身份绑定、身份不符拒绝、NODEID 单槽去重、握手超时、明文拒绝。
临时目录 + 随机端口（listen_port=0），不碰共享 e2e。
"""
import inspect
import json
import socket
import stat
import time

import pytest

from qam_node.crypto import keys
from qam_node.nodeapp.app import NodeApp
from qam_node.nodeapp.chain import ChainState
from qam_node.nodeapp.keys_store import load_or_create_keypair
from qam_node.nodeapp.peer import PeerManager
from qam_node.nodeapp.settings import NodeSettings
from qam_node.p2p.gossip import GossipNode, node_id_for_public_key
from qam_node.p2p.nodeid import (
    NodeIdSessionDedup,
    build_nodeid_wire,
    verify_nodeid_wire,
)
from qam_node.p2p.tls_transport import (
    HANDSHAKE_TIMEOUT_SECONDS,
    TLSConnection,
    TLSIdentity,
)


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


@pytest.fixture()
def node_a(tmp_path):
    app = NodeApp(_settings(tmp_path / "a"))
    app.start()
    yield app
    app.stop()


def test_two_nodeapp_peers_connect_over_tls(node_a, tmp_path):
    seed = f"127.0.0.1:{node_a.settings.listen_port}"
    app_b = NodeApp(_settings(tmp_path / "b", seeds=[seed]))
    app_b.start()
    try:
        assert _wait(lambda: node_a.peers.peer_count >= 1
                     and app_b.peers.peer_count >= 1)
        for app, other in ((node_a, app_b), (app_b, node_a)):
            assert app.peers.handshakes_ok >= 1
            assert app.peers.handshakes_failed == 0
            (session,) = [s for s in app.peers._sessions if s.registered]
            d = session.conn.details
            assert d["version"] == 0x0304  # TLS 1.3
            assert d["cipher"] == "TLS_AES_256_GCM_SHA384"
            assert d["group"] == "X25519MLKEM768"  # 0x11EC
            assert d["server_cert_type"] == 2  # RFC 7250 RPK
            assert d["client_cert_type"] == 2
            assert d["peer_x509_present"] is False
            assert session.node_id == other.gossip.node_id
            assert session.public_key == other.gossip.public_key
            assert len(session.transcript_hash) == 48
            # gossip 层登记的对端钥与 TLS 认证身份同一把。
            assert app.gossip.peer_keys[other.gossip.node_id] == \
                other.gossip.public_key
        # 两端 transcript_hash 必须一致（NODEID 绑定靠它）。
        sa = next(iter(node_a.peers._sessions))
        sb = next(iter(app_b.peers._sessions))
        assert sa.transcript_hash == sb.transcript_hash
        # 身份来自 keys_store 现有密钥文件（600、TESTNET ONLY）。
        key_file = tmp_path / "a" / "node_key.json"
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
        data = json.loads(key_file.read_text())
        assert "TESTNET ONLY" in data["warning"]
        assert bytes.fromhex(data["public_key_hex"]) == \
            node_a.gossip.public_key
    finally:
        app_b.stop()


def test_tls_identity_from_existing_keys_store_key(tmp_path):
    pk, sk = load_or_create_keypair(tmp_path / "node_key.json",
                                    "node identity (TESTNET ONLY)")
    ident = TLSIdentity.from_raw_keypair(pk, sk)
    assert ident.raw_public_key == pk
    assert ident.node_id == node_id_for_public_key(pk)
    assert keys.der_to_raw_public_key(ident.spki_der) == pk
    # 用这把钥真握手（对端 pin 它的 SPKI）。
    peer = TLSIdentity.generate()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    import threading
    box = {}

    def accept():
        try:
            box["srv"] = TLSConnection.accept_from(ident, peer.spki_der,
                                                   listener)
        except Exception as e:  # noqa: BLE001
            box["err"] = e
        finally:
            listener.close()

    t = threading.Thread(target=accept)
    t.start()
    cli = TLSConnection.connect(peer, ident.spki_der, "127.0.0.1", port)
    t.join(timeout=15)
    try:
        assert "err" not in box, box.get("err")
        assert cli.peer_node_id == ident.node_id
        assert cli.peer_public_key == pk
        assert box["srv"].transcript_hash == cli.transcript_hash
    finally:
        cli.close()
        if "srv" in box:
            box["srv"].close()


def _raw_tls_client(node_a):
    """Accept-any TLS client to node A; returns (conn, identity,
    server_nodeid_wire, server_hello_dict)."""
    ident = TLSIdentity.generate()
    conn = TLSConnection.connect(
        ident, None, "127.0.0.1", node_a.settings.listen_port)
    wire = conn.recv_frame()
    hello = json.loads(conn.recv_frame())
    return conn, ident, wire, hello


def _client_nodeid(node_a, conn, ident, transcript_hash=None):
    sk = keys.pkcs8_mldsa65_secret_key(ident.private_pem)
    return build_nodeid_wire(
        node_a.chain.fingerprint, ident.node_id,
        transcript_hash if transcript_hash is not None
        else conn.transcript_hash, sk)


def _client_hello(node_a, ident, **over):
    msg = {
        "type": "hello", "network": "regtest",
        "fingerprint_hex": node_a.chain.fingerprint.hex(),
        "node_id": ident.node_id.hex(),
        "public_key_hex": ident.raw_public_key.hex(),
        "listen_port": 31415, "tip_height": 0, "tip_hash": "",
    }
    msg.update(over)
    return json.dumps(msg).encode()


def test_identity_mismatch_hello_rejected(node_a):
    conn, ident, _wire, _hello = _raw_tls_client(node_a)
    stranger = TLSIdentity.generate()
    try:
        conn.send_frame(_client_nodeid(node_a, conn, ident))
        # hello 声称另一把钥的身份，与 TLS RPK 不符 -> 断开。
        conn.send_frame(_client_hello(
            node_a, ident, node_id=stranger.node_id.hex(),
            public_key_hex=stranger.raw_public_key.hex()))
        assert _wait(lambda: node_a.peers.peer_count == 0
                     and not node_a.peers._sessions, timeout=10)
    finally:
        conn.close()


def test_nodeid_wrong_transcript_rejected(node_a):
    conn, ident, _wire, _hello = _raw_tls_client(node_a)
    try:
        # transcript_hash 不绑本会话（跨会话重放形状）-> 断开。
        conn.send_frame(_client_nodeid(node_a, conn, ident,
                                       transcript_hash=bytes(48)))
        assert _wait(lambda: not node_a.peers._sessions, timeout=10)
        assert node_a.peers.peer_count == 0
    finally:
        conn.close()


def test_pinned_wrong_key_handshake_rejected(node_a):
    stranger = TLSIdentity.generate()
    mine = TLSIdentity.generate()
    with pytest.raises(Exception):  # noqa: B017 - handshake must fail
        TLSConnection.connect(mine, stranger.spki_der, "127.0.0.1",
                              node_a.settings.listen_port)
    assert _wait(lambda: node_a.peers.handshakes_failed >= 1, timeout=10)
    assert node_a.peers.peer_count == 0


def test_nodeid_single_slot_dedup_over_tls(node_a):
    conn, ident, _wire, _hello = _raw_tls_client(node_a)
    try:
        wire1 = _client_nodeid(node_a, conn, ident)
        conn.send_frame(wire1)
        conn.send_frame(_client_hello(node_a, ident))
        assert _wait(lambda: node_a.peers.peer_count == 1)
        # 逐字节重投：单槽命中丢弃，会话不断、计数 +1。
        conn.send_frame(wire1)
        assert _wait(
            lambda: node_a.peers.nodeid_duplicates_dropped == 1)
        assert node_a.peers.peer_count == 1
        # 重签（同 M、新签名）：接受并覆盖槽位，不算重复。
        wire2 = _client_nodeid(node_a, conn, ident)
        assert wire2 != wire1
        conn.send_frame(wire2)
        time.sleep(0.5)
        assert node_a.peers.nodeid_duplicates_dropped == 1
        assert node_a.peers.peer_count == 1
        # 槽位已被 wire2 覆盖：wire1 再投不再命中去重（草案单槽
        # 诚实边界），全查通过后再次覆盖；wire2 此时成重复。
        conn.send_frame(wire1)
        time.sleep(0.5)
        assert node_a.peers.nodeid_duplicates_dropped == 1
        conn.send_frame(wire1)
        assert _wait(
            lambda: node_a.peers.nodeid_duplicates_dropped == 2)
    finally:
        conn.close()


def test_nodeid_dedup_unit_single_slot_overwrite():
    dedup = NodeIdSessionDedup()
    s1, s2 = object(), object()
    peer = bytes(32)
    assert not dedup.is_duplicate(s1, peer, b"wire-a")
    dedup.record_accepted(s1, peer, b"wire-a")
    assert dedup.is_duplicate(s1, peer, b"wire-a")
    # 不同会话不共享槽位。
    assert not dedup.is_duplicate(s2, peer, b"wire-a")
    # 接受新内容直接覆盖，不论新旧。
    dedup.record_accepted(s1, peer, b"wire-b")
    assert dedup.is_duplicate(s1, peer, b"wire-b")
    assert not dedup.is_duplicate(s1, peer, b"wire-a")
    dedup.drop_session(s1)
    assert not dedup.is_duplicate(s1, peer, b"wire-b")
    assert len(dedup) == 0


def test_nodeid_wire_verify_checks():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = node_id_for_public_key(pk)
    fp, th = bytes(range(32)), bytes(range(48))
    wire = build_nodeid_wire(fp, node_id, th, sk)
    assert len(wire) == 119 + 3309
    assert verify_nodeid_wire(wire, chain_fingerprint=fp,
                              peer_node_id=node_id, peer_public_key=pk,
                              transcript_hash=th) is None
    assert verify_nodeid_wire(wire, chain_fingerprint=bytes(32),
                              peer_node_id=node_id, peer_public_key=pk,
                              transcript_hash=th) is not None
    assert verify_nodeid_wire(wire, chain_fingerprint=fp,
                              peer_node_id=bytes(32), peer_public_key=pk,
                              transcript_hash=th) is not None
    assert verify_nodeid_wire(wire, chain_fingerprint=fp,
                              peer_node_id=node_id, peer_public_key=pk,
                              transcript_hash=bytes(48)) is not None
    tampered = wire[:-1] + bytes([wire[-1] ^ 1])
    assert verify_nodeid_wire(tampered, chain_fingerprint=fp,
                              peer_node_id=node_id, peer_public_key=pk,
                              transcript_hash=th) is not None


def test_handshake_timeout_default_is_10s():
    assert HANDSHAKE_TIMEOUT_SECONDS == 10.0
    assert inspect.signature(PeerManager.__init__).parameters[
        "handshake_timeout"].default == 10.0
    assert inspect.signature(TLSConnection.connect).parameters[
        "timeout"].default == 10.0
    assert inspect.signature(TLSConnection.accept_from).parameters[
        "timeout"].default == 10.0


def test_handshake_timeout_drops_silent_peer(tmp_path):
    chain = ChainState(tmp_path / "c", "regtest",
                       regtest_target=2**254)
    chain.open()
    pk, sk = load_or_create_keypair(tmp_path / "node_key.json", "test")
    gossip = GossipNode(pk, sk, chain_fingerprint=chain.fingerprint)
    peers = PeerManager(chain, gossip, network="regtest",
                        listen_host="127.0.0.1", listen_port=0, seeds=[],
                        identity=TLSIdentity.from_raw_keypair(pk, sk),
                        handshake_timeout=0.5)  # 测试注入；生产默认 10s
    peers.start()
    try:
        raw = socket.create_connection(("127.0.0.1", peers.listen_port),
                                       timeout=5)
        raw.settimeout(10)
        started = time.time()
        try:
            data = raw.recv(4096)  # 服务器握手超时后断开
        except (ConnectionResetError, socket.timeout):
            data = b""
        elapsed = time.time() - started
        raw.close()
        assert data == b"" or elapsed < 10
        assert elapsed < 10, f"silent peer not dropped: {elapsed:.1f}s"
        assert _wait(lambda: peers.handshakes_failed >= 1, timeout=10)
        assert peers.peer_count == 0
    finally:
        peers.stop()


def test_plaintext_peer_rejected_no_fallback(node_a):
    raw = socket.create_connection(
        ("127.0.0.1", node_a.settings.listen_port), timeout=5)
    hello = json.dumps({"type": "hello", "network": "regtest"}).encode()
    raw.sendall(len(hello).to_bytes(4, "big") + hello)
    raw.settimeout(10)
    try:
        data = raw.recv(4096)
    except (ConnectionResetError, socket.timeout):
        data = b""
    raw.close()
    # 明文帧得不到任何明文应答，连接被握手层拒绝。
    assert b"hello" not in data
    assert _wait(lambda: node_a.peers.handshakes_failed >= 1, timeout=10)
    assert node_a.peers.peer_count == 0
