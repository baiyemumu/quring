"""Stage 4 lane 2 — TLS production transport tests.

Real TLS 1.3 handshakes against the locally built OpenSSL 3.5.10
(selected by ``QAM_OPENSSL35``), via the
``qam_node/p2p/_tls_c/qam_tls_link`` helper process: ML-DSA-65 RPK,
sigalg 0x0905, X25519MLKEM768. No mocks of the handshake — the
assertions read the negotiated parameters the helper prints after a
live handshake.

Why a helper process and not in-process ctypes: the pytest process
already has the system OpenSSL 3.0.13 libcrypto loaded (via hashlib /
liboqs), so loading the 3.5.10 libssl fails with
``version OPENSSL_3.3.0 not found``; dlmopen into a fresh namespace
segfaulted in scratch testing (2026-12-09). See
``qam_node/p2p/tls_transport.py`` and ``_tls_c/README.md``.

SLH track: deliberately NOT tested as working — it is dead (F282).
``test_slh_track_is_not_offered`` pins that down: nothing in this
module negotiates 0xFF01 or any SLH scheme.
"""
import socket
import threading
import time

import pytest

from qam_node.crypto import keys
from qam_node.p2p import tls_transport as TT
from qam_node.p2p.gossip import node_id_for_public_key


def test_identity_generate_matches_gossip_node_id():
    ident = TT.TLSIdentity.generate()
    assert len(ident.raw_public_key) == 1952
    assert len(ident.spki_der) == 1974  # SPKI DER: 1952 raw + 22 overhead
    assert ident.node_id == node_id_for_public_key(ident.raw_public_key)
    # The same keypair signs gossip messages via liboqs (shared identity):
    # the expanded secret key inside the OpenSSL PKCS#8 is byte-identical
    # to liboqs's ML-DSA-65 secret-key format.
    sk = keys.pkcs8_mldsa65_secret_key(ident.private_pem)
    assert len(sk) == 4032
    msg = b"tls-identity-liboqs-cross-check"
    sig = keys.sign(keys.ALG_ML_DSA_65, sk, msg, keys.CTX_TX)
    assert keys.verify(keys.ALG_ML_DSA_65, ident.raw_public_key, msg, sig,
                       keys.CTX_TX) is True
    assert keys.verify(keys.ALG_ML_DSA_65, ident.raw_public_key, msg, sig,
                       b"QAM/v6/tx-wrong") is False


def _loopback_handshake():
    """One live handshake over 127.0.0.1; returns (a_id, b_id, srv, cli)."""
    a_id = TT.TLSIdentity.generate()
    b_id = TT.TLSIdentity.generate()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    box = {}
    err = {}

    def do_accept():
        try:
            box["srv"] = TT.TLSConnection.accept_from(
                a_id, b_id.spki_der, listener)
        except Exception as e:  # noqa: BLE001 - surfaced below
            err["srv"] = e
        finally:
            listener.close()

    t = threading.Thread(target=do_accept)
    t.start()
    try:
        cli = TT.TLSConnection.connect(b_id, a_id.spki_der, "127.0.0.1",
                                       port)
    finally:
        t.join(timeout=30)
    assert "srv" not in err, f"server handshake failed: {err['srv']}"
    return a_id, b_id, box["srv"], cli


def test_tls13_rpk_handshake_negotiated_parameters():
    a_id, b_id, srv, cli = _loopback_handshake()
    try:
        for conn, peer_id in ((srv, b_id), (cli, a_id)):
            d = conn.details
            assert d is not None
            assert d["version"] == 0x0304, d  # TLS 1.3, nothing else
            assert d["cipher"] == "TLS_AES_256_GCM_SHA384", d
            assert d["group"] == "X25519MLKEM768", d
            assert d["server_cert_type"] == 2, d  # RFC 7250 RPK
            assert d["client_cert_type"] == 2, d
            assert d["peer_x509_present"] is False, d  # no X.509 anywhere
            assert d["peer_rpk_raw_len"] == 1952, d
            assert conn.peer_node_id == peer_id.node_id
        # Application data flows both ways over the authenticated channel.
        cli.send_frame(b"hello-tls")
        assert srv.recv_frame() == b"hello-tls"
        srv.send_frame(b"ack-tls!")
        assert cli.recv_frame() == b"ack-tls!"
    finally:
        srv.close()
        cli.close()


def test_tls_wrong_pinned_key_rejects_handshake():
    a_id = TT.TLSIdentity.generate()
    b_id = TT.TLSIdentity.generate()
    c_id = TT.TLSIdentity.generate()  # stranger: never presented by A
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    box = {}
    err = {}

    def do_accept():
        try:
            # A pins B (correct): A accepts B's key. The client side
            # pins C (wrong) and must reject A's key.
            box["srv"] = TT.TLSConnection.accept_from(
                a_id, b_id.spki_der, listener)
        except Exception as e:  # noqa: BLE001 - expected path
            err["srv"] = e
        finally:
            listener.close()

    t = threading.Thread(target=do_accept)
    t.start()
    cli_err = None
    try:
        cli = TT.TLSConnection.connect(b_id, c_id.spki_der, "127.0.0.1",
                                       port)
    except Exception as e:  # noqa: BLE001 - expected path
        cli_err = e
        cli = None
    t.join(timeout=30)
    assert cli_err is not None or "srv" in err, (
        "handshake with a wrong pinned peer key must fail on at least one side")
    if cli is not None:
        cli.close()
    if "srv" in box:
        box["srv"].close()


def test_tls_server_records_failed_handshake_and_serves_good_ones():
    srv_id = TT.TLSIdentity.generate()
    cli_id = TT.TLSIdentity.generate()
    stranger = TT.TLSIdentity.generate()
    got = []
    srv = TT.TLSServer(lambda raw, addr, nid: got.append((raw, nid)),
                       srv_id, cli_id.spki_der)
    srv.start()
    try:
        # Wrong pin: handshake must fail, server records it, no message.
        with pytest.raises(RuntimeError, match="handshake failed"):
            TT.tls_send_to("127.0.0.1", srv.port, b"nope",
                           identity=stranger, peer_spki_der=srv_id.spki_der)
        assert got == []
        # The server records the failure asynchronously (its accept
        # thread finishes after the client's helper dies on the alert).
        deadline = time.time() + 10
        while not srv.handshake_errors and time.time() < deadline:
            time.sleep(0.05)
        assert len(srv.handshake_errors) >= 1
        # Right pin: message arrives with the authenticated peer node_id.
        details = TT.tls_send_to("127.0.0.1", srv.port, b"framed!",
                                 identity=cli_id, peer_spki_der=srv_id.spki_der)
        assert details["version"] == 0x0304
        assert details["cipher"] == "TLS_AES_256_GCM_SHA384"
        assert details["group"] == "X25519MLKEM768"
        assert details["server_cert_type"] == 2
        assert details["client_cert_type"] == 2
        assert details["peer_x509_present"] is False
        assert details["peer_rpk_raw_len"] == 1952
        deadline = time.time() + 10
        while not got and time.time() < deadline:
            time.sleep(0.05)
        assert got == [(b"framed!", cli_id.node_id)]
        assert len(srv.handshakes) == 1
        assert srv.handshakes[0]["peer_node_id"] == cli_id.node_id.hex()
        assert srv.errors == []
    finally:
        srv.stop()


def test_slh_track_is_not_offered():
    """F282: the SLH-DSA TLS track is dead. This module negotiates
    exactly one signature scheme (ML-DSA-65, 0x0905) and one group;
    0xFF01 / 0x0919 appear only in the module docstring stating the
    SLH track is dead / testnet-only — never as negotiated values."""
    import inspect
    src = inspect.getsource(TT)
    assert src.count("FF01") == 1
    assert src.count("0x0919") == 1
    assert "X25519MLKEM768" in src
    assert "TLS_AES_256_GCM_SHA384" in src


def test_tls_frame_boundaries_survive_coalescing_and_splitting():
    # Regression (full-suite flake, 2026-12-11): SSL_read chunk
    # boundaries are arbitrary; NODEID+hello sent back-to-back could
    # arrive coalesced into one helper chunk and the second
    # recv_frame() then waited for a frame that had already arrived.
    # The inner length prefix must preserve every frame boundary
    # regardless of coalescing/splitting.
    _a, _b, srv, cli = _loopback_handshake()
    try:
        frames = [b"", b"x", b"hello" * 100, bytes(range(256)) * 400,
                  b"y" * 100_000] + [f"frame-{i}".encode()
                                      for i in range(50)]
        for f in frames:
            cli.send_frame(f)
        for f in frames:
            assert srv.recv_frame() == f
        for f in reversed(frames):
            srv.send_frame(f)
        for f in reversed(frames):
            assert cli.recv_frame() == f
    finally:
        srv.close()
        cli.close()
