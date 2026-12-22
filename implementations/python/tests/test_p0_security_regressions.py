# SPDX-License-Identifier: Apache-2.0
"""Regression tests for P0/P1 security & reliability fixes (no liboqs required)."""
from __future__ import annotations

import http.client
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from qam_node import config
from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    input_owner_digests,
    verify_transaction,
)
from qam_node.crypto import address as addr_mod
from qam_node.p2p import tls_transport

# Load rpc.py directly so this regression test runs on Python 3.10+ even
# without tomllib (imported by nodeapp/__init__.py -> settings.py on 3.11+).
_rpc_path = Path(__file__).resolve().parents[1] / "qam_node" / "nodeapp" / "rpc.py"
_rpc_spec = importlib.util.spec_from_file_location("qam_node_rpc_direct", _rpc_path)
assert _rpc_spec is not None and _rpc_spec.loader is not None
_rpc_mod = importlib.util.module_from_spec(_rpc_spec)
_rpc_spec.loader.exec_module(_rpc_mod)
MAX_RPC_BODY_BYTES = _rpc_mod.MAX_RPC_BODY_BYTES
RpcServer = _rpc_mod.RpcServer
_allowed_cors_origin = _rpc_mod._allowed_cors_origin


def test_p0_1_op_rotate_requires_owner_input_in_verify_transaction():
    """Attacker spending own key cannot emit OP_ROTATE targeting victim digest."""
    fp = config.CHAIN_FINGERPRINT_REGTEST
    owner_pk = b"\x11" * 1952
    attacker_pk = b"\x22" * 1952
    owner_digest = addr_mod.address_digest(0x01, owner_pk)
    dummy_sig = b"\x33" * 3309
    new_digest = b"\x99" * 32

    # Unauthorized rotation by attacker targeting owner_digest -> MUST FAIL.
    bad_tx = Transaction(
        1,
        (TxInput(b"\x01" * 32, 0, b"", 0x01, (attacker_pk,), (dummy_sig,)),),
        (TxOutput(0xB4, 0, bytes([0x02]) + owner_digest + new_digest),),
    )
    res_bad = verify_transaction(bad_tx, fp, verify_sig=lambda *_a: True)
    assert not res_bad.valid
    assert "OP_ROTATE" in res_bad.reason

    # Authorized rotation signed by owner_pk -> MUST PASS.
    good_tx = Transaction(
        1,
        (TxInput(b"\x01" * 32, 0, b"", 0x01, (owner_pk,), (dummy_sig,)),),
        (TxOutput(0xB4, 0, bytes([0x02]) + owner_digest + new_digest),),
    )
    assert owner_digest in input_owner_digests(good_tx)
    res_good = verify_transaction(good_tx, fp, verify_sig=lambda *_a: True)
    assert res_good.valid, res_good.reason


def test_p0_2_tls_frame_limit_covers_full_2mb_block():
    """Frame limit must accommodate a full 2 MB block even in JSON-hex sync."""
    assert tls_transport.MAX_FRAME_BYTES >= 4_500_000


def test_p0_8_rpc_cors_and_body_cap():
    assert _allowed_cors_origin("null") == "null"
    assert _allowed_cors_origin("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert _allowed_cors_origin("http://localhost:3000") == "http://localhost:3000"
    assert _allowed_cors_origin("https://evil.example") is None
    assert _allowed_cors_origin("http://127.0.0.1.evil.example") is None

    srv = RpcServer(lambda m, p, headers=None: {"ok": True}, "127.0.0.1", 0)
    srv.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        conn.putrequest("POST", "/")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(MAX_RPC_BODY_BYTES + 1))
        conn.putheader("Origin", "https://evil.example")
        conn.endheaders()
        resp = conn.getresponse()
        body = json.loads(resp.read())
        assert "error" in body and "too large" in body["error"]
        assert resp.getheader("Access-Control-Allow-Origin") is None
    finally:
        srv.stop()


def test_p1_2_read_info_line_portable_thread_reader():
    """Verify _read_info_line parses [tls-info] from a real child pipe without select()."""
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            'import sys; sys.stderr.write("[diag] boot\\n[tls-info] {\\"ok\\": true}\\n"); sys.stderr.flush()',
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        info = tls_transport._read_info_line(proc, timeout=5.0)
        assert info == {"ok": True}
    finally:
        proc.wait(timeout=5)
