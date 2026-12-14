"""Two-node gossip interop test over TLS (Stage 4 lane 2).

Same assertions as tests/test_p2p_twonode.py (two INDEPENDENT OS
processes, real bytes on the wire, B validates the block through the
real validate_block path, dedup by txid and by NODEID) — plus the
TLS evidence: every connection completed a mutual-RPK TLS 1.3
handshake (version 0x0304, TLS_AES_256_GCM_SHA384, X25519MLKEM768,
cert types 2/2, no X.509 certificate on either side, peer RPK raw
1,952 B, peer node_id == A's node_id), zero handshake errors, and
the negative control lives in tests/test_stage4_tls.py (wrong pinned
key => handshake fails, no message delivered).
"""
import json
import os
import subprocess
import sys
import tempfile

import pytest

RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "two_node_runner_tls.py")


def test_two_node_gossip_interop_tls():
    with tempfile.TemporaryDirectory() as tmp:
        rv = os.path.join(tmp, "rv")
        out = os.path.join(tmp, "out")
        os.makedirs(rv)
        os.makedirs(out)
        proc_b = subprocess.Popen(
            [sys.executable, RUNNER, "--role", "b",
             "--rendezvous", rv, "--out", out],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        proc_a = subprocess.Popen(
            [sys.executable, RUNNER, "--role", "a",
             "--rendezvous", rv, "--out", out],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            _, err_a = proc_a.communicate(timeout=180)
            _, err_b = proc_b.communicate(timeout=180)
        except subprocess.TimeoutExpired:
            proc_a.kill()
            proc_b.kill()
            raise AssertionError("two-node TLS runners timed out (180 s)")
        assert proc_a.returncode == 0, f"A failed: {err_a}"
        assert proc_b.returncode == 0, f"B failed: {err_b}"
        with open(os.path.join(out, "a.json")) as f:
            a = json.load(f)
        with open(os.path.join(out, "b.json")) as f:
            b = json.load(f)
        assert b["timed_out"] is False, f"B timed out waiting: {b}"
        assert b["errors"] == [], f"B server errors: {b['errors']}"
        assert b["handshake_errors"] == [], (
            f"B handshake errors: {b['handshake_errors']}")
        # Five TLS connections (one per envelope), all mutual-RPK TLS 1.3.
        assert len(b["handshakes"]) == 5, b["handshakes"]
        for h in b["handshakes"]:
            assert h["version"] == 0x0304, h
            assert h["cipher"] == "TLS_AES_256_GCM_SHA384", h
            assert h["group"] == "X25519MLKEM768", h
            assert h["server_cert_type"] == 2, h
            assert h["client_cert_type"] == 2, h
            assert h["peer_x509_present"] is False, h
            assert h["peer_rpk_raw_len"] == 1952, h
            assert h["peer_node_id"] == a["node_id"], h
        # one tx received, txid matches what A sent
        assert b["received"]["txids"] == [a["sent_txid"]]
        # one block received, hash matches, and it passed real validation
        assert b["received"]["blocks"] == [a["sent_block_hash"]]
        assert len(b["received"]["block_valid"]) == 1
        assert b["received"]["block_valid"][0]["valid"] is True
        assert b["received"]["block_valid"][0]["reason"] == ""
        # dedup: repeated tx processed once, repeated NODEID once
        assert b["stats"]["received_tx"] == 1
        assert b["stats"]["duplicate_tx"] == 1
        assert b["stats"]["received_block"] == 1
        assert b["stats"]["duplicate_block"] == 0
        assert b["stats"]["received_nodeid"] == 2
        assert b["stats"]["duplicate_nodeid"] == 1
        # A sent 5 envelopes: tx, block, dup tx, nodeid, dup nodeid
        assert a["seq_after"] == 5
        assert a["stats"]["sent_tx"] == 2
        assert a["stats"]["sent_block"] == 1
        assert a["stats"]["sent_nodeid"] == 2
