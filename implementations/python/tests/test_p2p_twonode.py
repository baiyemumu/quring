"""Two-node gossip interop test (lane 1, Stage 3).

Two INDEPENDENT OS processes (subprocess, not in-process mocks):
A sends over real loopback TCP bytes, B receives. Asserts:
- B receives the tx once (into the mempool seam) and the block once
  (through the real validate_block path);
- B dedups the repeated tx (txid) and the repeated NODEID;
- B's server recorded no handler errors.
"""
import json
import os
import subprocess
import sys
import tempfile

import pytest

RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "two_node_runner.py")


def test_two_node_gossip_interop():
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
            _, err_a = proc_a.communicate(timeout=120)
            _, err_b = proc_b.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            proc_a.kill()
            proc_b.kill()
            raise AssertionError("two-node runners timed out (120 s)")
        assert proc_a.returncode == 0, f"A failed: {err_a}"
        assert proc_b.returncode == 0, f"B failed: {err_b}"
        with open(os.path.join(out, "a.json")) as f:
            a = json.load(f)
        with open(os.path.join(out, "b.json")) as f:
            b = json.load(f)
        assert b["timed_out"] is False, f"B timed out waiting: {b}"
        assert b["errors"] == [], f"B server errors: {b['errors']}"
        # one tx received, txid matches what A sent
        assert b["received"]["txids"] == [a["sent_txid"]]
        # one block received, hash matches, and it passed real validation
        assert b["received"]["blocks"] == [a["sent_block_hash"]]
        assert len(b["received"]["block_valid"]) == 1
        assert b["received"]["block_valid"][0]["valid"] is True
        # the block has only a coinbase (no non-coinbase txs), so no
        # fee note is produced; reason is empty on full success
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
