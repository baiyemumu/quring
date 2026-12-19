# SPDX-License-Identifier: Apache-2.0
"""End to end: a stand-in eth_getWork miner (CPU) finds regtest blocks through the bridge."""
import http.client
import importlib.util
import json
import os
import threading
from pathlib import Path

import pytest
from qam_node.consensus import ethash, ethash_c
from qam_node.nodeapp.app import NodeApp
from qam_node.nodeapp.settings import NodeSettings

_p = Path(os.environ.get("QAM_BRIDGE") or
          Path(__file__).resolve().parents[1] / "tools/gpu-miner/getwork-bridge.py")
_s = importlib.util.spec_from_file_location("getwork_bridge", _p)
gb = importlib.util.module_from_spec(_s)
_s.loader.exec_module(gb)


@pytest.fixture
def rig(tmp_path):
    app = NodeApp(NodeSettings(datadir=tmp_path, network="regtest", listen_host="127.0.0.1",
                               listen_port=0, rpc_port=0, mining_mode="gpu"))
    app.start()
    srv = gb.make_server(gb.Bridge(f"http://127.0.0.1:{app.settings.rpc_port}", "t"), 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def post(method, params=(), headers=None, raw=None):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=120)
        body = raw if raw is not None else json.dumps(
            {"id": 7, "jsonrpc": "2.0", "method": method, "params": list(params)})
        c.request("POST", "/", body, headers or {})
        r = c.getresponse()
        return r.status, r.read()

    yield app, post
    srv.shutdown()
    srv.server_close()
    app.stop()


def solve(work, want=True):
    header, target, height = bytes.fromhex(work[0][2:]), int(work[2], 16), int(work[3], 16)
    assert bytes.fromhex(work[1][2:]) == ethash.get_seedhash(height)
    for nonce in range(100000):
        ok, mix, _ = ethash_c.verify_pow(header, nonce, target, block_number=height)
        if ok is want:
            return [f"0x{nonce:016x}", work[0], "0x" + mix.hex()]
    raise AssertionError("no nonce")


def result(reply):
    status, body = reply
    out = json.loads(body)
    assert status == 200 and out["id"] == 7 and body.endswith(b"\n")
    return out["result"]


def test_mines_three_blocks(rig):
    app, post = rig
    for height in (1, 2, 3):
        work = result(post("eth_getWork"))
        assert int(work[3], 16) == height
        assert result(post("eth_submitWork", solve(work))) is True
        assert app.chain.height == height


def test_bad_solutions_are_refused(rig):
    app, post = rig
    work = result(post("eth_getWork"))
    good = solve(work)
    assert result(post("eth_submitWork", solve(work, want=False))) is False      # misses the target
    assert result(post("eth_submitWork", [good[0], good[1], "0x" + "00" * 32])) is False  # wrong mix
    assert result(post("eth_submitWork", [good[0], "0x" + "11" * 32, good[2]])) is False  # unknown job
    assert app.chain.height == 0


def test_malformed_and_browser_requests(rig):
    app, post = rig
    for p in ([], ["0x1", "0x2", "0x3"], [1, 2, 3]):
        assert "error" in json.loads(post("eth_submitWork", p)[1])
    assert "error" in json.loads(post(None, raw="not json")[1])
    assert "error" in json.loads(post(None, raw="[]")[1])
    assert "error" in json.loads(post("getbalance")[1])
    assert post("eth_getWork", headers={"Origin": "https://evil.example"})[0] == 403
    assert result(post("eth_submitHashrate", ["0x1", "0x2"])) is True
    assert result(post("eth_getWork"))


def test_reissued_header_uses_the_newest_job(monkeypatch):
    """The node can re-issue the same header under a new job id; a solution must go to the new one."""
    b = gb.Bridge("http://127.0.0.1:1", "t")
    jobs, sent = iter(["job-old", "job-new"]), []

    def call(method, params):
        if method == "getwork":
            return {"job_id": next(jobs), "height": 1, "header_hash_hex": "ab" * 32,
                    "seedhash_hex": "00" * 32, "target_hex": "ff" * 32}
        sent.append(params["job_id"])
        return {"accepted": True, "status": "accepted", "reason": "", "height": 1}

    monkeypatch.setattr(b, "call", call)
    b.get_work()
    b.get_work()
    assert b.submit(["0x" + "00" * 8, "0x" + "ab" * 32, "0x" + "cd" * 32]) is True
    assert sent == ["job-new"]
