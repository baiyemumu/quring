#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Let standard Ethash miners (AMD or NVIDIA) mine Quring, by translating eth_getWork.

  node --mine-gpu  <-- getwork/submitwork -->  this bridge  <-- eth_getWork/eth_submitWork -->  miner

  python3 tools/gpu-miner/getwork-bridge.py
  ethminer -G -P http://127.0.0.1:8545        (-G = OpenCL/AMD, -U = CUDA/NVIDIA)

Such miners build their own DAG from the seed hash, so no DAG file is needed and later epochs work.
Standard library only. Holds no keys. Loopback only, and refuses requests sent by web pages.
"""
import argparse
import json
import re
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEEP_SECONDS = 180  # the node accepts a job for 120 s plus 60 s grace
HEX = {n: re.compile(r"0x[0-9a-fA-F]{%d}\Z" % n) for n in (16, 64)}


class Bridge:
    def __init__(self, node, miner_id):
        self.node, self.miner_id = node, miner_id
        self.jobs, self.lock = {}, threading.Lock()  # header hash -> (job id, time)

    def call(self, method, params):
        req = urllib.request.Request(
            self.node, json.dumps({"method": method, "params": params}).encode(),
            {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            reply = json.loads(r.read())
        if "error" in reply:
            raise RuntimeError(reply["error"])
        return reply["result"]

    def get_work(self):
        j = self.call("getwork", {"miner_id": self.miner_id})
        now = time.time()
        with self.lock:
            self.jobs = {h: v for h, v in self.jobs.items() if now - v[1] < KEEP_SECONDS}
            # Always overwrite: the node can re-issue a header under a new job id, and the old one dies.
            self.jobs[j["header_hash_hex"]] = (j["job_id"], now)
        return ["0x" + j["header_hash_hex"], "0x" + j["seedhash_hex"],
                "0x" + j["target_hex"], hex(j["height"])]

    def submit(self, params):
        if len(params) != 3 or not all(
                isinstance(p, str) and HEX[n].match(p) for p, n in zip(params, (16, 64, 64))):
            raise ValueError("expected [nonce, header hash, mix hash]")
        nonce, header, mix = (p[2:].lower() for p in params)
        with self.lock:
            job = self.jobs.get(header)
        if job is None:
            print("solution for an unknown or expired job", flush=True)
            return False
        r = self.call("submitwork", {"job_id": job[0], "nonce_hex": nonce,
                                     "mix_hash_hex": mix, "miner_id": self.miner_id})
        print(f"height={r['height']} status={r['status']} reason={r['reason']}", flush=True)
        return bool(r["accepted"])

    def handle(self, method, params):
        if method == "eth_getWork":
            return self.get_work()
        if method == "eth_submitWork":
            return self.submit(params)
        if method == "eth_submitHashrate":
            return True
        raise ValueError(f"unsupported method {method!r}")


def make_server(bridge, port):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30

        def log_message(self, *a):
            pass

        def do_POST(self):
            if self.headers.get("Origin") or self.headers.get("Referer"):
                return self.send_error(403)
            try:
                size = int(self.headers.get("Content-Length", 0))
            except ValueError:
                return self.send_error(400)
            if not 0 < size <= 65536:
                return self.send_error(413)
            rid = None
            try:
                req = json.loads(self.rfile.read(size))
                rid = req.get("id")
                out = {"result": bridge.handle(req.get("method"), req.get("params") or [])}
            except Exception as e:  # tell the miner, keep serving
                out = {"error": {"code": -32000, "message": str(e)}}
            body = (json.dumps({"jsonrpc": "2.0", "id": rid, **out}) + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--node", default="http://127.0.0.1:31416", help="node RPC address")
    ap.add_argument("--port", type=int, default=8545)
    ap.add_argument("--miner-id", default="eth-bridge")
    a = ap.parse_args()
    print(f"bridge on 127.0.0.1:{a.port}, node {a.node}", flush=True)
    make_server(Bridge(a.node, a.miner_id), a.port).serve_forever()


if __name__ == "__main__":
    main()
