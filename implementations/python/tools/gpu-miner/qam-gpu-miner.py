#!/usr/bin/env python3
"""Quring GPU 矿工守护进程（M1）：领任务、找 nonce、交卷。不持钥。

节点出题（getwork 只给 header_hash+target），本进程在 GPU 上搜
nonce，找到 submitwork 交回，节点验题入链。收款/签名全在节点，
本进程被攻破最多罢工。

用法：
  python3 qam-gpu-miner.py --rpc http://127.0.0.1:31416 \
      --bin ./ethash_cuda_mine --dag ~/muse/scratch/qam-ethash-dag-epoch0.bin \
      --devices 0,1,2
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request


def rpc(url: str, method: str, params: dict) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps({"method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        payload = json.loads(r.read())
    if "error" in payload:
        raise RuntimeError(f"{method}: {payload['error']}")
    return payload["result"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default="http://127.0.0.1:31416")
    ap.add_argument("--bin", required=True, help="ethash_cuda_mine binary")
    ap.add_argument("--dag", required=True, help="epoch DAG .bin file")
    ap.add_argument("--devices", default="0", help="comma list, e.g. 0,1,2")
    ap.add_argument("--miner-id", default="gpu-rig1")
    ap.add_argument("--threads", type=int, default=1048576)
    ap.add_argument("--max-blocks", type=int, default=0,
                    help="stop after N accepted blocks (0 = forever)")
    args = ap.parse_args()
    devices = [int(d) for d in args.devices.split(",") if d.strip() != ""]

    info = rpc(args.rpc, "getmininginfo", {"miner_id": args.miner_id})
    print(f"node network={info['network']} chain_id={info['chain_id_hex']} "
          f"tip={info['tip_height']} mode={info['mining_mode']} "
          f"payout_type={info['payout_type']} "
          f"payout={info['payout_digest_hex'][:16]}…", flush=True)
    if info["epoch"] != 0:
        print(f"epoch={info['epoch']}: M1 miner only ships epoch-0 DAG "
              "handling; refusing to mine wrong epoch", file=sys.stderr)
        return 2

    accepted = 0
    job = None
    procs: dict[int, subprocess.Popen] = {}
    out_files: dict[int, str] = {}
    tmpdir = tempfile.mkdtemp(prefix="qam-gpu-miner-")

    def stop_procs() -> None:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        for p in procs.values():
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        procs.clear()

    def start_job(j: dict) -> None:
        stop_procs()
        slot = j["nonce_slot"]
        for d in devices:
            out = os.path.join(tmpdir, f"found-{j['job_id'][:8]}-{d}.txt")
            out_files[d] = out
            start = (slot << 56) | (d << 52)
            cmd = [args.bin, "--device", str(d), "--dag", args.dag,
                   "--mine", "--header", j["header_hash_hex"],
                   "--target", j["target_hex"],
                   "--start", str(start), "--count", str(1 << 52),
                   "--threads", str(args.threads), "--out", out]
            procs[d] = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
        print(f"job {j['job_id'][:8]} height={j['height']} "
              f"target={j['target_hex'][:18]}… devices={devices} "
              f"slot={slot}", flush=True)

    try:
        while True:
            try:
                new_job = rpc(args.rpc, "getwork",
                              {"miner_id": args.miner_id,
                               "devices": len(devices)})
            except Exception as e:  # 节点未起/重启中，等
                print(f"getwork failed: {e}; retry in 3s", flush=True)
                stop_procs()
                job = None
                time.sleep(3)
                continue
            # 只在高度变化（tip 推进）或任务将过期时换题；同高
            # 时间桶刷新不换，避免反复重载 DAG 烧算力。
            if job is None or new_job["height"] != job["height"] \
                    or new_job["prev_hash_hex"] != job["prev_hash_hex"] \
                    or time.time() > job["expires_at"] - 10:
                job = new_job
                start_job(job)
            # 查找到
            found = None
            for d, p in list(procs.items()):
                out = out_files.get(d, "")
                if os.path.exists(out):
                    text = open(out).read()
                    for line in text.splitlines():
                        if line.startswith("FOUND nonce="):
                            found = (d, int(line.split("=")[1]))
                    os.unlink(out)
                if found:
                    break
            if found:
                d, nonce = found
                stop_procs()
                res = rpc(args.rpc, "submitwork",
                          {"job_id": job["job_id"],
                           "nonce_hex": f"{nonce:016x}",
                           "miner_id": args.miner_id, "device_id": d})
                print(f"submit height={res['height']} device={d} "
                      f"nonce={nonce} status={res['status']} "
                      f"reason={res['reason']} "
                      f"hash={str(res['block_hash_hex'])[:16]}…",
                      flush=True)
                if res["accepted"]:
                    accepted += 1
                    if args.max_blocks and accepted >= args.max_blocks:
                        print(f"done: {accepted} block(s) accepted",
                              flush=True)
                        return 0
                job = None
                continue
            # 矿工进程全死了（驱动/DAG 错误）→ 报错退出，不空转
            if procs and all(p.poll() is not None for p in procs.values()):
                for d, p in procs.items():
                    tail = (p.stdout.read() or "")[-2000:] if p.stdout else ""
                    print(f"device {d} exited rc={p.returncode}\n{tail}",
                          file=sys.stderr, flush=True)
                return 1
            time.sleep(1)
    except KeyboardInterrupt:
        stop_procs()
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
