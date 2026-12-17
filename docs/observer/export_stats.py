#!/usr/bin/env python3
"""从本地节点 RPC 导出观察面板 stats.json（只读公开数据）。
用法: python3 export_stats.py [rpc_url] [out_path]
在种子机/任意全节点上定时跑，把 stats.json 与 index.html 一起静态托管即可。
不暴露 RPC、不托管资金。"""
import json, sys, time, urllib.request

RPC = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:31416/"
OUT = sys.argv[2] if len(sys.argv) > 2 else "stats.json"
BLOCK_TIME_S = 30
# 稳态难度约 32.0027 bits -> 每块期望哈希数约 2**32.0027
EXPECTED_HASHES_PER_BLOCK = 2 ** 32.0027

def call(method, params=None):
    req = urllib.request.Request(RPC, data=json.dumps(
        {"method": method, "params": params or {}}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        j = json.load(r)
    if j.get("error"):
        raise RuntimeError(j["error"])
    return j["result"]

def main():
    info = call("getinfo")
    height = info["height"]
    blocks = [call("getblock", {"height": h})
              for h in range(height, max(-1, height - 10), -1)]
    intervals = [blocks[i]["timestamp"] - blocks[i + 1]["timestamp"]
                 for i in range(len(blocks) - 1)
                 if blocks[i]["timestamp"] > blocks[i + 1]["timestamp"]]
    avg = sum(intervals) / len(intervals) if intervals else None
    hashrate_mhs = (EXPECTED_HASHES_PER_BLOCK / avg / 1e6) if avg else None
    snap = {
        "generated_at": int(time.time()),
        "network": info.get("network"),
        "height": height,
        "peers": info.get("peers"),
        "tip_hash": info.get("tip_hash"),
        "block_time_s": BLOCK_TIME_S,
        "avg_interval_s": avg,
        "network_hashrate_mhs": hashrate_mhs,
        "blocks": blocks,
    }
    with open(OUT, "w") as f:
        json.dump(snap, f, indent=1)
    print(f"wrote {OUT}: height={height} peers={snap['peers']} "
          f"avg_interval={avg} hashrate_mhs={hashrate_mhs}")

if __name__ == "__main__":
    main()
