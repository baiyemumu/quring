#!/usr/bin/env bash
# Quring 测试网一键启动：起节点连种子 → 开面板 → (可选) GPU 挖矿
# 用法: ./start.sh [--mine] [--devices 0,1,2] [--no-browser]
# 测试网币无价值；整链未证明；0% 预挖。Linux x86_64。
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
MINE=0; DEVICES="0"; BROWSER=1
while [ $# -gt 0 ]; do case "$1" in
  --mine) MINE=1; shift;;
  --devices) DEVICES="$2"; shift 2;;
  --no-browser) BROWSER=0; shift;;
  *) echo "未知参数: $1" >&2; exit 2;;
esac; done

export QAM_OPENSSL35="$DIR/openssl"
export OQS_INSTALL_PATH="$DIR"
export PYTHONPATH="$DIR/app:$DIR/app/site-packages"
export PYTHONNOUSERSITE=1
PY="$DIR/python/bin/python3.12"
SEED="35.208.250.239:31415@node_id=29df30f40a28802fcc51dc9a1216c64e1308ed78d59e426a729a046883452237"
mkdir -p data logs

rpc() { "$PY" - "$1" <<'EOF'
import json,sys,urllib.request
req=urllib.request.Request("http://127.0.0.1:31416/",
  data=json.dumps({"method":sys.argv[1],"params":{}}).encode(),
  headers={"Content-Type":"application/json"})
print(json.dumps(json.loads(urllib.request.urlopen(req,timeout=5).read()).get("result",{})))
EOF
}

if rpc getinfo >/dev/null 2>&1; then
  echo "节点已在运行: $(rpc getinfo)"
else
  echo "启动节点，连种子 $SEED ..."
  nohup "$PY" -m qam_node --datadir "$DIR/data" --network testnet \
    --seed "$SEED" --mine-gpu > logs/node.log 2>&1 &
  echo $! > logs/node.pid
  for i in $(seq 1 60); do
    if rpc getinfo >/dev/null 2>&1; then break; fi; sleep 1
  done
  rpc getinfo || { echo "节点启动失败，看 logs/node.log"; tail -20 logs/node.log; exit 1; }
fi

echo "面板: $DIR/dashboard.html (浏览器打开，自动连本地 RPC)"
if [ "$BROWSER" = 1 ] && command -v xdg-open >/dev/null 2>&1 && [ -n "${DISPLAY:-}" ]; then
  xdg-open "$DIR/dashboard.html" >/dev/null 2>&1 || true
fi

if [ "$MINE" = 1 ]; then
  command -v nvidia-smi >/dev/null 2>&1 || { echo "未检测到 NVIDIA 驱动，无法 GPU 挖矿（节点照常运行）"; exit 0; }
  if [ ! -f data/dag-epoch0.bin ]; then
    echo "首次挖矿：本地生成 epoch0 DAG（约 1GB，几分钟，只需一次）..."
    "$DIR/bin/dag-gen" data/dag-epoch0.bin "$(nproc 2>/dev/null || echo 4)"
  fi
  echo "启动 GPU 矿工 devices=$DEVICES（Ctrl-C 停矿工，节点继续跑；停节点: kill \$(cat logs/node.pid)）"
  exec "$PY" "$DIR/bin/qam-gpu-miner.py" --rpc http://127.0.0.1:31416 \
    --bin "$DIR/bin/ethash_cuda_mine" --dag "$DIR/data/dag-epoch0.bin" \
    --devices "$DEVICES"
else
  echo "节点已同步中。挖矿: ./start.sh --mine --devices 0   停节点: kill \$(cat logs/node.pid)"
fi
