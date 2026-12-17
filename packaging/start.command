#!/usr/bin/env bash
# Quring testnet one-click start (macOS arm64, double-clickable .command)
# Usage: ./start.command [--mine] [--no-browser]
# macOS has no CUDA: --mine uses node CPU mining (slow, testnet only).
# Testnet coins have no value; design unproven; 0% premine.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"; cd "$DIR"
# Gatekeeper quarantine on downloaded unsigned package:
xattr -dr com.apple.quarantine "$DIR" 2>/dev/null || true
MINE=0; BROWSER=1
while [ $# -gt 0 ]; do case "$1" in
  --mine) MINE=1; shift;;
  --no-browser) BROWSER=0; shift;;
  *) echo "未知参数: $1" >&2; exit 2;;
esac; done
export QAM_OPENSSL35="$DIR/openssl" OQS_INSTALL_PATH="$DIR"
export PYTHONPATH="$DIR/app:$DIR/app/site-packages" PYTHONNOUSERSITE=1
export DYLD_LIBRARY_PATH="$DIR/openssl/lib64:$DIR/lib:${DYLD_LIBRARY_PATH:-}"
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
  MODE="--mine-gpu"; [ "$MINE" = 1 ] && MODE="--mining-mode cpu"
  nohup "$PY" -m qam_node --datadir "$DIR/data" --network testnet \
    --seed "$SEED" $MODE > logs/node.log 2>&1 &
  echo $! > logs/node.pid
  for i in $(seq 1 60); do rpc getinfo >/dev/null 2>&1 && break; sleep 1; done
  rpc getinfo || { echo "节点启动失败，看 logs/node.log"; tail -20 logs/node.log; exit 1; }
fi
echo "面板: $DIR/dashboard.html"
[ "$BROWSER" = 1 ] && open "$DIR/dashboard.html" || true
[ "$MINE" = 1 ] && echo "CPU 挖矿中（macOS 无 CUDA，速度慢；停节点: kill \$(cat logs/node.pid)）" \
  || echo "节点已同步中。CPU 挖矿: ./start.command --mine   停节点: kill \$(cat logs/node.pid)"
