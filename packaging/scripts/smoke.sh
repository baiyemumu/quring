#!/usr/bin/env bash
# Smoke: boot node from package, RPC getinfo must answer, then kill.
set -euo pipefail
PKG="${PKG:?}"; cd "$PKG"
export QAM_OPENSSL35="$PWD/openssl" OQS_INSTALL_PATH="$PWD"
export PYTHONPATH="$PWD/app:$PWD/app/site-packages" PYTHONNOUSERSITE=1
PY="python/bin/python3.12"; [ "$RUNNER_OS" = "Windows" ] && PY="python/python.exe"
"$PY" -m qam_node --datadir "$PWD/smoke-data" --network testnet > smoke.log 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for i in $(seq 1 60); do
  kill -0 $PID 2>/dev/null || break
  if "$PY" -c "
import json,urllib.request
r=urllib.request.Request('http://127.0.0.1:31416/',data=json.dumps({'method':'getinfo','params':{}}).encode(),headers={'Content-Type':'application/json'})
print(json.loads(urllib.request.urlopen(r,timeout=5).read())['result'])" 2>/dev/null; then
    test -f dashboard.html && echo "SMOKE OK $RUNNER_OS"; exit 0
  fi
  sleep 1
done
echo "SMOKE FAIL $RUNNER_OS"; tail -30 smoke.log
# Surface log tail as annotations (readable without log access).
tail -15 smoke.log | while IFS= read -r line; do echo "::error::smoke $RUNNER_OS: $line"; done
ls -la lib/ 2>/dev/null | while IFS= read -r line; do echo "::error::smoke $RUNNER_OS lib: $line"; done
exit 1
