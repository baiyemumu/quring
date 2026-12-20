#!/usr/bin/env bash
# Assemble $PKG: embedded Python (uv standalone, relocatable) + node +
# deps + CUDA miner (if HAS_CUDA) + dashboard + start scripts.
set -euo pipefail
set -E
trap 'echo "::error::assemble failed line $LINENO: $BASH_COMMAND" >&2' ERR
PKG="${PKG:?}"; EXE=""; [ "$RUNNER_OS" = "Windows" ] && EXE=".exe"
mkdir -p "$PKG/app/site-packages"

# Embedded Python 3.12 standalone via uv (same source as Linux pkg)
uv python install "$PY_VER" >/dev/null
PYBIN="$(uv python find "$PY_VER")"
# Layout differs: unix standalone is <home>/bin/python3.12, Windows
# standalone is <home>/python.exe. Taking dirname twice on Windows
# (run #11) copied the parent dir, the fallback find then picked a
# nested python.exe launcher without its pyvenv.cfg/home and it
# exited 106 (RC_NO_VENV_CFG) at the pip step.
if [ "$RUNNER_OS" = "Windows" ]; then PYHOME="$(dirname "$PYBIN")";
else PYHOME="$(dirname "$(dirname "$PYBIN")")"; fi
echo "::notice::assemble python home: $PYHOME"
cp -a "$PYHOME" "$PKG/python"
rm -rf "$PKG/python/lib/python3.12/test" "$PKG/python/lib/python3.12/idlelib" \
       "$PKG/python/lib/python3.12/tkinter" "$PKG/python/include" "$PKG/python/share" 2>/dev/null || true
PY="$PKG/python/bin/python3.12"; [ "$RUNNER_OS" = "Windows" ] && PY="$PKG/python/python.exe"
[ -x "$PY" ] || { echo "::error::embedded python missing at $PY; tree:" >&2; find "$PKG/python" -maxdepth 2 >&2; exit 1; }
"$PY" --version

# Node + runtime deps (no pytest in package)
cp -a implementations/python/qam_node "$PKG/app/"
cp "$PKG/bin/qam_tls_link$EXE" "$PKG/app/qam_node/p2p/_tls_c/qam_tls_link$EXE"
cp "$PKG/app/qam_node/dashboard.html" "$PKG/dashboard.html"
"$PY" -m pip install -q --target "$PKG/app/site-packages" \
  "liboqs-python==0.16.0.2" "pycryptodome==4.7.0" "argon2-cffi==25.1.0"
find "$PKG/app" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true

# GPU miner: CUDA on Linux/Windows; macOS has no CUDA -> CPU mining only
if [ "${HAS_CUDA:-false}" = "true" ]; then
  cp implementations/python/tools/gpu-miner/qam-gpu-miner.py "$PKG/bin/"
  if ! nvcc -O3 -o "$PKG/bin/ethash_cuda_mine$EXE" \
    implementations/python/tools/gpu-miner/ethash_cuda_mine.cu \
    -gencode arch=compute_70,code=sm_70 -gencode arch=compute_75,code=sm_75 \
    -gencode arch=compute_80,code=sm_80 -gencode arch=compute_86,code=sm_86 \
    -gencode arch=compute_89,code=sm_89 -gencode arch=compute_90,code=sm_90 \
      > nvcc.log 2>&1; then
    tail -n 40 nvcc.log | while IFS= read -r l; do echo "::error::nvcc: ${l//%/%25}" >&2; done
    exit 1
  fi
else
  echo "macOS: no CUDA miner (Apple dropped CUDA); node CPU mining only." > "$PKG/bin/NO-CUDA-MINER.txt"
fi

# Start scripts per platform
cp packaging/start.sh "$PKG/start.sh"
cp packaging/start.bat "$PKG/start.bat"
cp packaging/start.command "$PKG/start.command"
cp packaging/README.md "$PKG/README.md"
chmod +x "$PKG/start.sh" "$PKG/start.command" "$PKG/bin/"* 2>/dev/null || true
echo "assembled $PKG ($(du -sh "$PKG" | cut -f1))"
