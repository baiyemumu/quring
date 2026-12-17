#!/usr/bin/env bash
# Assemble $PKG: embedded Python (uv standalone, relocatable) + node +
# deps + CUDA miner (if HAS_CUDA) + dashboard + start scripts.
set -euo pipefail
PKG="${PKG:?}"; EXE=""; [ "$RUNNER_OS" = "Windows" ] && EXE=".exe"
mkdir -p "$PKG/app/site-packages"

# Embedded Python 3.12 standalone via uv (same source as Linux pkg)
uv python install "$PY_VER" >/dev/null
PYHOME="$(uv python find "$PY_VER")"; PYHOME="$(dirname "$(dirname "$PYHOME")")"
cp -a "$PYHOME" "$PKG/python"
rm -rf "$PKG/python/lib/python3.12/test" "$PKG/python/lib/python3.12/idlelib" \
       "$PKG/python/lib/python3.12/tkinter" "$PKG/python/include" "$PKG/python/share" 2>/dev/null || true
PY="$PKG/python/bin/python3.12"; [ "$RUNNER_OS" = "Windows" ] && PY="$PKG/python/python.exe"
[ -x "$PY" ] || PY="$(find "$PKG/python" -name "python3.12$EXE" -o -name "python.exe" | head -1)"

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
  nvcc -O3 -o "$PKG/bin/ethash_cuda_mine$EXE" \
    implementations/python/tools/gpu-miner/ethash_cuda_mine.cu \
    -gencode arch=compute_70,code=sm_70 -gencode arch=compute_75,code=sm_75 \
    -gencode arch=compute_80,code=sm_80 -gencode arch=compute_86,code=sm_86 \
    -gencode arch=compute_89,code=sm_89 -gencode arch=compute_90,code=sm_90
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
