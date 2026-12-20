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
  NVCC_EXTRA=()
  if [ "$RUNNER_OS" = "Windows" ]; then
    # CUDA 12.4 nvcc only supports VS2017-2022 host compilers. The
    # windows-latest runner now ships VS2026/MSVC 14.52, which nvcc
    # rejects with C1189 (onekey run #12), and -allow-unsupported-compiler
    # is not a fix (cudafe++ crashes on MSVC 14.52). Use a VS2022 toolset
    # for nvcc only: reuse one if present (e.g. windows-2022 runner),
    # otherwise install just the VC x64 tools component. The rest of the
    # build keeps using the runner's default MSVC.
    find_vs2022_cl() {
      ls -d "/c/Program Files/Microsoft Visual Studio/2022"/*/VC/Tools/MSVC/*/bin/Hostx64/x64/cl.exe \
            "/c/Program Files (x86)/Microsoft Visual Studio/2022"/*/VC/Tools/MSVC/*/bin/Hostx64/x64/cl.exe \
            2>/dev/null | sort | tail -n 1
    }
    VS2022_CL="$(find_vs2022_cl || true)"
    if [ -z "$VS2022_CL" ]; then
      echo "::notice::no VS2022 toolset found; installing VC x64 tools for nvcc"
      curl -fsSL -o vs_buildtools.exe https://aka.ms/vs/17/release/vs_buildtools.exe
      rc=0
      ./vs_buildtools.exe --quiet --wait --norestart \
        --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 || rc=$?
      # 3010 = success, reboot required (not needed for cl.exe use)
      if [ "$rc" != "0" ] && [ "$rc" != "3010" ]; then
        echo "::error::VS2022 build tools install failed rc=$rc" >&2; exit 1
      fi
      VS2022_CL="$(find_vs2022_cl || true)"
    fi
    if [ -z "$VS2022_CL" ]; then
      echo "::error::VS2022 cl.exe still not found after install" >&2; exit 1
    fi
    VS2022_BIN="$(dirname "$VS2022_CL")"
    VS2022_ROOT="$(dirname "$(dirname "$(dirname "$VS2022_BIN")")")"
    echo "::notice::nvcc host compiler: $VS2022_CL"
    # INCLUDE/LIB currently point at the runner MSVC (VS2026) headers/libs;
    # put the VS2022 ones first so cl 19.4x does not parse 14.52 headers.
    # Windows SDK entries already in INCLUDE/LIB stay after them.
    export INCLUDE="$(cygpath -w "$VS2022_ROOT/include");${INCLUDE:-}"
    export LIB="$(cygpath -w "$VS2022_ROOT/lib/x64");${LIB:-}"
    export PATH="$VS2022_BIN:$PATH"
    # Run #13: that alone was not enough. By default nvcc runs the MSVC
    # environment-init batch file of the installation it detects (the
    # newest, VS2026), which re-points INCLUDE/LIB at the 14.52 headers
    # and cudafe++ then fails parsing them (type_traits static operator()).
    # --use-local-env tells nvcc the cl.exe environment is already set up
    # (above) and skips that batch file. Also re-point the VS env vars
    # msvc-dev-cmd set to VS2026, and pass the VS2022 include/lib dirs
    # explicitly, so no detection path can resurrect the 14.52 headers.
    VS2022_INSTALL="$(dirname "$(dirname "$(dirname "$(dirname "$VS2022_ROOT")")")")"
    export VSINSTALLDIR="$(cygpath -w "$VS2022_INSTALL")\\"
    export VCINSTALLDIR="$(cygpath -w "$VS2022_INSTALL/VC")\\"
    export VCToolsInstallDir="$(cygpath -w "$VS2022_ROOT")\\"
    unset VSCMD_VER
    echo "::notice::nvcc INCLUDE head: ${INCLUDE%%;*}"
    NVCC_EXTRA=(--use-local-env -ccbin "$(cygpath -w "$VS2022_BIN")"
      -I"$(cygpath -w "$VS2022_ROOT/include")"
      -L"$(cygpath -w "$VS2022_ROOT/lib/x64")")
  fi
  if ! nvcc -O3 "${NVCC_EXTRA[@]}" -o "$PKG/bin/ethash_cuda_mine$EXE" \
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
