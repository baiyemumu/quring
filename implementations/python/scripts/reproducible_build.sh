#!/bin/bash
# QAM 最小节点可复现构建（F250；草案 v7.14 §7 门槛 5④、§16.2 D-1）。
#
# 做法：同一源码复制两份干净副本，在同一台机器上用同一套锁定工具链
# 各构建一次 wheel，逐字节比对 sha256。
#
# 固定项：setuptools==80.9.0、wheel==0.45.1（PyPI 下载后记 sha256）、
# SOURCE_DATE_EPOCH=0、PYTHONHASHSEED=0、PYTHONDONTWRITEBYTECODE=1、
# LC_ALL=C、TZ=UTC。构建过程不联网（工具链先下载到本地再 --no-index 安装）。
#
# 诚实边界：
# - 本脚本只做“同一机器两次构建逐字节相同”。F250/A-4 要求的“两台不同
#   机器逐字节相同”仍须第二台独立机器跑本脚本，目前 BLOCKED（见
#   reproducible-build-evidence.md §5）。
# - wheel 含已编译的 libqam_ethash.so（package-data，见 pyproject.toml）；
#   qam_tls_link 与 _ethash_c/_tls_c 下的 C 源码不进 wheel，须由各自
#   build.sh 从源码重建——从源码重建 C 扩展是另一项工作，不在本脚本内。
# - 构建前须先修好 pyproject 版本号：原 "0.4.0-stage4" 不是合法 PEP 440
#   版本，pip wheel 直接报错；已改为 "0.4.0+stage4"（本地段，标签保留）。
#
# 用法：bash scripts/reproducible_build.sh [--out DIR]
#   --out DIR 缺省为 mktemp 临时目录；传 DIR 时产物（wheel + 摘要 JSON +
#   依赖锁定）保留在 DIR 内。
set -eu
# 固定 umask（2026-12-12 修复）：构建中新建文件的权限随 shell umask 变，
# wheel 把权限位写进 zip external_attr；两机 umask 不同（VM 0007 /
# 服务器 0002）曾致 59 个条目仅权限位不同、wheel 哈希不同（内容零差异，
# 见 reproducible-build-evidence-second-machine-20261210.md）。
umask 022
cd "$(dirname "$0")/.."
REPO="$PWD"

SETUPTOOLS_VERSION="80.9.0"
WHEEL_VERSION="0.45.1"
export SOURCE_DATE_EPOCH=0
export PYTHONHASHSEED=0
export PYTHONDONTWRITEBYTECODE=1
export LC_ALL=C
export TZ=UTC

OUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done
if [ -z "$OUT" ]; then
    BUILD_ROOT="$(mktemp -d)"
    KEEP=0
else
    BUILD_ROOT="$OUT"
    mkdir -p "$BUILD_ROOT"
    KEEP=1
fi
echo "build root: $BUILD_ROOT"

PY=python3
echo "== environment =="
"$PY" --version
uname -a
date -u +%Y-%m-%dT%H:%M:%SZ

echo "== 1/5 download pinned toolchain (setuptools/wheel) =="
mkdir -p "$BUILD_ROOT/toolchain"
"$PY" -m pip download --no-deps --dest "$BUILD_ROOT/toolchain" \
    "setuptools==$SETUPTOOLS_VERSION" "wheel==$WHEEL_VERSION" 2>&1 | tail -2
sha256sum "$BUILD_ROOT/toolchain/"* | tee "$BUILD_ROOT/toolchain-sha256.txt"

echo "== 2/5 build venv (isolated, --no-index install from local wheels) =="
"$PY" -m venv "$BUILD_ROOT/build-venv"
"$BUILD_ROOT/build-venv/bin/pip" install --no-index \
    --find-links "$BUILD_ROOT/toolchain" \
    "setuptools==$SETUPTOOLS_VERSION" "wheel==$WHEEL_VERSION" 2>&1 | tail -1
"$BUILD_ROOT/build-venv/bin/pip" freeze > "$BUILD_ROOT/build-venv-freeze.txt"
cat "$BUILD_ROOT/build-venv-freeze.txt"

echo "== 3/5 two clean source copies =="
for side in a b; do
    rsync -a --exclude .venv --exclude __pycache__ --exclude "*.pyc" \
        --exclude .pytest_cache --exclude tests/test_run.log \
        --exclude reproducible-build \
        "$REPO/" "$BUILD_ROOT/src-$side/"
done
# 源文件权限规范化（同上 umask 修复）：两机检出/传输后的源文件权限可能
# 不同（如 .py 660 vs 664、.so 770 vs 755），统一为目录 755、
# 可执行文件 755、普通文件 644，使 wheel 权限位只由本脚本决定。
for side in a b; do
    find "$BUILD_ROOT/src-$side" -type d -exec chmod 755 {} +
    find "$BUILD_ROOT/src-$side" -type f -perm /111 -exec chmod 755 {} +
    find "$BUILD_ROOT/src-$side" -type f ! -perm /111 -exec chmod 644 {} +
done
diff -r "$BUILD_ROOT/src-a" "$BUILD_ROOT/src-b" >/dev/null \
    && echo "source copies identical"
(cd "$BUILD_ROOT/src-a" && find . -type f | LC_ALL=C sort | xargs sha256sum \
    | sha256sum) | tee "$BUILD_ROOT/src-tree-sha256.txt"

echo "== 4/5 build wheel twice =="
BVPY="$BUILD_ROOT/build-venv/bin/python"
(cd "$BUILD_ROOT/src-a" && "$BVPY" -m pip wheel . --no-deps \
    --no-build-isolation -w "$BUILD_ROOT/wheel-a" 2>&1 | tail -1)
(cd "$BUILD_ROOT/src-b" && "$BVPY" -m pip wheel . --no-deps \
    --no-build-isolation -w "$BUILD_ROOT/wheel-b" 2>&1 | tail -1)
WA="$(ls "$BUILD_ROOT/wheel-a/"*.whl)"
WB="$(ls "$BUILD_ROOT/wheel-b/"*.whl)"
echo "wheel-a: $WA"
echo "wheel-b: $WB"
HA="$(sha256sum "$WA" | cut -d' ' -f1)"
HB="$(sha256sum "$WB" | cut -d' ' -f1)"
echo "sha256-a: $HA"
echo "sha256-b: $HB"

echo "== 5/5 install smoke test (wheel installs + imports, --no-deps) =="
"$PY" -m venv "$BUILD_ROOT/check-venv"
"$BUILD_ROOT/check-venv/bin/pip" install --no-deps "$WA" 2>&1 | tail -1
"$BUILD_ROOT/check-venv/bin/python" -c "import qam_node; print('qam_node', qam_node.__version__)"
# 只断言顶层 import 与 .so 在位：consensus 子包须 pycryptodome 才能 import，
# 其可用性由仓库全量测试覆盖，不在本 smoke 内重复（--no-deps 安装不带它）。
"$BUILD_ROOT/check-venv/bin/python" -c "
import qam_node, os, pathlib
site = os.path.dirname(qam_node.__file__)
so = pathlib.Path(site) / 'consensus' / 'libqam_ethash.so'
print('libqam_ethash.so in install:', so.exists())
assert so.exists()
"

# 摘要 JSON（供 reproducible-build-evidence.md 引用）。
"$BVPY" - "$BUILD_ROOT" "$HA" "$HB" "$WA" "$WB" <<'PYEOF'
import hashlib, json, pathlib, sys
root, ha, hb, wa, wb = sys.argv[1:6]
rootp = pathlib.Path(root)
summary = {
    "toolchain": {"setuptools": "80.9.0", "wheel": "0.45.1",
                  "source_date_epoch": 0, "pythonhashseed": 0},
    "wheel_a": {"path": wa, "sha256": ha},
    "wheel_b": {"path": wb, "sha256": hb},
    "byte_identical": ha == hb,
    "src_tree_sha256": (rootp / "src-tree-sha256.txt").read_text().split()[0],
    "toolchain_sha256": (rootp / "toolchain-sha256.txt").read_text().strip().splitlines(),
    "note": "same-machine two builds only; two-different-machines check still blocked (F250/A-4)",
}
(rootp / "build-summary.json").write_text(json.dumps(summary, indent=2))
print(json.dumps(summary, indent=2))
PYEOF

if [ "$HA" = "$HB" ]; then
    echo "REPRODUCIBLE-BUILD: PASS (byte-identical)"
else
    echo "REPRODUCIBLE-BUILD: FAIL (wheels differ)" >&2
    echo "--- zip diff (names) ---" >&2
    diff <("$BVPY" -m zipfile -l "$WA") <("$BVPY" -m zipfile -l "$WB") || true
    exit 1
fi
if [ "$KEEP" -eq 0 ]; then
    echo "(temporary build root kept for inspection: $BUILD_ROOT)"
fi
