#!/bin/bash
# QAM 最小节点（F233）一键测试入口（统一入口）。
# Stage 2：tests/ 与 qam_node/crypto/（② 号 lane，第一阶段）+
# qam_node/difficulty/（② 号 lane，第二阶段：LWMA + 初始窗口 + Monte Carlo）+
# qam_node/consensus/ 与 qam_node/validation/（① 号 lane，第二阶段）
# 均已交付，本脚本跑三项：① 全部模块 import；② Stage 2 实现烟囱检查
# （import 全模块 + 冻结常量自检 + 关键函数可调用）；③ pytest 全量。
# 解释器选择：默认 $PYTHON（无则 python3），但仓库自带 .venv
# （含 pytest + oqs）存在时优先用它，只读使用，不修改。
# 因此 `bash scripts/run_tests.sh` 与
# `PYTHON=.venv/bin/python bash scripts/run_tests.sh` 在本仓库均解析到
# .venv 解释器；`tests/run_tests.sh` 自 Stage 2 起为薄壳，调本脚本。
set -eu
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
# 仓库自带 venv（② 号 lane 建，含 pytest + oqs）优先，只读使用，不修改。
if [ -x ./.venv/bin/python ]; then
    PY="./.venv/bin/python"
fi
echo "== qam-node run_tests.sh =="
echo "python: $($PY --version 2>&1) ($PY)"
echo "cwd: $PWD"

echo "== 1/3 全部模块 import 自测 =="
"$PY" -c "import qam_node; print('qam_node OK', qam_node.__version__)"
for mod in consensus p2p mempool sync validation utxo reorg difficulty; do
    "$PY" -c "import qam_node.$mod; print('qam_node.$mod OK')"
done
"$PY" -c "import qam_node.crypto; print('qam_node.crypto OK')"
"$PY" -c "import qam_node.difficulty.monte_carlo; print('qam_node.difficulty.monte_carlo OK')"

echo "== 2/3 Stage 2 实现烟囱检查（冻结常量 + 关键函数可调用） =="
"$PY" - <<'PYEOF'
from qam_node import config
from qam_node.difficulty import initial_window as iw
from qam_node.difficulty import lwma

# 冻结常量自检：chain_id 须为链指纹前 4 字节 21d6db10（草案 §2.1，F193）
assert config.CHAIN_ID_MAINNET.hex() == "21d6db10", config.CHAIN_ID_MAINNET.hex()
assert config.CHAIN_FINGERPRINT_MAINNET[:4] == config.CHAIN_ID_MAINNET
assert config.TARGET_INITIAL == 2**224
assert config.TARGET_MAX == 2**228
assert config.LWMA_WINDOW == 60 and config.LWMA_WEIGHT_SUM == 1830
assert config.LWMA_CLAMP_MIN_SECONDS == 1 and config.LWMA_CLAMP_MAX_SECONDS == 180
print("config frozen constants OK")

# Stage 2 已实现：LWMA + 初始窗口（A.5 向量；② 号 lane）
assert lwma.lwma_target([15] * 60, 2**224) == 2**223
assert lwma.lwma_target([30] * 60, 2**224) == 2**224
assert iw.target_for_height(1) == 2**224
assert iw.target_for_height(60) == 2**224
assert iw.target_for_height(61, [15] * 60) == 2**223
print("difficulty LWMA + initial_window OK (A.5 vectors)")

# Monte Carlo 仿真产物存在（F246；全量结论见 tests/test_monte_carlo.py）
import json
from pathlib import Path
res = json.loads(Path("qam_node/difficulty/monte_carlo/monte_carlo_results.json").read_text())
assert res["seed"] == 20261208 and res["trials_per_scenario"] == 1000
assert res["verdict_pass"] is True
print("difficulty Monte Carlo results OK (seed 20261208, 1000 trials, PASS)")

# ① 号 lane 的共识/验证函数只做 import 检查，不对其行为断言
# （占位/实现状态归 ① 号 lane，pytest 覆盖；本脚本不锁死对方行为）。
from qam_node.consensus import header as h
from qam_node.validation import block as vb
assert callable(h.verify_header_pow) and callable(h.chainwork)
assert callable(vb.validate_block)
print("consensus/validation import OK (behaviour covered by pytest)")
PYEOF

if [ -d tests ]; then
    echo "== 3/3 pytest（tests/ 全量） =="
    if "$PY" -m pytest --version >/dev/null 2>&1; then
        "$PY" -m pytest -q tests
    else
        echo "BLOCKER：tests/ 已存在但当前解释器无 pytest（$PY）。"
        echo "装 pytest 后重跑：$PY -m pip install -r requirements.txt"
        exit 1
    fi
else
    echo "== 3/3 pytest 跳过：tests/ 尚未交付 =="
fi

echo "ALL STAGE-2 CHECKS PASSED"
