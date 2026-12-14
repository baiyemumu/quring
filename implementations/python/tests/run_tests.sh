#!/bin/bash
# QAM 最小节点（F233）测试一键入口（② 号 lane）。
# Stage 2 起为薄壳：统一调 scripts/run_tests.sh（唯一入口），完整输出
# tee 到 tests/test_run.log；退出码即统一入口的退出码。
# 改为薄壳的理由：单一实现、单一行为——三种调用
# （bash scripts/run_tests.sh、PYTHON=.venv/bin/python bash scripts/run_tests.sh、
# ./tests/run_tests.sh）跑的是同一套检查，不留“一种调用能跑、另一种跑不通”
# 的状态。Stage 1 文中对本文件的描述（用 .venv 直跑 pytest tests/ -v）
# 为 Stage 1 当时的行为，现以 TEST-REPORT 的 Stage 2 章节为准；
# 本文件不再直跑 pytest（统一入口跑 pytest -q，失败详情同样打印）。
set -u
cd "$(dirname "$0")/.."
bash scripts/run_tests.sh 2>&1 | tee tests/test_run.log
exit "${PIPESTATUS[0]}"
