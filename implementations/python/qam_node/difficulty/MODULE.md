# 难度调整执行模块（F233 ⑧）

对应草案：v7.13 §14.3、§1.4、F31、F141、F246、附录 A.5；D-1 八模块第 ⑧ 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `lwma.lwma_target(solve_times, prev_target)` | LWMA 计算：s_i 钳制 [1,180] → t_avg 向下取整 → target_new 向下取整、钳制 | §1.4，F31 |
| `initial_window.target_for_height(height, solve_times=None)` | 高度 target：h≤60 冻结 2^224，h≥61 走 LWMA（solve_times 必填） | §1.4，F141 |
| `monte_carlo.simulate` / `monte_carlo.run_monte_carlo` | Monte Carlo 仿真引擎 + CLI（F246，仿真先行于实现） | §14.3、§15.7 15-9 ⑪ |

**状态：Stage 2 已实现（② 号 lane，2026-12-08）。** LWMA 与初始窗口为
真实实现（全程整数运算，不许用浮点数算难度）；Monte Carlo 仿真已跑，
结论见 `monte_carlo/README.md` 与 `monte_carlo/monte_carlo_results.json`；
STAGE-2 占位标记已删。

## 签名变更（Stage 2）

骨架签名 `target_for_height(height)` 只有一个参数，h ≥ 61 的 LWMA 计算
须传入前 60 块解题间隔，签名本身不够。现为
`target_for_height(height, solve_times=None)`：

- h ≤ 60 返回 2^224（忽略 `solve_times`）；
- h ≥ 61 时 `solve_times` 为必填，缺失即 `ValueError`；
- h ≤ 60 分支此前骨架“不返回已实现的值”的硬规则随实现解除（写清：
  骨架阶段为防把占位写成已实现而禁，现在函数是真实实现）。

h > 61 的口径（写清，不藏）：本函数以 `target_initial`（2^224）为上一块
target 调 LWMA——该值只在 h = 61 精确（h = 61 的上一块即冻结期最后一块，
target 确为 2^224）。h > 61 时真实上一块 target 须取自链上父块，调用方
须直接调 `lwma.lwma_target` 并传入真实 `prev_target`。

`solve_times` 顺序：按时间顺序，最旧在前（`solve_times[0]` 为 s_1，
权重 1；`solve_times[59]` 为 s_60，权重 60）。

## Monte Carlo 结论摘要（F246，模拟结果、非实网实测）

种子 20261208，1,000 次/场景。总体 verdict：**PASS**（附注见下）。

| 场景 | 关键数字 | 结论 |
|---|---|---|
| S-A 算力突增 25.7 倍 | E[T] 拉回中位数 **12 块**（p90 18 块，最大 26 块）≤ 60 块；拉回墙钟中位数 39.3 秒 | 通过（首次拉回） |
| S-B 算力突撤 | 恢复中位数 **3,747 秒**（p90 6,220 秒，最大 15,620 秒）；> 24 小时占比 **0.000** | 通过 |
| S-C 时间戳操纵 | t_avg 均值 **34.45 秒**、中位数 **34 秒**，与推导值 34 秒偏差 1.3% | 通过（中心值） |
| F156-60 | 链工作量率比值中位数 **1.4998**（期望 1.500） | 通过 |
| F156-40 | 比值中位数 **0.6666**（期望 0.667）；3600 秒窗内终态超车 **2/1,000 次** | 速率 claim 通过；“永不超车”字面不成立 |
| S-D 孤块率 | — | **未做**（须传播模型 + 测试网实测，不编数字） |

注记（须由总构建员裁决）：① S-A 振荡——E[T] 首次拉回后并不稳定，
拉回后 30 块内 E[T] 留在 [15, 60] 的占比中位数仅 0.23，收敛时间未度量；
② F156-40 有限窗超车 2/1,000 次，对照组（无操纵）15/1,000 次，属泊松
噪声、与操纵无关，草案“永不超车”须收窄为速率意义；③ S-C 单窗散布大
（与 34 秒偏差 > 10% 占 42.3%），已查明为指数分布单窗噪声
（实测 sd 4.20 秒 ≈ 理论 4.34 秒），公式无误。详见 `monte_carlo/README.md`。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口（`tests/test_lwma.py`、
  `tests/test_initial_window.py`、`tests/test_monte_carlo.py`，32 项，
  2026-12-08 全过）；Monte Carlo 仿真先行（F246）已做；
  D-2 向量 backlog（F249）中属于本模块的向量全过（LWMA 初始窗口向量、
  §14.3 S-A/S-B/S-C 场景向量——S-A/S-B/S-C 为仿真结论，非确定性向量）。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）；
  D-3 ③ LWMA 难度计算逐字节一致（含 floor 舍入方向）——本实现全程
  整数运算，测试用 AST 检查钉死无浮点常量、无真除法。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。

## 下一阶段入口（STAGE-3）

1. consensus 的 TARGET-CHECK 调本模块（`verify_header_target` 传入
   LWMA 算出的 `expected_target`；h ≤ 60 时只校验 `== 2^224`）。
2. P2P 双节点互通、UTXO/mempool/同步/重组（第三阶段，见 README）。
3. LWMA 阶跃收敛时间长窗仿真（S-A 振荡注记的后续）；S-D 孤块率须
   传播模型 + 测试网实测。
