# 重组模块（F233 ⑦）

对应草案：v7.13 §14.4、§2.1、D-3 ⑥；D-1 八模块第 ⑦ 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `detector.ReorgEvent` | 重组事件（旧链尖/新链尖/分叉高度/深度） | §14.4 |
| `detector.ReorgEvent.needs_alert` | 深度 ≥ 120 块时为 True | §14.4 |
| `detector.detect_reorg(old, new, fork_h, depth)` | 重组检测（只检测、不切换） | §2.1，F102 |
| `review.request_manual_review(event, reviewer)` | 登记深重组人工复核，返回工单号 | §14.4 |

**状态：Stage 3 lane 1 已实现（2026-12-08）。**

| 接口 | 状态 |
|---|---|
| `detector.ReorgEvent` | ✅ 已实现（骨架已有 `needs_alert` 逻辑，保留） |
| `detector.ReorgEvent.needs_alert` | ✅ 已实现：深度 ≥ 120 块时为 True |
| `detector.detect_reorg(old, new, fork_h, depth)` | ✅ 已实现：可传新旧链 chainwork（同传；新链 > 旧链才返回事件，等工作量先见者胜 → None）；未传时调用方须已比对过 chainwork（docstring 写清）；只检测、不切换 |
| `review.request_manual_review(event, reviewer)` | ✅ 已实现：内存登记表 + 确定性工单号（`QAM-RVW-` + SHA3-256(事件字段 ‖ 复核人 ‖ 时间)[:20 hex]，派生方式见 `review.py` docstring）；复核不改变链选择 |

**硬规则**：120 块告警阈值只告警、不拦截；告警阈值不是共识规则。
链选择永远是最大累计工作量链规则，复核不改变链选择。

## 下一阶段入口（STAGE-2）

1. `detect_reorg` 接入 consensus chainwork（新链累计工作量比较）与
   sync（IBD 过程中的候选链比较）。
2. 告警通道（日志/事件流）与 D-3 ⑥ 对照格式先定：两客户端告警内容与
   格式一致，不一致只记本地策略差异。
3. `request_manual_review` 接入运维留档（工单号、复核人、时间）。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口；120 块边界用例（119 不告警、
  120 告警）全过；告警不拦截链切换的用例全过。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）；
  D-3 ⑥ 告警内容与格式一致。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。
