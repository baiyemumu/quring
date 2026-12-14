# 告警通道模块（F233 第四阶段 ① 号 lane，接线 lane）

对应草案：v7.14 §14.4（120 块重组告警：只告警、不拦截）、D-3 ⑥
（告警内容与格式一致是本地策略对照项，非共识对照项，F51）、
§1.4 场景 ⑥（发行加速对照，阈值未定、只记录）、§15.7 15-9 ⑪
（时间戳仿真：持续加速倍数未定量）。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `channel.AlertChannel(sinks, now_fn)` | 最小告警通道：进程内留档 + 可注入 sink | §14.4 |
| `channel.AlertChannel.alert_reorg(event)` | 深度 ≥ 120 块发 high 级别记录；< 120 不发 | §14.4，F48 |
| `channel.AlertChannel.record_issuance_acceleration(measured)` | 场景 ⑥ 对照记录；阈值未定（`threshold=None`），只记录、不判定 | §1.4 场景 ⑥ |
| `channel.AlertRecord` | 结构化记录（kind / severity / ts / detail） | —（实现定义） |
| `channel.logging_sink()` | 标准库 logging sink 工厂 | —（实现定义） |

**状态：Stage 4 lane 1 已实现（2026-12-09）。** 测试见
`tests/test_stage4_lane1_alerts.py`（>120 块告警进 sink、119 块不
告警、120 块告警、场景 ⑥ 记录含阈值未定标注）。

**未接通（部署事项）**：外部 webhook / 邮件 / 短信 / 寻呼（sink
只是 Python 回调，测试网部署时由运维注入真实通道）；自动登记深
重组人工复核工单（仍在 `reorg.review.request_manual_review`，由运
营者收到告警后手动登记）；告警去重 / 节流 / 升级策略（测试网 S8
调校事项，草案 §14.4 代价 ②）。

**硬规则**：通道只记录、不裁决——切换仍按最大累计工作量链规则自
动执行（§14.4），告警阈值不是共识规则；场景 ⑥ 的 16 倍 / 9.6 倍
是名义倍数、持续加速 1×–16× 未定量，不得把 era 时间表读成期望时
间表（F266/F204）。
