# 链同步模块（F233 ④）

对应草案：v7.13 §15.4、§11.3、§2.1；D-1 八模块第 ④ 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `ibd.sync_headers(peer_headers, tip)` | 区块头同步（H-HEIGHT + PoW/target 校验） | D-1 ④，§2.1 |
| `ibd.sync_bodies(headers)` | 区块体同步（整块验证通过后落盘） | D-1 ④ |
| `ibd.verify_state(tip)` | 状态校验：重算 UTXO 集/链状态并比对 | D-1 ④ |
| `late_node.LateNodeVerdict` | 迟到节点判定结论（in-sync / needs-migration / rejected） | §15.4 |
| `late_node.classify_late_node(local_h, chain_h)` | 迟到节点判定：只按链上状态 | §15.4，F192 |

**状态：Stage 3 lane 1 已实现（2026-12-08）。**

| 接口 | 状态 |
|---|---|
| `ibd.sync_headers(peer_headers, tip)` | ✅ 已实现：逐头调 `consensus.header.validate_header`（H-HEIGHT + PoW/target + 时间戳）；首个无效头即停，返回已接前缀（调用方必须检查长度）；`tip=None` 表示本地链为空（首头须为创世头） |
| `ibd.sync_bodies(headers)` | ✅ 已实现：`fetch_fn` 取体 → `validation.block.validate_block` 整块验证 → `apply_fn` 回调缝（默认 None 时只验证不落盘）；无效体抛错，取体失败返回前缀 |
| `ibd.verify_state(tip)` | ⚠️ 部分实现：只做链尖头结构一致性检查；**状态根比对未实现**（草案无状态根格式定义，传 `expected_state_root` 时抛 `NotImplementedError`，不自创格式当共识） |
| `late_node.classify_late_node(local_h, chain_h)` | ✅ 已实现：只按链上高度 + 可选公告索引判定；无公告数据时原因须诚实标注判定局限 |

## 已知边界（Stage 3 lane 1，不回避）

- 非创世头的 PoW 接受路径未在测试内验证：h ≤ 60 冻结 target
  2**224 下挖出满足 PoW 的新头须约 2**32 次 Ethash 尝试，测试内
  不可行；接受路径只实测了创世头（F161 免 PoW），拒绝路径
  （H-HEIGHT / target / prev_hash / PoW 失败）全部真实走
  `validate_header`。非创世接受路径须在有真实算力的环境下复测。
- 完整 IBD → UTXO 接线是第四阶段集成项：`apply_fn` 缝已留，
  默认不落盘。

## 下一阶段入口（STAGE-2）

1. `sync_headers` 接入 consensus（头验证）与 reorg（链选择：最大累计工作量链）。
2. `sync_bodies` 接入 validation（整块验证）与 utxo（落盘时更新 UTXO 集）。
3. `classify_late_node` 接入链上公告索引（OP_ANNOUNCE / OP_WITHDRAW /
   OP_REVOKE，§15.6）与迁移状态机——判定证据必须全部是链上的。
4. IBD 带宽优化是已知瓶颈（§11.3：满载 100 Mbps 约 46.7 小时），
   但轻节点/剪枝只列了方向、不设计新协议（草案原话），STAGE-2 不擅自加协议。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口；迟到节点判定须有链上证据用例。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。
