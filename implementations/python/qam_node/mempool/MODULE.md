# mempool 模块（F233 ③）

对应草案：v7.13 §2.1、§15.2、D-3 ④；D-1 八模块第 ③ 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `admission.AdmissionResult` | 准入判定结果 | §2.1 |
| `admission.admit(tx, min_fee_rate, max_tx_size)` | 准入：费用 → 尺寸 → 双花检查 | §2.1，D-3 ④ |
| `eviction.evict(pool, max_pool_bytes)` | 逐出：超限时按费率从低到高逐出 | D-1 ③ |
| `fees.min_fee_rate(min_fee, tx_size)` | 最低费率（qunit/字节） | §2.1 |
| `fees.rotation_fee_premium(distribution)` | 轮换费率溢价（T4） | §15.2，草案 :2697 |

**状态：Stage 3 lane ② 已实现（2026-12-08），T4 除外。** `admit`
（费用 → 尺寸 → 双花检查，先确认者胜 F220）、`evict`（费率升序、
同费率 txid 升序，原地更新池）、`min_fee_rate`（纯算术）已实现；
测试 `tests/test_mempool_admission.py`、`tests/test_mempool_eviction.py`
全过。`rotation_fee_premium`（T4）仍占位，见下。

**诚实标注**：`rotation_fee_premium`（T4）草案明确无实测数据、须 mempool
实测后定；保持占位，不编造数值。逐出同费率的 txid 升序 tie-break 是
**本地策略、非共识**（草案未定值）；`evict` 未注入 `fee_rate_of`
时的回退排序用共识最低费率（100 + 100000/size），不是实际费率。
`admit` 的费用/双花检查依赖注入数据（`input_amounts` / `utxo_set` /
`pool_txs`），未注入时对应检查标注未做、不写成已通过。

## 下一阶段入口（Stage 3 之后）

1. 池容量上限（`max_pool_bytes` / `max_tx_size_bytes`）与最低费率
   仍由调用方传入——草案未定值，本模块不定默认值、不编造参数。
2. `admit` 已可接 `qam_node.utxo.UtxoSet`（双花检查）与共识交易验证
   （签名验证仍在 `verify_transaction`，准入不管签名）。
3. 跑 T4 实测：轮换时 mempool 费率分布采样，定溢价取法（上分位值）。
4. D-3 ④ 对照：与第二客户端逐项核对准入规则（费率、尺寸、双签格式）。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口；T4 实测完成并写入草案/向量。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。
