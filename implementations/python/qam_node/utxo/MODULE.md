# UTXO 集模块（F233 ⑥）

对应草案：v7.13 §2.1、§15.6、F219；D-1 八模块第 ⑥ 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `set.Utxo` | 未花费输出数据结构 | §2.1 |
| `set.UtxoSet.lookup(txid, index)` | 按键查找 UTXO | §2.1 |
| `set.UtxoSet.spend(txid, index)` | 花费 UTXO（从集中删除） | §2.1 |
| `set.UtxoSet.create(utxo)` | 创建 UTXO（0xB5 不得调用） | §2.1，F284 |
| `pruning.prune(up_to_height)` | 剪枝，返回剪掉的字节数 | F219，§15.6 |
| `pruning.PruneRefusal` | 剪枝否决异常（触及不得剪枝的数据） | F219 |

**状态：Stage 3 lane ② 已实现（2026-12-08）。** `set.UtxoSet` 为内存
dict 后端（见 `set.py`：Stage 3 定内存后端，LevelDB/SQLite 持久化是
后阶段事项，不冒充生产持久化）；`pruning.prune` 实现两道否决 +
保护数据缺失时 fail closed。测试 `tests/test_utxo_set.py`、
`tests/test_utxo_pruning.py` 全过。

**硬规则**：rotated set 不得被剪枝（F219）；剪枝不得丢弃含 0xB5 输出的
区块头与吊销记录（§15.6）。违反任一条即为共识错误。

## 下一阶段入口（Stage 3 之后）

1. 存储后端选型已定：Stage 3 用内存 dict 后端；LevelDB / SQLite
   持久化是后阶段事项（落盘/重建/并发写保护均未实现）。
2. `UtxoSet` 接 validation（区块落盘时花费输入、创建输出）与
   consensus（交易验证时查输入是否存在——`verify_transaction` 的
   `spent_outputs` 参数已预留该接入点）。
3. `prune` 的保护数据（rotated set 所在高度、含 0xB5 的高度、各高度
   可剪枝字节数）须由调用方从链状态算出再传入；物理删除由调用方
   按本地存储执行（本函数只返回字节数、不删数据）。

## Stage 4 lane 1（接线 lane）已交付（2026-12-09）

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `apply.apply_block_to_utxo(block, set)` | 已验证块落盘：花费输入、创建支付输出、数据输出不进集；两阶段原子性 | §2.1、F284 |
| `apply.apply_validated_block(block, set, parent, ...)` | 验证（含 UTXO 视图的费用/类型检查）+ 落盘；无效块集不变 | §2.1、§15.2 |
| `apply.rollback_block(block, set, receipt)` | 逆序 spend-undo；前置检查失败时 fail closed、集不变 | §15.2 R-FREEZE 回滚 |
| `apply.ibd_apply_fn(set)` | 供 `sync_bodies(apply_fn=...)` 的闭包 | D-1 ④ |
| `store.UtxoStore(path)` | SQLite 持久化（选型结论见 `store.py`：SQLite 19 分 vs LevelDB 13 分） | §2.1、§15.6 |
| `store.prune_physical(store, keys, ...)` | 物理删除已花费/过期行（先过 Stage 3 `prune` 否决） | F219、§15.6 |

`sync/ibd.py` 本阶段未改（`apply_fn` 缝直接复用）；`set.py` 只加
了一个无语义改动的 `snapshot()` 方法。测试见
`tests/test_stage4_lane1_apply.py` / `test_stage4_lane1_store.py`。
未做：并发写保护、增量写盘的生产级写路径、schema 演进（见
`store.py` 诚实边界）。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口；剪枝否决测试全过。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。
