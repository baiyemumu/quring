# 区块验证模块（F233 ⑤）

对应草案：v7.13 §2.1、§1.4、§5、§15.2、附录 A.5；D-1 八模块第 ⑤ 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `block.Block` | 区块数据结构（头 + 交易列表） | §3.2 |
| `block.BlockValidationResult` | 整块验证结果（含 orphan 标志） | §2.1 |
| `block.validate_block(block, parent, expected_target)` | 整块验证：尺寸 → 交易数 → coinbase → 难度 → 逐笔交易 → merkle_root | §2.1，F110/F136 |
| `block.block_reward_qunit(height)` | R(h)：2.5 QAM/块，每 4,200,000 块减半，qunit 整数 | §1.3 |
| `block.compute_tx_root(txids, fp)` | tx_root（QAM/v7/txid-leaf/node，奇数叶复制末叶） | §2.1 |
| `block.compute_wtxid_root(wtxids, fp)` | wtxid 根（QAM/v7/wtxid-leaf/node；币基 wtxid 固定 32 零字节） | §2.1 |
| `coinbase.validate_coinbase(tx, height, h_end)` | 币基验证：首笔唯一 + 签名矩阵（C1–C5） | §15.2，F283 |
| `coinbase.validate_coinbase_detailed(tx, height, h_end)` | 币基验证（详细结果：valid/reason/alg_id/matrix_accept/sig_valid） | §15.2，F283 |
| `announce.verify_withdraw(payload, ...)` | OP_WITHDRAW（0xB2）内嵌签名验签（双签/单签应急+信封） | §2.1，§15.6，F192 | 
| `announce.verify_announce(payload, ...)` | OP_ANNOUNCE（0xB3）内嵌签名验签（交易层/TLS 层，flags/revoke_ref 一致性） | §2.1，§15.6，F192 |
| `announce.verify_revoke(payload, ...)` | OP_REVOKE（0xB5）内嵌签名验签（单签本身生效，双签两份皆验） | §2.1，§15.6，F284 |
| `announce.build_m_withdraw/build_m_revoke/build_m_release_ann/build_m_tls_ann` | 被签消息构造（ctx 字面串；`QAM/v7/announce` 实长 15 B） | §2.2 第 2 条，F237/F256/F258 |
| `registry.check_logic(logic_id, height, ...)` | 0x08 逻辑注册表检查：未注册拒收 / 无激活高度 fail closed / 已激活才接受 | §2.2 第 4 条，F223/F225 |
| `registry.address_digest_08 / key_material_for` | 0x08 摘要与 key_material 拼接（注册表固定顺序） | §2.2 第 4 条，F223 |
| `migration.announcement_heights(level, h_l2, ...)` | 公告高度纯函数：H_start/H_end/H_cut/冻结期 | §15.4/§15.5，F123/F178/F200 |
| `migration.check_revoke_permission(...)` | 吊销权限判定（备用可吊销主、主不得吊销备、自吊销） | §15.6，F284 |
| `migration.inject_announce / inject_announce_tls` | L2 公告注入：签名 + 新鲜度 + 锚哈希 + 纯函数高度 | §15.4/§15.6，F167/F202 |
| `migration.withdraw_effective / announcement_active / resolve_conflict / replacement_valid` | 撤回生效、激活窗口、冲突裁决、替换有效性 | §15.4，F123/F200/F240 |

**状态：Stage 2 lane ① 已实现（2026-12-08）。** 全部占位已改为真实实现，
STAGE-2 标记已删；测试 `tests/test_validation_block.py`、
`test_validation_coinbase.py` 全过（孤块接受测试除外，见下）。

**Stage 3 lane ② 新增（2026-12-08）：** `announce.py`（0xB2/0xB3/0xB5
内嵌签名验签，真实 liboqs SLH-DSA 验签；缺公告公钥抛错、不假装通过；
`QAM/v7/announce` 以字面串 15 B 为准）与 `registry.py`（0x08 逻辑注册表
0x0001/0x0002/0x0003 + L2 激活高度三态检查）已实现；测试
`tests/test_announce.py`、`tests/test_registry.py` 全过。

## 本 lane 决策（须读）

1. **检查顺序与分工**：`validate_block` 做尺寸 → 交易数 ≤370 → 首笔
   coinbase 唯一 → H-HEIGHT + prev_hash 链接 + TARGET-CHECK → 逐笔交易
   （含 R-FREEZE 调用点；币基走 `validate_coinbase`）→ txid 不重复
   （F128，另含 wtxid 不重复 + 非币基 wtxid 不为零）→ tx_root 重算比对 →
   wtxid 根重算比对 → 币基支付总额 ≤ R(h) + Σ本块非币基交易手续费。
   PoW 与 MTP 不在本函数内（见共识 MODULE.md 第 4 条）；孤块路径
   （parent 为 None）只做最低 PoW 检查（头哈希满足自报 target 且
   target ≤ 2^228），通过则 `orphan=True`，不计入链权重、不传播；
   孤块缓存本身（上限 1,000 块 / TTL 600 秒等）由调用方负责，本函数只标志。
2. **币基签名矩阵不重写**：`validate_coinbase` 复用
   `crypto.keys.coinbase_matrix_accept`（F243）；C1–C5 复用 Stage-1
   `tests/test_coinbase_c1_c5.py` 的同一向量文件
   （`tests/fixtures/exp3-coinbase-vectors.json`，md5
   `f1e65f41fe76f5d2169ab0b861d01abe`），不重复造向量。
3. **检查顺序细节**：币基矩阵检查在 F63②（H_end 后不付 0x01）之前，
   使 C3（H_end 的 ML 币基）归因于矩阵而非 F63；F63② 仍在
   `validate_coinbase_detailed` 内执行。
4. **孤块接受测试已挖矿夹具**：`test_orphan_accepted_with_mined_fixture`
   用一个 header_hash < 2^228 的 h=5 头（单次 SHA3 搜索，3 分片并行，
   shard 0 于 57,837,008 次尝试 / 591.0 s 后找到：extra_data
   `6d91570a`，header_hash
   `0000000e62469ddeb711c49d17af84cfb21e25de0cde405ec248cbbf4b5e69ab`）。
   孤块拒绝（target=1、target>2^228）已覆盖。
5. **UTXO 状态更新不在本阶段**：`validate_block` 接受可选 `spent_outputs`
   映射透传给交易验证；未传入时类型一致性与余额检查跳过并在 reason
   中注明（见共识 MODULE.md）。

## 下一阶段入口（STAGE-2 之后）

1. 孤块缓存实现：上限 1,000 块 / TTL 600 秒 / 全局 2,000,000,000 B /
   每对端 100 块；淘汰顺序过期优先、再 FIFO；去重键 = 区块头哈希。
2. `validate_block` 接入 utxo（交易执行后的状态更新）。
3. ~~`announce` 的吊销签发者权限与公告生效/撤回的链上高度规则须调用方
   另行核对~~ —— Stage 4 lane 2 已接线（见下条“Stage 4 lane 2”）：
   `migration.check_revoke_permission`（吊销权限）、
   `migration.announcement_heights`（H_start/H_end/H_cut/冻结期纯函数）、
   `migration.inject_announce` / `inject_announce_tls`（L2 公告注入：
   签名 + 新鲜度 + 锚哈希 + 纯函数高度）、
   `migration.withdraw_effective` / `announcement_active` /
   `resolve_conflict` / `replacement_valid`。`announce.verify_revoke`
   本身仍只验签名（权限须调用方核对，见模块 docstring）。
4. `registry` 的激活高度须调用方从已验证的 L2 公告注入；注册表新逻辑
   分配（0x0004+）走 §15 公告机器（F224），本模块不分配。

## Stage 4 lane 2（2026-12-09，② 号 lane：§15 迁移演练接线）

新模块 `migration.py`（测试 `tests/test_stage4_migration.py`，9 项）：
(a) 吊销权限判定（备用可吊销主、主不得吊销备、任一可自吊销；输入为
SHA3-256 公钥指纹）；(b) 公告生效高度纯函数（L2 双签 H_L2+126,720、
L3 双签 H_L2+27,360、L2 单签 H_L2+213,120、L3 单签 H_L2+47,520；
H_end = H_start+518,400；H_cut = H_start−min(20,160, upgrade_blocks)；
冻结期 L2 20,160 / L3 7,200）；(c) L2 公告注入（OP_ANNOUNCE 0xB3 签名
验签 + 包含高度新鲜度 H_L2≤h_inc≤H_L2+2,880 + 锚哈希核对 + 公告自写
高度须等于纯函数值；ann_id 域标签为 `QAM/v7/l2-announce`，与签名 ctx
`QAM/v7/announce` 不同）；(d) 0x08 激活经 `transaction.verify_transaction`
的 `height` / `activation_heights` / `versioned_inputs` /
`versioned_outputs` 接入（见共识 MODULE.md）。**完整迁移流程端到端
演练仍为 0%，未做**（接线 ≠ 演练完成）。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口；D-2 向量 backlog（F249）中
  属于本模块的向量全过（C1–C5、创世向量、coinbase 边界向量）。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）；
  D-3 ① 同一高度区块哈希逐字节一致、② 同一交易 txid 逐字节一致。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。
