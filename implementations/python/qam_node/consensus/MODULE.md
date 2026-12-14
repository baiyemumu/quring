# 共识模块（F233 ①）

对应草案：v7.13 §2.1、§2.2、§15.2；D-1 八模块第 ① 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `header.BlockHeader` | 区块头数据结构 | §3.2 |
| `header.chainwork(target)` | work = floor(2^256/target) | §2.1，F102 |
| `header.serialize_header(header)` | 头序列化（116 B + extra_data） | §3.2 |
| `header.header_hash(header)` | SHA3-256("QAM/v6/block"‖0x00‖fp‖header) | §3.2 |
| `header.verify_header_pow(header)` | Ethash PoW 校验（创世块免除） | §2.1，F161 |
| `header.verify_header_target(header, expected)` | TARGET-CHECK；h≤60 只验 == 2^224 | §1.4，F141 |
| `header.verify_header_timestamp(header, parent)` | 时间戳规则（+2h 上限等） | §2.1，F156 |
| `header.validate_header(header, parent)` | 整头验证：H-HEIGHT + target + 时间戳 + PoW | §2.1，F57 |
| `ethash.mkcache/get_cachesize/calc_dataset_item/hashimoto_light/hashimoto_full/verify_pow` | 纯 Python Ethash 参考实现（仅正确性验证） | §3.2 |
| `ethash_c.dag_item/hashimoto_light/verify_pow` | Ethash C 边界（ctypes 调 libqam_ethash.so；缺失时回退 Python 参考并明示后端） | §3.2 |
| `ethash_c.backend_name/c_available/require_c_backend` | 后端查询与生产校验门禁（C 不可用时 `require_c_backend` 抛错） | §3.2 |
| `transaction.Transaction` / `TxInput` / `TxOutput` | 交易数据结构 | §2.1 |
| `transaction.serialize_tx_body(tx)` / `serialize_witness(tx)` | canonical 编码 / 见证编码 | §2.1 |
| `transaction.compute_txid(tx_body, fp)` | txid = SHA3-256("QAM/v6/txid"‖0x00‖fp‖tx_body) | §2.2，F142 |
| `transaction.compute_wtxid(tx, fp)` | wtxid = SHA3-256("QAM/v7/wtxid-leaf"‖0x00‖fp‖body‖witness) | §2.1 |
| `transaction.verify_transaction(tx, fp, ...)` | 交易验证：签名 ctx、见证、输出类型、费用 | §2.2 第 2 条 |
| `transaction.required_fee_qunit(tx)` | 费 = 100,000 + size×100 qunit | §2.1 |
| `rfreeze.is_rfreeze_active(height, h_end)` | 冻结是否生效（**height >= h_end**，见修正） | §15.2，F176 |
| `rfreeze.enforce_rfreeze(tx, height, h_end)` | H_end 后 0x01 输入/输出无效 | §15.2 |

**状态：Stage 2 lane ① 已实现（2026-12-08）。** 全部占位已改为真实实现，
STAGE-2 标记已删；测试 `tests/test_consensus_header.py`、
`test_ethash.py`、`test_consensus_transaction.py`、`test_rfreeze.py` 全过。

## 本 lane 修正与决策（须读）

1. **R-FREEZE 边界修正（骨架笔误）**：骨架 `rfreeze.py` 与本文件旧版写
   `height > h_end`，与草案 §15.2“高度 ≥ H_end 时 0x01 输入/输出一律无效”
   及 C3 向量（h=645,120=H_end 时 ML 币基 REJECT）矛盾。**以草案 + 向量为准**：
   `is_rfreeze_active = (height >= h_end)`，两处 docstring 已修正。
2. **附录 A.5 头向量错误（草案问题，未在本 lane 修复——须 v7.14 修草案）**：
   草案 h=1 头向量 header_hash `29710d04…` 由 `internal computation script (not included):202`
   以字面 4 字节 `b'\x00'` 前缀（反斜杠、x、0、0）算出，而非草案 §2.1/§3.2
   规定的单字节 `0x00` 分隔符；该值只打印、从未断言。按规范规则正确值是
   `953a494bae95874b3324f403755ad504e8585542f7961d81191c5b107c9421a8`，
   实现与测试均按规范规则，测试另断言草案值等于错误前缀的计算（证明根因）。
3. **MTP 偶数个中位数未定（待草案裁决）**：§1.4 只定义前 11 块中位数；h<11
   时取已有 h 块的中位数，h 为偶数时草案未说明取上/下中位数。本 lane 取
   **上中位数**（`sorted[n//2]`，更严格），测试网前须草案裁决（v7.14）。
4. **`validate_block` 与 `validate_header` 的分工**：`validate_block`
   只做 H-HEIGHT + prev_hash 链接 + TARGET-CHECK + 块内步骤；PoW 与 MTP
   在 `consensus.header.validate_header`，调用方须另行调用（创世路径与
   孤块路径除外，见 `validation/block.py` docstring）。原因：冻结目标
   2^224 下有效非创世块需 ~2^32 次 Ethash 尝试，Python light 参考
   3.73 次/秒（Stage 3 lane ② 实测，epoch 0 缓存）需约 36.5 年；草案
   自身也发 PoW 未满足的向量。（总协调员修正：旧版“约 1,326 次/秒、
   需约 37 天”是 full-mode 小数据集口径，不适用于 light 客户端头验证
   路径；结论“测试内不可行”不变。）
5. **Ethash 性能边界（Stage 3 lane ② 实测，本地 VM：4 vCPU AMD EPYC 9D25）**：
   Python 参考 `hashimoto_light` 实测 **3.73 次尝试/秒**（200 次 / 53.68 秒，
   epoch 0 缓存；与 `ethash.py` docstring 的“约 5.9 次/秒”同量级——本文件
   旧版写的“约 1,326 次/秒”是 qam-bench 另一口径（full-DAG 矿工），不是
   light 客户端速率，**以本次实测 3.73 为准**）；C 轻客户端实测 **163.2
   次尝试/秒**（20,000 次 / 122.53 秒，单线程、按需重算 DAG 项），约为
   Python 的 44 倍，但相对 GPU 143.3 MH/s（4×V100，MVP 实测）仍差 6 个
   数量级——C 轻客户端只适用于小批量校验，生产高速校验须完整 DAG 的
   `hashimoto_full` 路径或 CUDA（后阶段事项）。C `dag_item` 实测
   25,262 项/秒。完整 1 GiB DAG 生成不在 Python 层做。
6. **Ethash C 边界（Stage 3 lane ② 已建）**：`qam_node/consensus/ethash_c.py`
   + `_ethash_c/qam_ethash.c` + `build.sh`；libethash 源码不上游取、不随
   仓库分发（GPL-3.0，QAM 自有代码 Apache-2.0）；产物 `libqam_ethash.so`
   与本模块同目录。独立 C 检查程序（直接调 libethash，不经 Python）
   对 C 真值 8/8 PASS；`tests/test_ethash_c.py` 对 C 与 Python 双路径
   逐字节比对全过。C 库缺失时后端明示 `python-reference`，生产调用点
   用 `require_c_backend()` 拒绝冒充。
7. **签名改动**：`TxInput` 新增 `addr_type`（默认 0x01）与 `pubkeys`、
   `signatures` 字段（骨架无地址类型/公钥，canonical 序列化无法表示）；
   旧位置构造仍可用。`validate_header` 新增可选参数 `expected_target`、
   `ancestor_timestamps`、`now`、`chain_fingerprint` 及 Ethash 参数
   （h≥61 时 `expected_target=None` 直接失败——fail closed）。
8. **本 lane 未动的接口**：`config.target_for_height`（未实现/未调用，
   TARGET-CHECK 直接用传入的 `expected_target`）；数据输出
   0xB2/0xB3/0xB5 的内嵌签名只做长度/结构检查，密码学验签须公告公钥
   （创世公告 / L2 状态），Stage 3。0x08 版本化地址在 Stage 4 lane 2
   已接线（见下条），不再是“本 lane 未动”。

## Stage 4 lane 2（2026-12-09，② 号 lane：真实算力 + TLS + Ethash C + §15）

- **非创世 PoW 接受路径复测**：h=1 真实头（服务器 4×V100 实挖，
  nonce 9503385187，证据 `tests/fixtures/stage4_h1.json` /
  `stage4_h1_mine_evidence.json`，md5 `5666fef2037af2388129ee268fdc318c`），
  经 Python light、C light、`validate_header` 三路复核通过；测试
  `tests/test_stage4_h1_pow.py`（6 项）。coinbase 密钥未保存，整块
  `validate_block` 重跑须未来用确定性 coinbase 另做。
- **Ethash C 完整 DAG**：`ethash_c.hashimoto_full` /
  `verify_pow_full` / `free_full`（`_ethash_c/qam_ethash.c` 新增
  `qam_ethash_full_init/compute/free`，libethash `ethash_full_new` 入口）；
  `verify_header_pow(..., mode="light"|"full")`（默认 light）、
  `validate_header(..., pow_mode="light")` 透传；full 不可用时抛错，
  绝不回退 light 冒充。首次建完整 DAG 约 790 秒（实测 790.4 秒），
  libethash 把 DAG 写盘缓存到 `~/.ethash/full-R23-0000000000000000`
  （1,073,739,912 B），后续进程 mmap 加载约 1 秒；测试
  `tests/test_stage4_ethash_full.py`（8 组向量 + 真实 h=1 头，须
  `QAM_TEST_FULL_DAG=1`，默认跳过并写清原因）。
- **0x08 接线**：`verify_transaction` 新增 `height` /
  `activation_heights` / `versioned_inputs` / `versioned_outputs`
 （调用方注入；三者任缺其一即对该 0x08 输入/输出 fail closed）；
  输入 key_material 单 blob（1,952 / 48 / 2,000 B），摘要
  `registry.address_digest_08`，签名 ctx 按等价旧类型（0x0001 →
  `QAM/v6/tx`，0x0002 → `QAM/v7/hot-slh-tx`，0x0003 → 双签
  `verify_dual_tx`，key_material 前 1,952 B 为 ML、后 48 B 为 SLH）；
  输出须 32 B 摘要 + 注册表 `check_logic` 通过。测试见
  `tests/test_stage4_migration.py`（§15 四点各正向 + 拒收）。

## UTXO 诚实处理

`verify_transaction` 接受可选 `spent_outputs: dict[(txid, index), type_byte] |
None`；传入时做类型一致性检查，未传入时跳过并在 reason 中注明
`type-consistency skipped (no UTXO state, Stage 3)`，不假装已检查；
未传入 `input_amounts` 时费用余额检查同样跳过并注明。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口；D-2 向量 backlog（F249）中
  属于本模块的向量全过（era 边界向量按 4,200,000 重算、双签向量、
  C1–C5 真实签名值进附录 A.5）。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。
