# QAM 钱包（TESTNET ONLY）

> **警告：仅测试网、未审计，整链仍判「未证明」。不要放真钱，不要当生产钱包用。**

建钱包、看地址、查余额、发一笔付款。默认地址类型 0x04 双钥
（ML-DSA-65 + SLH-DSA-SHAKE-192s），也可建 0x01 热钱包单签。
2026-12-12 线3 补齐生产路径：24 词助记词备份/恢复、v2 密钥文件
（KEK 包裹 DEK + 计数器 nonce + 副本 ID）、带类型统一地址 qm1u。
仍未审计、整链「未证明」，不要放真钱。

## 用法

```bash
# 生产路径创建：24 词助记词只显示一次，抄离线介质；口令须达标
# （≥7 词词组或估计熵 ≥80 bit，草案 §12.1.6）
python -m qam_node.wallet create --mnemonic --out wallet.json

# 用助记词恢复（交互输入助记词，不走命令行参数；恢复后地址一致，
# DEK 与副本 ID 轮换新值，草案 F147）
python -m qam_node.wallet restore --out wallet.json

# 旧格式创建（v1，无助记词，仅测试网兼容）
python -m qam_node.wallet create --out wallet.json
python -m qam_node.wallet create --out hot.json --type 1

# 看地址（不需口令、不需节点）
python -m qam_node.wallet address --wallet wallet.json

# 查余额（需节点 RPC，默认 http://127.0.0.1:31416/）
python -m qam_node.wallet balance --wallet wallet.json
python -m qam_node.wallet balance --wallet wallet.json --rpc http://127.0.0.1:31416/

# 发送：收款地址优先用带类型统一地址 qm1u...（类型含在编码内，
# 不用填 --to-type；填了且不一致会拒绝）。旧 qm11 地址必须配
# --to-type 并与收款人确认。
python -m qam_node.wallet send --wallet wallet.json \
    --to qm1u1... --amount 1.5
```

金额是 QAM 十进制字符串，最多 8 位小数（1 QAM = 100,000,000 qunit），
精确转换、不用浮点数。

口令：交互输入（getpass，不回显）。环境变量 `QAM_WALLET_PASSPHRASE`
存在时改用它——**TESTNET ONLY 捷径**：环境变量会被同机其他进程、
日志、进程列表看到，生产环境禁用。`--show-seed` 同为 TESTNET ONLY
捷径。生产路径（create --mnemonic / restore）不依赖这两者。

## 备份

生产备份 = **24 词助记词**（BIP-39 式编码 256 位熵，草案
§12.1.5；注意 diceware ≥7 词是口令强度要求，不是助记词形式）。
助记词单独即可恢复同一地址（盐由熵确定性派生）。抄 2–3 份分处
存放，金属板优先；禁止拍照/云盘/聊天记录。QAM 助记词不兼容
标准 BIP-39 钱包，不要导入其他钱包；第 25 词 passphrase 不支持。

口径缺口（如实标注）：草案写的「QAC-24 助记词 KDF」只有名字与
盐公式、没有算法参数；本实现取 Argon2id（64 MiB/3/1）作用于熵，
须经草案澄清（F322 候选）确认，澄清若改参数地址会变。

旧格式 v1 钱包备份只有密钥文件 + 口令（或 --show-seed 的 seed
hex，TESTNET ONLY），丢了找不回。

## 派生路径

32 字节随机 master seed（`secrets` 模块）经 F232 DRBG 确定性派生
（`crypto/drbg.derive_keypair`）：

| 钥匙 | key_type | seq |
|---|---|---|
| ML-DSA-65 | 0x01 | 0 |
| SLH-DSA-SHAKE-192s（仅 type 4） | 0x06（0x04 双钥的 SLH 半边） | 0 |

type 1 只派生 ML 一把；type 4 两把都派生。同一种子+同一类型永远是
同一地址。单地址钱包，不做多地址/找零地址派生，找零回自己同一地址。

## 密钥文件格式（JSON，version 1，权限 600）

```json
{
  "version": 1,
  "type": 4,
  "address": "qm11...",
  "digest_hex": "<32 字节 hex>",
  "public_keys": {"ml": "<hex>", "slh": "<hex，仅 type 4>"},
  "kdf": {"name": "argon2id", "m_kib": 65536, "t": 3, "p": 1, "salt_hex": "..."},
  "cipher": {"name": "aes-256-gcm", "nonce_hex": "...", "tag_hex": "..."},
  "ciphertext_hex": "..."
}
```

明文是 JSON `{"master_seed_hex": "...", "type": 4}`；密钥 =
Argon2id（m=65536 KiB、t=3、p=1、hash_len=32）；AES-256-GCM 的
AAD 绑定 type 与 digest，改明文字段会导致解锁失败。文件已存在时
拒绝覆盖，`--force` 才覆盖。

## 已知局限（醒目标注）

- **旧地址不带类型**：qm11 地址字符串里没有类型字节，给旧地址
  转账时 `--to-type` 必须跟收款人确认；填错类型币可能烧掉且不可逆。
  新钱包显示带类型统一地址 qm1u（草案 F280，钱包层编码，不上链）；
  旧地址永久可作展示，付款请求只给旧地址视为不完整。
- **SLH 签名慢**：type 4 每次签名约数秒（每个输入都要双签；本钱包
  同一笔交易所有输入共用同一签名消息，只签一次）。解锁 type 4 也要
  重新派生 SLH 钥匙，同样是秒级。
- **费用不便宜**：required fee = 100,000 + size×100 qunit，type 4
  一笔 1 输入 2 输出约 2.2M qunit 量级（约 0.022 QAM）。钱包付恰好
  required fee；找零算出来 ≤0 时不加找零输出、差额全当费用（最多
  多付 4,100 qunit）。
- **选币不最优**：大额优先贪心，不做子集最优搜索，可能多用一个
  输入、多付一点费用。
- **单地址、隐私差**：所有收款/找零都用同一地址，链上可关联。
- **无多签、无硬件钱包、无交易历史/标签**；三份助记词（热/冷/节点）
  只实现了热钱包一份，冷/节点种子恢复未做；缺口扫描未做（单地址）。
- **口令环境变量与 seed 明文打印**都是测试网捷径，风险见上。
- 节点 RPC 是本地明文 HTTP，只应连本机节点；连远程 RPC 等于信任
  对方给的余额/UTXO/fingerprint 数据。
