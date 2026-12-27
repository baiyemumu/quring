"""冻结常量（F233 第一阶段骨架）。

**全部值抄自 v7.13 草案，逐项注明来源章节。改动任一常量即改动共识，
须走草案修法流程，不得私自改写。**

来源：``../qac-pow-gpu-design-v7.13-draft.md``（v7.13，3,138 行，
md5 ``9ae0ace2f277f6620403960469ea2db6``）。

注意：草案历史 changelog 段落里仍保留 v7.1 及之前的旧总量
20,999,989.8635 QAM，那是历史记录、不是现行值（F25 裁决：
“历史 changelog 段落保留当时的旧总量……那是 v7.1 及之前的冻结值，
保留原样不改”）。现行冻结总量以 F25 方案 A 为准，见下。
"""

from __future__ import annotations

import hashlib

# ---------------------------------------------------------------------------
# 链标识（草案 §2.1 / §2.2，F193）
# ---------------------------------------------------------------------------
# 链指纹 = SHA3-256("QAM/mainnet/v6")，32 字节；chain_id 只取其前 4 字节，
# 只作链上紧凑标签，不再是任何安全边界（生日成本：固定目标约 2^32，
# 任意一对碰撞约 2^16）。
CHAIN_FINGERPRINT_MAINNET: bytes = hashlib.sha3_256(b"QAM/mainnet/v6").digest()
CHAIN_ID_MAINNET: bytes = CHAIN_FINGERPRINT_MAINNET[:4]  # 21d6db10
CHAIN_ID_TESTNET: bytes = bytes.fromhex("3466b0fe")  # 草案 §2.2，v6 域标签切换

# 1 QAM = 100,000,000 qunit（F25 总量公式：2.5 QAM = 250,000,000 qunit）。
QUNIT_PER_QAM: int = 100_000_000

# ---------------------------------------------------------------------------
# 区块与出块（草案 §1.1 / §1.4，F25）
# ---------------------------------------------------------------------------
BLOCK_TIME_TARGET_SECONDS: int = 30  # 目标出块间隔 30 秒（F25：120 秒 → 30 秒）
MAX_BLOCK_SIZE_BYTES: int = 2_000_000  # 区块上限 2 MB（F25：仍 2 MB）
MAX_TRANSACTIONS_PER_BLOCK: int = 370  # 每块约 370 笔（F25，单签约 5.4 KB/笔）
MAX_ANNOUNCE_OUTPUTS_PER_BLOCK: int = 16  # 每块至多 16 个公告类输出
# 16 × 32,805 B = 524,880 B < 2 MB（F192 / §2.1 OP_REVOKE 行）

# ---------------------------------------------------------------------------
# 难度 / LWMA（草案 §1.4 / §14.3，F141、F31）
# ---------------------------------------------------------------------------
TARGET_INITIAL: int = 2**224  # h = 1…60 target 冻结值（F141）
TARGET_MAX: int = 2**228  # target 上限；target > 2^228 的头直接丢弃（F124/F136）
LWMA_WINDOW: int = 60  # LWMA 窗口 N = 60 块（§14.3）
LWMA_WEIGHT_SUM: int = 1_830  # LWMA 权重和（草案 §2.2 / F25 联动表）
LWMA_CLAMP_MIN_SECONDS: int = 1  # LWMA t_avg 钳制下限（F31：[1, 180]）
LWMA_CLAMP_MAX_SECONDS: int = 180  # LWMA t_avg 钳制上限（F31：720 秒 → 180 秒）
INITIAL_WINDOW_END_HEIGHT: int = 60  # h ≤ 60 冻结，h = 61 起 LWMA 正常计算
# F328 测试网最低难度（仅 chain_id 3466b0fe / CHAIN_FINGERPRINT_TESTNET）：
# h >= 4409 且与父块间隔 >= 3600 秒时，块头 target 可为 TARGET_MAX
# 代替 LWMA expected；主网/regtest 永不适用。LWMA 状态记账见
# nodeapp.chain（最低难度块状态 target = 其 LWMA expected）。
TESTNET_MIN_DIFF_ACTIVATION_HEIGHT: int = 4409
TESTNET_MIN_DIFF_GAP_SECONDS: int = 3600
TESTNET_MIN_DIFF_TARGET: int = TARGET_MAX  # 2**228

# ---------------------------------------------------------------------------
# 奖励与发行（草案 §1.1，F25 方案 A，已裁决）
# ---------------------------------------------------------------------------
ERA_BLOCKS: int = 4_200_000  # era 长度（F25：仍约 4 年）
INITIAL_BLOCK_REWARD_QUNIT: int = 250_000_000  # 初始奖励 2.5 QAM/块
TOTAL_SUPPLY_QUNIT: int = 2_099_999_695_400_000  # 总量 20,999,996.954 QAM
TOTAL_SUPPLY_QAM: float = 20_999_996.954  # 同上，QAM 口径（F25 方案 A）
SUPPLY_SHORTFALL_QAM: float = 3.046  # 缺口（相对 21M 硬顶，F25）

# ---------------------------------------------------------------------------
# 创世（草案 §5 / 附录 A.5，F142、F161）
# ---------------------------------------------------------------------------
# 示例时间戳 T0 = 1798761600（2027-01-01T00:00:00Z）仅为向量示例；
# 真实创世时间戳以创世公告为准，向量须随公告时间戳重算。
GENESIS_TIMESTAMP_EXAMPLE: int = 1_798_761_600
GENESIS_HEIGHT: int = 0  # 创世块 h = 0（H-HEIGHT，F57）
GENESIS_NONCE: int = 0  # 创世块 nonce = 0（草案 §5）
# 创世块免除 PoW 校验：节点只核对字段与哈希；自块 1 起 PoW 正常生效（F161）。

# ---------------------------------------------------------------------------
# 高度规则 H-HEIGHT（草案 §2.1，F57、F81、F110、F136）
# ---------------------------------------------------------------------------
# 非创世块有效当且仅当 h = parent.h + 1。
ORPHAN_CACHE_MAX_BLOCKS: int = 1_000  # 孤块缓存上限 1,000 块
ORPHAN_CACHE_TTL_SECONDS: int = 600  # 孤块 TTL 600 秒（10 分钟，F110）
ORPHAN_CACHE_MAX_BYTES: int = 2_000_000_000  # 全局字节上限（1,000 × 2 MB）
ORPHAN_PER_PEER_MAX_BLOCKS: int = 100  # 每对端上限 100 块（200 MB）

# ---------------------------------------------------------------------------
# 链工作量（草案 §2.1，F102）
# ---------------------------------------------------------------------------
# work = floor(2^256 / target)，任意精度整数除法后向下取整；chainwork 求和
# （创世块计入、孤块不计入）；等工作量先见者胜。
CHAINWORK_NUMERATOR: int = 2**256

# ---------------------------------------------------------------------------
# P2P 应用层重放（草案 §2.2 第 6 条，F46）
# ---------------------------------------------------------------------------
P2P_REPLAY_TIMESTAMP_TOLERANCE_SECONDS: int = 600  # 时间戳 ±10 分钟
P2P_SEEN_WINDOW_SIZE: int = 10_000  # seen 窗口长度 10,000
P2P_CTX_MLDSA: bytes = b"QAM/v6/p2p"  # P2P 域标签（ML-DSA，§2.2 第 2 条）
P2P_CTX_SLH: bytes = b"QAM/v7/p2p-slh"  # P2P 域标签（SLH-DSA v2 身份，F46）

# ---------------------------------------------------------------------------
# 重组（草案 §14.4，F51）
# ---------------------------------------------------------------------------
REORG_ALERT_DEPTH: int = 120  # 重组告警阈值 120 块：只告警、不拦截
# 告警阈值不是共识规则；两客户端按最大累计工作量链自动切换，
# 告警内容与格式一致是本地策略对照项（D-3 ⑥），非共识对照项。

# ---------------------------------------------------------------------------
# 密码学尺寸（草案 §2.2，F488）
# ---------------------------------------------------------------------------
# SLH-DSA-SHAKE-192s 签名 16,224 B（FIPS 205 §11 Table 2；liboqs 0.16.0
# 实测 length_signature = 16,224）。35,664 B 是 192f 的值，是旧错值。
SLH_DSA_SHAKE_192S_SIGNATURE_BYTES: int = 16_224
SLH_DSA_SHAKE_192S_PUBLIC_KEY_BYTES: int = 48
# ML-DSA-65 签名 3,309 B（附录 A.5 T4 coinbase 向量）。
ML_DSA_65_SIGNATURE_BYTES: int = 3_309

# ---------------------------------------------------------------------------
# 简单测试网 / regtest（2026-12-11「简单测试网先上线」新增，只加不改）
# ---------------------------------------------------------------------------
# 测试网指纹与既有 CHAIN_ID_TESTNET（3466b0fe）一致：chain_id 是指纹前 4 字节。
CHAIN_FINGERPRINT_TESTNET: bytes = hashlib.sha3_256(b"QAM/testnet/v6").digest()
# ⚠️ TEST-ONLY：regtest 指纹仅供本地回归测试（低难度、独立链），
# 绝不用于任何公开网络；与主网/测试网指纹严格分离。
CHAIN_FINGERPRINT_REGTEST: bytes = hashlib.sha3_256(b"QAM/regtest/v6").digest()
CHAIN_ID_REGTEST: bytes = CHAIN_FINGERPRINT_REGTEST[:4]  # 00e94446，TEST-ONLY
# 节点应用默认 P2P 监听端口（非共识参数，本地策略）。
DEFAULT_P2P_PORT: int = 31415
