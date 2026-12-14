# P2P 模块（F233 ②）

对应草案：v7.24 §13.1.7、§2.2 第 6/7 条、§5.2、§15.6；D-1 八模块第 ② 项。

## 接口清单

| 接口 | 职责 | 草案依据 |
|---|---|---|
| `discovery.PeerInfo` / `BootstrapPeer` | 对端与引导节点数据结构 | §13.1.7，D-4 |
| `discovery.discover_peers(bootstrap)` | 节点发现（DNS 种子 → 引导节点 → DHT） | §13.1.7 |
| `gossip.broadcast_transaction(tx)` | gossip 一笔交易（按 txid 去重） | §2.2 第 6 条 |
| `gossip.broadcast_block(block)` | gossip 一个区块（按块哈希去重） | §2.2 第 6 条 |
| `gossip.handle_gossip_message(raw, sender, nodeid_context=...)` | 入站 gossip：验签 → 重放检查 → 去重 → 分发；NODEID 信封须带 session context | §2.2 第 6/7 条 |
| `replay.ReplayWindow.accept(seq, ts, now)` | 重放判定：highest_seq + 10,000 seen 窗口 + ±10 分钟 | §2.2 第 6 条 |
| `replay.ReplayWindow.request_resync()` | 带签名的 sync-request 载荷 | §2.2 第 6 条 |
| `nodeid.NodeIdSessionDedup.accept_if_valid(session, peer, wire, verify)` | NODEID 单槽去重，键 `(session, peer)`：原子查槽 → 全查 → 全过才记录 | §2.2 第 7 条 |
| `nodeid.NodeIdSessionContext` | NODEID session context（session 对象、TLS 认证 peer_node_id/公钥、transcript_hash） | §2.2 第 7 条 |
| `gossip.GossipNode.drop_nodeid_session(session)` | 会话结束丢弃该 session 的 NODEID 槽位 | §2.2 第 7 条 |

**状态：Stage 3 lane 1 已实现（2026-12-08）。** `replay` / `nodeid` /
`discovery`（引导节点路径）/ `gossip`（+ 新文件 `transport.py`，
测试/开发 loopback TCP 传输）全部实现并有测试覆盖；DNS 种子 /
DHT 明确未实现（fail closed，见下）。**TLS 生产传输在 Stage 4
lane 2 已交付（2026-12-09）**：`tls_transport.py`（TLS 1.3 +
ML-DSA-65 RPK，见下条）；明文 `transport.py` 已废弃（模块头 +
`DEPRECATED = True`），旧明文双节点测试保留为历史对照。

| 接口 | 状态 |
|---|---|
| `replay.ReplayWindow.accept(seq, ts, now)` | ✅ 已实现：首次任意 seq、乱序窗口、跳号 > 10,000 走重同步、±600 秒；seen 有界（淘汰规则见 `replay.py` docstring）；拒绝不改状态 |
| `replay.ReplayWindow.request_resync()` | ✅ 已实现：带签名的 sync-request（ML-DSA-65 真签，ctx `QAM/v6/p2p`；无密钥时拒绝构造，不假签）；`verify_sync_request` / `apply_resync` 为新增配套函数 |
| `replay.ReplayWindow.restore()` | ✅ 新增：持久化恢复入口（调用方负责落盘，见 `replay.py` docstring） |
| `nodeid.NodeIdSessionDedup.accept_if_valid(...)` | ✅ 已实现：`(session, peer)` 单槽存最近一条已接受 NODEID 的 SHA-384 摘要；内部锁 + 原子查槽→verify→记录（并发同 wire 恰一次 accepted、verify 只跑一次）；`is_duplicate`/`record_accepted`/`drop_session`/`__len__` 全部同步；dedup 锁是叶子锁，verify 回调不得回调 PeerManager/GossipNode/dedup，调用方不得持自己的锁调用 |
| `gossip.broadcast_transaction(tx)` / `broadcast_block(block)` | ✅ 已实现（`GossipNode` 方法 + 模块级函数）：准入/整块验证回调 → ML-DSA-65 签名 → 传输层发送；回调缺失明确报错 |
| `gossip.handle_gossip_message(raw, sender, nodeid_context=...)` | ✅ 已实现：验签 → 重放检查 → txid/块哈希去重 → 回调分发；未知发送方 fail closed；回调缺失抛错；NODEID 信封无 context fail-closed 丢弃且不占槽，有 context 先校验 sender/公钥哈希/transcript 长度再原子全查后记录（`discard_nodeid`/`duplicate_nodeid` 计数） |
| `gossip.GossipNode` / 信封编解码 | ✅ 新增：节点状态机（每发送方 replay 窗口、seen 集、stats）；信封与 msg_type 取值是实现定义（草案未定义线序列化，见 `gossip.py` docstring） |
| `transport.LoopbackServer` / `send_to` / 长度前缀成帧 | ✅ 新增：**测试/开发传输**，明文、无 TLS；生产传输是 TLS（F234），本阶段不实现 |
| `discovery.discover_peers(bootstrap)` | ✅ 已实现：引导节点路径（校验 → 去重 → `max_peers` 截断）；`node_id` 为空（发现只给地址，不给信任） |
| `discovery.resolve_dns_seed` / `discover_via_dht` | ❌ 未实现：0 个种子域名已确认，DNS 路径 fail closed（抛错）；DHT 无选定实现、无消息格式（抛错） |

## 已知边界（Stage 3 lane 1，不回避）

- 边界约定：草案 §2.2 第 6 条在恰好 `highest_seq - 10,000` 处两处
  表述重叠；本实现取 fail-closed 一侧（该点拒绝），见 `replay.py`
  docstring。sync-request 的线格式与 `msg_type` 取值（gossip
  0x01/0x02/0x03、sync-request 0xF0）是实现指派——草案未枚举
  msg_type、未定义线序列化。
- `last_seq` 持久化：状态机已实现，落盘由调用方负责（`restore()` 入口已留）。
  **Stage 4 lane 1 已交付（2026-12-09）**：`seq_store.SeqStore`
 （SQLite，与 UTXO 持久化同一后端、同一 `.db` 文件、`last_seq`
  表；按（发送方，链）键保存 highest_seq + seen 窗口，跨会话、
  跨重启有效；测试见 `tests/test_stage4_lane1_seq.py`）。
- NODEID：旧的全局单槽 `NodeIdDedup`（无 session/peer 键、未全查
  即记录）已删除。gossip 信封路径与 nodeapp PeerManager 生产路径
  共用 `NodeIdSessionDedup` 原子语义：先查 `(session, peer)` 槽
  （命中丢弃不验签）、完整检查全过才记录、会话结束丢弃。
  gossip 路径的 transcript/身份来自调用方给的
  `NodeIdSessionContext`——传输层不暴露真实 transcript 时（如双
  节点 runner 的 dispatch），调用方必须用明确标注的 synthetic
  context，不得冒充真实 TLS transcript 证据；真实 transcript
  绑定证据在 nodeapp TLS peer 测试。

## 下一阶段入口（STAGE-2）

1. `replay.ReplayWindow` 先实现：纯状态机，无密码依赖，可独立单测
   （首次接触任意 seq、乱序窗口、跳号 > 10,000 走重同步、±10 分钟边界）。
2. `nodeid.NodeIdSessionDedup` 同上：`(session, peer)` 单槽 +
   原子 accept，独立单测（含并发）。
3. `gossip` 接入 crypto（② 号 lane）验签与 mempool/validation 分发；
   传输层选型（TCP/TLS）在 STAGE-2 定，握手本身见 MVP `prototype handshake (not included)`
   ——原型不是参考实现，只作算法对照。
4. `discovery`：DHT 实现未选（草案 §10 仍未做）；测试网阶段先用硬编码
   引导节点 + DNS 种子（D-4 阶段 0），阶段 1–3 待用户出面（域名、公网 IP）。

## Stage 4 lane 2（2026-12-09，② 号 lane：TLS 生产传输）

- **生产传输**：`tls_transport.py` — TLS 1.3 only、套件
  `TLS_AES_256_GCM_SHA384`、组 `X25519MLKEM768`、双向 ML-DSA-65 RPK
  （RFC 7250，cert type 2，sigalg 0x0905），对端 SPKI DER 精确 pin，
  无会话恢复、无 ticket、无 X.509；`node_id` 与 gossip 层同式
  SHA3-256(0x03‖raw_pk)；身份密钥由 OpenSSL 3.5.10 生成，与 liboqs
  共享（PKCS#8 内层 4,032 B expanded key 与 liboqs ML-DSA-65 sk
  逐字节兼容，反向重建不通，故只走 OpenSSL 生成方向）。
- **实现形态**：握手在独立 C 进程 `p2p/_tls_c/qam_tls_link`（见
  `_tls_c/README.md` 与 `build.sh`，OpenSSL 3.5.10 构建）——进程内
  ctypes 不可用：本进程已加载系统 OpenSSL 3.0.13 libcrypto（经
  hashlib/liboqs），加载 3.5.10 libssl 报 `OPENSSL_3.3.0 not found`；
  `dlmopen` 新命名空间实测段错误。Python 侧只做帧（uint32be 长度
  前缀，与明文传输同）与握手证据读取。helper 缺失时 fail closed，
  绝不回落明文或系统 OpenSSL。
- **关键实现教训（已修，均有测试覆盖）**：① `pass_fds` 不改 fd 号，
  须把真实 fd 号传给 helper；② Python `create_connection` 带超时会
  留 O_NONBLOCK，helper 须先清掉再握手；③ SSL 对象不得由 SSL_read
  线程与 SSL_write 线程并发使用（实测：对端拒证后客户端 helper 在
  SSL_read 里永久挂起，10 秒 SO_RCVTIMEO 也不触发）——中继改为单线程
  poll() 循环；④ TLS 1.3 客户端认证是异步的：服务端拒证后客户端
  SSL_connect 仍可先返回成功，须等 alert（`tls_send_to` 设 1 秒宽限
  窗口检 helper 退出码）才能报拒；⑤ `SSL_get_version` 返回字符串，
  取整数版本号须用 `SSL_version`。
- **SLH 轨道不通（F282）**：oqs-provider 无 SLH、libssl 无 0x0919、
  RPK 车辆不通；本模块只实现 ML-DSA-65（0x0905），0xFF01 永不协商。
- **测试**：`tests/test_stage4_tls.py`（5 项：协商参数、双向应用数据、
  错 pin 拒握手、server 记录失败握手、SLH 未提供）与
  `tests/test_p2p_twonode_tls.py`（两独立 OS 进程 TLS 真握手、同一
  tx/块、去重、NODEID 去重、B 侧真实 `validate_block` 通过、每条握手
  协商参数断言）。

## 验收标准（按 F233 测试网准入闸门）

- 单元测试 + 集成测试覆盖本模块全部接口；D-2 向量 backlog（F249）中
  属于本模块的向量全过；D-3 ⑤ P2P 消息序列化逐字节一致。
- 双客户端互通：同一测试网、同一高度区块哈希逐字节一致（D-1）。
- 复现构建（F250）跑通一次；§15.7 测试网用例 15-9 按其自身准入条件执行。
