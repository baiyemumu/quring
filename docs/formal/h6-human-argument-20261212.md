# QAM H6 人工论证：NODEID 单槽去重（R1 第二腿，2026-12-12）

> **状态：已写、未独立评审，不得记通过。** 用户 2026-12-12 已批准 R1：H6 验收改为「分解引理机器证明 + 人工论证 + 独立评审」三腿。本文只是第二腿的产物；第三腿（至少一名非作者独立评审者书面评审）尚未发生。**完整模型 H6 仍未机器证明，整链仍判「未证明」。**［证据包 §4(c)、§5；任务交办］
>
> **2026-12-12 修订（两实现缺口已修）**：本文初稿自查发现的旧 gossip handler 全局单槽/未全查即记录、以及 `NodeIdSessionDedup` 无锁并发两缺口，已按作者批准修复并更新 §0、§3.4、§3.5、§7、§8、§9、§10、§11。Python/Go 旧 handler 现均要求明确 session context、无 context fail-closed 不占槽；Python nodeapp 与两边 handler 均经原子 check-verify-record。Go 仍无完整 nodeapp 把真实 TLS session/transcript 接入 handler，故 Go 生产绑定仍未实现/未验证。修复不等于独立评审通过，H6 仍不得记通过。
>
> 依据标签约定：每条关键结论后标注来源类别——［草案］＝草案 v7.23 条款；［代码］＝本文亲自读过的实现文件行号；［引理］＝Tamarin 模型/已验证引理及其状态；［假设］＝§2 编号假设；［推导］＝本文从前述前提推出的结论；［证据包］＝`r1-h6-acceptance-evidence-package-20261212.md` 转引的历史结果（本文未重跑 Tamarin，未复读服务器 `.result` 原文件）。

## 0. 结论先行

**证明对象（大白话）。** 同一条 TLS 会话、同一对端方向上，同一条逐字节相同的 NODEID 不能被连续接受两次：若同一摘要 `dg` 在同一（会话，对端）下被接受两次，两次之间必然有过一次不同摘要 `dg2 ≠ dg` 的接受。原因是接收方每（会话，对端）只记一条槽位——最近一次接受的摘要；槽位等于 `dg` 时重投 `dg` 必被拒收，槽位只在接受时改变，所以 `dg` 能再次被接受之前，槽位必须先被一次不同摘要的接受覆盖。［草案 §2.2 第 7 条 L1020–L1028；推导，§4 完整归纳］

**形式对象。** 完整模型引理 `nodeid_dedup_single_slot`（H6）：

```
All tr peer dg th #i #j. AcceptNodeid(tr, peer, dg, th) @ #i
 & AcceptNodeid(tr, peer, dg, th) @ #j & #i < #j
 ==> (Ex #k dg2. AcceptNodeid(tr, peer, dg2, th) @ #k
    & #i < #k & #k < #j & not (dg = dg2))
```

［引理：`qam-handshake-v4.spthy` L377–L381，本文实读］

**适用范围——三层必须分开，不得混写：**

| 层 | 本文结论 | 依据 |
|---|---|---|
| (1) 协议状态机定理 | 在 §2 假设下，单槽状态机满足 H6 公式。这是本文 §4 的归纳证明对象。 | ［推导］ |
| (2) Python nodeapp 生产路径对照 | 裸 NODEID 帧与 gossip NODEID 信封载荷两条入槽路径都走（session 对象, peer_node_id）单槽，并经 `accept_if_valid` 在同一临界区先查槽→全查→通过才记录；并发同键恰一次接受（§3.5）。 | ［代码 §7 对照表］ |
| (3) 旧 gossip 库路径 | **已对齐（Python/Go 库层）**。旧全局单槽类型已删除；直接调用 handler 时 NODEID 必须带明确 session context（session、TLS 认证 peer、RPK、transcript_hash），无 context 或绑定不一致 fail-closed 丢弃且不占槽；有 context 时按 (session, peer) 原子查槽→全查→通过才记录。Go 仍无完整 nodeapp 把真实 TLS session/transcript 喂入 handler，合成 context 只证明库逻辑，Go 生产绑定未实现/未验证。 | ［代码 §3.4、§7］ |

**因此本文声称的是：已枚举的 Python 生产路径与 Python/Go 库 handler 路径在 NODEID 入槽语义上与状态机一致；不声称 Go 已有等价生产 nodeapp，也不声称不存在未枚举路径。** 初稿中「旧库路径可达则实现层未通过」的保留意见已因修复解除；独立评审仍未发生，H6 按 R1 仍记未通过。［推导］

**未评审状态与机器证明状态（如实）：**

- 完整 H6：64 GiB 帽 OOM（rc=137）、一次性 90G 例外 60 分钟超时（rc=124），从未被证伪，也从未 verified。［证据包 §1.1–§1.2；数字为本地报告转引/父任务给定，今日未在服务器复读，见证据包 §1.3］
- 去重子模型：只有 D4 `dedup_resign_accepted` 已验证（15 步，exists-trace）；D1/D2/D3/修正后 D5 均 60 分钟超时未验证；D5 原表述与 D6 被证伪系表述/边界问题，D6 已删除。［证据包 §2.3］
- H4/H5：完整模型双变体已验证（各 4/4 步），但有模型边界（§5.1）。H9 已验证但是空真式。［证据包 §2.2］
- 本文是人工论证，不是机器证明；未经独立评审前，H6 按 R1 口径仍记**未通过**。［证据包 §4(c)］

## 1. 定义

固定一个接收方节点。以下定义对该接收方的每一次 NODEID 处理适用。［推导；术语对应草案 §2.2 第 7 条］

- **session（会话）**：一条已完成 TLS 1.3 握手的连接在接收方的实例。协议层以 transcript `tr` 标识（模型）；Python nodeapp 以 `_Session` 对象实例标识（代码）。同一对端同时有两条连接（一条入站、一条出站）是两个不同 session。［草案 L1022、L1026；代码 `peer.py` L98–L132、L289、L365］
- **peer（对端）**：该会话 TLS 握手认证的对端身份，`peer_node_id = SHA3-256(0x03 ‖ 对端 RPK)`（32 字节）。一个 session 在其生命周期内 peer 固定不变。［草案 L1023；代码 `peer.py` L105（仅初始化赋值，全文件无再赋值）、`tls_transport.py` L350–L353］
- **wire**：一条 NODEID 的完整字节串 = 119 字节头 ‖ ML-DSA-65 签名（3,309 字节），共 3,428 字节。头 = `"QNID" ‖ ver(1) ‖ chain_fingerprint[32] ‖ node_id[32] ‖ transcript_hash[48] ‖ sig_len[2]`。［草案 L1022；代码 `nodeid.py` L34–L37、L55–L59］
- **digest（摘要 dg）**：`dg = SHA-384(wire)`，即 `SHA-384(119 字节头 ‖ 签名)`，48 字节。注意 Python `NodeIdSessionDedup` 对整个 wire 字节串做 SHA-384，与草案公式逐字节等价（wire 本身就是头‖签名，无额外字段）。［草案 L1022；代码 `nodeid.py` L125–L126、L132–L133］
- **transcript_hash（th）**：本会话 TLS 握手 transcript 的 SHA-384，48 字节，握手完成时固定，写入 wire 头第 69–117 字节并进入被签消息 `M_nodeid = "QAM/v6/nodeid" ‖ 0x00 ‖ chain_fingerprint ‖ node_id ‖ transcript_hash`。［草案 L925、L1021–L1023；代码 `nodeid.py` L53、L88–L91；`peer.py` L108（仅初始化赋值）］
- **槽位 slot(K)**：键 `K = (session, peer)` 对应的一条记录，取值域为 `{⊥} ∪ {48 字节摘要}`；`⊥` 表示空槽（本会话该方向尚未接受过 NODEID）。［草案 L1022、L1026；代码 `nodeid.py` L179–L205（字典无此键即空槽）］
- **Accept 事件**：一次 NODEID 处理以「全部检查通过且摘要已记入槽位」结束的复合事件，记为 `Accept(K, dg, th)`。仅验签通过但尚未记录、或记录失败，不构成 Accept（见假设 A8 的原子性口径）。模型中对应 `AcceptNodeid(tr, peer, dg, th)` 动作事实。［推导；引理 `qam-handshake-v4.spthy` L245–L285 三条接收规则］
- **Reject（命中拒收）**：处理开始时槽位已等于来件摘要，直接丢弃、不验签、槽位不变。［草案 L1023；代码 `nodeid.py` L208–L236、`peer.py` L593–L622］
- **Fail（全查失败）**：未命中但全部检查中任一项失败，不记录、槽位不变。Python nodeapp 中 Fail 还会断开会话（§3.3 注），抽象状态机中只要求槽位不变。［草案 L1023；代码 `peer.py` L619–L620］

## 2. 假设清单（逐条编号，评审者可逐条反驳）

定理（§4）只依赖 A1–A3、A7–A9；A4–A6 用于把定理接到 transcript 绑定与重签语义上（§5）。每条注明性质：密码学假设 / 模型假设 / 实现假设。

- **A1（SHA-384 抗碰撞，密码学假设）**：实际处理中出现的任意两条不同 wire 字节串，其 SHA-384 摘要不同。等价地，`dg` 相等 ⟹ wire 逐字节相同。模型中 `h` 是自由函数符号（完美哈希），此假设在模型内由构造满足、在实现中是外加假设。［假设；引理模型头注释 H-A 段与子模型诚实边界第 2 条］
  - 注：§4 定理本身只谈摘要相等，不需要 A1；A1 只用于把「同摘要」读成「逐字节相同重投」、把「不同摘要」读成「字节不同」。碰撞时定理对摘要仍成立，但语义解释失效（风险 R-4）。
- **A2（单槽唯一性，状态机假设）**：每个键 `K=(session, peer)` 在任一时刻至多一个槽位值；不存在第二个并行槽位、影子记录或按内容/node_id/transcript 再分键的记录参与命中判定。［假设；草案 L1022、L1026；代码字典单值 `nodeid.py` L203–L205］
- **A3（处理顺序与记录时机，状态机假设）**：每次处理严格按「算摘要→查槽（命中拒收）→全查→全部通过才记录覆盖」执行；Fail 与 Reject 都不改变槽位；记录是覆盖（无条件替换旧值，不比较新旧、不看 seq——NODEID 无 seq 字段）。［假设；草案 L1023、L1028］
- **A4（ML-DSA-65 不可伪造，密码学假设）**：无对端私钥者不能产生能通过全查中签名检查的 NODEID。模型中签名是理想签名（`sign`/`verify` 完美原语）。［假设；引理 `qam-handshake-v4.spthy` 文件头 H-A2］
  - 注：§4 定理不需要 A4——即使攻击者能伪造签名，伪造件的接受也只是槽位序列中的一次普通接受，定理对接受序列照样成立。A4 只用于 §5「接受 ⟹ 对端确实签过」的身份语义。
- **A5（hedged 签名新鲜随机，密码学/实现假设）**：同一 `M_nodeid` 每次重签使用 CSPRNG 新鲜 32 字节 `rnd`，签名随之不同；CSPRNG 失败时签名中止、永不退化为确定性/复用 rnd。［假设；草案 §2.2 第 5 条 L1005–L1006］
  - 注：A5 不保证两次签名必然不同（随机碰撞概率非零但可忽略；且签名算法内部拒绝采样也影响输出），它保证的是「重签不被系统性地做成逐字节相同」。§5.3 用此前提；定理 §4 不需要 A5。
- **A6（transcript 唯一性与绑定，协议假设）**：(i) 两条不同 TLS 会话的 transcript 不同（ClientHello/ServerHello random 每次新鲜并进入 transcript），故 th 不同（模 A1）；(ii) 接收方本地 th 是本会话 transcript 的 SHA-384，且全查要求 wire 内 th 与本地 th 逐字节相等；(iii) 会话存续期内本地 th 不变。［假设；草案 L1023、L1247；代码 `peer.py` L108、`nodeid.py` L88–L89、TLS helper `qam_tls_link.c` L411–L434、L574–L584］
- **A7（顺序处理，实现/并发假设）**：对固定键 `K`，NODEID 处理事件有全序，且每次处理的「查槽—全查—记录」相对于同键的其它处理是原子的：不存在两次同键处理交错执行到「双双查槽未命中、双双接受」的情形。［假设；§3.5 核对修复后实现如何满足］
- **A8（Accept 原子性，状态机假设）**：Accept 事件与其槽位覆盖是同一步：观察到 Accept(K, dg, th) 的时刻，槽位已等于 dg；不存在「已对外宣称接受但槽位未更新」的窗口被同键下一次处理观察到。崩溃发生在验签后、记录前时，该次处理不记为 Accept（且会话随进程/连接终止）。［假设；代码 `peer.py` L596–L599 记录在置 `nodeid_ok`/登记之前］
- **A9（生命周期，状态机假设）**：槽位在 session 建立时为空（⊥），session 存续期内不被清空、不被其它 session 的处理改写，session 结束时丢弃且不再接受该 session 的 NODEID；session 标识在槽位存续期内不被复用给另一条连接。无 0-RTT/PSK 会话恢复把旧会话状态带入新会话。［假设；草案 L1026、L1245；代码 `peer.py` L403–L412、TLS helper `qam_tls_link.c` L496–L498］

## 3. 机制与状态机

### 3.1 键、摘要与三类转移

键是 `(session, peer)`，不是内容、不是 node_id 单独、不是 transcript。［草案 L1022；代码 `nodeid.py` L179–L205 字典键 `(session, peer_node_id)`］同一连接双向各一槽：本节点收对端 NODEID 的槽与对端收本节点 NODEID 的槽在不同节点上、互不相干；草案口径「一条连接双向共两条记录、每方向一条」。［草案 L1026］在单个接收方内，一个 session 只有一个 peer 方向，故 `(session, peer)` 中 peer 分量在 nodeapp 里是冗余但无害的（session 已蕴含 peer）；它防的是同一 session 对象被误用于多对端时串槽。［推导；代码 `peer.py` L605–L612 传 `(session, session.node_id)`］

对固定键 `K`，设来件 wire 摘要为 `dg`，槽位现值为 `s ∈ {⊥} ∪ 摘要集`。三类转移穷尽全部处理结果：［草案 L1023；推导］

| 转移 | 条件 | 槽位后值 | 事件 |
|---|---|---|---|
| T1 空槽首次接受 | `s = ⊥` 且全查通过 | `dg` | Accept(K, dg, th) |
| T2 未命中覆盖接受 | `s ≠ ⊥`、`s ≠ dg` 且全查通过 | `dg`（覆盖 s） | Accept(K, dg, th) |
| T3 命中拒收 | `s = dg`（不做全查） | `s`（不变） | Reject，不验签 |
| （Fail） | `s ≠ dg`（含 ⊥）且全查任一项失败 | `s`（不变） | 无 Accept |

全查清单（顺序即草案顺序）：magic、version、链指纹、node_id == SHA3-256(0x03‖对端 RPK)、transcript_hash == 本会话 th、ML-DSA 签名（ctx `QAM/v6/nodeid`）。［草案 L1023］Python 实现另查结构长度（总长 = 119 + sig_len）且 node_id 比对对象是 TLS 认证的 `session.node_id`（其本身已由传输层验证等于 SHA3-256(0x03‖RPK)），与草案等价。［代码 `nodeid.py` L75–L99；`tls_transport.py` L350–L353］

注意 T2 的覆盖无条件：不比较内容新旧、无 seq、无「只接受更新的」规则。更早已接受的 NODEID 在槽位被覆盖后重投，会走 T2 再次被接受——这是草案明文诚实边界，不是 bug。［草案 L1027；代码 `nodeid.py` L208–L236］

### 3.2 处理顺序为什么不能换

- 先记录后全查：Fail 件会污染槽位，攻击者可用一条无效件把槽位改成任意摘要，挤掉合法记录，使合法重投不再被拦、或使某合法件被误杀。草案与实现都禁止：原子方法只在 verify 返回通过后记录，rejected/verify 异常不占槽。［草案 L1023；代码 `nodeid.py` L208–L236、`peer.py` L593–L622］
- 先全查后查槽：语义上仍能拒收重投，但每次重投都付一次 ML-DSA 验签，失去去重的防重复处理目的；且若全查通过即算 Accept 而查槽在后，Accept 序列将包含连续同摘要，H6 公式直接为假。故「命中不产生 Accept」是定理的前提，不是优化。［推导］
- 命中也覆盖（写回同值）：槽位值不变，定理不受影响；但若实现写成「命中时记录来件」且来件与槽位只是摘要相等而字节不同（A1 失效情形），语义会漂移。现实现命中直接返回 duplicate、不写。［代码 `nodeid.py` L225–L236］

### 3.3 生命周期与无恢复边界

- 建立：新 session 的槽位为空。Python 中字典里无该键即空，首次接受才建键。［代码 `nodeid.py` L203–L236］模型中 `Dedup(trC, $Peer, 'none')` 在 ServerFlight（服务器侧，L170）/ ClientComplete（客户端侧，L200）产生，接收规则要求 St_Sess 与 Dedup 同时在场，故服务器侧槽位虽先于 ServerComplete 建立，Accept 仍只能发生在会话完成之后。［引理 `qam-handshake-v4.spthy` L159–L285］
- 销毁：session 结束即丢弃，不跨会话、不持久化、不跨重启。［草案 L1026］Python `_cleanup_session` 调 `drop_session(session)` 删除该 session 的全部键；库 handler 调用方须调 `drop_nodeid_session`，Go 调用方须调 `DropNodeIDSession`。［代码 `peer.py` L413–L425；`nodeid.py` L264–L276；`gossip.py` L661–L665；`gossip.go` L938–L940］C 原型中槽位是 `side_t` 字段，随会话结构体消亡。［代码 `qam_hs_replay.c` L182–L186］
- 无 0-RTT/PSK：草案定稿全部关闭、每次完整握手。［草案 L1245］Python TLS helper 设 `SSL_SESS_CACHE_OFF` + `SSL_OP_NO_TICKET` + `SSL_CTX_set_num_tickets(ctx, 0)`。［代码 `qam_tls_link.c` L496–L498；`tls_transport.py` L23］H9 引理在完整模型双变体 verified（2/2 步）但是**空真式**——模型根本没有 0-RTT/PSK 规则，它挡不住实现偷开恢复路径；实现侧靠上述三行设置，评审须查代码而非引理。［引理 `qam-handshake-v4.spthy` L424–L431；证据包 §2.2］
- Fail 断会话（实现比状态机更严）：Python nodeapp 全查失败抛 `_Disconnect`，`_run_session` 的 finally 清理会话并丢弃槽位。［代码 `peer.py` L619–L620］故 nodeapp 中 Fail 之后同 session 不再有任何处理，§4 归纳中「Fail 后槽位不变、后续处理继续」的情形在 nodeapp 里退化为「序列终止」，定理只强不弱。［推导］

### 3.4 全部入槽路径（逐条枚举）

接收方能把 NODEID 送进槽位的路径，本文逐条核对如下。漏检一条入槽路径，§4 定理对实现即失效（风险 R-1）。

1. **裸 NODEID 帧（nodeapp 生产路径）**：帧以 `NODEID_MAGIC`（`b"QNID"`）开头 → `_on_nodeid(session, raw)` → `accept_if_valid` 原子查槽→全查→通过才记录。［代码 `peer.py` L543–L546、L593–L622］
2. **gossip NODEID 信封载荷（nodeapp 生产路径）**：非 JSON 帧先要求 session 已 established（NODEID+hello 双绑定完成）、信封 sender 必须等于 TLS 认证 peer，`msg_type == MSG_TYPE_NODEID (0x03)` 时拦截并把 payload 当 wire 转 `_on_nodeid`，走同一会话单槽。［代码 `peer.py` L570–L586］
3. **gossip handler 直接调用（库路径，已修复）**：Python `GossipNode.handle_gossip_message` / 模块级 `handle_gossip_message` 收到 NODEID 时必须带 `NodeIdSessionContext`（session 对象、TLS 认证 peer_node_id、peer RPK、transcript_hash）；无 context、session 为空/不可哈希、envelope sender 与 context peer 不符、RPK 哈希不符或 transcript 非 48B，均 fail-closed 丢弃且不占槽；绑定校验通过后经 `NodeIdSessionDedup.accept_if_valid` 原子查槽→`verify_nodeid_wire` 全查→通过才记录。旧全局 `NodeIdDedup` 已删除，`drop_nodeid_session` 负责会话结束清理。［代码 `nodeid.py` L120–L146、L179–L276；`gossip.py` L532、L661–L746、L905–L925］Go 同形：`HandleGossipMessage` 无 context 一律 unbound 丢弃不占槽，`HandleGossipMessageWithNodeIDContext` 校验 context 后经 `NodeIDSessionDedup.Process` 原子查槽→`VerifyNodeIDWire` 全查→通过才记录，旧 `NodeIDedup` 已删除。［代码 `gossip.go` L704、L895–L1000；`nodeid.go` L91–L360］
   - 后果：未验证 payload 不能占槽或挤掉合法记录；不同 session/peer 互不干扰；同 session 逐字节重放命中 duplicate 且不验签。满足 A2/A3 的入槽语义。［推导；测试见 §11］
   - 可达性：nodeapp 生产路径仍拦截信封转 `_on_nodeid`（路径 2），不依赖库 handler 的 context；直接调用库 handler 的进程现在也只能经上述 fail-closed/context 路径入槽。双节点 runner 与 Go smoke 已改用真实 wire + 明确标注的 synthetic context（其 dispatch 未暴露真实 transcript，不作 TLS transcript 证据）。
4. **C 原型路径**：`verify_nodeid_session(side, hdr, sig, ...)` 对单个 `side_t`（即单会话单对端）先算 `SHA384(hdr‖sig)` 查 `accepted_nodeid_digest`（命中拒收），再 `verify_nodeid` 全查，通过才记录。［代码 `qam_hs_replay.c` L504–L523；全查 L370–L390］与状态机一致；它是测试原型、非生产节点，槽位随 `side_t` 生命周期。［推导］
5. **Go 生产路径：仍不存在等价 nodeapp。** Go 已有 (session ID, peer) 会话单槽、`BuildNodeIDWire`/`VerifyNodeIDWire` 与 context handler，但仓库仍无完整 nodeapp/PeerManager 把真实 TLS session ID、认证 peer 与 transcript_hash 接入 handler；smoke/测试的 synthetic context 只证明库逻辑。故 Go 库层入槽语义已对齐，Go 生产会话绑定仍记**未实现/未验证**，不得借 Python 生产路径结论。［代码 `nodeid.go` L218–L360；`gossip.go` L895–L1000］

除上述外，Python 生产代码内 `_on_nodeid` 只有路径 1、2 两个调用点；`accept_if_valid` 的生产调用点为 nodeapp `_on_nodeid` 与 gossip handler。低层 `record_accepted` 仍保留给测试/已预验证路径，其 docstring 明示接收路径应优先原子方法；若未来生产代码绕过原子方法直接 record，须重新评审。［代码 grep 核对］

### 3.5 并发核对（A7 在修复后实现中的真实程度）

- **原子临界区**：Python `NodeIdSessionDedup` 内部 `threading.Lock` 覆盖 `accept_if_valid` 的查槽→verify→记录全过程，以及 `is_duplicate`/`record_accepted`/`drop_session`/`__len__`。并发投递同一 wire 时恰一个线程走 verify 并接受，其余在临界区内看到已记录摘要并 duplicate；verify 恰跑一次。［代码 `nodeid.py` L179–L276］Go `NodeIDSessionDedup.Process` 同样以 `sync.Mutex` 覆盖查槽→verify→记录，primitive 方法亦同步。［代码 `nodeid.go` L238–L360］
- **锁顺序**：dedup 锁是叶子锁。Python `PeerManager._on_nodeid` 不持 `PeerManager._lock` 调用 dedup，verify 回调只对预绑定 locals 做纯验证、不回调 PeerManager/GossipNode/dedup，`_maybe_register` 在 accept 返回、dedup 锁释放后执行；duplicate 计数另由 `_nodeid_dup_lock` 保护。［代码 `peer.py` L189、L593–L622］gossip handler 的 context 绑定校验在 dedup 锁外，stats 计数经独立 `_stats_lock`，不与 dedup 锁嵌套。［代码 `gossip.py` L539、L655–L746］
- **跨 session 字典并发**：`drop_session` 的迭代与删除在 dedup 锁内，与并发查槽/记录/drop 互斥，不再有字典迭代期改大小的 `RuntimeError`。［代码 `nodeid.py` L264–L276］并发压力测试覆盖同 wire 多线程、record/check/drop/accept 混合运行（§11）。
- **cleanup 与处理竞态**：`_cleanup_session` 先 `drop_session`、后取 `PeerManager._lock` 清理 peers，顺序与 dedup 叶子锁约定一致。［代码 `peer.py` L413–L425］若外部线程在 drop 后又以同一 session 对象投递，槽位会重新建立——调用方仍须保证 session 结束后不再投递、且 session 对象不复用承载新连接（A9）；锁解决的是状态损坏与双重接受，不替代生命周期纪律。Go 侧同理：session ID 唯一性与结束 drop 是调用方契约，类型本身无法核验 ID 是否复用。［代码 `nodeid.go` L218–L241］
- **代价**：verify 在 dedup 锁内执行会串行化各 session 的 NODEID 全查；NODEID 是低频身份消息，duplicate 不进 verify。此为原子性的刻意代价，已在代码 docstring 明示。
- **结论**：A7 在 Python nodeapp 与 Python/Go 库 handler 的入槽路径上由原子方法保证，不再只靠单线程调用结构。残余风险降为调用方生命周期/session 标识纪律与未来新增路径绕过原子方法（R-1/R-2/R-3 更新版）。［推导］


## 4. 槽位不变式与归纳证明（定理本体）

固定键 `K = (session, peer)`，只看该键在该 session 存续期内的处理序列。其它键、其它帧类型、发送方向的活动不改变 `slot(K)`（A2、A9），在序列中直接略去。［假设 A2/A9；推导］

### 4.1 形式化定义

- 处理序列：按 A7 的全序排列的该键全部处理事件 `e_1, e_2, …, e_n`（n 可为任意有限数；无界会话对应任意长有限前缀，定理对每个有限前缀成立即对无界成立，因为结论只涉及两个有限时刻 #i<#j 之间的有限段）。［推导］
- 槽位状态：`s_t` = 处理完 `e_t` 后的 `slot(K)` 值，`s_0 = ⊥`（A9 建立时为空）。［假设 A9］
- 接受子序列：`e_t` 中结果为 Accept 的那些，按序记为第 1, 2, …, m 次接受，摘要依次为 `d_1, d_2, …, d_m`，发生时刻（在处理序列中的位置）为 `p_1 < p_2 < … < p_m`。H6 公式的 #i、#j 对应其中两次接受的位置，dg 为其共同摘要。［推导］

### 4.2 不变式

**不变式 I(t)**：对每个 t（0 ≤ t ≤ n），`s_t` 等于「截至 e_t 为止最后一次接受的摘要」；若截至 e_t 尚无接受，则 `s_t = ⊥`。

**证明（对 t 归纳）**：

- 基例 t=0：尚无处理、更无接受，`s_0 = ⊥`（A9）。I(0) 成立。［假设 A9］
- 归纳步：设 I(t) 成立，看 `e_{t+1}`。按 §3.1 三类转移加 Fail 穷尽：
  - T1/T2（Accept，摘要 dg）：`s_{t+1} = dg`（A3 记录覆盖、A8 原子），而截至 `e_{t+1}` 的最后一次接受正是本次、摘要 dg。I(t+1) 成立。
  - T3（命中拒收）：`s_{t+1} = s_t`（A3），本次不是接受，最后一次接受不变。I(t+1) 由 I(t) 得。
  - Fail：`s_{t+1} = s_t`（A3），本次不是接受。I(t+1) 由 I(t) 得。（nodeapp 中 Fail 后会话终止，序列到此结束，归纳自然停止，不影响已证前缀。［代码 §3.3］）
- 故 I(t) 对全部 t 成立。∎［推导］

**推论 I′（接受前槽位）**：第 r 次接受（r ≥ 2）发生前一刻，槽位等于第 r−1 次接受的摘要 `d_{r-1}`；第 1 次接受前槽位为 ⊥ 或（若此前只有 Fail/Reject——但空槽不可能命中拒收，故只有 Fail）仍为 ⊥。理由：接受前一刻的槽位即 `s_{p_r − 1}`，由 I(p_r − 1)，它等于截至 `p_r − 1` 的最后一次接受摘要；`p_r` 之前恰有 r−1 次接受，最后一次是第 r−1 次。r=1 时之前零次接受，槽位 ⊥。［推导］

**推论 I″（接受的必要条件）**：第 r 次接受的摘要 `d_r` 必然不等于接受前槽位。理由：若相等，处理走 T3 命中拒收、不产生 Accept，与「第 r 次接受」矛盾（A3 处理顺序：先查槽）。结合 I′：r ≥ 2 时 `d_r ≠ d_{r-1}`——**相邻两次接受摘要必然不同**；r=1 时无此约束（空槽，任意摘要可为首次接受）。［推导］

### 4.3 定理

**定理（H6 状态机版）**：设同一键 K 下摘要 dg 被接受两次：第 i 次与第 j 次接受（接受子序列下标，i < j），`d_i = d_j = dg`。则存在 k，i < k < j 且 `d_k ≠ dg`。

**证明**：

1. 因 i ≥ 1、i < j，故 j ≥ 2，第 j 次接受有前一次接受。［推导］
2. 取 k = j − 1（第 j 次接受的紧邻前一次接受）。由推论 I″，`d_{j-1} ≠ d_j = dg`。［推导］
3. 只须再证 k > i，即 j − 1 > i。反设 j − 1 = i，则 `d_i = d_{j-1} ≠ dg`，与前提 `d_i = dg` 矛盾；j − 1 < i 不可能（i < j ⟹ i ≤ j−1）。故 j − 1 > i。［推导］
4. 于是 i < k = j−1 < j 且 `d_k ≠ dg`，k 即 H6 存在量词的见证（时刻 #k 取 `p_k`，满足 #i < #k < #j）。∎［推导］

### 4.4 逐情形核对（不跳步清单）

- **相邻两次同摘要接受（j = i+1）**：不可能发生。推论 I″ 直接禁止相邻接受同摘要；定理在此情形下前提为假、空真。直观：第一次接受后槽位 = dg，紧接着的同摘要重投必命中拒收（T3），不产生第二次接受。［推导］
- **非相邻（j ≥ i+2）**：中间至少有一次接受；取紧邻第 j 次之前的那次（k=j−1）为见证，其摘要必 ≠ dg（I″），且 k ≥ i+1（步骤 3）。［推导］
- **中间多次接受**：见证只须一次，取最后一次中间接受即可；更早的中间接受摘要可以等于 dg、可以互不相同、内容不限，证明不依赖它们。例：dg, dg2, dg, dg3, dg——第二次 dg 的见证是 dg2，第三次 dg 的见证是 dg3。［推导］
- **中间内容不限**：证明从未使用中间接受的内容（node_id、th、签名、M 是否相同）。槽位按 (session, peer) 键控、覆盖不分内容，任何全查通过的 NODEID 都能覆盖。［草案 L1022、L1027；推导］这正是 D5 原表述证伪的教训：把见证加强为「同一内容 m 的不同摘要接受」是假命题（中间覆盖者可以是不同内容），修正后 D5 去掉同内容限制、与 H6 逐字对应，但机器证明超时未验证。［证据包 §2.3；引理子模型 L146–L157 注释与公式］
- **首次接受**：空槽 T1，任意全查通过的摘要可入槽；定理的 i 可以是 1（第一次接受），证明步骤不要求 i>1。［推导］
- **Fail / Reject 不改变槽位**：不变式归纳步已覆盖；它们不进接受子序列、不影响见证选取。特别地，dg 接受后多次重投 dg 全部 T3 拒收，槽位保持 dg，直到一次不同摘要接受覆盖为止。［推导］
- **会话结束**：序列在 session 结束时终止，槽位丢弃（A9）；定理只量化同一 session 内的两次接受。新 session 是新键 K′（即使 peer 相同），其接受不与旧 session 的接受配对——跨会话情形由 transcript 绑定处理（§5.2），不在本定理内。［推导；草案 L1025–L1026］
- **th 在定理中的角色**：本节固定键 K 后 th 未出现。H6 公式要求两次接受 th 相同、见证 th 也相同；§5.2 说明同一 session 内全部 Accept 的 th 都等于本地 th，故见证自动满足 th 相同。状态机定理比公式略强（不预设 th 相同也成立），接回公式时用 A6 补 th。［推导］

## 5. transcript 分工：绑定与去重各管一段

### 5.1 H4/H5 已验证结论及其边界

- H4 `nodeid_transcript_binding`：AcceptNodeid(tr, peer, dg, th) ⟹ th = h(tr)。完整模型双变体 verified，各 4 步。［引理 `qam-handshake-v4.spthy` L355–L361；证据包 §2.2］诚实注：模型中 Accept 的 th 参数在接收规则里按构造就是 h(trC)，H4 价值在于把绑定写成可核对引理，而非发现深层性质。［引理同文件 L357–L358 注释］
- H5 `cross_session_replay_rejected`：同一摘要在发送会话 trA 产生、在接受会话 trB 被接受 ⟹ trA = trB。双变体 verified，各 4 步。［引理 L363–L371；证据包 §2.2］机理是 hdr 内 th 与接受方本地 th 不符则全查失败，不是签名失效——旧 NODEID 离线验签仍有效。［草案 L1025］
- 边界：H4/H5 是模型结论。模型把 ML-DSA/ML-KEM/SHA3 当完美原语、握手消息明文建模、sid 为建模标签；证明的是模型不是实现，子模型/完整模型证明都不等于整链抗量子。［引理文件头诚实边界 1–6；证据包 §2.4］本文引用 H4/H5 只为说明分工，定理 §4 本身不依赖它们（只依赖 A2/A3/A7–A9）。［推导］

### 5.2 th 相同前提从何而来；同会话重投为何只能靠去重

- 同一 session 内，每次 Accept 都通过了全查，其中一项是 wire 内 th == 本地 th（A6(ii)），且本地 th 会话内不变（A6(iii)）。故该 session 全部 Accept 的 th 都等于同一个本地 th。H6 公式中「两次接受 th 相同、见证 th 相同」在实现/状态机层面由此自动满足，不需要额外假设攻击者配合。［推导；草案 L1023；代码 `nodeid.py` L88–L89、`peer.py` L108］
- 跨会话重放：旧会话 NODEID 的 th 是旧 transcript 的哈希，新会话本地 th 不同（A6(i)），全查在 th 一项失败，根本走不到入槽；新会话槽位为空，去重对此不起作用、也不负责拦它。［草案 L1025；推导］
- 同会话逐字节重投：th 本来就对、签名本来就有效，全查每一项都会通过，transcript 绑定无能为力；唯一拦它的是单槽去重（T3）。这就是 H6 本体，H5 的已验证不能冒充 H6。［推导；证据包 §3.2］

### 5.3 重签不误杀与 CSPRNG 前提

- 同一 M（同 node_id、同 th）重签：新 hedged 签名（A5）使 wire 字节不同，摘要不同（模 A1），查槽未命中，全查通过后 T2 接受一次并覆盖。随后逐字节重投这条新件会被 T3 拒收。［草案 L1024；推导］
- 前提链：A5（CSPRNG 新鲜 rnd、失败中止，草案 L1005–L1006）+ 签名实现确实把 rnd 用进签名。Python `sign` 走 liboqs `sign_with_ctx_str`，docstring 声称 hedged + OS CSPRNG 新鲜 opt_rand；本文未审计 liboqs 内部 RNG 行为，此点记实现假设、待评审核对。［代码 `crypto/keys.py` L250–L259；假设 A5］若实现退化为确定性签名，重签 wire 逐字节相同、摘要相同，会被去重误杀——可用性故障，不授予攻击者新能力（风险 R-5）。［推导］
- D4 支持范围：D4 `dedup_resign_accepted` 是子模型 exists-trace 引理——存在一条 trace：接受 A → 接受重签的 B（dg2≠dg1）；公式本身只含两次接受、不含拒收事件。已验证 15 步。［引理子模型 L137–L144；证据包 §2.3］它支持「模型内重签接受这条路径可达、规则不自相矛盾」，**不支持**「所有 trace 下重签必被接受」（exists-trace 不是 all-traces）、不支持实现 CSPRNG 正确、不支持完整模型 H6。重签不误杀的 all-traces 论证靠上面 A5+A1+状态机推导，D4 只是模型可达性佐证。［推导］

## 6. H6 公式逐项对应表

| H6 公式成分 | 状态机/论证对应物 | 实现对应物 | 出处 |
|---|---|---|---|
| `tr` | session 标识；槽位键第一分量 | Python `_Session` 对象实例（身份即对象同一性）；C 原型 `side_t` 实例 | ［草案 L1022；代码 `peer.py` L98、L289、L365］ |
| `peer` | 对端方向；槽位键第二分量 | `session.node_id`（TLS 认证 peer_node_id，32B） | ［草案 L1022–L1023；代码 `peer.py` L105、L605］ |
| `dg` / `dg2` | 槽位值/来件摘要 | `SHA-384(wire)` 48B | ［草案 L1022；代码 `nodeid.py` L223–L235］ |
| `th` | 本会话 transcript 哈希，全查通过的推论（§5.2） | `session.transcript_hash` 48B，wire[69:117] 与之比对 | ［草案 L1023；代码 `peer.py` L108、`nodeid.py` L88–L89］ |
| `AcceptNodeid(...) @ #i/#j` | Accept 事件（全查通过+记录覆盖，A8） | `_on_nodeid` 的 `accept_if_valid` 返回 accepted | ［代码 `peer.py` L593–L622；`nodeid.py` L208–L236］ |
| `Ex #k dg2 … not (dg = dg2)` | §4 定理见证 k=j−1，中间内容不限 | —（论证本体） | ［推导 §4.3］ |
| 公式**没有**内容变元 | 覆盖不分内容；不得加强为同内容见证（D5 教训） | 原子方法全过后无条件覆盖 | ［草案 L1027；代码 `nodeid.py` L208–L236；证据包 §2.3］ |

**公式与实现键的细微差别（如实列）：**

1. 模型键是 `(trC, $Peer)`：trC 是完整 transcript 项（含量 sid、随机数、key_share、双证书），peer 是主体名。实现键是 `(_Session 对象, peer_node_id 字节)`。差别：(a) 模型 tr 本身已绑定双身份与会话新鲜性，实现靠对象实例区分会话、靠 peer_node_id 区分对端、靠 th 比对绑定 transcript——三者合起来才对应模型 tr 的作用，任一环节出错（如 th 捕获错误）模型结论不自动转移。［推导；引理 L170、L200 Dedup 产生点］(b) 同一对端两条并发连接：模型 tr 不同故不同槽；实现 session 对象不同故不同槽。一致。［推导］(c) 对象同一性：字典键持有 session 强引用，槽位存续期内该对象不会被回收、其 id 不会被新对象复用；drop 后旧槽已删、新 session 是新对象。A9 的「标识不复用」在 Python 里由此成立，前提是无人手动复用同一 `_Session` 对象承载新连接（现代码每连接新建，L289/L365）。［代码；推导］
2. 模型 dg = `h(<hdr, <sign(M), rnd>>)`，rnd 是显式分量；实现 dg = `SHA-384(hdr ‖ sig 字节)`，rnd 的影响隐含在签名字节内。模型中不同 rnd 必不同 dg（自由函数）；实现中靠 A5+A1。［引理 L231–L243 SendNodeid；推导］
3. 子模型键只有 `sid`、无 peer 分量，Accept 带内容变元 m；它抽象掉方向区分，D4 结论不能用来支持双向不串槽。［引理子模型 L58–L107］
4. 模型接收规则把全查编码为模式匹配（In 的项结构即检查通过），无 Fail 转移的显式规则（匹配失败即规则不触发、槽位不变）；实现 Fail 显式抛错断会话。两者对槽位语义一致（不变），对会话存续语义实现更严。［引理 L245–L285；代码 §3.3］


## 7. 实现对照表（主张 → 草案/代码行号/引理；含修复后状态与未验证项）

路径缩写：草案＝`docs/design/qac-pow-gpu-design-v7.24-draft.md`（F321 只改 H6 验收口径、未改 §2.2 第 7 条语义）；peer.py＝`implementations/python/qam_node/nodeapp/peer.py`；nodeid.py＝`implementations/python/qam_node/p2p/nodeid.py`；gossip.py＝`implementations/python/qam_node/p2p/gossip.py`；gossip.go/nodeid.go＝`implementations/go/internal/p2p/`；C 原型未随本仓库发布；完整模型＝`docs/formal/models/qam-handshake-v4.spthy`；子模型＝`docs/formal/models/qam-dedup-v719.spthy`。行号为 2026-12-12 两缺口修复后实读值。

| # | 主张 | 草案 | 代码 | 引理/状态 |
|---|---|---|---|---|
| C1 | 键 (session, peer) 单槽 | §2.2-7 L1022、L1026 | nodeid.py L179–L205 字典键 (session, peer_node_id)；peer.py L605 传键；Go nodeid.go L238–L256 | 完整模型 Dedup(trC,$Peer,·) L170/L200；子模型只有 sid（§6 差别 3） |
| C2 | 摘要 SHA-384(119B 头‖签名) | L1022 | nodeid.py L223–L235；Go nodeid.go Process/IsDuplicate SHA-384；C 原型 L512 | 模型 h(<hdr,sig>) L245–L285；A1 假设 |
| C3 | 先查槽、命中拒收不验签 | L1023 | nodeid.py L208–L236 accept_if_valid；Go nodeid.go L324–L360 Process；C 原型 L513–L518 | RecvNodeidDup L277–L285；D1 超时未验证 |
| C4 | 未命中全查（magic/ver/指纹/node_id/th/签名 ctx） | L1023 | nodeid.py verify_nodeid_wire；Go nodeid.go L134 起 VerifyNodeIDWire；C 原型 L370–L390 | 接收规则模式匹配 L245–L275；H4 已验证（边界 §5.1） |
| C5 | 全查通过才记录覆盖（原子） | L1023 | nodeid.py L208–L236；peer.py L593–L622；Go Process L324–L360 | RecvNodeidFirst/Later L245–L275 |
| C6 | Fail 不记录 | L1023 | accept_if_valid rejected/异常不写槽 L225–L236；peer.py L619–L620 断会话 | 模型无 Fail 规则（匹配失败不触发） |
| C7 | 覆盖无条件、不分内容新旧 | L1027 诚实边界 | accept_if_valid 全过后无条件赋值 L232–L235 | D5 原表述证伪即此边界；修正 D5 超时 |
| C8 | 重签接受一次 | L1024；第 5 条 L1005–L1006 | build_nodeid_wire nodeid.py；Go BuildNodeIDWire nodeid.go L91；sign keys.py（hedged 声称，未审计 liboqs） | D4 已验证 15 步（exists-trace，§5.3） |
| C9 | 跨会话靠 th 绑定、去重不替代 | L1025 | nodeid.py th 比对；peer.py th 固定；Go VerifyNodeIDWire th 比对 | H5 已验证 4/4 步（模型边界） |
| C10 | 生命周期随会话丢弃 | L1026 | peer.py L413–L425 cleanup→drop_session；gossip.py L661–L665；Go gossip.go L938–L940 | 模型 Dedup 随 trC；无显式销毁规则 |
| C11 | 无 0-RTT/PSK 恢复 | L1245 | qam_tls_link.c L496–L498 三设置；tls_transport.py L23 | H9 已验证但空真式 |
| C12 | 裸帧入槽路径 | L1022–L1023 | peer.py L543–L546 → _on_nodeid | — |
| C13 | gossip 信封 NODEID 入槽路径（nodeapp 拦截） | L1022–L1023 | peer.py L581–L586 拦截转 _on_nodeid，sender 须等 TLS peer | — |
| C14 | **gossip handler 直接调用已对齐（Python）** | L1022/L1023 | gossip.py L532 会话单槽、L667–L746 context fail-closed+原子全查后记录、L905–L925 模块级入口；旧 NodeIdDedup 已删除 | 库层一致；测试 §11 |
| C15 | **Go 库层已对齐、生产绑定未接** | L1022/L1023 | gossip.go L704 会话单槽、L895–L1000 context handler；nodeid.go L91–L360 全查+原子 Process；旧 NodeIDedup 已删除；无完整 nodeapp | 库层一致；**Go 生产 TLS session/transcript 接线未实现/未验证** |
| C16 | C 原型一致 | L1023 引 verify_nodeid_session | qam_hs_replay.c L504–L523、槽位 L182–L186 | 原型非生产 |
| C17 | 同键并发原子处理 | （草案未明示并发） | nodeid.py L179–L276 内部锁+accept_if_valid；peer.py L593–L622 叶子锁顺序；Go Process mutex | A7 由原子方法保证；并发测试 §11 |
| C18 | 跨 session 字典并发 | — | nodeid.py L238–L276 全部方法同步，drop 迭代删除在锁内；Go 方法同步 | 已修复；残余为生命周期纪律 R-2/R-3 |
| C19 | th 捕获正确性 | L1023 | qam_tls_link.c L411–L434 msg_cb 拼接、L574–L584 SHA384；HRR synthetic transcript 未处理、注释称单组配置不触发、失配 fail-closed L415–L418 | **未独立验证**（本文未实测 HRR 情形） |
| C20 | peer 身份固定 | L1023 | peer.py L105 初始化、传输层验 node_id=SHA3(0x03‖RPK) tls_transport.py L350–L353 | H3 子模型已验证、完整模型未验证（证据包 §2.1） |

## 8. 不声称清单

本文与 H6 论证**不**声称以下任何一项；评审或对外表述中出现即为越界：

1. 不声称任意旧 NODEID 都被拦。A→B→A 边界重投合法、幂等、全查通过即再次接受，草案明文允许。［草案 L1027］D3 子模型 exists-trace 超时未验证，但边界本身是设计决定、不依赖 D3。［证据包 §2.3］
2. 不声称去重防安全攻击。定位是防重复处理；重投幂等、不授予新能力。［草案 L1027–L1028］
3. 不声称实现无 bug。对照表只能核对已枚举路径（初稿发现的 C14/C15 两处已修复），不能证明无其它路径/无其它 bug。［推导］
4. 不声称人工论证等于机器证明。完整 H6 未 verified；本文是 R1 第二腿，未评审前 H6 记未通过。［证据包 §4］
5. 不声称子模型等于完整模型。D4 已验证不等于 H6 已证；D1/D2/D3/修正 D5 超时仍是未验证，R1 不把超时改判通过。［证据包 §2.3、§4(a)］
6. 不声称整链抗量子。原语在模型里是完美原语；组合安全未证；A-2 其余条件（模型二/三、19 项 ctx 等）不在本文范围。［证据包 §2.4；草案 §16.3 A-2 L2885］
7. 不声称 Go 已有生产等价路径。Go 库 handler 已对齐，但真实 TLS session/transcript 接入完整 nodeapp 仍未实现/未验证（C15）。
8. 不声称并发安全已形式化证明。原子临界区与并发/race 测试是实现证据，不是机器证明；调用方 session 标识与生命周期纪律仍是前提（§3.5、R-2/R-3）。
9. 不声称 DoS 已解决。交替重投每次付全查+验签（R-6），设计明文 DoS 未解决。［证据包 §3.4 第 6 项］

## 9. 七项残余风险（逐条：触发条件 / 后果 / 现有缓解 / 仍缺什么）

### R-1 实现不一致
- 触发：未来新增入槽路径绕过 (session, peer) 单槽、原子全查后记录，或直接调用低层 `record_accepted`/`RecordAccepted` 记录未验证件。初稿实锤的旧 gossip handler 全局单槽未全查即记录已修复（C14/C15）。
- 后果：该新路径上 H6 语义不成立：跨会话/跨对端误判重复（可用性）、未验证 payload 污染槽位挤掉合法记录。
- 现有缓解：旧全局类型已删除；Python/Go handler 无 context fail-closed 不占槽，有 context 原子全查后记录；nodeapp 裸帧与信封路径一致；生产调用点已枚举（§3.4）。
- 仍缺：新增入槽路径的评审门禁；Go 完整 nodeapp 把真实 TLS session/transcript 接入 handler 并做生产路径验证。

### R-2 并发竞态
- 触发：调用方绕过原子方法、把查槽与记录拆开并发执行；verify 回调回调 dedup/PeerManager 造成死锁或重入；session 结束后仍以同一 session 标识投递。
- 后果：拆开执行可双双未命中双双接受、伪造 H6 反例；回调重入可死锁；结束后再投递会重建槽位，破坏 A9 生命周期口径。
- 现有缓解：Python/Go 原子方法在同一临界区查槽→verify→记录，primitive 与 drop 全部同步；锁顺序与 verify 纯验证契约写进代码；并发同 wire 恰一次接受、混合 record/check/drop 压力与 Go race targeted 测试已跑（§11）。
- 仍缺：并发安全的形式化证明；未来改动不得绕过原子方法的评审门禁。

### R-3 会话标识复用/恢复
- 触发：`_Session` 对象被手动复用承载新连接而未清槽；Go session ID 跨会话复用；或 TLS 恢复/0-RTT 被偷开使旧状态进入新会话；或 cleanup 未执行（异常路径）致槽位残留后标识被复用。
- 后果：旧槽误杀新会话首条 NODEID（可用性）或跨会话串槽（语义错误，H6 前提 A9 失效）。
- 现有缓解：每连接新建 `_Session`；字典键强引用防 id 复用（§6 差别 1c）；TLS helper 关 cache/ticket（C11）；finally cleanup 且 drop 在锁内完成（§3.5）；Go session ID 唯一性契约明示。
- 仍缺：H9 是空真式、挡不住实现偷开恢复——须靠代码评审守住 C11 三行设置；Go 生产接线时须证明 session ID 生成唯一且结束必 drop。

### R-4 哈希假设失效
- 触发：SHA-384 碰撞（两条不同 wire 同摘要），或 th 捕获/比对环节把不同 transcript 映射为同 th。
- 后果：去重误判——不同件被当重投拒收（可用性），或跨会话件 th 误配通过全查（绑定失效，属 H5 域）。§4 定理对摘要层面仍成立，失效的是「摘要=字节」语义解释（A1）。
- 现有缓解：SHA-384 抗碰撞是标准假设；模型 h 完美哈希与之对应；th 失配 fail-closed（C19 注释）。
- 仍缺：无协议层缓解（换更长摘要也只是换假设）；th 捕获与 RFC 8446 transcript 定义的一致性独立验证（尤其 HRR synthetic message_hash 情形，C19）。

### R-5 签名随机性失效
- 触发：CSPRNG 失败未中止、rnd 复用、liboqs hedged 实现退化为确定性、或签名方用确定性签名（违反草案第 5 条）。
- 后果：重签 wire 逐字节相同→摘要相同→被去重误杀（可用性）；不授予攻击者新能力，H6 定理本身不受影响（定理不依赖 A5）。
- 现有缓解：草案明文失败中止（L1006）；Python sign docstring 声称 hedged+OS CSPRNG（keys.py L250–L253）。
- 仍缺：liboqs 内部 RNG/hedged 行为审计或实测证据（同 M 多次签名互不相同、CSPRNG 失败注入测试）；对端实现合规性无法由接收方强制。

### R-6 交替重投验签开销
- 触发：攻击者（或故障对端）在同会话交替重投 A、C、A、C…，每次未命中、每次走全查含一次 ML-DSA 验签。
- 后果：每件一次验签 CPU 开销；无放大效应（与发全新无效消息同价），但去重不解决 DoS，不得声称已解决。
- 现有缓解：逐字节连续重投被 T3 免验签拒收；全查失败即断会话（nodeapp，§3.3）使无效件交替投递自限——但 A、C 都是有效件时不断会话，开销照付。
- 仍缺：速率限制/连接级配额设计（草案 DoS 未解决）；验签开销实测数字本文未测、不引用未核对数字。

### R-7 人因/无独立评审
- 触发：本文作者自审通过自己的论证；或评审流于形式（未逐项核对行号、未尝试反例）。
- 后果：论证错误（如漏检入槽路径——C14 正是靠枚举才发现）与模型错误一样隐蔽；R1 退化为给未证明开后门。
- 现有缓解：证据包 §4(c) 写死「无人评审或未过审 = H6 未通过」；本文附 §10 可逐项打勾/反驳的检查清单与行号。
- 仍缺：至少一名非作者独立评审者书面评审并逐条处理意见；独立人现状 0 人（草案 A-3 L2886），此腿未发生前本文不得记通过。

## 10. 独立评审检查清单（逐项打勾或反驳，附证据位置）

评审者请对每项给出「同意 / 反驳（附反例或行号）」。任一项反驳成立且未修复，H6 按 R1 记未通过。

**定理层**
- [ ] R1. 不变式 I(t) 归纳步穷尽三类转移+Fail，无遗漏结果。证据：§3.1 表、§4.2。
- [ ] R2. 推论 I″（相邻接受摘要必不同）只用 A3 处理顺序，未偷用 A1/A4/A5。证据：§4.2。
- [ ] R3. 定理见证取 k=j−1 合法：j≥2、d_{j-1}≠dg、j−1>i 三步无跳步。证据：§4.3。
- [ ] R4. 相邻/非相邻/首次/多次中间/Fail/Reject/会话结束逐情形无反例。证据：§4.4。
- [ ] R5. 中间内容不限，未加强为同内容见证（D5 教训）。证据：§4.4、§6 末行。

**假设层**
- [ ] R6. A1–A9 每条表述准确、分类（密码学/模型/实现）无误，定理依赖集（A2/A3/A7–A9）无遗漏。证据：§2。
- [ ] R7. A7 原子处理成立：Python/Go 原子方法临界区、叶子锁顺序、verify 纯验证契约无误。证据：§3.5、nodeid.py L179–L276、peer.py L593–L622、nodeid.go L238–L360。
- [ ] R8. A9 生命周期（建立空槽/销毁/标识不复用/无恢复）证据充分。证据：§3.3、C10/C11。

**实现对照层**
- [ ] R9. 入槽路径枚举完整：裸帧、nodeapp 信封、Python/Go handler context 路径、C 原型五条无遗漏（请独立 grep `_on_nodeid`/`accept_if_valid`/`Process`/`record_accepted`/`RecordAccepted` 调用点复核）。证据：§3.4。
- [ ] R10. C14/C15 修复定性准确：旧全局类型已删除，无 context fail-closed 不占槽，有 context 原子全查后记录；Go 生产绑定仍未接。证据：gossip.py L667–L746、gossip.go L895–L1000。
- [ ] R11. 对照表 C1–C20 行号逐项属实（抽查至少 C2/C3/C5/C13/C17）。证据：§7。
- [ ] R12. 并发分析（原子临界区、drop 迭代、cleanup 顺序、session 标识纪律）无夸大无遗漏。证据：§3.5、nodeid.py L179–L276、peer.py L413–L425。
- [ ] R13. th 相同前提推导（§5.2）与 H4/H5 引用边界（§5.1）准确，未用 H5 冒充 H6。
- [ ] R14. D4 支持范围未夸大（exists-trace ≠ all-traces）。证据：§5.3。
- [ ] R15. 不声称清单与七项风险无遗漏重大项；R-1/R-2 修复后残余口径（未来路径门禁、Go 生产接线、session 标识纪律）是否接受，请明示。

**状态层**
- [ ] R16. 机器证明状态表述准确：完整 H6 未 verified、D1/D2/D3/修正 D5 超时、D4 已验证 15 步、H4/H5 双变体已验证、H9 空真式。证据：§0、证据包 §2。
- [ ] R17. 本文未把人工论证写成机器证明、未把子模型写成完整模型、未声称整链抗量子。证据：§8。

## 11. 自查与交付信息

- 每条关键结论已带依据标签（草案/代码/引理/假设/推导/证据包）；草案行号为 v7.23 实读值（v7.24 F321 未改 §2.2 第 7 条语义），代码行号为 2026-12-12 两缺口修复后实读值，代码变动后须复核。
- 数字核对：wire 3,428 = 119 + 3,309；摘要/th 均 48 字节；D4 15 步、H4/H5 各 4/4 步、H9 2/2 步均引证据包 §2，未重跑 Tamarin、未复读服务器 `.result`。
- 两缺口修复验证（2026-12-12 维护者实跑）：Python 全量 **641 passed / 13 skipped**（基线 632/13，净增 9）；Go `./scripts/build.sh test` 全包 exit 0，顶层测试 **438**（基线 435，净增 3）；Go NODEID targeted race 测试通过；e2e simple 与 e2e reorg 顺序复跑均 exit 0（并行跑曾因 CPU 竞争 RPC 超时，reorg 脚本另修了停机竞态的 catch-up，不放宽断言）。
- 修复范围：Python/Go 代码、测试、runner/smoke、本文与修复报告；未改草案语义、未花钱、未对外发布、未联系任何人。仓外历史快照副本仍含旧类型，不在生产仓路径内。
- 状态重申：**已写、未独立评审，H6 不得记通过；完整 H6 仍未机器证明，整链仍未证明。**
