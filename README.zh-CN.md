# Quring 量子图灵（QUR）——抗量子签名，公平挖矿

> 量子图灵（Quring）——图灵破了 Enigma，我们造了量子计算机破不了的锁；
> 公平挖矿，0% 预留。
>
> *Quring — **Qu**antum + Tu**ring**. Turing broke Enigma; Quring is mined
> fairly and signed so quantum computers can't break it.*
>
> **草案——未经审计——整链未证明抗量子——无币、无公开测试网、无主网、
> 无创世日期。**
> 本仓库是供独立评审者尝试攻破的设计草案与评审代码，不是成品规范、
> 安全承诺、代币销售或投资建议。本地双节点 regtest/简单测试网曾私下
> 跑通；它没有公开种子，不是上线。

[English README](README.md) · [中文摘要](ABSTRACT.zh-CN.md) ·
[English abstract](ABSTRACT.md) · [评审问题](REVIEW-QUESTIONS.md) ·
[设计草案 v7.27](docs/design/qac-pow-gpu-design-v7.27-draft.md) ·
[先驱者荣誉墙](PIONEERS.md) · [致谢名单](ACKNOWLEDGEMENTS.md) ·
[官方指纹](docs/provenance/FINGERPRINTS.md) ·
[AI 智能体入口](AGENTS.md) · [智能体任务板](AGENT-TASKS.md) ·
[智能体贡献规则](CONTRIBUTING-AGENTS.md) · [llms.txt](llms.txt)

## 官方来源与防假冒声明

**作者发布的本仓库是现阶段 Quring 的唯一官方来源。** 目前没有已发行的
QUR 币，没有预售、ICO、空投、官方矿池、云挖矿，也没有授权交易所上币。
任何以 Quring 名义卖“QUR”、收费加入上线、索要助记词或私钥的人，都不是
本项目的人。

不要因为某个复制仓库里有这段声明就相信它——声明本身也能复制。请用
[`SHA256SUMS`](SHA256SUMS)、
[`docs/provenance/FINGERPRINTS.md`](docs/provenance/FINGERPRINTS.md) 和
OpenTimestamps 证明核对发布包，并通过你信任的渠道把清单哈希与官方仓库
比对。

公开名称是 **Quring（量子图灵）**，ticker 是 **QUR**。`QAM` 只是历史工程
代号，保留在协议域分隔字符串（例如 `QAM/v7/...`）、包名和设计草案中。
这些内部字符串是协议指纹的一部分，改名时故意不动；它们不是另一种币。

## 评审进展（2026-12-16）

现行设计草案是 [v7.27](docs/design/qac-pow-gpu-design-v7.27-draft.md)，
在公开评审首轮修法版之上新增 AI 原生章节（F325）并同步 F322 重跑账目（F326）：首位外部实质评审者 **hypothesis-next** 定位了 LWMA
难度摆动的根因（缩放前一目标会重复施加同一窗口已经造成的修正）并给出
mean-target 改法，经项目自有 harness 复现成立后采纳为 **F322**；先驱者
体系（评审者/先驱者/运营者——荣誉与话语权，无币、无份额、无挖矿特权）
以 **F323** 入草案。见[先驱者荣誉墙](PIONEERS.md)与
[致谢名单](ACKNOWLEDGEMENTS.md)。诚实口径不变：整链仍判未证明，仍无币、
无预售，不承诺任何收益。

## Quring 是什么

Quring 的诚实标题是：**抗量子签名 + Ethash PoW（挖矿本身不抗量子）**。

- **签名：**热钥用 ML-DSA-65，冷钥用 SLH-DSA-SHAKE-192s。钱包默认是
  预承诺双钥地址（`0x04`）：创建地址时同时承诺两种算法，任一算法单独
  被攻破时，放在该地址的资金不应因此暴露。
- **挖矿：**Ethash 不改，**所有 GPU 都可挖**（NVIDIA/AMD、游戏卡/
  数据中心卡均可），显存装得下 DAG 即可；没有硬件白名单，本仓库的
  GPU 数字只是创始人本地校准锚，不是准入条件。Grover 算法对工作量证明有
  二次加速；本设计没有协议层缓解措施，也不声称有。
- **公平发射设计：**创始人 0% 自留、无预挖、创世 coinbase 零支付输出；
  任何创世公告前先公开代码与设计供评审。
- **链参数：**30 秒目标出块、2 MB 区块上限、UTXO 模型、初始奖励
  2.5 QUR/块、每 4,200,000 块减半、总量 **20,999,996.954 QUR**
  （比 2100 万少 3.046 QUR）、默认 P2P 端口 **31415**。
- **哪些卡能挖？都能。**Ethash 算力主要看显存带宽，唯一硬门槛是
  显存：DAG 创世约 1 GiB，每 epoch（30,000 块，30 秒口径约 10.4 天）
  约 +8 MiB，年增约 280 MiB，涨到 4 GiB 约 11 年、8 GiB 约 25.6 年；
  创世期 3 GiB 以上显存可挖、4 GiB 以上宽裕。常见卡 Ethash 算力
  预估（公开基准 hashrate.no / WhatToMine，2026-12-16 查；调优值，
  **预估、未在本链实测**）：RTX 4090 约 125、RTX 3090 约 120、
  RTX 3080 约 99、RTX 4080 约 87、RTX 4070 约 62、RTX 3070 约 62、
  RX 6800 XT 约 62 MH/s。创始人参照卡 单卡本地实测 34.5–34.7 MH/s
  （直写内核未深度调优）——一张 RTX 3080 约等于三张，公平发射下
  创始人无硬件优势。
- **吞吐代价直说：**双签交易约 21.7 KB，双钥默认约 3.07 TPS
  （约 264,960 笔/天）；热单签约 12.35 TPS。实测 Python/liboqs 环境下
  SLH-DSA 签名约 3.3 秒/次。抗量子不是免费的，草案把代价写明。
- **迁移：**若 ML-DSA 将来被攻破，§15 定义三级公告流程（L1 监测 /
  L2 公告 / L3 裁定）、链上 `OP_ANNOUNCE` / `OP_WITHDRAW`、双签发布包、
  `OP_REVOKE` 吊销，以及 `H_end` 后对未承诺旧 `0x01` 资金的 R-FREEZE。
- **节点身份：**TLS 1.3 + X25519MLKEM768 + ML-DSA-65 原始公钥，无明文
  回退；种子身份 pin、自动分叉重组；启动时有官方指纹自检，身份常量不符
  就拒绝启动，无主网时拒绝以主网身份运行。

## 为什么需要抗量子签名

多数链用的经典签名依赖的数学问题，可能被足够大的容错量子计算机用
Shor 算法解决。对签名而言，现实危险是将来伪造已暴露公钥对应的签名：
攻击者若能推出私钥，就能冒充主人花钱。这类机器何时出现不确定，本项目
不做日期预测。

NIST 已于 2024 年把 ML-DSA 定为 FIPS 204、SLH-DSA 定为 FIPS 205。
Quring 使用标准化算法，不自创签名方案。评审问题不是原语是否标准，
而是地址承诺、迁移、密钥管理、节点身份、难度、时间戳与实现组合起来
是否真的可靠。目前整链判定为**未证明**抗量子。

## 与同类项目对照

竞品行是 **2026-12-08 快照**，来自项目逆向研究；不是实时市场数据，
复用前须复查。Quring 行是设计/评审状态，不是已上线网络。

| 项目 | 签名路线 | 快照时共识/已交付状态 | 发射/公平性 | 快照时审计/形式化证据 |
|---|---|---|---|---|
| **Quring (QUR)** | ML-DSA-65 + SLH-DSA-SHAKE-192s，预承诺双钥默认 | Ethash PoW 设计；仅本地 regtest/简单测试网；**无公开测试网/主网** | 设计上 0% 自留、无预挖；尚未执行 | 自审与 Tamarin 子模型/分解引理；**独立评审 1 人（2026-12-15 首位实质评审）、无付费审计、A-2 未通过** |
| QRL | v1 用 XMSS；Zond 转 ML-DSA-87 | RandomX PoW 主网自 2018 年；快照研究观察约 0.024 TPS | ICO 与创世分配 | 多次第三方审计；未发现公开形式化验证 |
| Mochimo | WOTS+ | GPU PoW 于 2026-10-11 结束；转 PoS，快照时代码/验证者未公开 | 无 ICO，但有创世 instamine | 早期 WOTS 评审；未发现形式化验证 |
| Abelian | 自研格构造，非 FIPS 原版 | PoW 主网自 2022 年；双算法挖矿 | 快照研究称创世预挖约 9.14% | 未发现核心 PQ 环构造的公开第三方审计 |
| Cellframe | 默认前标准化 Dilithium 参数；其他方案可选 | PoS+BFT 主网；快照时多数流通 CELL 在经典代币轨道 | 团队/顾问分配 | 第三方审计证据有限；未发现形式化验证 |
| QANplatform | 经 XLINK 绑定 ML-DSA-65 | 快照时无公开主网；代币在经典轨道交易 | 先发代币、后建公开链 | 组件审计；集成系统审计快照时刚开始 |

两个排名都保留：

- **按已交付现实，Quring 最后：**别人已有网络、测试网、代币、用户或审计，
  Quring 还没有。
- **按设计完整度与形式化验证尝试，Quring 目标第一：**预承诺双算法、
  写明的迁移/冻结协议、公平发射门、双实现、机器检查子模型/分解引理。
  在独立评审与公开测试网验证前，这只是纸面主张。

## 架构一览

```mermaid
flowchart LR
    Wallet["钱包<br/>热 ML-DSA-65 + 冷 SLH-DSA<br/>0x04 双钥默认"]
    Node["Python 节点<br/>共识 / UTXO / 内存池<br/>官方指纹启动自检"]
    Go["Go 实现<br/>库/协议交叉核对<br/>尚无完整节点二进制"]
    Miner["Ethash 矿工<br/>GPU PoW<br/>不抗量子"]
    Peers["对等节点<br/>TLS 1.3 + X25519MLKEM768<br/>ML-DSA-65 原始公钥"]
    Migration["§15 迁移<br/>OP_ANNOUNCE / OP_WITHDRAW<br/>OP_REVOKE / R-FREEZE"]
    Formal["形式化模型<br/>Tamarin 子模型<br/>D1/D3/D4 限定状态"]

    Wallet --> Node
    Miner --> Node
    Node <--> Peers
    Node --> Migration
    Go -. 共享夹具 .-> Node
    Formal -. 评审证据 .-> Node
```

## 已实测或本地跑通的内容

- **钱包密码学：**liboqs 0.16.0，MVP 钱包套件 72 项 PASS / 0 FAIL。
  SLH-DSA-SHAKE-192s 签名实测 16,224 B。x86-64 服务器 CPU 经 Python 层
  基准：ML-DSA-65 验签 6,326/s、签名 2,815/s；SLH-DSA-SHAKE-192s
  验签 391/s、签名约 0.3/s。
- **挖矿：**4× datacenter-class GPU 完整 Ethash hashimoto 实测约 **143.3 MH/s**
  （单卡约 34.7 MH/s）。这是本地测量，不是全网算力主张。
- **双实现：**2026-12-12 本地全量运行中，Python 隔离副本
  **654 passed / 13 skipped**，Go **462 个顶层测试**。共享夹具交叉核对
  D-1 为 9/9。Python↔Go 实时 P2P 链同步仍**未验证**。
- **本地网络：**私有双节点 regtest/简单测试网已端到端跑通 TLS 对等会话、
  种子 pin、分叉重组、转账、重启回放，以及压缩高度 regtest 上的本地
  §15 迁移演练。这些都不是公开测试网。
- **形式化验证：**D1 已在原 dedup 模型验证；D3 已在约简模型验证并有
  人工等价论证；D4 已验证。D2 与修正后 D5 仍**未验证**；完整 H6
  **未验证**；人工论证已写但未独立评审。R1 下 H6 验收须分解证明 +
  人工论证 + 独立评审三腿齐全。A-2 **未通过**。
- **记分卡：**纸面/设计 **51/120**，仅计已实现 **24/120**，目标
  108/120。差距正是公开评审的原因。

## 尚未证明的内容

- 整链判定**未证明抗量子**。尚无独立密码分析、无付费独立审计；首位
  外部实质评审者于 2026-12-15 到来（见上「评审进展」），这是开始，
  不是审计。
- 无公开测试网、公开种子、域名、独立运营者、官方创世、主网或创世日期。
- ML-DSA 被攻破后，未承诺 `0x01` 资金无法安全迁移；R-FREEZE 会在
  `H_end` 后冻结。评审者应质疑这是否是最不坏的规则。
- L3 快速通道 quorum 由参考客户端/公开评审流程执行，不由链上共识强制。
- 发布密钥持有人分离为 0/2。双签只能阻止单钥单独行动，不能阻止同一人
  持有两把钥匙。
- LWMA 难度：评审发现的极限环/振荡根因已由 v7.25 mean-target 公式
  （F322，仿真复现成立）在纸面修复；但 S-A/S-C Monte Carlo 须以新规则
  重跑，假时间戳问题不由此解决，测试网实测仍欠。
- Go 是库/协议实现，不是完整可运行节点。Python↔Go P2P 同步、公网/NAT、
  敌对对等节点压力、长稳运行、测试网真实难度挖矿均未验证。
- 生产钱包已在本地实现，但助记词 KDF 参数仍须草案澄清与收尾测试。

最高价值开放问题见 [`REVIEW-QUESTIONS.md`](REVIEW-QUESTIONS.md)。

## 核对本发布包

运行下载副本的代码前先核对：

```bash
python3 scripts/verify-release.py
sha256sum -c SHA256SUMS
```

`verify-release.py` 只用 Python 标准库。它检查清单内每个文件、拒绝未列入
清单的发布文件、核对
[`docs/provenance/FINGERPRINTS.md`](docs/provenance/FINGERPRINTS.md) 中的
官方常量与记录哈希，并检查 base64 OpenTimestamps 证明副本。清单无法列入
自身哈希，指纹页又记录清单哈希，因此这些自引用存证文件改为交叉核对而非
列入清单；脚本写明了确切排除项。

OpenTimestamps 证明在 `docs/provenance/`。装有 OpenTimestamps 客户端时：

```bash
ots verify docs/provenance/qac-pow-gpu-design-v7.24-draft.md.ots \
  -f docs/design/qac-pow-gpu-design-v7.24-draft.md
ots verify docs/provenance/SHA256SUMS.ots -f SHA256SUMS
```

若传输副本省略了二进制 `.ots` 文件，先解码随附 base64 副本，例如：

```bash
base64 -d docs/provenance/SHA256SUMS.ots.b64 > /tmp/SHA256SUMS.ots
ots verify /tmp/SHA256SUMS.ots -f SHA256SUMS
```

刚提交的 OpenTimestamps 证明可能先只有日历服务器见证、仍待比特币确认；
之后可用 `ots upgrade` 补全。时间戳证明哈希先行存在，不证明设计正确、
安全或受法律保护。

## 本地双节点 regtest

前置条件：Python >= 3.12、liboqs 0.16.0 / `liboqs-python==0.16.0.2`，
以及支持 ML-DSA-65、X25519MLKEM768、RFC 7250 原始公钥和 oqs-provider
的 OpenSSL 3.5.10。`QAM_OPENSSL35` 是工程代号留下的历史环境变量名。

```bash
python3 scripts/verify-release.py
cd implementations/python
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export QAM_OPENSSL35=/opt/openssl-3.5.10   # 换成你的安装前缀
bash qam_node/p2p/_tls_c/build.sh
bash scripts/run_tests.sh
```

终端 A（仅本地 regtest；低难度，永不作公开网络）：

```bash
.venv/bin/python -m qam_node --network regtest --datadir ./data-a --mine
```

终端 B（把占位符换成节点 A 日志里的 `node_id`；不带 pin 的本地种子可用，
但会打印 `UNPINNED SEED` 警告）：

```bash
.venv/bin/python -m qam_node --network regtest --datadir ./data-b \
  --port 31417 --rpc-port 31418 \
  --seed 127.0.0.1:31415@node_id=<64-hex-node-id>
```

节点启动时，只有网络指纹、chain ID 与确定性本地创世都与官方常量一致，
才打印 `official identity check: PASS`；它拒绝主网身份。本地创世零支付
输出，不是官方公开测试网创世。RPC 无认证，必须只绑 `127.0.0.1`。
datadir 里的节点/矿工私钥是 mode 600 明文文件，仅限**测试网**。

Go 目前是库/协议实现与测试，不是完整可运行节点二进制：

```bash
cd implementations/go
OQS_ROOT=/opt/liboqs QAM_OPENSSL35=/opt/openssl-3.5.10 ./scripts/build.sh test
```

二进制 Go 交叉核对夹具 `py-node.db` 故意不随本评审树发布。运行需要它的
Go cross-read 测试前，用 Python 环境重新生成：

```bash
cd implementations/go
../python/.venv/bin/python scripts/gen_d1_fixtures.py
```

该命令重新生成 D-1 golden 夹具与 `py-node.db`；数据库是本地测试产物，
已被 git 忽略。

## 公平发射规则与门槛

- 创始人 0% 自留、无预挖、创世 coinbase 零支付输出。
- 总量 20,999,996.954 QUR；初始奖励 2.5 QUR/块；每 4,200,000 块减半；
  30 秒目标出块；2 MB 上限。
- 创始人算力上限（10% → 5% → 2% → 1%）是公开约定，**不是**共识规则，
  不得描述为链上可强制执行。
- 现行门槛未满足前不得公告创世：公开评审、28 天公开测试网、独立的人/
  运营者、H6/A-2 验收腿。常引用的“公开测试网启动后 37 天”只是这些规则
  下的下界，不是预测或承诺。
- 发布本仓库不等于发币，也不等于启动公开测试网。

## 路线图（不承诺上线）

1. **公开评审：**独立密码分析/设计评审，重点 §15 迁移、R-FREEZE、LWMA、
   时间戳规则与 H6 人工论证。
2. **补形式化缺口：**D2/修正后 D5 或评审者接受的等价物，并至少一份真正
   独立的书面评审。
3. **实现加固：**补完整 Go 节点或等价第二实现，验证 Python↔Go P2P 同步，
   做敌对对等节点与长稳测试、钱包收尾测试。
4. **公开测试网：**公开种子/运营者、公告测试网创世、至少 28 天公开运行
   与迁移演练。
5. **过门后才决定创世：**门槛不过，诚实结果是继续修或停下，不是照样上线。

## 常见问题

**现在有能买或挖来赚钱的 QUR 吗？**没有。无已发行币、无主网、无公开
测试网。本地 regtest 币只是测试产物，无货币价值。

**Quring 抗量子吗？**签名设计使用标准化后量子算法，但整链判定未证明
抗量子，Ethash 挖矿不抗量子。

**为什么代码里还留 `QAM` 字符串？**它们是历史协议域分隔符。改掉会改变
指纹并破坏设计自身的身份常量。公开项目名是 Quring；`QAM` 是内部代号，
不是第二种资产。

**Grover 能加速挖矿，为什么还用 Ethash？**因为设计选择原样借用成熟 GPU
PoW，而不是自创挖矿算法。代价写明：除难度调整与经济安全外，挖矿无量子
防御。

**为什么默认只有约 3 TPS？**因为默认地址要求两个大体积后量子签名。
草案选择双算法承诺而非吞吐，并写明代价。

**我能帮什么？**评审设计、复算争议数字、攻击迁移与难度规则、跑本地
测试，并以文件/章节/行号引用提 issue。不要贴私钥、助记词、凭证或个人
数据。

## 仓库布局

```text
README.md / README.zh-CN.md        英文与中文入口
ABSTRACT.md / ABSTRACT.zh-CN.md    英文与中文摘要
REVIEW-QUESTIONS.md                最高价值开放问题
SHA256SUMS                         发布文件哈希
scripts/verify-release.py          仅标准库的发布包核对脚本
ACKNOWLEDGEMENTS.md / PIONEERS.md  创世致谢名单 / 先驱者荣誉墙
docs/design/                       设计草案 v7.24、v7.25、v7.26 与 v7.27（中文）
docs/difficulty-review6-*           F322 复现报告、结果与仿真脚本
docs/review-package-v7.24.md       评审包索引与状态
docs/formal/                       H6 人工论证、模型、证明状态
docs/provenance/                   指纹与 OpenTimestamps 证明
implementations/python/            Python 节点、钱包、测试
implementations/go/                Go 库/协议实现
LICENSE                            代码 Apache-2.0
LICENSE-DOCS.md                    文档 CC BY 4.0 说明
```

设计草案引用的历史内部报告文件名并非全部纳入本评审仓库。公开副本已
脱敏主机名与私有文件路径；实测值未改。

## 许可证

代码：Apache-2.0（`LICENSE`）。设计/文档文本：CC BY 4.0
（`LICENSE-DOCS.md`）。许可证允许复制与 fork；不授予商标权，也不使
fork 成为官方。署名应标明 Quring（量子图灵）并说明是否修改。无任何担保。
