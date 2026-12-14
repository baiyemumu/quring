"""QAM 最小节点（F233）——第三阶段已完成（两 lane 均已交付，2026-12-08）。

状态：**八模块全部实现**（仍有明确标注的未实现子项，见下）。已实现：
``consensus``（头/交易/Ethash 纯 Python 参考/R-FREEZE + Ethash C 边界）、
``validation``（整块/币基 + 数据输出验签 + 0x08 注册表）、``difficulty``
（LWMA/Monte Carlo）、``crypto``（liboqs 密码层）、``p2p``（发现/gossip/
重放/NODEID 去重 + loopback 测试传输）、``mempool``（准入/逐出/费率算术）、
``sync``（IBD/迟到节点判定）、``utxo``（内存集 + 剪枝否决）、``reorg``
（检测 + 120 块告警 + 人工复核登记）。全量测试 331 项通过（见
TEST-REPORT.md 第三阶段章节）。仍为占位/未实现：``mempool.fees.
rotation_fee_premium``（T4：无实测数据，草案 :2697）、UTXO 持久化后端、
Ethash C 完整 DAG/CUDA 路径、TLS 生产传输、DNS 种子/DHT、状态根比对、
完整 IBD → UTXO 接线。

§15 迁移实现仍为 0%（公告上链全流程、L2/L3 状态机、测试网演练未建）；
整条链抗量子仍判“未证明”（见草案 v7.13 文首结论）。

MVP 原型（``prototype code (not included)`` 的钱包 / 矿工 / 握手）**不是参考实现**，
不得把原型写成“参考实现已存在”。

设计来源：``../qac-pow-gpu-design-v7.13-draft.md``（v7.13 草案，
3,138 行，md5 ``9ae0ace2f277f6620403960469ea2db6``）。
"""

from qam_node import config as config

__all__ = ["config"]
__version__ = "0.4.0+stage4"  # 与 pyproject.toml 一致（PEP 440 本地段；原 "0.4.0-stage4" 非法，见 F250）
