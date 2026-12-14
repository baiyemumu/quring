"""UTXO 集（F233 ⑥ UTXO 集 / 索引与花费创建部分）——Stage 3 已实现。

对应草案：v7.13 §2.1（UTXO 模型：交易花费输入、创建输出）、
§15.6（0xB5 OP_REVOKE 输出不进 UTXO 集：无金额、不可花费，
节点不得将其编入 UTXO 集；F284）。

**后端选型（Stage 3 决定）**：内存 dict 后端。Stage 3 的目标是共识
逻辑正确（花费/创建/否决语义），不是生产持久化；LevelDB / SQLite
持久化是后阶段事项，本模块不冒充生产持久化——重启后内存集即丢
失，调用方不得把它当作落盘状态。``UtxoSet`` 只保证单进程内的
索引语义；并发写保护、多进程共享、落盘/重建均不在本阶段。
"""

from __future__ import annotations

from dataclasses import dataclass

# 0xB5 OP_REVOKE：数据输出，不进 UTXO 集（草案 §2.1，F284）。
TAG_REVOKE = 0xB5


@dataclass(frozen=True)
class Utxo:
    """一笔未花费输出：(txid, 输出序号) → 金额 + 输出类型 + 锁定脚本摘要。"""

    txid: bytes  # 32 字节
    index: int
    amount_qunit: int
    type_byte: int  # 输出首字节（0x01 / 0x04 / 0xC1 等；0xB5 不进集）
    owner_digest: bytes  # 地址摘要（草案 §2.2：SHA3-256(算法标识 ‖ 公钥)）


class UtxoSet:
    """UTXO 集：索引、花费、创建（内存 dict 后端，见模块 docstring）。

    键为 ``(txid, index)``。语义：
    - :meth:`lookup`：不存在返回 ``None``；
    - :meth:`spend`：不存在抛 ``KeyError``；
    - :meth:`create`：0xB5 输出抛 ``ValueError``（F284）；重复创建
      同一键抛 ``ValueError``。
    """

    def __init__(self) -> None:
        self._store: dict[tuple[bytes, int], Utxo] = {}

    def __len__(self) -> int:
        return len(self._store)

    def snapshot(self) -> dict[tuple[bytes, int], Utxo]:
        """全集快照（键 -> Utxo 的浅拷贝；Stage 4 接线用：落盘回滚语义
        的逐键比对、``spent_outputs`` 视图构造。返回的是拷贝，调用方
        改动它不影响集本身。"""
        return dict(self._store)

    def lookup(self, txid: bytes, index: int) -> Utxo | None:
        """按键查找一笔 UTXO；不存在返回 None。"""
        return self._store.get((txid, index))

    def spend(self, txid: bytes, index: int) -> None:
        """花费一笔 UTXO（从集中删除）。不存在时抛 KeyError。"""
        try:
            del self._store[(txid, index)]
        except KeyError:
            raise KeyError(
                f"UTXO not found: txid={txid.hex()} index={index}"
            ) from None

    def create(self, utxo: Utxo) -> None:
        """创建一笔 UTXO（写入集）。

        0xB5 输出不得调用本方法（数据输出不进 UTXO 集，F284）——
        传入即抛 ``ValueError``。重复创建同一键亦抛 ``ValueError``
        （调用方须先 :meth:`spend` 旧条目或先查 :meth:`lookup`）。
        """
        if len(utxo.txid) != 32:
            raise ValueError("utxo txid must be 32 bytes")
        if utxo.index < 0:
            raise ValueError("utxo index must be >= 0")
        if utxo.amount_qunit < 0:
            raise ValueError("utxo amount must be >= 0")
        if utxo.type_byte == TAG_REVOKE:
            raise ValueError(
                "0xB5 OP_REVOKE output must not enter the UTXO set (F284)"
            )
        key = (utxo.txid, utxo.index)
        if key in self._store:
            raise ValueError(
                f"UTXO already exists: txid={utxo.txid.hex()} "
                f"index={utxo.index}"
            )
        self._store[key] = utxo
