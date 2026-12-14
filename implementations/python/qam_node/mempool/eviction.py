"""逐出策略（F233 ③ mempool / 逐出部分）——Stage 3 已实现。

对应草案：v7.13 D-1 八模块第 ③ 项（mempool：逐出策略）。

策略：池内总字节数 > 上限时，按费率从低到高逐出，直至 ≤ 上限。
并列费率时按 txid 升序确定性排序——**这是本地策略，不是共识**：
草案未定逐出顺序的 tie-break，两个节点对同费率交易的逐出顺序
可以不同，不导致链分叉（mempool 内容本来就不是共识状态）。

**副作用**：本函数原地更新传入的 ``pool`` 列表（删掉被逐出的交易），
并返回被逐出的交易列表（按逐出顺序）。调用方负责向对端通告/丢弃。

费率来源：调用方应注入 ``fee_rate_of``（``tx -> qunit/字节`` 的实际
费率，一般由 UTXO 输入金额算出）；未注入时回退到共识最低费率
``required_fee_qunit(tx) // tx_size_bytes(tx)``（= 100 + 100000/size，
随尺寸单调递减）排序——回退值是“该笔交易至少须付的费率”，不是实
际费率，调用方须在报告/日志中区分两者，不得把回退排序说成按实际
费率排序。
"""

from __future__ import annotations

from typing import Callable

from qam_node.consensus.transaction import (
    Transaction,
    required_fee_qunit,
    tx_size_bytes,
)


def _default_fee_rate(tx: Transaction) -> int:
    """回退费率：共识最低费率（见模块 docstring），非实际费率。"""
    return required_fee_qunit(tx) // tx_size_bytes(tx)


def evict(
    pool: list[Transaction],
    *,
    max_pool_bytes: int,
    fee_rate_of: Callable[[Transaction], int] | None = None,
) -> list[Transaction]:
    """逐出策略：池超限时按费率从低到高逐出，直至池内字节数 ≤ 上限。

    返回被逐出的交易列表（逐出顺序：费率升序，同费率 txid 升序）。
    **原地更新**传入的 ``pool`` 列表（被逐出的交易从中删除）。
    池已在上限内时返回空列表、不改动池。单笔交易本身大于上限时也
    会被逐出（池最终为空）。
    """
    if max_pool_bytes < 0:
        raise ValueError("max_pool_bytes must be >= 0")
    rate_of = fee_rate_of if fee_rate_of is not None else _default_fee_rate
    total = sum(tx_size_bytes(tx) for tx in pool)
    if total <= max_pool_bytes:
        return []
    ordered = sorted(pool, key=lambda tx: (rate_of(tx), tx.txid))
    evicted: list[Transaction] = []
    for tx in ordered:
        if total <= max_pool_bytes:
            break
        pool.remove(tx)
        evicted.append(tx)
        total -= tx_size_bytes(tx)
    return evicted
