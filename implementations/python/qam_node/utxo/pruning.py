"""剪枝（F233 ⑥ UTXO 集 / 剪枝部分）——Stage 3 已实现。

对应草案：v7.13 F219（rotated set 不得被剪枝）、§15.6（剪枝不得丢弃
含 0xB5 输出的区块头与吊销记录——吊销状态是链的纯函数，重组时按新链重算）。

**硬规则**：剪枝实现必须先过两道否决检查——① rotated set 内的 UTXO
一律不得剪枝（F219）；② 含 0xB5 输出的区块头与吊销记录不得丢弃（§15.6）。
违反任一条的剪枝即为共识错误，不是性能问题。

**fail closed**：保护数据（rotated set 所在高度、含 0xB5 的高度、
各高度可剪枝字节数）由调用方经可选关键字参数传入；**任一保护数据
缺失时本函数抛 :class:`PruneRefusal`，不许在无法证明安全时剪枝**。
调用方须从链状态（rotated set 索引、区块扫描）算出这些集合再调用；
本函数不猜测、不默认“无保护数据”。
"""

from __future__ import annotations


class PruneRefusal(ValueError):
    """剪枝被否决：请求触及不得剪枝的数据（rotated set / 吊销记录），
    或保护数据缺失导致无法证明剪枝安全（fail closed）。"""


def prune(
    *,
    up_to_height: int,
    keep_rotated_set: bool = True,
    rotated_utxo_heights: set[int] | None = None,
    revoke_heights: set[int] | None = None,
    prunable_bytes_by_height: dict[int, int] | None = None,
) -> int:
    """剪枝高度 ``up_to_height`` 之前的可剪枝数据，返回剪掉的字节数。

    剪枝范围是高度 ``[0, up_to_height)``。调用方须同时传入：
    - ``rotated_utxo_heights``：rotated set 内 UTXO 所在的高度集合；
    - ``revoke_heights``：含 0xB5 输出的区块高度集合（区块头与吊销
      记录均不得丢弃，§15.6）；
    - ``prunable_bytes_by_height``：每高度可剪枝的字节数（调用方按
      本地存储布局算出；本函数只求和，不猜存储格式）。

    否决条件（任一即抛 :class:`PruneRefusal`，不剪任何字节）：
    1. ``keep_rotated_set`` 为 False（F219：rotated set 不得被剪枝）；
    2. 任一保护数据为 ``None``（fail closed：无法证明安全）；
    3. ``[0, up_to_height)`` 内任一高度属于 ``rotated_utxo_heights``
       或 ``revoke_heights``（剪枝请求触及不得剪枝的数据）。

    通过否决检查后，返回 ``sum(prunable_bytes_by_height[h] for h in
    [0, up_to_height))``（缺失高度按 0 字节计）。本函数不实际删数据——
    物理删除由调用方在拿到字节数后按本地存储执行；“返回字节数”与
    “删数据”是两步，调用方不得把返回值当作“已删除”。
    """
    if up_to_height < 0:
        raise ValueError("up_to_height must be >= 0")
    if not keep_rotated_set:
        raise PruneRefusal(
            "pruning refused: keep_rotated_set=False, rotated set must "
            "never be pruned (F219)"
        )
    missing = [
        name
        for name, value in (
            ("rotated_utxo_heights", rotated_utxo_heights),
            ("revoke_heights", revoke_heights),
            ("prunable_bytes_by_height", prunable_bytes_by_height),
        )
        if value is None
    ]
    if missing:
        raise PruneRefusal(
            "pruning refused: protection data missing (fail closed): "
            + ", ".join(missing)
        )
    assert rotated_utxo_heights is not None  # narrowed by the check above
    assert revoke_heights is not None
    assert prunable_bytes_by_height is not None
    protected = (rotated_utxo_heights | revoke_heights) & set(
        range(up_to_height)
    )
    if protected:
        raise PruneRefusal(
            "pruning refused: requested range touches protected heights "
            f"(rotated set / 0xB5 records): {sorted(protected)}"
        )
    return sum(
        prunable_bytes_by_height.get(h, 0) for h in range(up_to_height)
    )
