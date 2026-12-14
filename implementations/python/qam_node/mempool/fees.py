"""费率与轮换溢价（F233 ③ mempool / 费率部分）——Stage 3 部分实现。

对应草案：v7.13 §2.1（费率示例：0.0064 QAM/笔；公告交易费示例约
0.0390 QAM，F192）、§15.2 T4（轮换 mempool 费率溢价的具体取法）。

**诚实标注**：T4 轮换费率溢价的具体取法草案明确写着“取决于轮换时
mempool 状况，无实测数据；须 mempool 实测后定（或定为‘按当时费率分布
上分位取’，分位值仍须实测）”（草案 :2697）。本模块不编造取值，
``rotation_fee_premium`` 在实测数据出来前保持占位（抛
``NotImplementedError``），调用方不得把它当作“溢价为 0”或任何数值。
"""

from __future__ import annotations

_STAGE3 = "Stage 3 implemented (lane 2): min_fee_rate only"


def min_fee_rate(min_fee_qunit: int, tx_size_bytes: int) -> int:
    """最低费率（qunit/字节）= 最低费用 / 交易尺寸（向下取整）。

    纯算术：``min_fee_qunit // tx_size_bytes``。``tx_size_bytes <= 0``
    或 ``min_fee_qunit < 0`` 时抛 ``ValueError``（尺寸为 0 的交易不
    存在，负费用无意义）。
    """
    if tx_size_bytes <= 0:
        raise ValueError("tx_size_bytes must be > 0")
    if min_fee_qunit < 0:
        raise ValueError("min_fee_qunit must be >= 0")
    return min_fee_qunit // tx_size_bytes


def rotation_fee_premium(fee_rate_distribution: list[int]) -> int:
    """轮换费率溢价（T4）：轮换交易须比当时 mempool 费率分布高出多少。

    **未定：无实测数据。** 草案 :2697 明确须 mempool 实测后定；
    候选方案“按当时费率分布上分位取”，分位值仍须实测。
    在实测前本函数保持占位，不得返回编造的数值。
    """
    raise NotImplementedError(
        "STAGE-3: mempool.fees.rotation_fee_premium (T4: no measurement "
        "data yet — see draft :2697)"
    )
