"""交易准入（F233 ③ mempool / 准入部分）——Stage 3 已实现。

对应草案：v7.13 §2.1（费用与交易结构）、D-3 ④（mempool 准入规则一致：
费率、尺寸、双签格式——双客户端对照项）、§15.2（轮换 mempool 窗口协议
不能关闭，先确认者胜，F220）。

检查顺序：费用（费率 ≥ 下限）→ 尺寸（≤ 上限）→ 双花检查（与 UTXO 集 /
已入池交易比对）。本函数**不做签名验证**——签名属于共识交易验证
（:func:`qam_node.consensus.transaction.verify_transaction`）；准入只
管 mempool 政策（费率/尺寸/双花）。

**诚实标注**：费用与双花检查依赖外部状态（输入金额、UTXO 集、池内
交易），由调用方经可选关键字参数注入；未注入时对应检查**不做**，
结果的 ``fee_checked`` / ``double_spend_checked`` 保持 ``False`` 且
``reason`` 写明哪项未做——绝不把未做的检查写成已通过。调用方在生产
路径上须注入全部三项，否则等于放行未验费用的交易。
"""

from __future__ import annotations

from dataclasses import dataclass

from qam_node.consensus.transaction import (
    PAYMENT_TYPES,
    Transaction,
    tx_size_bytes,
)

_STAGE3 = "Stage 3 implemented (lane 2)"


@dataclass(frozen=True)
class AdmissionResult:
    """准入判定结果。拒绝时 ``reason`` 须指明违反的准入规则。

    ``fee_checked`` / ``double_spend_checked`` 为 False 时表示对应检查
    因缺少注入数据而**未做**（见模块 docstring）；此时 ``reason`` 载明
    未做项，调用方不得把该结果读成“两项检查均已通过”。
    """

    admitted: bool
    reason: str = ""
    fee_rate_qunit_per_byte: int = 0
    fee_checked: bool = False
    double_spend_checked: bool = False


def _payment_output_sum(tx: Transaction) -> int:
    return sum(
        o.amount_qunit for o in tx.outputs if o.type_byte in PAYMENT_TYPES
    )


def admit(
    tx: Transaction,
    *,
    min_fee_rate_qunit_per_byte: int,
    max_tx_size_bytes: int,
    utxo_set=None,
    pool_txs: list[Transaction] | None = None,
    input_amounts: tuple[int, ...] | None = None,
) -> AdmissionResult:
    """交易准入：费用（费率 ≥ 下限）→ 尺寸（≤ 上限）→ 双花检查。

    参数：
    - ``utxo_set``：:class:`qam_node.utxo.set.UtxoSet`（可选）。注入时
      用于取输入金额（算实际费用）与查输入是否存在；未注入时费用与
      UTXO 侧双花检查均标注未做。
    - ``pool_txs``：已入池交易列表（可选）。注入时做池内双花检查：
      先确认者胜（F220）——池内已有交易花了同一输入，后来者拒收。
    - ``input_amounts``：与输入一一对应的金额元组（可选）。注入时
      用它算费用（优先级高于 ``utxo_set`` 的查表）；与 ``utxo_set``
      同时注入时仍用它算费，但 UTXO 存在性照常查。

    币基形交易（零 prev_txid + 0xFFFFFFFF 输入）直接拒收——币基不进
    mempool。交易结构本身的合法性（签名、输出 sum type）不在此检查，
    由 :func:`qam_node.consensus.transaction.verify_transaction` 负责。
    """
    notes: list[str] = []

    def reject(reason: str, **flags) -> AdmissionResult:
        return AdmissionResult(False, reason, **flags)

    # --- 结构前置：币基不进 mempool；序列化失败即拒收 ---------------
    if tx.inputs and tx.inputs[0].prev_txid == bytes(32) and \
            tx.inputs[0].prev_index == 0xFFFFFFFF:
        return reject("coinbase transaction not admitted to mempool")
    try:
        size = tx_size_bytes(tx)
    except ValueError as e:
        return reject(f"transaction serialization failed: {e}")
    if size <= 0:  # pragma: no cover - defensive; tx with i/o is > 0
        return reject("transaction size must be > 0")

    # --- ① 费用：费率 = (输入金额和 - 支付输出和) // 尺寸 -----------
    fee_checked = False
    fee_rate = 0
    amounts: tuple[int, ...] | None = None
    if input_amounts is not None:
        if len(input_amounts) != len(tx.inputs):
            return reject(
                "input_amounts length "
                f"{len(input_amounts)} != input count {len(tx.inputs)}"
            )
        amounts = input_amounts
    elif utxo_set is not None:
        looked_up: list[int] = []
        for inp in tx.inputs:
            utxo = utxo_set.lookup(inp.prev_txid, inp.prev_index)
            if utxo is None:
                return reject(
                    "input "
                    f"({inp.prev_txid.hex()[:16]}.., {inp.prev_index}) "
                    "not in UTXO set"
                )
            looked_up.append(utxo.amount_qunit)
        amounts = tuple(looked_up)
    if amounts is not None:
        fee = sum(amounts) - _payment_output_sum(tx)
        if fee < 0:
            return reject(
                f"fee negative: inputs {sum(amounts)} < payment outputs "
                f"{_payment_output_sum(tx)}"
            )
        fee_rate = fee // size
        fee_checked = True
        if fee_rate < min_fee_rate_qunit_per_byte:
            return reject(
                f"fee rate {fee_rate} qunit/B < minimum "
                f"{min_fee_rate_qunit_per_byte} qunit/B "
                f"(fee {fee} qunit, size {size} B)",
                fee_rate_qunit_per_byte=fee_rate,
                fee_checked=True,
            )
    else:
        notes.append(
            "fee check skipped (no input_amounts / no UTXO set injected)"
        )

    # --- ② 尺寸 ------------------------------------------------------
    if size > max_tx_size_bytes:
        return reject(
            f"transaction size {size} B > maximum {max_tx_size_bytes} B",
            fee_rate_qunit_per_byte=fee_rate,
            fee_checked=fee_checked,
        )

    # --- ③ 双花检查 --------------------------------------------------
    # UTXO 侧：输入必须存在（若费用步已用 utxo_set 查过，不重复报错）。
    utxo_checked = False
    if utxo_set is not None:
        utxo_checked = True
        if amounts is None or input_amounts is not None:
            # amounts 来自 input_amounts 时，存在性尚未查过，在此补查。
            for inp in tx.inputs:
                if utxo_set.lookup(inp.prev_txid, inp.prev_index) is None:
                    return reject(
                        "input "
                        f"({inp.prev_txid.hex()[:16]}.., "
                        f"{inp.prev_index}) not in UTXO set",
                        fee_rate_qunit_per_byte=fee_rate,
                        fee_checked=fee_checked,
                    )
    # 池内：先确认者胜（F220）——同一输入已被池内交易花，后来者拒收。
    pool_checked = False
    if pool_txs is not None:
        pool_checked = True
        spent: dict[tuple[bytes, int], bytes] = {}
        for pooled in pool_txs:
            for pin in pooled.inputs:
                spent.setdefault(
                    (pin.prev_txid, pin.prev_index), pooled.txid)
        for inp in tx.inputs:
            key = (inp.prev_txid, inp.prev_index)
            if key in spent:
                return reject(
                    "double-spend: input "
                    f"({inp.prev_txid.hex()[:16]}.., {inp.prev_index}) "
                    "already spent by pooled tx "
                    f"{spent[key].hex()[:16]}.. (first-confirmed-wins, "
                    "F220)",
                    fee_rate_qunit_per_byte=fee_rate,
                    fee_checked=fee_checked,
                )
    double_spend_checked = utxo_checked or pool_checked
    if not utxo_checked:
        notes.append("UTXO double-spend check skipped (no utxo_set)")
    if not pool_checked:
        notes.append("pool double-spend check skipped (no pool_txs)")

    return AdmissionResult(
        True, "; ".join(notes), fee_rate, fee_checked, double_spend_checked,
    )
