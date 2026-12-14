"""金额解析、选币、交易构造与签名（纯函数为主，不碰网络）。

费用：required_fee = 100_000 + size_bytes * 100 qunit
（consensus/transaction.py）。金额是定宽 uint64le 编码，所以交易尺寸
只取决于输入个数/类型与输出个数，与金额数值无关——签名前就能用
占位签名（长度与真签名相同）算出精确费用，不需要迭代试错。

选币策略（写明，不冒充最优）：大额优先（金额降序，同额按
txid/index 定序），逐个加输入直到够付「金额 + 费用」为止。
不做子集最优搜索，可能多花一点费用或多用一个输入，测试网可接受。

找零规则：
  * 找零 > 0：加一个找零输出（回自己同类型同 digest），费用 = 带找零
    输出的 required fee，恰好付 required fee。
  * 选中的输入总额恰好 = 金额 + 无找零 required fee：不加找零输出。
  * 总额在「金额 + 无找零费用」与「金额 + 带找零费用」之间（含恰好
    等于后者、找零算出来为 0 的情形）：不加找零输出，差额全部当
    费用付掉（比 required fee 最多多付一个输出的费用 4_100 qunit），
    避免造出 0 金额或负找零的输出。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    required_fee_qunit,
)
from qam_node.crypto import address as _address
from qam_node.crypto import keys as _keys

from .errors import WalletError
from .keyfile import TYPE_DUAL, TYPE_HOT, WalletKeys, WalletPublic

QUNIT_PER_QAM = 100_000_000
# 收款类型：地址字符串不带类型字节，须发送方另行指定。
# 钱包自己只建 1/4，但允许给 2（冷 SLH）/7（热 SLH）地址付款。
PAYABLE_TYPES = (0x01, 0x02, 0x04, 0x07)

_AMOUNT_RE = re.compile(r"^(?:\d+(?:\.\d{1,8})?|\.\d{1,8})$")


def parse_amount_qam(text: str) -> int:
    """十进制 QAM 字符串 -> qunit 整数（精确转换，绝不用 float）。

    最多 8 位小数；拒绝负数、科学计数法、千分位逗号、空格、空串。
    返回 0 是合法解析结果，是否允许发 0 由调用方决定（send 拒绝）。
    """
    if not isinstance(text, str) or not _AMOUNT_RE.match(text):
        raise WalletError(
            f"金额格式不对：{text!r}。应为十进制数、最多 8 位小数，"
            "例如 1、1.5、0.00000001（不接受负数/科学计数法/逗号）。")
    whole, dot, frac = text.partition(".")
    whole_qunit = int(whole) * QUNIT_PER_QAM if whole else 0
    frac_qunit = int(frac.ljust(8, "0")) if dot else 0
    qunit = whole_qunit + frac_qunit
    if qunit >= 1 << 64:
        raise WalletError(f"金额太大：{text!r} 超出 uint64 qunit 范围。")
    return qunit


def format_qam(qunit: int) -> str:
    """qunit 整数 -> 十进制 QAM 字符串（去掉尾零，整数不带小数点）。"""
    if qunit < 0:
        return "-" + format_qam(-qunit)
    whole, frac = divmod(qunit, QUNIT_PER_QAM)
    if frac == 0:
        return str(whole)
    return f"{whole}.{frac:08d}".rstrip("0")


@dataclass(frozen=True)
class Utxo:
    txid: bytes          # 32 字节
    index: int
    amount_qunit: int
    height: int | None = None


def utxo_from_rpc(entry: Mapping) -> Utxo:
    """节点 listunspent 的一条记录 -> Utxo，字段不对时人话报错。"""
    try:
        txid = bytes.fromhex(entry["txid"])
        index = int(entry["index"])
        amount = int(entry["amount_qunit"])
        height = entry.get("height")
        height = int(height) if height is not None else None
    except (KeyError, TypeError, ValueError) as e:
        raise WalletError(f"节点返回的 UTXO 记录格式不对：{entry!r}（{e}）")
    if len(txid) != 32 or index < 0 or amount < 0:
        raise WalletError(f"节点返回的 UTXO 记录数值不对：{entry!r}")
    return Utxo(txid, index, amount, height)


@dataclass(frozen=True)
class Selection:
    selected: tuple[Utxo, ...]
    total_qunit: int
    fee_qunit: int
    change_qunit: int    # 0 表示不加找零输出


def select_coins(utxos: Sequence[Utxo], amount_qunit: int,
                 fee_for: Callable[[int, int], int]) -> Selection:
    """大额优先选币。fee_for(n_inputs, n_outputs) -> required fee qunit。

    找零规则见模块 docstring。余额不足抛 WalletError（写明差多少）。
    """
    if amount_qunit <= 0:
        raise WalletError("发送金额必须大于 0。")
    ordered = sorted(utxos, key=lambda u: (-u.amount_qunit, u.txid, u.index))
    selected: list[Utxo] = []
    total = 0
    for utxo in ordered:
        selected.append(utxo)
        total += utxo.amount_qunit
        fee_no_change = fee_for(len(selected), 1)
        if total < amount_qunit + fee_no_change:
            continue
        fee_with_change = fee_for(len(selected), 2)
        change = total - amount_qunit - fee_with_change
        if change > 0:
            return Selection(tuple(selected), total, fee_with_change, change)
        # 找零 <= 0（含恰好为 0）：不加找零输出，差额全部当费用。
        return Selection(tuple(selected), total, total - amount_qunit, 0)
    available = sum(u.amount_qunit for u in ordered)
    fee_all = fee_for(max(len(ordered), 1), 1)
    shortfall = amount_qunit + fee_all - available
    raise WalletError(
        f"余额不足：可用 {format_qam(available)} QAM（{available} qunit，"
        f"{len(ordered)} 个 UTXO），要发 {format_qam(amount_qunit)} QAM "
        f"加费用约 {format_qam(fee_all)} QAM，还差约 "
        f"{format_qam(max(shortfall, 0))} QAM。没有发出任何交易。")


def _dummy_signatures(wallet_type: int) -> tuple[bytes, ...]:
    """与真签名同长度的占位签名，只用来在签名前算精确尺寸/费用。"""
    if wallet_type == TYPE_DUAL:
        return (bytes(_keys.SIG_LEN[_keys.ALG_ML_DSA_65]),
                bytes(_keys.SIG_LEN[_keys.ALG_SLH_DSA_SHAKE_192S]))
    return (bytes(_keys.SIG_LEN[_keys.ALG_ML_DSA_65]),)


def fee_estimator(public: WalletPublic) -> Callable[[int, int], int]:
    """给 select_coins 用的费用函数：构造同形状的占位交易算 required fee。

    尺寸只取决于输入个数/钱包类型与输出个数（金额定宽、签名定长、
    支付输出定长 41 字节），所以占位交易算出的费用就是最终费用。
    """
    dummy_sigs = _dummy_signatures(public.wallet_type)

    def fee_for(n_inputs: int, n_outputs: int) -> int:
        inputs = tuple(
            TxInput(bytes(32), 0, b"", public.wallet_type,
                    public.pubkeys, dummy_sigs)
            for _ in range(n_inputs))
        outputs = tuple(
            TxOutput(0x01, 0, bytes(32)) for _ in range(n_outputs))
        return required_fee_qunit(Transaction(1, inputs, outputs))

    return fee_for


def parse_recipient(address_str: str, to_type: int) -> bytes:
    """校验收款地址与类型，返回 32 字节 digest。"""
    if to_type not in PAYABLE_TYPES:
        raise WalletError(
            f"收款类型不对：{to_type}（只支持 1/2/4/7）。"
            "地址字符串不带类型，必须跟收款人确认他的地址类型再填。")
    digest = _address.digest_to_bytes(address_str.strip())
    if digest is None:
        raise WalletError(
            f"收款地址非法：{address_str!r}。应为 qm11 开头的 Bech32m 地址，"
            "检查有没有抄错/漏字。没有发出任何交易。")
    return digest


@dataclass(frozen=True)
class BuiltTx:
    tx: Transaction
    fee_qunit: int
    change_qunit: int
    total_in_qunit: int


def build_and_sign(wallet_keys: WalletKeys, selection: Selection,
                   to_digest: bytes, to_type: int, amount_qunit: int,
                   chain_fingerprint: bytes) -> BuiltTx:
    """构造并签名一笔付款交易（收款输出 + 可选找零输出）。

    先用空签名组交易算 tx_body（body 不含 witness，签名不改变 body），
    再逐输入签名填回。chain_fingerprint 必须来自节点 getinfo，
    不许硬编码主网指纹。
    """
    if len(chain_fingerprint) != 32:
        raise WalletError(
            f"chain fingerprint 必须是 32 字节，实际 {len(chain_fingerprint)} 字节"
            "（应从节点 getinfo 的 fingerprint_hex 取）。")
    if len(to_digest) != 32:
        raise WalletError("收款 digest 必须是 32 字节。")
    if to_type not in PAYABLE_TYPES:
        raise WalletError(f"收款类型不对：{to_type}（只支持 1/2/4/7）。")

    from qam_node.consensus.transaction import serialize_tx_body

    outputs = [TxOutput(to_type, amount_qunit, to_digest)]
    if selection.change_qunit > 0:
        outputs.append(TxOutput(wallet_keys.wallet_type,
                                selection.change_qunit, wallet_keys.digest))
    unsigned_inputs = tuple(
        TxInput(u.txid, u.index, b"", wallet_keys.wallet_type,
                wallet_keys.pubkeys, ())
        for u in selection.selected)
    unsigned = Transaction(1, unsigned_inputs, tuple(outputs))
    body = serialize_tx_body(unsigned)

    # 所有输入都是同一钱包、同一 tx_body，签名消息相同，所以只签一次、
    # 同一组签名填进每个输入即可（每个输入验的都是同一条消息）。
    # 这也省掉多输入时每输入一次的 SLH 签名（约数秒/次）。

    if wallet_keys.wallet_type == TYPE_HOT:
        msg = _keys.CTX_TX + b"\x00" + chain_fingerprint + body
        sigs = (_keys.sign(_keys.ALG_ML_DSA_65, wallet_keys.ml_sk,
                           msg, _keys.CTX_TX),)
        signed_inputs = tuple(
            TxInput(inp.prev_txid, inp.prev_index, b"", inp.addr_type,
                    inp.pubkeys, sigs)
            for inp in unsigned_inputs)
    elif wallet_keys.wallet_type == TYPE_DUAL:
        assert wallet_keys.slh_sk is not None
        m_dual = _keys.dual_message(chain_fingerprint, body)
        sigs = (
            _keys.sign(_keys.ALG_ML_DSA_65, wallet_keys.ml_sk,
                       m_dual, _keys.CTX_DUAL_TX),
            _keys.sign(_keys.ALG_SLH_DSA_SHAKE_192S, wallet_keys.slh_sk,
                       m_dual, _keys.CTX_DUAL_TX),
        )
        signed_inputs = tuple(
            TxInput(inp.prev_txid, inp.prev_index, b"", inp.addr_type,
                    inp.pubkeys, sigs)
            for inp in unsigned_inputs)
    else:  # pragma: no cover - derive_wallet_keys 已挡住
        raise WalletError(f"不支持的钱包类型 {wallet_keys.wallet_type}")

    tx = Transaction(1, signed_inputs, tuple(outputs))
    # 自检：费用账必须平，且不少于 required fee（找零折费用时可略高）。
    total_out = sum(o.amount_qunit for o in outputs)
    fee = selection.total_qunit - total_out
    if fee != selection.fee_qunit or fee < required_fee_qunit(tx):
        raise WalletError(
            "内部错误：构造出的交易费用账不平，已放弃发送（没有发出任何交易）。"
            f"fee={fee} selection_fee={selection.fee_qunit} "
            f"required={required_fee_qunit(tx)}")
    return BuiltTx(tx, fee, selection.change_qunit, selection.total_qunit)


def parse_recipient_typed(address_str: str,
                          to_type: int | None = None) -> tuple[bytes, int]:
    """收款地址解析（带类型优先）：返回 (digest, type)。

    - qm1u 统一地址（F280）：类型在编码内，按优先级
      0x04 > 0x07 > 0x02 > 0x01 选接收方；--to-type 若给出必须
      与选中类型一致，不一致拒绝（防填错类型烧币）。
    - 旧 qm11 地址（不带类型）：--to-type 必填，须与收款人确认；
      旧地址兼容策略见 crypto/address.py unified 节注释。
    """
    text = address_str.strip()
    recips = _address.parse_unified_address(text)
    if recips is not None:
        selected = _address.select_unified_recipient(recips)
        assert selected is not None
        sel_type, digest = selected
        if to_type is not None and to_type != sel_type:
            raise WalletError(
                f"--to-type {to_type} 与统一地址选中的收款类型 "
                f"{sel_type} 不一致，拒绝发送（填错类型币会烧掉）。"
                "去掉 --to-type 让钱包按地址内类型选，或与收款人核对。")
        return digest, sel_type
    if text.lower().startswith("qm1u"):
        raise WalletError(
            f"统一地址非法：{address_str!r}。应为 qm1u 开头的 Bech32m "
            "带类型地址，检查有没有抄错/漏字。没有发出任何交易。")
    if to_type is None:
        if _address.digest_to_bytes(text) is None:
            raise WalletError(
                f"收款地址非法：{address_str!r}。应为 qm1u 带类型统一"
                "地址或 qm11 旧地址，检查有没有抄错/漏字。"
                "没有发出任何交易。")
        raise WalletError(
            "这是旧格式地址（qm11…，不带类型）：必须用 --to-type 指定"
            "收款类型（1/2/4/7），并跟收款人确认。填错类型币可能"
            "发到谁都花不了的输出上且不可逆。")
    return parse_recipient(text, to_type), to_type
