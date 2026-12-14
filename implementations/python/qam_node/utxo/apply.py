"""区块落盘与回滚：IBD → UTXO 接线、validate_block 接 UtxoSet
（F233 第四阶段 ① 号 lane，接线 lane）。

对应草案：v7.14 §2.1（UTXO 模型、数据输出不进集、费用守恒）、
§2.1 H-HEIGHT / TARGET-CHECK、§15.2（R-FREEZE、每块至多 16 个公告类
输出）、§14.4（重组只告警不拦截）、§15.2 R-FREEZE 重组回滚
（冻结集合是 (链, H_end) 的纯函数）。

====================================================================
落盘 / 回滚语义规则（先写清规则，再写代码；以下规则是本模块的
实现依据，规则本身不在草案正文里逐字出现时均已标注来源）
====================================================================

R1. 落盘只发生在验证通过之后。:func:`apply_validated_block` 先调
    :func:`validation.block.validate_block`（带从 UTXO 集现态构造的
    ``spent_outputs`` 视图，使费用 / 类型 / 摘要检查真实跑起来，
    不再跳过）；验证失败或孤块（``orphan=True``）时抛
    ``ValueError``，且 UTXO 集逐字节不变（规则 R2）。

R2. 无效块不得污染 UTXO 集。验证失败时 :func:`apply_validated_block`
    在调用 :func:`apply_block_to_utxo` 之前就抛错；落盘函数本身也
    是原子的（规则 R5），两层保证下无效块落盘后集状态与落盘前快照
    逐键一致（测试断言快照比对）。

R3. 落盘语义（:func:`apply_block_to_utxo`，只处理已验证的块）：
    - 花费：块内全部非币基交易的全部输入（``(prev_txid, prev_index)``）。
    - 创建：块内全部交易的全部支付输出（类型字节 ∈ {0x01, 0x02,
      0x04, 0x07, 0x08}，即 ``PAYMENT_TYPES``），含币基的支付输出；
      键为 ``(txid, index)``，txid 按 F142 统一规则从 tx_body 重算
      （不信任调用方传入的 ``tx.txid`` 字段——字段与重算不一致的块
      在验证层已被拒）。
    - 不创建：全部数据输出——0xB1 / 0xB2 / 0xB3 / 0xB4 / 0xB5 /
      0xC1（草案 §2.1：数据输出无金额、不可花费，节点不得将其编入
      UTXO 集；0xC1 见证承诺输出是数据输出，仅币基可含、每块恰 1
      个、须为币基最后一个输出，同样不进集）。0xB5 另有
      :class:`utxo.set.UtxoSet.create` 的硬否决（F284）兜底。
    - 同块内先创建后花费：允许（后一笔交易花费同一块内前一笔交易
      刚创建的输出，与比特币同形；草案未禁止）。实现用待定视图
      （pending view）按交易顺序处理。

R4. ``spent_outputs`` 参数与 ``UtxoSet`` 的关系（谁是权威）：
    - ``UtxoSet`` 是权威：它是节点本地 UTXO 状态的唯一持有者。
    - ``spent_outputs``（``validate_block`` / ``verify_transaction``
      的参数）只是从 ``UtxoSet`` 现态拍出的一份只读视图，用于让
      验证层跑费用 / 类型 / 摘要检查；它不是第二份状态。
    - 两者不一致时以 ``UtxoSet`` 为准：:func:`apply_validated_block`
      每次调用都从集现态重建视图，不缓存、不复用旧视图；验证通过
      后落盘时 :func:`apply_block_to_utxo` 再对集现态做一次存在性
      校验（规则 R5），视图与集现态之间的任何漂移都会在落盘校验
      里被拦截，而不是被静默接受。

R5. 落盘原子性。:func:`apply_block_to_utxo` 分两阶段：
    阶段一（校验，不动集）：按交易顺序在待定视图里核对全部输入
    存在（集内已有，或同块内先创建）、全部新建键不冲突（集内不
    存在、且同块内不重复创建，除非该键在同块内先被花费）；
    阶段二（执行）：校验全部通过后才按顺序执行花费 + 创建。
    任一步校验失败（输入不存在 → ``KeyError``；重复创建 →
    ``ValueError``；0xB5 → ``ValueError``）时集完全不变——不落盘
    任何部分，包括该块币基的支付输出。
    （Stage 5 lane 1 起：块内双花已由 :func:`validation.block.
    validate_block` 先行拒收，本阶段一的同一检查是防御纵深——
    直接调本函数处理未验证块时仍拦截，不得删。）

R6. 回滚语义（:func:`rollback_block`，重组断开旧链尖块时用）：
    - 回滚 = 逆序 spend-undo：删除本块创建的全部 UTXO（按创建的逆
      序），恢复本块花费的全部 UTXO（按花费的逆序）。
    - 恢复被花费 UTXO 需要其完整记录（金额 / 类型 / 地址摘要），
      而块内输入只带 ``(prev_txid, prev_index)``，不带这些字段；
      因此回滚必须凭 :func:`apply_validated_block` /
      :func:`apply_block_to_utxo` 返回的 :class:`BlockApplyReceipt`
      （内含被花费 UTXO 的完整记录），或调用方传入的
      ``spent_outputs`` 映射（``(txid, index) -> (金额, 类型,
      摘要)``，与 ``validate_block`` 同形）。两者都没有时抛
      ``ValueError``——不得凭空猜测被花费输出的金额/类型（fail
      closed，见 R7）。
    - 同块内先创建后花费的键净效应为零：回滚时既不删除也不恢复
      （创建键集合与花费键集合的交集在两个方向上都跳过）。
    - 本模块不做“重组切换”本身：切换仍按最大累计工作量链规则由
      调用方裁决（草案 §2.1 CHAINWORK）；本模块只提供断开旧链块
      的状态 undo。120 块阈值只决定告警（§14.4，只告警、不拦截），
      不拦截回滚。

R7. 回滚失败时 fail closed。:func:`rollback_block` 执行前先做全部
    前置检查：待删除的创建键须全部在集内、待恢复的花费键须全部不
    在集内、待恢复的记录须全部为支付类型（非 0xB5——0xB5 从不进集，
    回执里出现即为内部不一致）。任一检查失败即抛 ``ValueError``，
    集完全不变——拒绝切换，不静默丢状态；调用方不得把“回滚失败”
    当作“回滚已完成”继续切换链尖。

R8. 本模块不验证、不挖矿、不做 PoW。:func:`apply_block_to_utxo`
    假设输入块已验证（调用方责任）；:func:`apply_validated_block`
    是“验证 + 落盘”的组合入口，验证仍由 ``validate_block`` 做，
    本模块不复制任何验证规则。
"""

from __future__ import annotations

from dataclasses import dataclass

from qam_node import config
from qam_node.consensus.transaction import (
    PAYMENT_TYPES,
    compute_txid,
    serialize_tx_body,
)
from qam_node.utxo.set import Utxo, UtxoSet
from qam_node.validation.block import Block, validate_block

# 支付输出类型集合（草案 §2.1 output sum type；数据输出一律不进集）。
_PAYMENT_TYPES = frozenset(PAYMENT_TYPES)


@dataclass(frozen=True)
class BlockApplyReceipt:
    """一次成功落盘的回执（回滚的唯一依据，见规则 R6）。

    ``spent``：本块花费的 UTXO 完整记录（按块内交易顺序、输入顺序）；
    ``created_keys``：本块创建的 UTXO 键（按块内交易顺序、输出顺序）。
    回执本身不持有集引用——调用方须在重组时把它与被断开的块一起保存。
    """

    block_height: int
    spent: tuple[Utxo, ...]
    created_keys: tuple[tuple[bytes, int], ...]


def snapshot_utxo_set(utxo_set: UtxoSet) -> dict[tuple[bytes, int], Utxo]:
    """UTXO 集快照（键 -> Utxo 的浅拷贝；测试断言逐键比对用）。"""
    return utxo_set.snapshot()


def spent_outputs_view(
    utxo_set: UtxoSet,
) -> dict[tuple[bytes, int], tuple[int, int, bytes]]:
    """从集现态构造 ``validate_block`` 用的 ``spent_outputs`` 视图
    （规则 R4：视图只是现态的只读投影，集是权威；每次现取现造）。"""
    return {
        key: (u.amount_qunit, u.type_byte, u.owner_digest)
        for key, u in snapshot_utxo_set(utxo_set).items()
    }


def _block_txids(block: Block,
                 chain_fingerprint: bytes) -> list[bytes]:
    """块内每笔交易的 txid（F142 统一规则，从 tx_body 重算，见 R3）。"""
    return [
        compute_txid(serialize_tx_body(tx), chain_fingerprint)
        for tx in block.transactions
    ]


def apply_block_to_utxo(
    block: Block,
    utxo_set: UtxoSet,
    *,
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
) -> BlockApplyReceipt:
    """把一个已验证块落盘到 UTXO 集（规则 R3/R5）。

    花费全部非币基交易输入、创建全部支付输出（币基支付输出同样创
    建；0xB1/0xB2/0xB3/0xB4/0xB5/0xC1 数据输出一律不创建）。
    原子性：先校验全部输入存在、全部新建键不冲突，再执行；任一步
    失败（输入不存在 ``KeyError``、重复创建 / 0xB5 ``ValueError``）
    时集完全不变。返回 :class:`BlockApplyReceipt`（回滚依据）。
    """
    txids = _block_txids(block, chain_fingerprint)
    snap = snapshot_utxo_set(utxo_set)

    # --- 阶段一：校验（待定视图，不动集）-------------------------------
    # pending_created：同块内已创建、尚未花费的输出；spent_keys：同块
    # 内已花费的键（用于检测同块内重复创建/重复花费）。
    pending_created: dict[tuple[bytes, int], Utxo] = {}
    created_utxos: dict[tuple[bytes, int], Utxo] = {}
    spent_keys: set[tuple[bytes, int]] = set()
    spent_records: list[Utxo] = []
    created_keys: list[tuple[bytes, int]] = []

    def _exists(key: tuple[bytes, int]) -> bool:
        return key in pending_created or (
            key in snap and key not in spent_keys)

    def _lookup(key: tuple[bytes, int]) -> Utxo:
        if key in pending_created:
            return pending_created[key]
        return snap[key]

    for tx_idx, tx in enumerate(block.transactions):
        txid = txids[tx_idx]
        is_coinbase = tx_idx == 0
        if not is_coinbase:
            for inp in tx.inputs:
                key = (inp.prev_txid, inp.prev_index)
                if not _exists(key):
                    raise KeyError(
                        f"apply_block_to_utxo: input UTXO not found: "
                        f"txid={inp.prev_txid.hex()} index={inp.prev_index} "
                        f"(block h={block.header.height}, tx {tx_idx}); "
                        "aborting apply, UTXO set unchanged (R5)")
                spent_records.append(_lookup(key))
                spent_keys.add(key)
                pending_created.pop(key, None)
        for out_idx, out in enumerate(tx.outputs):
            if out.type_byte not in _PAYMENT_TYPES:
                continue  # 数据输出不进集（R3）
            key = (txid, out_idx)
            if _exists(key):
                raise ValueError(
                    f"apply_block_to_utxo: output already exists: "
                    f"txid={txid.hex()} index={out_idx} "
                    f"(block h={block.header.height}, tx {tx_idx}); "
                    "aborting apply, UTXO set unchanged (R5)")
            pending_created[key] = Utxo(
                txid, out_idx, out.amount_qunit, out.type_byte, out.payload)
            created_utxos[key] = pending_created[key]
            created_keys.append(key)

    # --- 阶段二：执行（阶段一已全过，此处按交易顺序逐笔执行：先花费
    #     该笔输入、再创建该笔输出。同块内先创建后花费的输出在此顺序
    #     下自然净零——不得改成“先花全部、再建全部”，后者会在同块花
    #     费刚创建输出时对集内不存在的键调用 spend。阶段一已证明每
    #     一步都会成功；若仍失败（内部不一致），调用方会看到异常——
    #     但集可能已部分变动，因此阶段一的完备性是原子性的唯一保障，
    #     不得绕过阶段一直接调本阶段。)
    for tx_idx, tx in enumerate(block.transactions):
        txid = txids[tx_idx]
        if tx_idx != 0:
            for inp in tx.inputs:
                utxo_set.spend(inp.prev_txid, inp.prev_index)
        for out_idx, out in enumerate(tx.outputs):
            if out.type_byte not in _PAYMENT_TYPES:
                continue
            utxo_set.create(created_utxos[(txid, out_idx)])

    return BlockApplyReceipt(
        block_height=block.header.height,
        spent=tuple(spent_records),
        created_keys=tuple(created_keys),
    )


def apply_validated_block(
    block: Block,
    utxo_set: UtxoSet,
    parent=None,
    expected_target: int = config.TARGET_INITIAL,
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
    *,
    verify_sig=None,
    h_end: int | None = None,
) -> BlockApplyReceipt:
    """验证 + 落盘组合入口（规则 R1/R2/R4）。

    先以集现态构造的 ``spent_outputs`` 视图调 ``validate_block``
    （费用 / 类型 / 摘要检查真实跑）；验证失败或孤块时抛
    ``ValueError`` 且集不变；验证通过后调
    :func:`apply_block_to_utxo` 落盘并返回回执。
    ``parent`` 为首个体父头（``None`` 时首个体必须是创世块）；
    ``expected_target`` 默认冻结值 2**224——h ≥ 61 的块须由调用方
    传入 LWMA 算出的 target（与 ``sync_bodies`` 同款规则）。
    """
    view = spent_outputs_view(utxo_set)
    kwargs: dict = {}
    if h_end is not None:
        kwargs["h_end"] = h_end
    res = validate_block(
        block, parent, expected_target, chain_fingerprint,
        verify_sig=verify_sig, spent_outputs=view, **kwargs)
    if not res.valid:
        raise ValueError(
            f"apply_validated_block: block h={block.header.height} "
            f"invalid, refusing to apply (UTXO set unchanged): {res.reason}")
    if res.orphan:
        raise ValueError(
            f"apply_validated_block: block h={block.header.height} is an "
            "orphan (parent unknown); refusing to apply (UTXO set "
            "unchanged)")
    return apply_block_to_utxo(
        block, utxo_set, chain_fingerprint=chain_fingerprint)


def rollback_block(
    block: Block,
    utxo_set: UtxoSet,
    receipt: BlockApplyReceipt | None = None,
    *,
    spent_outputs: dict | None = None,
) -> None:
    """断开一个已落盘块：逆序 spend-undo（规则 R6/R7）。

    删除本块创建的全部 UTXO、恢复本块花费的全部 UTXO。被花费记录的
    来源（二选一）：``receipt``（落盘回执，首选）或
    ``spent_outputs``（``(txid, index) -> (金额, 类型, 摘要)``，
    与 ``validate_block`` 同形）。两者都没有时抛 ``ValueError``
    （不得猜测被花费输出的记录）。前置检查任一失败即抛错且集不变
    （fail closed，拒绝切换，不静默丢状态）。
    """
    if receipt is not None:
        if receipt.block_height != block.header.height:
            raise ValueError(
                "rollback_block: receipt height "
                f"{receipt.block_height} != block height "
                f"{block.header.height}; refusing to roll back")
        spent_records = list(receipt.spent)
        created_keys = list(receipt.created_keys)
    elif spent_outputs is not None:
        txids = _block_txids(block, config.CHAIN_FINGERPRINT_MAINNET)
        spent_records = []
        created_keys = []
        for tx_idx, tx in enumerate(block.transactions):
            txid = txids[tx_idx]
            if tx_idx != 0:
                for inp in tx.inputs:
                    entry = spent_outputs.get(
                        (inp.prev_txid, inp.prev_index))
                    if entry is None:
                        raise ValueError(
                            "rollback_block: spent output "
                            f"({inp.prev_txid.hex()[:16]}.., "
                            f"{inp.prev_index}) missing from "
                            "spent_outputs; refusing to roll back")
                    amount, type_byte, digest = entry
                    spent_records.append(Utxo(
                        inp.prev_txid, inp.prev_index, amount, type_byte,
                        digest))
            for out_idx, out in enumerate(tx.outputs):
                if out.type_byte in _PAYMENT_TYPES:
                    created_keys.append((txid, out_idx))
    else:
        raise ValueError(
            "rollback_block: need receipt= (from apply) or spent_outputs= "
            "to restore spent UTXOs; refusing to roll back without the "
            "spent records (R6)")

    # 同块内先创建后花费的键净效应为零（R6）：两个方向都跳过。
    spent_key_set = {(u.txid, u.index) for u in spent_records}
    created_key_set = set(created_keys)
    keys_to_delete = [k for k in created_keys if k not in spent_key_set]
    utxos_to_restore = [u for u in spent_records
                        if (u.txid, u.index) not in created_key_set]

    # --- 前置检查（全部通过才执行；任一失败集不变，R7）--------------
    snap = snapshot_utxo_set(utxo_set)
    for key in keys_to_delete:
        if key not in snap:
            raise ValueError(
                "rollback_block: created UTXO "
                f"txid={key[0].hex()} index={key[1]} not in set; "
                "refusing to roll back (UTXO set unchanged)")
    for utxo in utxos_to_restore:
        key = (utxo.txid, utxo.index)
        if key in snap:
            raise ValueError(
                "rollback_block: spent UTXO "
                f"txid={utxo.txid.hex()} index={utxo.index} already in "
                "set; refusing to roll back (UTXO set unchanged)")
        if utxo.type_byte not in _PAYMENT_TYPES:
            raise ValueError(
                "rollback_block: spent record has non-payment type "
                f"0x{utxo.type_byte:02X} (data outputs never enter the "
                "set); refusing to roll back (internal inconsistency)")

    # --- 执行：逆序（先删创建、后恢复花费；两者内部均按逆序）--------
    for key in reversed(keys_to_delete):
        utxo_set.spend(key[0], key[1])
    for utxo in reversed(utxos_to_restore):
        utxo_set.create(utxo)


def ibd_apply_fn(utxo_set: UtxoSet, *,
                 chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET):
    """供 :func:`sync.ibd.sync_bodies` 的 ``apply_fn`` 缝用的闭包：
    ``block -> None``，验证通过的块落盘到 ``utxo_set``。

    注意：``sync_bodies`` 内部已调 ``validate_block``（无 UTXO 状态
    时费用 / 类型检查按其规则跳过）；本闭包只做落盘（规则 R3/R5），
    不重复验证。需要“验证带 UTXO 状态”的调用方请用
    :func:`apply_validated_block`，不要用 ``sync_bodies`` + 本闭包
    冒充它。
    """
    def _apply(block: Block) -> None:
        apply_block_to_utxo(
            block, utxo_set, chain_fingerprint=chain_fingerprint)

    return _apply
