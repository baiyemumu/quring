"""初始区块下载 IBD（F233 ④ 链同步 / IBD 部分）——Stage 3 lane 1 已实现。

对应草案：v7.13 D-1 八模块第 ④ 项（IBD：区块头同步 + 区块体同步 +
状态校验）、§11.3（IBD 满载年增长 2,102.4 GB/年，100 Mbps 纯传输
约 46.7 小时，带宽是 IBD 瓶颈）、§2.1 H-HEIGHT（同步块须 h = parent.h + 1）。

实现边界（诚实标注）：
- :func:`sync_headers` 接入 :mod:`qam_node.consensus.header` 的
  ``validate_header``（H-HEIGHT 连续性 + PoW/target 校验 + 时间戳
  规则）。PoW 是真校验——但 h ≤ 60 的冻结 target 2**224 下，挖出
  一条满足 PoW 的新头须约 2**32 次 Ethash 尝试（Python light 参考
  3.73 次/秒，Stage 3 lane ② 实测 epoch 0 缓存，需约 36.5 年），测试
  内不可行；因此接受路径的实测只覆盖创世头
  （F161：创世免除 PoW）与拒绝路径（H-HEIGHT / target / prev_hash /
  PoW 失败均真实走 ``validate_header``）。非创世头的接受路径
  须在有真实算力的环境下复测，本阶段标记为“未在测试内验证”，
  不是“已验证”。
- :func:`sync_bodies` 接入 :mod:`qam_node.validation.block` 的
  ``validate_block``（整块验证）。区块体来源由调用方注入
  ``fetch_fn``（``header -> Block | None``）；未注入时抛
  ``RuntimeError``（无体可取时不返回空列表冒充同步完成）。
  UTXO 落盘更新走可注入的 ``apply_fn`` 回调缝（``block -> None``，
  调用方在第四阶段接 UTXO 集）；默认 ``None`` 时只验证不落盘。
  **完整 IBD → UTXO 接线是第四阶段集成项**，本阶段不假装落盘。
- :func:`verify_state` 只做草案明确规定的检查：本函数做链尖头
  的结构一致性检查（字段格式、target 范围、高度/哈希长度）。
  **草案没有状态根（state root）的格式定义，因此状态根比对
  未实现**：调用方传 ``expected_state_root`` 时本函数抛
  ``NotImplementedError``（不自创一个格式当成共识）。结构检查
  通过只说明“链尖头自洽”，不等同于“同步完成”。
"""

from __future__ import annotations

from typing import Callable

from qam_node import config
from qam_node.consensus.header import BlockHeader, validate_header
from qam_node.validation.block import Block, validate_block

# sync_bodies 的 fetch/apply 回调类型。
FetchFn = Callable[[BlockHeader], "Block | None"]
ApplyFn = Callable[["Block"], None]


def sync_headers(
    peer_headers: list[BlockHeader],
    tip: BlockHeader | None,
    *,
    expected_target: int | None = None,
    target_for_height: Callable[[int], int | None] | None = None,
    now: float | None = None,
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
    dataset: bytes | None = None,
    cache=None,
    n_cache: int | None = None,
    full_size: int | None = None,
    enforce_past_lag: bool = False,
    regtest_target: int | None = None,
) -> list[BlockHeader]:
    """区块头同步：从对端拉取缺失头，按 H-HEIGHT 连续性与 PoW/target 校验
    后接上本地链。返回新接上的头列表。

    ``tip`` 为本地链尖（``None`` = 本地链为空，此时第一个头必须是
    创世头）。逐头调用 :func:`consensus.header.validate_header`；
    遇首个无效头即停止（返回此前已接上的前缀——调用方**必须**
    检查 ``len(返回) < len(peer_headers)``：短同步意味着对端在该
    位置之后给出了无效头，须换对端重取，不得把前缀当成完整同步）。
    无效头不抛异常——短同步本身是 IBD 的正常返回形状；但调用方
    不得忽略长度差（见上）。

    ``target_for_height``（``height -> target | None``）优先于
    ``expected_target``：h ≥ 61 的头须由其一给出期望 target，
    否则该头被判无效（fail closed；h ≤ 60 时期望 target 恒为
    冻结值 2**224，传入值被忽略，见
    :func:`consensus.header.verify_header_target`）。
    ``dataset`` / ``cache`` / ``n_cache`` / ``full_size`` 原样透传
    给 ``validate_header``（Ethash 轻/全模式选择；默认不传时按
    需建 epoch 缓存，首次调用慢）。

    ``enforce_past_lag`` 默认 False = IBD 历史同步豁免 (d1) 过去下限
    （v7.20 F309：local_now - ts <= 900）：历史块 ts 必然远旧于
    now - 900，若 IBD 也查 (d1) 节点永远同步不了，与 F311「校准后
    重同步走既有 IBD 合流」矛盾。MTP 与 (b) 未来上限（F310，
    ts <= local_now + 1800）在 IBD 仍查。此豁免已由草案 v7.21
    F315 裁决：仅限节点明知落后于对端通告 tip 的历史追赶；
    追赶到 tip 后新块恢复查 (d1)（gossip/自挖）。

    TEST-ONLY ``regtest_target``：非 None 时透传 ``validate_header``
    的同名钩子（TARGET-CHECK 改为 == regtest_target）；默认 None 时
    共识行为不变，绝非共识变更。
    """
    accepted: list[BlockHeader] = []
    parent = tip
    for header in peer_headers:
        if target_for_height is not None:
            want = target_for_height(header.height)
        elif header.height <= config.INITIAL_WINDOW_END_HEIGHT:
            want = None  # h ≤ 60：冻结值，validate_header 内定死
        else:
            want = expected_target
        res = validate_header(
            header, parent, want, now=now,
            chain_fingerprint=chain_fingerprint, dataset=dataset,
            cache=cache, n_cache=n_cache, full_size=full_size,
            enforce_past_lag=enforce_past_lag,
            regtest_target=regtest_target)
        if not res.valid:
            break
        accepted.append(header)
        parent = header
    return accepted


def sync_bodies(
    headers: list[BlockHeader],
    *,
    fetch_fn: FetchFn | None = None,
    parent: BlockHeader | None = None,
    expected_target: int = config.TARGET_INITIAL,
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET,
    spent_outputs: dict | None = None,
    verify_sig=None,
    apply_fn: ApplyFn | None = None,
) -> list[Block]:
    """区块体同步：按已同步的头拉取区块体，整块验证通过后落盘。
    返回完成同步的区块列表。

    ``fetch_fn``（``header -> Block | None``）由调用方注入（网络
    取体）；未注入抛 ``RuntimeError``；取回 ``None``（对端无此体）
    时停止并返回已同步的前缀（调用方须检查长度，与
    :func:`sync_headers` 同款规则）。整块验证用
    :func:`validation.block.validate_block`（``parent`` 为首个体
    的父头，``None`` 时首个体必须是创世块；``expected_target``
    为本批头的期望 target，默认冻结值 2**224——h ≥ 61 的批须由
    调用方传入 LWMA 算出的 target，不得用默认值蒙混）。
    验证失败的体抛 ``ValueError``（写清高度与原因；无效体不得
    落盘、不得跳过继续取下一体——fail closed）。
    ``apply_fn``（``block -> None``）为 UTXO 落盘回调缝：验证通过
    后调用；默认 ``None`` 时只验证不落盘（第四阶段集成项，见模块
    docstring）。``spent_outputs`` / ``verify_sig`` 原样透传给
    ``validate_block``（无 UTXO 状态时费用/类型检查按
    ``validate_block`` 的规则跳过并注明，见其 docstring）。
    """
    if fetch_fn is None:
        raise RuntimeError(
            "no fetch_fn registered for sync_bodies: block bodies must "
            "come from a peer (injected); refusing to return an empty "
            "list as if sync completed")
    synced: list[Block] = []
    cur_parent = parent
    for header in headers:
        block = fetch_fn(header)
        if block is None:
            break
        if block.header != header:
            raise ValueError(
                f"fetched body header mismatch at h={header.height}: "
                "peer returned a body for a different header")
        res = validate_block(
            block, cur_parent, expected_target, chain_fingerprint,
            verify_sig=verify_sig, spent_outputs=spent_outputs)
        if not res.valid:
            raise ValueError(
                f"block body invalid at h={header.height}: {res.reason}")
        if res.orphan:
            raise ValueError(
                f"block body at h={header.height} is an orphan "
                "(parent unknown); IBD requires a connected chain")
        if apply_fn is not None:
            apply_fn(block)
        synced.append(block)
        cur_parent = block.header
    return synced


def verify_state(
    tip: BlockHeader,
    *,
    expected_state_root: bytes | None = None,
) -> bool:
    """状态校验：对同步到的链尖做结构一致性检查。

    检查项（只做草案明确规定的事）：头字段可序列化（哈希长度、
    extra_data ≤ 32 B、整数范围）；``target`` 在 [1, 2**228] 内；
    ``height`` ≥ 0；创世头（h = 0）时 ``prev_hash`` 全零、
    ``target`` 为冻结值、``extra_data`` 为空、``nonce`` 为 0。
    任一项失败返回 False（不抛异常——本函数是谓词）。

    **状态根比对未实现**：草案没有状态根的格式定义，本实现不自创
    一个当成共识。调用方传 ``expected_state_root`` 时抛
    ``NotImplementedError``（须草案先定格式）。结构检查通过只说明
    “链尖头自洽”，**不等同于同步完成**（UTXO 集重算与比对是第四
    阶段集成项）。
    """
    if expected_state_root is not None:
        raise NotImplementedError(
            "state-root comparison is not implemented: the draft defines "
            "no state-root format (no field, no hash construction); "
            "inventing one would be inventing consensus. verify_state "
            "only performs structural consistency checks on the tip header")
    try:
        from qam_node.consensus.header import serialize_header

        serialize_header(tip)
    except ValueError:
        return False
    if tip.height < 0:
        return False
    if not 1 <= tip.target <= config.TARGET_MAX:
        return False
    if tip.height == 0:
        return (
            tip.prev_hash == bytes(32)
            and tip.target == config.TARGET_INITIAL
            and tip.extra_data == b""
            and tip.nonce == config.GENESIS_NONCE
        )
    return True
