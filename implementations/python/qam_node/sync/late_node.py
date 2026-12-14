"""迟到节点判定（F233 ④ 链同步 / 迟到节点部分）——Stage 3 lane 1 已实现。

对应草案：v7.13 §15.4（迟到节点只按链上状态判定）、§15.2 / §15.6
（公告、撤回、替换上链后的迟到节点处理；F192：:2296 迟到节点真正
只按链上判定）。

规则摘要：迟到节点（错过迁移公告/轮换窗口的节点）不得依赖链下消息
或“当时在场”来判定自己的状态，只能按链上数据（公告、撤回、高度、
链指纹）判定；判定结论只有链上可验证的三种。

判定表（只按链上状态；``local`` = 本地链尖高度，``chain`` = 链尖高度）：
- ``local == chain`` → ``"in-sync"``（高度一致；若传入公告索引且
  无错过的有效公告，结论同此）；
- ``local < chain`` → ``"needs-migration"``（落后：须按新节点流程
  全量扫描后才能采信，见 §15.4 F129“迟到节点按新节点全量扫描”；
  若公告索引显示错过了有效公告，原因须点名该公告）；
- ``local > chain`` → ``"rejected"``（本地链尖高于链尖——同一条
  链上不可能，说明本地链有误 / 处于分叉错链，须人工处理）。

公告索引（可选关键字参数 ``announcements``）：调用方注入的链上
公告视图——每条须含 ``height``（int，公告上链的包含高度）与
``kind``（``"announce"`` / ``"withdraw"`` / ``"revoke"``），可含
``status``（``"active"`` / ``"withdrawn"`` / ``"revoked"`` /
``"superseded"``，默认 ``"active"``）与 ``ann_id``（bytes/str，
仅用于原因文本）。接受 dict 或带同名属性的对象。判定只认
``kind == "announce"`` 且 ``status == "active"`` 且
``local < height <= chain`` 的公告为“错过的有效公告”。
**无公告数据时诚实标注判定局限**：原因文本须写明“未传入公告索
引，迁移判定仅依据高度、未核对具体公告”（不许用链下消息冒充
链上证据，也不许把“高度落后”等同于“错过了某公告”）。

本函数不读链、不读网络、不读本地文件：全部输入由调用方以参数
形式给入；链下消息（gossip、私聊、截图、口头）一律不是输入，
传进来也不认。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class LateNodeVerdict:
    """迟到节点判定结论（只按链上状态，§15.4）。"""

    verdict: str  # "in-sync" | "needs-migration" | "rejected"
    reason: str = ""  # 须引用链上证据（公告高度 / 链指纹 / 区块高度）


def _ann_field(ann: Any, name: str, default: Any = None) -> Any:
    if isinstance(ann, dict):
        return ann.get(name, default)
    return getattr(ann, name, default)


def _missed_announcements(
    announcements: Iterable[Any],
    local_tip_height: int,
    chain_tip_height: int,
) -> list[dict]:
    """筛出“错过的有效公告”：kind announce + status active +
    local < height <= chain。条目结构错误抛 ValueError。"""
    missed: list[dict] = []
    for ann in announcements:
        height = _ann_field(ann, "height")
        kind = _ann_field(ann, "kind")
        if height is None or kind is None:
            raise ValueError(
                "announcement entry must carry 'height' and 'kind': "
                f"got {ann!r}")
        if not isinstance(height, int) or isinstance(height, bool):
            raise ValueError(
                f"announcement height must be an int, got {height!r}")
        if height < 0:
            raise ValueError(
                f"announcement height must be >= 0, got {height}")
        if kind != "announce":
            continue
        status = _ann_field(ann, "status", "active")
        if status != "active":
            continue
        if local_tip_height < height <= chain_tip_height:
            missed.append({
                "height": height,
                "ann_id": _ann_field(ann, "ann_id"),
                "status": status,
            })
    return missed


def classify_late_node(
    local_tip_height: int,
    chain_tip_height: int,
    *,
    announcements: Iterable[Any] | None = None,
) -> LateNodeVerdict:
    """迟到节点判定：只比较链上高度与链上公告状态，不采信链下消息。

    ``announcements`` 为可选的链上公告索引（见模块 docstring；
    ``None`` = 无公告数据，此时原因须诚实标注判定局限）。旧的两
    参数调用仍可跑（``announcements`` 默认为 ``None``）。
    高度须为非负整数，否则抛 ``ValueError``。
    """
    for name, h in (("local_tip_height", local_tip_height),
                    ("chain_tip_height", chain_tip_height)):
        if not isinstance(h, int) or isinstance(h, bool) or h < 0:
            raise ValueError(f"{name} must be a non-negative int, got {h!r}")

    if local_tip_height > chain_tip_height:
        return LateNodeVerdict(
            "rejected",
            f"local tip h={local_tip_height} is ahead of chain tip "
            f"h={chain_tip_height}: impossible on the same chain "
            "(wrong chain / fork); on-chain heights only, no off-chain "
            "evidence consulted")

    missed: list[dict] = []
    index_note: str
    if announcements is None:
        index_note = ("no announcement index supplied: migration "
                      "assessment is height-only and did not check any "
                      "specific on-chain announcement")
    else:
        missed = _missed_announcements(
            announcements, local_tip_height, chain_tip_height)
        index_note = "announcement index consulted"

    if local_tip_height == chain_tip_height:
        if missed:
            # 高度一致时不可能有 local < height <= chain 的公告；
            # 此分支防御性保留（_missed_announcements 已保证为空）。
            return LateNodeVerdict(
                "needs-migration",
                f"heights equal (h={local_tip_height}) but missed active "
                f"announcement(s) at heights "
                f"{[m['height'] for m in missed]}; {index_note}")
        return LateNodeVerdict(
            "in-sync",
            f"local tip h={local_tip_height} == chain tip "
            f"h={chain_tip_height}; {index_note}")

    # local < chain：落后，须全量扫描（F129）；错过的有效公告须点名。
    behind = chain_tip_height - local_tip_height
    if missed:
        heights = [m["height"] for m in missed]
        ids = [m["ann_id"] for m in missed if m["ann_id"] is not None]
        id_note = f" (ann_id: {ids})" if ids else ""
        return LateNodeVerdict(
            "needs-migration",
            f"local tip h={local_tip_height} is {behind} block(s) behind "
            f"chain tip h={chain_tip_height} and missed active on-chain "
            f"announcement(s) at height(s) {heights}{id_note}; "
            "full rescan required (draft §15.4, F129)")
    return LateNodeVerdict(
        "needs-migration",
        f"local tip h={local_tip_height} is {behind} block(s) behind "
        f"chain tip h={chain_tip_height}; {index_note}; full rescan "
        "required (draft §15.4, F129)")
