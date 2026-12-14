"""重组检测与告警（F233 ⑦ 重组 / 检测部分）——Stage 3 lane 1 已实现。

对应草案：v7.13 §14.4（120 块告警阈值）、§2.1（最大累计工作量链选择，
F102）、D-3 ⑥（告警内容与格式两客户端一致是本地策略对照项）。

规则摘要：
- 链选择只按最大累计工作量（chainwork 求和，创世块计入、孤块不计入）；
- 重组深度 ≥ 120 块时**只告警、不拦截**——告警阈值不是共识规则，
  不得用它拦截链切换；
- 告警内容与格式须与第二客户端一致（D-3 ⑥），不一致只记为本地策略差异，
  不记为共识差异。

:func:`detect_reorg` 的 chainwork 接线：调用方应传入新旧链的累计
工作量（``old_chainwork`` / ``new_chainwork``，整数，见
:func:`qam_node.consensus.header.chainwork` 的单块求和规则）——
传入时按最大累计工作量链规则裁决：新链工作量 ≤ 旧链时返回
``None``（等工作量时先见者胜，即旧链获胜、不切换）；新链工作量
> 旧链时返回 :class:`ReorgEvent`。**未传 chainwork 时**：本函数
不做链选择，只做“链尖是否变化”的检测——调用方须已在别处比对过
chainwork（docstring 与报告中写清）；两链尖哈希不同且深度 ≥ 0
时返回事件，相同返回 ``None``。本函数**只检测、不切换**——切换
由调用方按最大累计工作量链规则执行；120 块阈值只决定
``ReorgEvent.needs_alert``，不拦截切换（测试覆盖 119 不告警、
120 告警、告警不拦截链切换）。
"""

from __future__ import annotations

from dataclasses import dataclass

from qam_node import config


@dataclass(frozen=True)
class ReorgEvent:
    """一次重组事件：旧链尖 → 新链尖，分叉高度与深度。"""

    old_tip_hash: bytes  # 32 字节
    new_tip_hash: bytes  # 32 字节
    fork_height: int
    depth: int  # 重组深度（块数）；≥ 120 触发告警（§14.4）

    @property
    def needs_alert(self) -> bool:
        """深度 ≥ 120 块告警阈值（config.REORG_ALERT_DEPTH）。"""
        return self.depth >= config.REORG_ALERT_DEPTH


def detect_reorg(
    old_tip_hash: bytes,
    new_tip_hash: bytes,
    fork_height: int,
    depth: int,
    *,
    old_chainwork: int | None = None,
    new_chainwork: int | None = None,
) -> ReorgEvent | None:
    """重组检测：新链累计工作量超过旧链且分叉点不同时返回 ReorgEvent，
    否则返回 None。只检测、不切换——切换由调用方按最大累计工作量链规则执行。

    输入校验：两链尖哈希须各 32 字节，``fork_height`` ≥ 0，
    ``depth`` ≥ 0，否则抛 ``ValueError``。两链尖哈希相同 → 返回
    ``None``（无重组，无论深度）。

    chainwork 规则（传入 ``old_chainwork`` / ``new_chainwork`` 时，
    两者须同传、均为非负整数，否则抛 ``ValueError``）：
    ``new_chainwork <= old_chainwork`` → ``None``（等工作量时
    先见者胜，旧链获胜）；``new_chainwork > old_chainwork`` →
    返回事件。**未传 chainwork 时**：本函数不裁决链选择——调用方
    须已在别处按最大累计工作量链规则比对过；两链尖不同即返回事件
    （调用方须保证只在“新链工作量更大”的前提下调用，否则返回的
    事件不代表“应切换”）。
    """
    if len(old_tip_hash) != 32 or len(new_tip_hash) != 32:
        raise ValueError("tip hashes must be 32 bytes each")
    if fork_height < 0:
        raise ValueError(f"fork_height must be >= 0, got {fork_height}")
    if depth < 0:
        raise ValueError(f"depth must be >= 0, got {depth}")
    if old_tip_hash == new_tip_hash:
        return None
    if (old_chainwork is None) != (new_chainwork is None):
        raise ValueError(
            "old_chainwork and new_chainwork must be passed together or "
            "not at all")
    if old_chainwork is not None:
        if old_chainwork < 0 or new_chainwork < 0:
            raise ValueError("chainwork values must be >= 0")
        if new_chainwork <= old_chainwork:
            # 等工作量先见者胜（草案 §2.1，F102/F114）：旧链获胜，不切换。
            return None
    return ReorgEvent(
        old_tip_hash=old_tip_hash,
        new_tip_hash=new_tip_hash,
        fork_height=fork_height,
        depth=depth,
    )


# 供自测引用的冻结常量重导出（值见 qam_node.config，来源见其 docstring）。
REORG_ALERT_DEPTH: int = config.REORG_ALERT_DEPTH
