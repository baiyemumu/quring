"""深重组人工复核（F233 ⑦ 重组 / 复核部分）——Stage 3 lane 1 已实现。

对应草案：v7.13 §14.4（深重组人工复核）、D-1 八模块第 ⑦ 项。

规则摘要：深度达到告警阈值（120 块）的重组只告警、不拦截，但须进入
人工复核流程——复核结论、复核人与复核时间须留档；复核流程本身不改变
链选择（链选择仍是最大累计工作量链规则），复核是对异常的响应，
不是对共识的否决。

工单号派生方式（确定性可复核）：工单号 =
``"QAM-RVW-" + SHA3-256(规范编码)[:20 hex]``，其中规范编码 =
``"QAM/v1/reorg-review" ‖ 0x00 ‖ old_tip_hash(32 B) ‖ new_tip_hash(32 B)
‖ fork_height(uint64le) ‖ depth(uint64le) ‖ reviewer(UTF-8)
‖ registered_at(uint64le, Unix 秒)``。同一（事件、复核人、登记时间）
恒得同一工单号；任一字段不同则工单号不同。``registered_at`` 为空
时取当前 Unix 秒（调用方可传入固定时间以复核/复现同一工单号）。

登记表：内存登记表（模块级 dict，进程内有效；持久化留档属于运维
集成，不在本阶段做——重启后登记表清空，工单号本身仍可由上式复算
验证）。:func:`get_review_record` / :func:`list_review_records`
供测试与运维读取；复核登记不改变任何链选择状态（本模块不持有链
状态，也不调用链选择函数——测试断言复核前后 ``detect_reorg`` 的
裁决不变）。
"""

from __future__ import annotations

import hashlib
import struct
import time

from qam_node.reorg.detector import ReorgEvent

REVIEW_ID_PREFIX = "QAM-RVW-"
_REVIEW_DOMAIN = b"QAM/v1/reorg-review"

# 内存登记表：工单号 -> 记录（进程内有效；持久化是运维集成项，未做）。
_REVIEW_REGISTRY: dict[str, dict] = {}


def _canonical_encoding(event: ReorgEvent, reviewer: str,
                        registered_at: int) -> bytes:
    return (
        _REVIEW_DOMAIN
        + b"\x00"
        + event.old_tip_hash
        + event.new_tip_hash
        + struct.pack("<Q", event.fork_height)
        + struct.pack("<Q", event.depth)
        + reviewer.encode("utf-8")
        + struct.pack("<Q", registered_at)
    )


def derive_review_id(event: ReorgEvent, reviewer: str,
                     registered_at: int) -> str:
    """按模块 docstring 的派生方式算工单号（不登记，只计算）。"""
    digest = hashlib.sha3_256(
        _canonical_encoding(event, reviewer, registered_at)).hexdigest()
    return REVIEW_ID_PREFIX + digest[:20]


def request_manual_review(event: ReorgEvent, *, reviewer: str,
                          registered_at: int | None = None) -> str:
    """登记一次深重组人工复核，返回复核工单号。

    工单须记录：重组事件（旧链尖/新链尖/分叉高度/深度）、复核人、
    登记时间。复核不拦截链切换、不改链选择。

    ``reviewer`` 须为非空字符串，否则抛 ``ValueError``；
    ``registered_at`` 为空时取当前 Unix 秒。同一（事件、复核人、
    登记时间）重复登记返回同一工单号（幂等，不重复建档）。
    登记在内存登记表里（见模块 docstring）。
    """
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("reviewer must be a non-empty string")
    if registered_at is None:
        registered_at = int(time.time())
    if registered_at < 0:
        raise ValueError("registered_at must be >= 0")
    ticket_id = derive_review_id(event, reviewer, registered_at)
    if ticket_id not in _REVIEW_REGISTRY:
        _REVIEW_REGISTRY[ticket_id] = {
            "ticket_id": ticket_id,
            "old_tip_hash": event.old_tip_hash,
            "new_tip_hash": event.new_tip_hash,
            "fork_height": event.fork_height,
            "depth": event.depth,
            "needs_alert": event.needs_alert,
            "reviewer": reviewer,
            "registered_at": registered_at,
        }
    return ticket_id


def get_review_record(ticket_id: str) -> dict | None:
    """按工单号取登记记录（副本；无此工单返回 None）。"""
    record = _REVIEW_REGISTRY.get(ticket_id)
    return dict(record) if record is not None else None


def list_review_records() -> list[dict]:
    """全部登记记录（按登记顺序；副本列表）。"""
    return [dict(r) for r in _REVIEW_REGISTRY.values()]
