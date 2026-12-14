"""最小告警通道（F233 第四阶段 ① 号 lane，接线 lane）。

对应草案：v7.14 §14.4（120 块重组告警策略：只告警、不拦截）、
D-3 ⑥（重组告警内容与格式一致是**本地策略对照项，非共识对照项**，
v7.4 F51）、§1.4 场景 ⑥（公开链压低难度加快发行）、§15.7 15-9 ⑪
（时间戳仿真：持续加速倍数未定量，须 LWMA/Monte Carlo 仿真量化）。

通道形态（本模块只做到这里）：
- 结构化告警记录（:class:`AlertRecord`：kind / severity / ts /
  detail），进程内留档（:attr:`AlertChannel.records`）；
- 可注入的告警 sink 回调（``sink(record)``，便于测试网接外部通道）；
- 一条标准库 logging sink（:func:`logging_sink`，logger
  ``qam_node.alerts``），默认不启用——调用方显式注入才记日志，
  本模块不替运维决定日志去向。

未接通的部分（部署事项，不在本模块内假装已接）：
- 未接外部 webhook / 邮件 / 短信 / 寻呼——sink 只是一个 Python
  回调，测试网部署时由运维注入真实通道；
- 未自动登记深重组人工复核工单——复核登记仍在
  :mod:`qam_node.reorg.review`（``request_manual_review``），由运营
  者收到告警后手动登记；通道不替运营者决定“谁复核”；
- 未做告警去重 / 节流 / 升级策略——同一深重组每次触发都记一条，
  告警疲劳的调校是测试网 S8 的事项（草案 §14.4 代价 ②）。

告警规则（两条，阈值状态写清）：
1. 深重组告警（F48）：重组深度 > 120 块（即 ``depth >= 120``，
   ``ReorgEvent.needs_alert``）时发 ``kind="reorg_deep"``、
   ``severity="high"``；深度 < 120 时不发（不是“发一条低级别”，
   是不发——草案只要求 > 120 时告警）。告警不拦截切换：切换仍按
   最大累计工作量链规则自动执行（§14.4），通道只记录、不裁决。
2. 场景 ⑥ 发行加速对照：把实测/仿真值与草案 §1.4 场景 ⑥ 的对照
   写成一条 ``kind="issuance_acceleration_comparison"``、
   ``severity="info"`` 的结构化记录。草案值：到顶难度下全网名义
   16 倍、60% 算力名义 9.6 倍（按名义秒数 30/1.875 与 30/3.125
   计）；**持续加速倍数在 1×–16× 之间、未定量，不得把 era 时间表
   读成期望时间表**（F266/F204）；精确值须 LWMA/Monte Carlo 仿真
   量化（15-9 ⑪）。**阈值未定**：本记录的 ``threshold`` 为
   ``None``，通道只记录对照结果，不作“超阈/未超阈”判定——任何
   “发行加速超过 X 倍即告警”的阈值都须草案或测试网先定，本模块
   不编一个。
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Callable

from qam_node import config
from qam_node.reorg.detector import ReorgEvent

# 草案 §1.4 场景 ⑥ 的对照基准（只引用草案已写明的数，不编新数）：
# 到顶难度下全网名义 16 倍、60% 算力名义 9.6 倍；持续加速 1×–16× 未定量。
SCENARIO6_NOMINAL_FULL_NETWORK_X: float = 16.0
SCENARIO6_NOMINAL_60PCT_X: float = 9.6
SCENARIO6_SUSTAINED_RANGE: str = "1x-16x (unquantified)"

AlertSink = Callable[["AlertRecord"], None]


@dataclass(frozen=True)
class AlertRecord:
    """一条结构化告警/对照记录。``detail`` 为 JSON 可序列化 dict。"""

    kind: str  # "reorg_deep" / "issuance_acceleration_comparison"
    severity: str  # "high" / "info"
    ts: int  # Unix 秒（调用方可注入固定时钟）
    detail: dict = field(default_factory=dict)


def logging_sink(logger_name: str = "qam_node.alerts") -> AlertSink:
    """标准库 logging sink 工厂：告警按 severity 记一条日志。"""
    logger = logging.getLogger(logger_name)

    def _sink(record: AlertRecord) -> None:
        msg = f"qam-alert kind={record.kind} severity={record.severity} " \
              f"ts={record.ts} detail={record.detail!r}"
        if record.severity == "high":
            logger.warning(msg)
        else:
            logger.info(msg)

    return _sink


class AlertChannel:
    """最小告警通道：进程内留档 + 可注入 sink。

    ``sinks`` 为告警回调列表（测试注入列表 sink 断言收到与否）；
    ``now_fn`` 为时间源（默认 ``time.time``，测试可注入固定时钟）。
    :meth:`emit` 是唯一写记录入口——两条规则函数都经它写记录，
    保证记录形状一致。
    """

    def __init__(self, *, sinks: list[AlertSink] | None = None,
                 now_fn: Callable[[], float] = time.time) -> None:
        self._sinks: list[AlertSink] = list(sinks or [])
        self._now_fn = now_fn
        self._records: list[AlertRecord] = []

    @property
    def records(self) -> list[AlertRecord]:
        """全部记录（副本，按触发顺序）。"""
        return list(self._records)

    def add_sink(self, sink: AlertSink) -> None:
        """运行时追加一个 sink（测试网接外部通道时用）。"""
        self._sinks.append(sink)

    def emit(self, kind: str, severity: str, detail: dict) -> AlertRecord:
        """写一条记录并推给全部 sink；返回该记录。sink 抛错不吞——
        调用方须保证 sink 可靠，通道不替 sink 做重试/降级（最小形态）。"""
        record = AlertRecord(kind, severity, int(self._now_fn()), dict(detail))
        self._records.append(record)
        for sink in self._sinks:
            sink(record)
        return record

    # -- 规则 1：深重组告警（F48，只告警、不拦截）----------------------

    def alert_reorg(self, event: ReorgEvent) -> AlertRecord | None:
        """深重组告警：``depth >= 120``（``event.needs_alert``）时发
        一条 high 级别记录并返回它；深度 < 120 时返回 ``None``、不记
        录（草案只要求 > 120 时告警）。本函数不切换链、不拦截切换、
        不登记复核工单（见模块 docstring“未接通的部分”）。"""
        if not event.needs_alert:
            return None
        return self.emit("reorg_deep", "high", {
            "fork_height": event.fork_height,
            "depth": event.depth,
            "threshold_blocks": config.REORG_ALERT_DEPTH,
            "old_tip_hash": event.old_tip_hash.hex(),
            "new_tip_hash": event.new_tip_hash.hex(),
            "action": "auto-switch by max chainwork; manual review "
                      "required (reorg.review.request_manual_review)",
        })

    # -- 规则 2：场景 ⑥ 发行加速对照（只记录，不判定）------------------

    def record_issuance_acceleration(self, *, measured: dict) -> AlertRecord:
        """场景 ⑥ 对照记录：把调用方传入的实测/仿真值（``measured``，
        如实测加速倍数、实测出块间隔——须由调用方注明来源，本函数
        不验证数值的真实性）与草案 §1.4 场景 ⑥ 的基准并列记下来。
        ``threshold`` 为 ``None``：阈值未定，通道只记录对照结果，
        不作超阈判定、不发 high 告警。``measured`` 须为 JSON 可序列
        化 dict；空 dict 亦可（只记“本次无实测值传入”）。"""
        return self.emit("issuance_acceleration_comparison", "info", {
            "measured": dict(measured),
            "draft_reference": {
                "nominal_full_network_x": SCENARIO6_NOMINAL_FULL_NETWORK_X,
                "nominal_60pct_x": SCENARIO6_NOMINAL_60PCT_X,
                "sustained_range": SCENARIO6_SUSTAINED_RANGE,
                "source": "draft v7.14 section 1.4 scenario 6 "
                          "(F204/F266); sustained acceleration "
                          "unquantified, era table is an upper-bound "
                          "reading, not an expectation",
            },
            "threshold": None,
            "note": "threshold undetermined: channel only records the "
                    "comparison result; no alert verdict is made "
                    "until a threshold is set by the draft or testnet",
        })
