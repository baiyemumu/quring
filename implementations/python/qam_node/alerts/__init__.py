"""告警通道（F233 第四阶段 ① 号 lane，接线 lane）。

对应草案：v7.14 §14.4（120 块重组告警，只告警、不拦截）、D-3 ⑥
（告警内容与格式一致是本地策略对照项，非共识对照项）、§1.4
场景 ⑥（发行加速对照，阈值未定、只记录）。

子模块：channel（结构化记录 + 可注入 sink + 两条规则）。
未接通：外部 webhook/邮件/短信、自动复核工单登记、告警去重与节流
（见 channel 模块 docstring）。
"""

from qam_node.alerts.channel import (
    SCENARIO6_NOMINAL_60PCT_X,
    SCENARIO6_NOMINAL_FULL_NETWORK_X,
    SCENARIO6_SUSTAINED_RANGE,
    AlertChannel,
    AlertRecord,
    AlertSink,
    logging_sink,
)

__all__ = [
    "AlertChannel",
    "AlertRecord",
    "AlertSink",
    "SCENARIO6_NOMINAL_60PCT_X",
    "SCENARIO6_NOMINAL_FULL_NETWORK_X",
    "SCENARIO6_SUSTAINED_RANGE",
    "logging_sink",
]
