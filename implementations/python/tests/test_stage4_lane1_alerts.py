"""Stage 4 lane-1 tests: minimal alert channel (item 5).

Draft: v7.14 §14.4 (deep-reorg alert: alert only, never intercept),
D-3 item 6 (alert content/format consistency is a LOCAL-POLICY
consistency item, not a consensus item, F51), §1.4 scenario 6
(issuance acceleration: sustained multiplier unquantified, threshold
undetermined -- channel records the comparison only).
"""
import logging

import pytest

from qam_node.alerts.channel import (
    SCENARIO6_NOMINAL_60PCT_X,
    SCENARIO6_NOMINAL_FULL_NETWORK_X,
    AlertChannel,
    logging_sink,
)
from qam_node.reorg.detector import detect_reorg

OLD_TIP = bytes([0x11]) * 32
NEW_TIP = bytes([0x22]) * 32
NOW = 1_798_761_600


def _reorg_event(depth, fork_height=100):
    event = detect_reorg(OLD_TIP, NEW_TIP, fork_height, depth,
                         old_chainwork=1000, new_chainwork=1001)
    assert event is not None
    return event


def test_deep_reorg_alert_reaches_sink():
    received: list = []
    ch = AlertChannel(sinks=[received.append], now_fn=lambda: NOW)
    event = _reorg_event(121)
    assert event.needs_alert is True
    record = ch.alert_reorg(event)
    assert record is not None
    assert len(received) == 1 and received[0] is record
    assert record.kind == "reorg_deep"
    assert record.severity == "high"
    assert record.ts == NOW
    assert record.detail["depth"] == 121
    assert record.detail["fork_height"] == 100
    assert record.detail["threshold_blocks"] == 120
    assert record.detail["old_tip_hash"] == OLD_TIP.hex()
    assert record.detail["new_tip_hash"] == NEW_TIP.hex()
    assert ch.records == [record]


def test_shallow_reorg_no_alert():
    received: list = []
    ch = AlertChannel(sinks=[received.append], now_fn=lambda: NOW)
    assert ch.alert_reorg(_reorg_event(119)) is None
    assert ch.alert_reorg(_reorg_event(120)) is not None  # 120 alerts
    assert len(received) == 1
    assert received[0].detail["depth"] == 120


def test_no_chainwork_advantage_no_event_no_alert():
    # New chain with <= old chainwork: no reorg event at all, hence no alert.
    event = detect_reorg(OLD_TIP, NEW_TIP, 100, 200,
                         old_chainwork=1000, new_chainwork=1000)
    assert event is None


def test_issuance_acceleration_comparison_recorded_not_judged():
    received: list = []
    ch = AlertChannel(sinks=[received.append], now_fn=lambda: NOW)
    # measured values below are SYNTHETIC TEST INPUTS (not network
    # measurements): the test checks the record shape, not the network.
    record = ch.record_issuance_acceleration(measured={
        "source": "synthetic test input (not a network measurement)",
        "measured_acceleration_x": 1.0,
        "measured_block_interval_s": 30.0,
    })
    assert record.kind == "issuance_acceleration_comparison"
    assert record.severity == "info"
    assert record.detail["measured"]["measured_acceleration_x"] == 1.0
    assert record.detail["draft_reference"]["nominal_full_network_x"] == \
        SCENARIO6_NOMINAL_FULL_NETWORK_X == 16.0
    assert record.detail["draft_reference"]["nominal_60pct_x"] == \
        SCENARIO6_NOMINAL_60PCT_X == 9.6
    assert record.detail["draft_reference"]["sustained_range"] == \
        "1x-16x (unquantified)"
    assert record.detail["threshold"] is None
    assert "undetermined" in record.detail["note"]
    assert received == [record]


def test_logging_sink_writes_without_crashing(caplog):
    ch = AlertChannel(sinks=[logging_sink()], now_fn=lambda: NOW)
    with caplog.at_level(logging.INFO, logger="qam_node.alerts"):
        ch.alert_reorg(_reorg_event(121))
        ch.record_issuance_acceleration(measured={})
    assert "reorg_deep" in caplog.text
    assert "issuance_acceleration_comparison" in caplog.text
