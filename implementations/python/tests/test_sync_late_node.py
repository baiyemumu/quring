"""Late-node classification tests (lane 1, Stage 3).

Draft: v7.13 §15.4 (only on-chain state counts; late node follows the
new-node full scan, F129). No off-chain message is ever an input.
"""
import pytest

from qam_node.sync.late_node import LateNodeVerdict, classify_late_node


def test_in_sync_equal_heights():
    v = classify_late_node(100, 100)
    assert v.verdict == "in-sync"
    assert "100" in v.reason


def test_behind_needs_migration_height_only_limitation_noted():
    v = classify_late_node(90, 100)
    assert v.verdict == "needs-migration"
    assert "10 block(s) behind" in v.reason
    # honest limitation: no announcement index was supplied
    assert "no announcement index supplied" in v.reason
    assert "height-only" in v.reason


def test_ahead_is_rejected():
    v = classify_late_node(101, 100)
    assert v.verdict == "rejected"
    assert "ahead of chain tip" in v.reason


def test_missed_active_announcement_named():
    anns = [
        {"height": 95, "kind": "announce", "status": "active",
         "ann_id": "ann-95"},
        {"height": 80, "kind": "announce", "status": "active"},
    ]
    v = classify_late_node(90, 100, announcements=anns)
    assert v.verdict == "needs-migration"
    assert "95" in v.reason and "ann-95" in v.reason
    assert "80" not in v.reason  # already passed before local tip: not missed


def test_withdrawn_announcement_not_missed():
    anns = [{"height": 95, "kind": "announce", "status": "withdrawn"}]
    v = classify_late_node(90, 100, announcements=anns)
    assert v.verdict == "needs-migration"
    assert "missed active" not in v.reason


def test_non_announce_kinds_ignored():
    anns = [
        {"height": 95, "kind": "withdraw", "status": "active"},
        {"height": 96, "kind": "revoke", "status": "active"},
    ]
    v = classify_late_node(90, 100, announcements=anns)
    assert v.verdict == "needs-migration"
    assert "missed active" not in v.reason


def test_announcement_beyond_chain_tip_not_missed():
    anns = [{"height": 150, "kind": "announce", "status": "active"}]
    v = classify_late_node(90, 100, announcements=anns)
    assert "missed active" not in v.reason


def test_object_style_announcements_accepted():
    class Ann:
        height = 95
        kind = "announce"
        status = "active"
        ann_id = "obj-95"

    v = classify_late_node(90, 100, announcements=[Ann()])
    assert "95" in v.reason


def test_invalid_heights_rejected():
    with pytest.raises(ValueError):
        classify_late_node(-1, 100)
    with pytest.raises(ValueError):
        classify_late_node(0, -5)
    with pytest.raises(ValueError):
        classify_late_node(1.5, 100)


def test_malformed_announcement_rejected():
    with pytest.raises(ValueError, match="height.*kind"):
        classify_late_node(90, 100, announcements=[{"kind": "announce"}])
    with pytest.raises(ValueError):
        classify_late_node(90, 100,
                           announcements=[{"height": -3, "kind": "announce"}])


def test_verdict_is_frozen_dataclass():
    v = LateNodeVerdict("in-sync", "x")
    with pytest.raises(Exception):
        v.verdict = "rejected"  # noqa: B902 - frozen check
