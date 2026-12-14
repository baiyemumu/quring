"""Reorg detector + manual review tests (lane 1, Stage 3).

Draft: v7.13 §14.4 (120-block alert threshold: alert only, never block),
§2.1 (max-chainwork chain selection; tie -> first-seen wins, F102/F114).
"""
import pytest

from qam_node.reorg.detector import REORG_ALERT_DEPTH, ReorgEvent, detect_reorg
from qam_node.reorg.review import (
    derive_review_id,
    get_review_record,
    list_review_records,
    request_manual_review,
)

OLD = bytes.fromhex("aa" * 32)
NEW = bytes.fromhex("bb" * 32)


def test_alert_depth_constant():
    assert REORG_ALERT_DEPTH == 120


def test_needs_alert_boundary_119_no_120_yes():
    assert ReorgEvent(OLD, NEW, 10, 119).needs_alert is False
    assert ReorgEvent(OLD, NEW, 10, 120).needs_alert is True
    assert ReorgEvent(OLD, NEW, 10, 121).needs_alert is True
    assert ReorgEvent(OLD, NEW, 10, 0).needs_alert is False


def test_detect_same_tip_is_none():
    assert detect_reorg(OLD, OLD, 10, 120) is None
    assert detect_reorg(OLD, OLD, 10, 0) is None


def test_detect_different_tip_returns_event_without_chainwork():
    ev = detect_reorg(OLD, NEW, 10, 5)
    assert ev is not None
    assert ev.old_tip_hash == OLD and ev.new_tip_hash == NEW
    assert ev.fork_height == 10 and ev.depth == 5
    assert ev.needs_alert is False


def test_detect_chainwork_new_must_exceed_old():
    assert detect_reorg(OLD, NEW, 10, 5,
                        old_chainwork=100, new_chainwork=101) is not None
    # equal chainwork: first-seen wins -> old chain, no event
    assert detect_reorg(OLD, NEW, 10, 5,
                        old_chainwork=100, new_chainwork=100) is None
    # less chainwork: no event
    assert detect_reorg(OLD, NEW, 10, 5,
                        old_chainwork=100, new_chainwork=99) is None


def test_detect_chainwork_f102_discriminator():
    # Draft §2.1: A = 2 blocks @ target 6, B = 1 block @ target 3;
    # floor rule: B wins by exactly 1.
    from qam_node.consensus.header import chainwork
    a = 2 * chainwork(6)
    b = 1 * chainwork(3)
    assert b - a == 1
    assert detect_reorg(OLD, NEW, 10, 1,
                        old_chainwork=a, new_chainwork=b) is not None
    assert detect_reorg(OLD, NEW, 10, 1,
                        old_chainwork=b, new_chainwork=a) is None


def test_detect_chainwork_must_be_passed_together():
    with pytest.raises(ValueError, match="together"):
        detect_reorg(OLD, NEW, 10, 5, old_chainwork=100)
    with pytest.raises(ValueError, match="together"):
        detect_reorg(OLD, NEW, 10, 5, new_chainwork=100)


def test_detect_input_validation():
    with pytest.raises(ValueError):
        detect_reorg(b"short", NEW, 10, 5)
    with pytest.raises(ValueError):
        detect_reorg(OLD, NEW, -1, 5)
    with pytest.raises(ValueError):
        detect_reorg(OLD, NEW, 10, -1)
    with pytest.raises(ValueError):
        detect_reorg(OLD, NEW, 10, 5, old_chainwork=-1, new_chainwork=0)


def test_alert_does_not_block_chain_switch():
    # 120-block reorg: alert fires, but the switch decision is still
    # purely chainwork — the detector never vetoes it.
    ev = detect_reorg(OLD, NEW, 10, 120,
                      old_chainwork=100, new_chainwork=200)
    assert ev is not None and ev.needs_alert is True
    # same depth, new chain weaker: no switch (chainwork decides, not depth)
    assert detect_reorg(OLD, NEW, 10, 120,
                        old_chainwork=200, new_chainwork=100) is None


# --- manual review --------------------------------------------------------------

def test_review_ticket_deterministic():
    ev = ReorgEvent(OLD, NEW, 10, 120)
    t1 = request_manual_review(ev, reviewer="op-1", registered_at=1_798_761_600)
    t2 = request_manual_review(ev, reviewer="op-1", registered_at=1_798_761_600)
    assert t1 == t2
    assert t1.startswith("QAM-RVW-")
    assert derive_review_id(ev, "op-1", 1_798_761_600) == t1


def test_review_ticket_changes_with_inputs():
    ev = ReorgEvent(OLD, NEW, 10, 120)
    base = request_manual_review(ev, reviewer="op-1", registered_at=1_798_761_600)
    assert request_manual_review(ev, reviewer="op-2",
                                 registered_at=1_798_761_600) != base
    assert request_manual_review(ev, reviewer="op-1",
                                 registered_at=1_798_761_601) != base
    assert request_manual_review(ReorgEvent(OLD, NEW, 11, 120),
                                 reviewer="op-1",
                                 registered_at=1_798_761_600) != base


def test_review_record_complete():
    ev = ReorgEvent(OLD, NEW, 42, 150)
    ticket = request_manual_review(ev, reviewer="op-9",
                                   registered_at=1_798_761_600)
    rec = get_review_record(ticket)
    assert rec is not None
    assert rec["ticket_id"] == ticket
    assert rec["old_tip_hash"] == OLD
    assert rec["new_tip_hash"] == NEW
    assert rec["fork_height"] == 42
    assert rec["depth"] == 150
    assert rec["needs_alert"] is True
    assert rec["reviewer"] == "op-9"
    assert rec["registered_at"] == 1_798_761_600
    assert ticket in [r["ticket_id"] for r in list_review_records()]


def test_review_unknown_ticket_none():
    assert get_review_record("QAM-RVW-00000000000000000000") is None


def test_review_empty_reviewer_rejected():
    ev = ReorgEvent(OLD, NEW, 10, 120)
    with pytest.raises(ValueError, match="reviewer"):
        request_manual_review(ev, reviewer="   ")
    with pytest.raises(ValueError, match="reviewer"):
        request_manual_review(ev, reviewer="")


def test_review_does_not_change_chain_selection():
    # Review is a response to an anomaly, not a veto on consensus:
    # the detector's verdict is identical before and after review.
    ev = ReorgEvent(OLD, NEW, 10, 120)
    before = detect_reorg(OLD, NEW, 10, 120,
                          old_chainwork=100, new_chainwork=200)
    request_manual_review(ev, reviewer="op-1", registered_at=1_798_761_600)
    after = detect_reorg(OLD, NEW, 10, 120,
                         old_chainwork=100, new_chainwork=200)
    assert before == after
    assert before is not None and before.needs_alert is True
