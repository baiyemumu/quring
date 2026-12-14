"""D-2 timestamp boundary vectors (v7.20 F309/F310/F311).

Loads the coordinator-frozen vector file
``tests/fixtures/d2-timestamp-vectors-20261211.json`` (20 cases; do NOT edit
that file to make a test pass — report discrepancies instead) and
asserts each verdict plus the first-triggered rule label
(MTP -> FTL(b) -> LAG(d1)) against
:func:`qam_node.consensus.header.check_header_timestamp`.
"""
import json
from pathlib import Path

import pytest

from qam_node.consensus.header import (
    BlockHeader, check_header_timestamp, verify_header_timestamp,
)

VECTORS_PATH = (Path(__file__).resolve().parent / "fixtures"
                / "d2-timestamp-vectors-20261211.json")


def _load_cases():
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    return data["cases"]


CASES = _load_cases()


def test_d2_vector_file_has_20_cases():
    assert len(CASES) == 20
    assert len({c["name"] for c in CASES}) == 20


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_d2_timestamp_vector(case):
    # Minimal legal placeholders: only timestamps drive these rules.
    if case["parent_ts"] is None:
        parent = None
        header = BlockHeader(0, bytes(32), case["ts"], 2**224, 0, bytes(32))
    else:
        parent = BlockHeader(10, bytes(32), case["parent_ts"], 2**224, 0,
                             bytes(32))
        header = BlockHeader(11, bytes(32), case["ts"], 2**224, 0, bytes(32))
    ancestors = tuple(case["ancestor_timestamps"])
    reason = check_header_timestamp(
        header, parent, ancestors, now=case["now"],
        enforce_past_lag=case["enforce_past_lag"])
    if case["expect_valid"]:
        assert case["expect_rule"] == ""
        assert reason is None, f"{case['name']}: unexpected reject {reason!r}"
    else:
        assert reason is not None, f"{case['name']}: expected reject"
        assert reason.startswith(case["expect_rule"]), (
            f"{case['name']}: reason {reason!r} does not start with "
            f"{case['expect_rule']!r}")
    # Bool wrapper must agree with the reason form on every case.
    assert verify_header_timestamp(
        header, parent, ancestors, now=case["now"],
        enforce_past_lag=case["enforce_past_lag"]) is case["expect_valid"]
