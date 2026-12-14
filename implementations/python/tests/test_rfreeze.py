"""R-FREEZE tests (lane 1).

The skeleton said ``height > h_end``; draft §15.2 + the C3 vector
(h == H_end, ML coinbase REJECTED) say ``height >= h_end``. The
implementation follows the draft; these tests pin ``>=``.
"""
import pytest

from lane1_helpers import (
    DUAL_DIGEST_SYN, ML_DIGEST_SYN, genesis_tx, make_tx_0x01, make_tx_0x04,
)
from qam_node.consensus.rfreeze import (
    RFreezeViolation, enforce_rfreeze, is_rfreeze_active,
)
from qam_node.consensus.transaction import Transaction, TxInput, TxOutput
from qam_node.crypto.keys import H_END, H_START

H = H_END


def _tx_0x01_in():
    prev = bytes.fromhex("aa" * 32)
    tx, _ = make_tx_0x01(prev, 0, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)])
    return tx


def _tx_0x01_out():
    # 0x04 input (valid sig not needed: enforce_rfreeze only reads types)
    prev = bytes.fromhex("bb" * 32)
    tx, _ = make_tx_0x04(prev, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)])
    return tx


def test_is_rfreeze_active_boundary_is_ge_not_gt():
    assert is_rfreeze_active(H - 1, H) is False
    assert is_rfreeze_active(H, H) is True  # the corrected boundary
    assert is_rfreeze_active(H + 1, H) is True


def test_enforce_before_h_end_passes():
    enforce_rfreeze(_tx_0x01_in(), H - 1, H)
    enforce_rfreeze(_tx_0x01_out(), H - 1, H)


def test_enforce_at_h_end_input_invalid():
    with pytest.raises(RFreezeViolation):
        enforce_rfreeze(_tx_0x01_in(), H, H)


def test_enforce_at_h_end_output_invalid_whole_tx():
    with pytest.raises(RFreezeViolation):
        enforce_rfreeze(_tx_0x01_out(), H, H)


def test_enforce_0x04_unaffected_after_h_end():
    prev = bytes.fromhex("bb" * 32)
    tx, _ = make_tx_0x04(prev, [TxOutput(0x04, 1_000_000, DUAL_DIGEST_SYN)])
    enforce_rfreeze(tx, H, H)
    enforce_rfreeze(tx, H + 1000, H)


def test_enforce_coinbase_exempt_at_h_end():
    # Genesis coinbase has no 0x01 input/output anyway; a non-genesis
    # coinbase paying 0x01 is exempt from enforce_rfreeze itself (F63
    # item ② rejects it in validate_coinbase instead).
    cb = Transaction(1, (TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (b"x" * 48,), ()),),
                     (TxOutput(0x01, 1_000_000, ML_DIGEST_SYN),
                      TxOutput(0xC1, 0, bytes(32))))
    enforce_rfreeze(cb, H, H)  # must NOT raise


def test_h_start_h_end_constants():
    assert H_START == 126_720
    assert H_END == 645_120
