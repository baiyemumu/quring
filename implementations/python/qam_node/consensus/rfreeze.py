"""R-FREEZE enforcement (F233 Stage 2, lane 1) — implemented.

Draft basis: v7.13 §15.2 (R-FREEZE, F43/F63), §2.1 (H-HEIGHT is the
prerequisite: without it a miner could file a low height and keep 0x01
inputs valid forever), F176 (H_end frozen by the L2 pure function, never
extended).

CORRECTED SKELETON TYPO (found by this lane): the skeleton's
``rfreeze.py`` and ``consensus/MODULE.md`` docstrings said the freeze
activates when ``height > h_end``. That contradicts the draft §15.2
("height >= H_end: any 0x01 input/output invalid") and the C3 vector
(h = 645,120 = H_end, ML-DSA coinbase REJECTED — and, by the same rule,
a 0x01 input at exactly H_end is invalid). The draft + vector govern:
``is_rfreeze_active(height, h_end) = (height >= h_end)``. Both
docstrings are corrected here; the change is also reported to the
coordinator.

Rules implemented:
  - At height >= h_end, any transaction containing a 0x01 input OR a
    0x01 output is invalid as a whole (atomicity, §15.2/F63).
  - Coinbase is EXEMPT: its input tag is 0x00, it spends no UTXO, and
    it stays valid after H_end; its signature algorithm switches to SLH
    per the coinbase matrix (§2.1/§3.2, F122). Callers must NOT pass a
    coinbase transaction to :func:`enforce_rfreeze` — use
    :mod:`qam_node.validation.coinbase` for coinbase (which also enforces
    F63 item ②: no 0x01 coinbase payout at/after H_end).
  - Output-side detection uses the output's stored type byte (§2.1/F73);
    no public-key recomputation is needed.
"""

from __future__ import annotations

from qam_node.consensus.transaction import Transaction

ADDR_ML_SINGLE = 0x01
ADDR_COINBASE_TAG = 0x00


class RFreezeViolation(ValueError):
    """A transaction/block violates R-FREEZE: 0x01 input or output at or
    after H_end."""


def is_rfreeze_active(height: int, h_end: int) -> bool:
    """Whether R-FREEZE is active: True iff ``height >= h_end``.

    ``h_end`` is frozen by the L2 pure function and never extended
    (F176); this function only compares, it never computes h_end.
    NOTE: ``>=``, not ``>`` — see the module docstring (skeleton typo
    corrected against draft §15.2 + C3 vector at h == H_end).
    """
    return height >= h_end


def enforce_rfreeze(tx: Transaction, height: int, h_end: int) -> None:
    """Enforce R-FREEZE on a NON-coinbase transaction.

    Raises :class:`RFreezeViolation` if the freeze is active at
    ``height`` and the transaction contains a 0x01 input or a 0x01
    output; returns None when it passes. Coinbase-shaped transactions
    (single 0x00-tagged input) are exempt by construction — the
    exemption lives here so a caller cannot accidentally freeze a
    coinbase (F63 item ②, coinbase paying 0x01 at/after H_end, is
    enforced separately in :mod:`qam_node.validation.coinbase`).
    Call sites: transaction validation (consensus) and whole-block
    validation (validation).
    """
    if not is_rfreeze_active(height, h_end):
        return
    if (len(tx.inputs) == 1 and tx.inputs[0].addr_type == ADDR_COINBASE_TAG
            and tx.inputs[0].prev_txid == bytes(32)):
        return  # coinbase exempt (spends no UTXO; §2.1/§3.2, F122)
    for inp in tx.inputs:
        if inp.addr_type == ADDR_ML_SINGLE:
            raise RFreezeViolation(
                f"R-FREEZE: 0x01 input invalid at height {height} >= "
                f"H_end {h_end}")
    for out in tx.outputs:
        if out.type_byte == ADDR_ML_SINGLE:
            raise RFreezeViolation(
                f"R-FREEZE: 0x01 output invalid at height {height} >= "
                f"H_end {h_end} (whole transaction invalid)")
