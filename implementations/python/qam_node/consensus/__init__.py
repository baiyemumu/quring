"""Consensus module (F233 ①) — Stage 2 implemented (lane 1).

Draft: v7.13 §2.1 (block header / transaction / H-HEIGHT / chainwork),
§2.2 (signature ctx, R-FREEZE), §15.2 (R-FREEZE), §3.2 (Ethash).
Submodules: header (header validation), transaction (transaction
validation), rfreeze (R-FREEZE enforcement), ethash (pure-Python Ethash
reference — correctness only, see its docstring for the performance
boundary), ethash_c (Ethash C boundary over borrowed libethash, Stage 3
lane 2 — backend "c" or "python-reference", see its docstring).

Signature verification: single-sig paths accept an injected
``verify_sig`` callable and default to ``qam_node.crypto.keys``; the
0x04 dual path calls ``crypto.keys.verify_dual_tx`` directly (R-DUAL-04,
F278). PoW verification in the Python reference path goes through
:mod:`qam_node.consensus.ethash`; production verification goes through
the C/CUDA boundary (Stage 3+ TODO, MVP verified path).
"""

from qam_node.consensus.ethash import (
    calc_dataset_item,
    hashimoto_full,
    hashimoto_light,
    keccak_256,
    keccak_512,
    mkcache,
)
from qam_node.consensus.ethash_c import (
    BACKEND as ETHASH_BACKEND,
)
from qam_node.consensus.ethash_c import (
    backend_name as ethash_backend_name,
)
from qam_node.consensus.ethash_c import (
    c_available as ethash_c_available,
)
from qam_node.consensus.ethash_c import (
    dag_item as ethash_c_dag_item,
)
from qam_node.consensus.ethash_c import (
    hashimoto_light as ethash_c_hashimoto_light,
)
from qam_node.consensus.ethash_c import (
    require_c_backend as ethash_require_c_backend,
)
from qam_node.consensus.ethash_c import (
    verify_pow as ethash_c_verify_pow,
)
from qam_node.consensus.header import (
    TIMESTAMP_FUTURE_LIMIT_SECONDS,
    TIMESTAMP_PAST_LAG_LIMIT_SECONDS,
    BlockHeader,
    HeaderValidationResult,
    chainwork,
    check_header_timestamp,
    header_hash,
    is_testnet_min_diff_block,
    serialize_header,
    testnet_min_diff_eligible,
    validate_header,
    verify_header_pow,
    verify_header_target,
    verify_header_timestamp,
)
from qam_node.consensus.rfreeze import (
    RFreezeViolation,
    enforce_rfreeze,
    is_rfreeze_active,
)
from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    TxValidationResult,
    compute_txid,
    compute_wtxid,
    serialize_tx_body,
    serialize_witness,
    verify_transaction,
)

__all__ = [
    "BlockHeader",
    "TIMESTAMP_FUTURE_LIMIT_SECONDS",
    "TIMESTAMP_PAST_LAG_LIMIT_SECONDS",
    "ETHASH_BACKEND",
    "HeaderValidationResult",
    "RFreezeViolation",
    "Transaction",
    "TxInput",
    "TxOutput",
    "TxValidationResult",
    "calc_dataset_item",
    "chainwork",
    "check_header_timestamp",
    "compute_txid",
    "compute_wtxid",
    "enforce_rfreeze",
    "ethash_backend_name",
    "ethash_c_available",
    "ethash_c_dag_item",
    "ethash_c_hashimoto_light",
    "ethash_c_verify_pow",
    "ethash_require_c_backend",
    "hashimoto_full",
    "hashimoto_light",
    "header_hash",
    "is_testnet_min_diff_block",
    "is_rfreeze_active",
    "keccak_256",
    "keccak_512",
    "mkcache",
    "serialize_header",
    "testnet_min_diff_eligible",
    "serialize_tx_body",
    "serialize_witness",
    "validate_header",
    "verify_header_pow",
    "verify_header_target",
    "verify_header_timestamp",
    "verify_transaction",
]
