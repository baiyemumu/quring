"""Block-validation module (F233 ⑤) — Stage 2 implemented (lane 1).

Draft: v7.13 §2.1 (whole-block validation, H-HEIGHT, orphan cache),
§1.3/§1.4 (difficulty, reward), §15.2 (coinbase format and signature
matrix), Appendix A.5 (coinbase boundary vectors C1–C5).

Submodules: block (whole-block validation), coinbase (coinbase
validation), announce (0xB2/0xB3/0xB5 data-output embedded-signature
verification, Stage 3 lane 2), registry (0x08 versioned-address logic
registry + L2 activation, Stage 3 lane 2). PoW / MTP timestamp live in
:mod:`qam_node.consensus.header` — see ``validation.block`` docstring
for the split; the orphan cache itself is a later lane (this module
only flags ``orphan=True``).
"""

from qam_node.validation.announce import (
    AnnounceVerifyResult,
    build_canonical_announcement,
    build_m_release_ann,
    build_m_revoke,
    build_m_tls_ann,
    build_m_withdraw,
    build_tls_announcement,
    compute_revoke_ref,
    verify_announce,
    verify_revoke,
    verify_withdraw,
)
from qam_node.validation.registry import (
    LOGIC_DUAL,
    LOGIC_ML_DSA,
    LOGIC_SLH_DSA,
    LogicEntry,
    RegistryCheckResult,
    address_digest_08,
    check_logic,
    key_material_for,
)

from qam_node.validation.block import (
    Block,
    BlockValidationResult,
    block_reward_qunit,
    compute_tx_root,
    compute_wtxid_root,
    validate_block,
)
from qam_node.validation.coinbase import (
    CoinbaseValidationResult,
    validate_coinbase,
    validate_coinbase_detailed,
)

__all__ = [
    "AnnounceVerifyResult",
    "Block",
    "BlockValidationResult",
    "CoinbaseValidationResult",
    "LOGIC_DUAL",
    "LOGIC_ML_DSA",
    "LOGIC_SLH_DSA",
    "LogicEntry",
    "RegistryCheckResult",
    "address_digest_08",
    "block_reward_qunit",
    "build_canonical_announcement",
    "build_m_release_ann",
    "build_m_revoke",
    "build_m_tls_ann",
    "build_m_withdraw",
    "build_tls_announcement",
    "check_logic",
    "compute_revoke_ref",
    "compute_tx_root",
    "compute_wtxid_root",
    "key_material_for",
    "validate_block",
    "validate_coinbase",
    "validate_coinbase_detailed",
    "verify_announce",
    "verify_revoke",
    "verify_withdraw",
]
