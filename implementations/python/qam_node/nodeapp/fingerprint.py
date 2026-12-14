"""Official Quring identity fingerprints and fail-closed startup checks.

The public project name is Quring (量子图灵, ticker QUR).  ``QAM`` remains
only as the historical engineering codename embedded in protocol domain
strings such as ``QAM/v7/...``; changing those strings would change the
protocol fingerprints below.

This module is an anti-impersonation consistency check, not a proof that a
binary came from the official repository.  Release integrity still has to be
checked against ``SHA256SUMS`` and the provenance material in
``docs/provenance/``.  What this check does guarantee is narrower and useful:
a node built from this source refuses to start if its configured network,
chain fingerprint, chain ID, or deterministic local genesis does not match
the official constants, and it refuses to present itself as a mainnet node
while mainnet remains closed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from qam_node import config
from qam_node.nodeapp.genesis import genesis_hash
from qam_node.nodeapp.settings import DEFAULT_REGTEST_TARGET

PROJECT_NAME = "Quring"
PROJECT_NAME_ZH = "量子图灵"
TICKER = "QUR"
HISTORICAL_CODENAME = "QAM"
TOTAL_SUPPLY_QUR = "20,999,996.954"
TOTAL_SUPPLY_QUNIT = 2_099_999_695_400_000
DEFAULT_P2P_PORT = 31415

# Full 32-byte chain fingerprints.  The four-byte chain IDs are prefixes of
# these values, not independent identifiers.
OFFICIAL_FINGERPRINTS: dict[str, bytes] = {
    "mainnet": bytes.fromhex(
        "21d6db1009755ae2ed3916c6faabb9ea33c246c1bbdc295f7008a161bb8484a9"),
    "testnet": bytes.fromhex(
        "3466b0fe4a3c468db71679826f5c5aa924b3cbe4f16966893f8d50b331e456c8"),
    "regtest": bytes.fromhex(
        "00e94446178af20805715e947357929051aabd9e87d29e05c8a27e524b15b004"),
}

OFFICIAL_CHAIN_IDS: dict[str, bytes] = {
    network: fingerprint[:4]
    for network, fingerprint in OFFICIAL_FINGERPRINTS.items()
}

# Deterministic *local* genesis hashes for the networks this entry point can
# run.  They are not an official public-testnet genesis announcement: a
# future public testnet must announce its genesis separately and reset local
# datadirs.  Regtest uses the default TEST-ONLY target below.
OFFICIAL_LOCAL_GENESIS_HASHES: dict[str, bytes] = {
    "testnet": bytes.fromhex(
        "69e506717fd1d2ce356eaddfebd1bd63d72203283543d8931b691c27f304ff5a"),
    "regtest": bytes.fromhex(
        "9d2085bc8d7de100d151c7c76faa3e31e828815a473333db7c072570a5f649a4"),
}

RUNNABLE_NETWORKS = ("testnet", "regtest")


class OfficialIdentityError(RuntimeError):
    """Raised when local identity constants do not match Quring's."""


@dataclass(frozen=True)
class OfficialIdentity:
    network: str
    fingerprint: bytes
    chain_id: bytes
    genesis_hash: bytes


def _expected_fingerprint_from_codename(network: str) -> bytes:
    return hashlib.sha3_256(
        f"{HISTORICAL_CODENAME}/{network}/v6".encode("ascii")).digest()


def verify_official_identity(
    network: str,
    fingerprint: bytes,
    chain_id: bytes,
    local_genesis_hash: bytes,
    *,
    regtest_target: int | None = None,
) -> OfficialIdentity:
    """Verify identity constants for a runnable network, fail closed.

    ``mainnet`` is deliberately rejected even if the caller supplies the
    correct mainnet fingerprint: there is no official mainnet, genesis, or
    coin, so no build of this entry point may claim mainnet identity.
    """

    if network == "mainnet":
        raise OfficialIdentityError(
            "OFFICIAL IDENTITY CHECK FAILED: mainnet is not open; "
            "Quring has no official mainnet, genesis, or issued coin. "
            "Refusing to run with a mainnet identity.")
    if network not in RUNNABLE_NETWORKS:
        raise OfficialIdentityError(
            "OFFICIAL IDENTITY CHECK FAILED: "
            f"unknown network {network!r}; refusing to start.")

    expected_fingerprint = OFFICIAL_FINGERPRINTS[network]
    problems: list[str] = []

    # The constants in config.py, the codename-derived fingerprint, and the
    # pinned official value must all agree.  Checking only one source would
    # let a one-line edit silently rebrand a different chain as Quring.
    config_fingerprint = {
        "testnet": config.CHAIN_FINGERPRINT_TESTNET,
        "regtest": config.CHAIN_FINGERPRINT_REGTEST,
    }[network]
    if config_fingerprint != expected_fingerprint:
        problems.append("config chain fingerprint differs from official")
    if _expected_fingerprint_from_codename(network) != expected_fingerprint:
        problems.append("codename-derived fingerprint differs from official")
    if fingerprint != expected_fingerprint:
        problems.append("configured chain fingerprint differs from official")
    if chain_id != OFFICIAL_CHAIN_IDS[network]:
        problems.append("configured chain_id differs from official")
    if chain_id != fingerprint[:4]:
        problems.append("chain_id is not the fingerprint prefix")

    if config.TOTAL_SUPPLY_QUNIT != TOTAL_SUPPLY_QUNIT:
        problems.append("total supply constant differs from official")
    if config.DEFAULT_P2P_PORT != DEFAULT_P2P_PORT:
        problems.append("default P2P port differs from official")

    if network == "regtest":
        effective_target = (
            DEFAULT_REGTEST_TARGET if regtest_target is None
            else regtest_target)
        expected_genesis = (
            OFFICIAL_LOCAL_GENESIS_HASHES["regtest"]
            if effective_target == DEFAULT_REGTEST_TARGET
            else genesis_hash("regtest", effective_target))
    else:
        if regtest_target is not None:
            problems.append("regtest target supplied for testnet")
        expected_genesis = OFFICIAL_LOCAL_GENESIS_HASHES["testnet"]

    # Recompute rather than trusting the pinned table alone.
    recomputed_genesis = genesis_hash(
        network,
        DEFAULT_REGTEST_TARGET if network == "regtest" and
        regtest_target is None else regtest_target)
    if recomputed_genesis != expected_genesis:
        problems.append("recomputed local genesis differs from official")
    if local_genesis_hash != expected_genesis:
        problems.append("configured local genesis differs from official")

    if problems:
        raise OfficialIdentityError(
            "OFFICIAL IDENTITY CHECK FAILED for Quring "
            f"({network}): " + "; ".join(problems) +
            ". Refusing to start; do not treat this build/datadir as "
            "official Quring.")

    return OfficialIdentity(
        network=network,
        fingerprint=expected_fingerprint,
        chain_id=OFFICIAL_CHAIN_IDS[network],
        genesis_hash=expected_genesis,
    )


def verify_settings_identity(settings) -> OfficialIdentity:
    """Verify a ``NodeSettings``-shaped object before opening the chain."""

    return verify_official_identity(
        settings.network,
        settings.fingerprint,
        settings.chain_id,
        genesis_hash(
            settings.network,
            settings.effective_regtest_target),
        regtest_target=settings.effective_regtest_target,
    )
