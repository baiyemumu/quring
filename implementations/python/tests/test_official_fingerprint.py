"""Official Quring identity fingerprint startup checks."""

import pytest

from qam_node import config
from qam_node.nodeapp.fingerprint import (
    OFFICIAL_CHAIN_IDS,
    OFFICIAL_FINGERPRINTS,
    OFFICIAL_LOCAL_GENESIS_HASHES,
    OfficialIdentityError,
    verify_official_identity,
    verify_settings_identity,
)
from qam_node.nodeapp.genesis import genesis_hash
from qam_node.nodeapp.settings import DEFAULT_REGTEST_TARGET, load_settings


def test_official_constants_match_config_and_genesis():
    assert OFFICIAL_FINGERPRINTS["mainnet"] == (
        config.CHAIN_FINGERPRINT_MAINNET)
    assert OFFICIAL_FINGERPRINTS["testnet"] == (
        config.CHAIN_FINGERPRINT_TESTNET)
    assert OFFICIAL_FINGERPRINTS["regtest"] == (
        config.CHAIN_FINGERPRINT_REGTEST)
    assert OFFICIAL_CHAIN_IDS["mainnet"].hex() == "21d6db10"
    assert OFFICIAL_CHAIN_IDS["testnet"].hex() == "3466b0fe"
    assert OFFICIAL_LOCAL_GENESIS_HASHES["testnet"] == genesis_hash(
        "testnet")
    assert OFFICIAL_LOCAL_GENESIS_HASHES["regtest"] == genesis_hash(
        "regtest", DEFAULT_REGTEST_TARGET)


@pytest.mark.parametrize("network", ["testnet", "regtest"])
def test_verify_settings_identity_passes(network):
    settings = load_settings(overrides={"network": network})
    identity = verify_settings_identity(settings)
    assert identity.network == network
    assert identity.fingerprint == OFFICIAL_FINGERPRINTS[network]
    assert identity.chain_id == OFFICIAL_CHAIN_IDS[network]
    assert identity.genesis_hash == OFFICIAL_LOCAL_GENESIS_HASHES[network]


def test_mainnet_identity_refused_even_with_official_fingerprint():
    with pytest.raises(OfficialIdentityError, match="mainnet is not open"):
        verify_official_identity(
            "mainnet",
            OFFICIAL_FINGERPRINTS["mainnet"],
            OFFICIAL_CHAIN_IDS["mainnet"],
            bytes(32),
        )


@pytest.mark.parametrize(
    "field", ["fingerprint", "chain_id", "genesis"])
def test_tampered_identity_refused(field):
    fingerprint = OFFICIAL_FINGERPRINTS["testnet"]
    chain_id = OFFICIAL_CHAIN_IDS["testnet"]
    genesis = OFFICIAL_LOCAL_GENESIS_HASHES["testnet"]
    if field == "fingerprint":
        fingerprint = bytes([fingerprint[0] ^ 1]) + fingerprint[1:]
    elif field == "chain_id":
        chain_id = bytes([chain_id[0] ^ 1]) + chain_id[1:]
    else:
        genesis = bytes([genesis[0] ^ 1]) + genesis[1:]
    with pytest.raises(
            OfficialIdentityError, match="OFFICIAL IDENTITY CHECK FAILED"):
        verify_official_identity(
            "testnet", fingerprint, chain_id, genesis)


def test_unknown_network_refused():
    with pytest.raises(OfficialIdentityError, match="unknown network"):
        verify_official_identity(
            "othernet",
            OFFICIAL_FINGERPRINTS["testnet"],
            OFFICIAL_CHAIN_IDS["testnet"],
            OFFICIAL_LOCAL_GENESIS_HASHES["testnet"],
        )
