"""Discovery tests (lane 1, Stage 3).

Draft: §13.1.7 / D-4 (bootstrap nodes; 0 confirmed DNS seed domains).
NODEID dedup (v7.24 §2.2 item 7, (session, peer) single slot) is
tested in tests/test_p2p_nodeid.py and tests/test_p2p_gossip.py; the
old global NodeIdDedup is deleted.
"""
import pytest

from qam_node.p2p.discovery import (
    BootstrapPeer,
    discover_peers,
    discover_via_dht,
    resolve_dns_seed,
)


# --- discovery ---------------------------------------------------------------

def _bp(addr, kind="bootstrap-node"):
    return BootstrapPeer(addr, kind)


def test_discover_dedup_and_order():
    peers = discover_peers([
        _bp("10.0.0.1:30001"), _bp("10.0.0.1:30001"), _bp("10.0.0.2:30001"),
    ])
    assert [p.address for p in peers] == ["10.0.0.1:30001", "10.0.0.2:30001"]
    # discovery gives addresses only, never identity (draft §13.1.7 iron rule)
    assert all(p.node_id == b"" for p in peers)


def test_discover_max_peers_truncation():
    peers = discover_peers(
        [_bp(f"10.0.0.{i}:30001") for i in range(1, 6)], max_peers=3)
    assert len(peers) == 3
    assert peers[2].address == "10.0.0.3:30001"
    with pytest.raises(ValueError):
        discover_peers([_bp("10.0.0.1:30001")], max_peers=0)


def test_discover_empty_list():
    assert discover_peers([]) == []


def test_discover_bad_addresses_rejected():
    bad = ["", "no-port", "10.0.0.1:0", "10.0.0.1:65536",
           "10.0.0.1:notaport", "10.0.0.1:30001:extra", ":30001",
           "bad host!:30001", "[::1",
           "[::1]30001", "10.0.0.1: 30001"]
    # NOTE: "999.999.999.999:30001" is NOT in this list: it is not a
    # valid IPv4 address, but it is a syntactically valid DNS hostname
    # (all-numeric labels), so the validator accepts it as a hostname.
    for addr in bad:
        with pytest.raises(ValueError, match="bootstrap address"):
            discover_peers([_bp(addr)])


def test_discover_valid_address_forms():
    peers = discover_peers([
        _bp("192.168.1.1:30001"),
        _bp("[2001:db8::1]:30002"),
        _bp("node.example.com:30003"),
        _bp("  10.0.0.9:30004  "),  # surrounding whitespace stripped
    ])
    assert [p.address for p in peers] == [
        "192.168.1.1:30001", "[2001:db8::1]:30002",
        "node.example.com:30003", "10.0.0.9:30004"]


def test_discover_dns_seed_fail_closed():
    # 0 confirmed seed domains: no domain may be invented.
    with pytest.raises(ValueError, match="fail-closed"):
        discover_peers([_bp("seed.example.com:30001", kind="dns-seed")])
    with pytest.raises(ValueError, match="fail-closed"):
        resolve_dns_seed("seed.example.com")


def test_discover_unknown_kind_rejected():
    with pytest.raises(ValueError, match="unknown bootstrap kind"):
        discover_peers([_bp("10.0.0.1:30001", kind="weird")])


def test_discover_dht_not_implemented():
    with pytest.raises(NotImplementedError, match="DHT"):
        discover_via_dht()
