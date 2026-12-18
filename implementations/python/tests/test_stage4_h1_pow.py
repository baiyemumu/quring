"""Stage 4 lane 2 — real h=1 header mined with real hash power.

The h=1 header in tests/fixtures/stage4_h1.json was mined on the
a private test machine, 4x datacenter-class GPU) on 2026-12-09: winner GPU 2,
nonce 9503385187, 34.038 s wall, 1,073,741,824 nonces scanned by the
winner, aggregate >= 126.18 MH/s (lower bound — 2^32 nonces scanned
across 4 GPUs). The full mining evidence (per-GPU logs, DAG sha256,
nvidia-smi snapshot, free 62 GB pre-check) is in
tests/fixtures/stage4_h1_mine_evidence.json (md5
5666fef2037af2388129ee268fdc318c — same as the server-side copy).

These tests re-verify that header locally through three independent
paths (Python light, C light, validate_header) and check the exact
mix_hash / result recorded at mining time, plus nonce+-1 controls.
They do NOT re-verify the whole block: the h=1 coinbase was built
with an ephemeral ML keypair (lane1_helpers.make_coinbase) whose key
was not saved, so the same coinbase transaction cannot be rebuilt.
See STAGE4-LANE2-REPORT.md.
"""
import hashlib
import json
import os

import pytest

from qam_node.consensus import ethash_c as EC
from qam_node.consensus.header import (
    BlockHeader, header_hash, validate_header, verify_header_pow,
)

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "fixtures", "stage4_h1.json")


def _load():
    with open(FIXTURE) as f:
        return json.load(f)


def _header(fx):
    h = fx["header"]
    return BlockHeader(
        height=h["height"],
        prev_hash=bytes.fromhex(h["prev_hash"]),
        timestamp=h["timestamp"],
        target=int(h["target_hex"], 16),
        nonce=fx["nonce"],
        merkle_root=bytes.fromhex(h["merkle_root"]),
    )


def test_h1_fixture_matches_mining_evidence():
    fx = _load()
    assert fx["nonce"] == 9503385187
    assert fx["header"]["header_hash"] == (
        "cbe9062773972bb2aa715c8e0fc17af82c11a15537c89bdfe9f4d6914ca38f11")
    assert fx["header"]["prev_hash"] == (
        "0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406")
    assert fx["header"]["timestamp"] == 1798761630  # T0 + 30
    assert fx["target"] == "2**224"
    assert fx["mix_hash"] == (
        "5092fb9c192ed04c45ab86d3524fe179101c5ca2cf3406f276fb5be9437215e7")
    assert fx["result"] == (
        "0000000032c7f53a2a22133465e659bc678973b616b5e390c4c1654d559a74fa")
    assert int(fx["result"], 16) < 2**224
    # Evidence file md5 matches the server-side copy.
    ev = os.path.join(os.path.dirname(FIXTURE),
                      "stage4_h1_mine_evidence.json")
    assert hashlib.md5(open(ev, "rb").read()).hexdigest() == (
        fx["mine_evidence_md5"])
    with open(ev) as f:
        mine = json.load(f)
    assert mine["status"] == "FOUND"
    assert mine["nonce"] == fx["nonce"]
    assert mine["winner_gpu"] == 2
    assert mine["header_hash"] == fx["header"]["header_hash"]


def test_h1_header_hash_recomputes():
    fx = _load()
    hdr = _header(fx)
    assert header_hash(hdr).hex() == fx["header"]["header_hash"]


def test_h1_pow_python_light_exact_mix_and_result():
    fx = _load()
    hdr = _header(fx)
    assert verify_header_pow(hdr) is True
    from qam_node.consensus import ethash as E
    cache, n_cache = E.get_cache(0)
    mix, result = E.hashimoto_light(
        bytes.fromhex(fx["header"]["header_hash"]), fx["nonce"],
        cache, n_cache, E.get_datasize(0))
    assert mix.hex() == fx["mix_hash"]
    assert result.hex() == fx["result"]


def test_h1_pow_c_light_exact_mix_and_result():
    fx = _load()
    hdr = _header(fx)
    assert verify_header_pow(hdr, mode="light") is True
    mix, result = EC.hashimoto_light(
        bytes.fromhex(fx["header"]["header_hash"]), fx["nonce"], 1)
    assert mix.hex() == fx["mix_hash"]
    assert result.hex() == fx["result"]
    assert EC.backend_name() == "c"


def test_h1_validate_header_accepts():
    fx = _load()
    hdr = _header(fx)
    from lane1_helpers import genesis_header
    parent = genesis_header()
    assert header_hash(parent).hex() == fx["header"]["prev_hash"]
    # T0 is a fixed draft example timestamp in the future relative to
    # the real clock; the +2h check needs an injected now (same
    # treatment as the Stage 3 tests).
    res = validate_header(hdr, parent, now=hdr.timestamp + 100)
    assert res.valid is True, res.reason
    assert res.chainwork_delta == 2**32
    assert res.header_hash.hex() == fx["header"]["header_hash"]


def test_h1_nonce_plus_minus_one_rejected():
    fx = _load()
    hdr = _header(fx)
    for nonce in (fx["nonce"] - 1, fx["nonce"] + 1):
        mix, result = EC.hashimoto_light(
            bytes.fromhex(fx["header"]["header_hash"]), nonce, 1)
        assert int.from_bytes(result, "big") >= 2**224
        bad = BlockHeader(height=hdr.height, prev_hash=hdr.prev_hash,
                          timestamp=hdr.timestamp, target=hdr.target,
                          nonce=nonce, merkle_root=hdr.merkle_root)
        assert verify_header_pow(bad) is False
