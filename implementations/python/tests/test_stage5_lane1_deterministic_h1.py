"""Stage 5 lane 1 — deterministic h=1 FULL block revalidation.

The h=1 block in tests/fixtures/stage5_h1_deterministic.json was mined
on the a private test machine, 4x datacenter-class GPU) on 2026-12-09: winner
GPU 0, nonce 3095445156, 96.102 s wall, aggregate >= 134.07 MH/s
(lower bound). Unlike the Stage 4 h=1 header (ephemeral coinbase key,
header-only verification), this block's coinbase is DETERMINISTIC:
miner keypair from fixed seed A / type 0x01 / seq 0 via the F232
callback-injection route, signature likewise deterministic (injected
DRBG, same seed) — so the whole block rebuilds locally and passes
full validate_block. Mining evidence (per-GPU logs, DAG sha256,
nvidia-smi snapshot, free/available pre-check) is in
tests/fixtures/stage5_h1_mine_evidence.json (md5 recorded in the
fixture; same as the server-side copy).

These tests re-verify the block locally through three independent
paths (Python light, C light, validate_header + validate_block) and
check the exact mix_hash / result recorded at mining time, plus
nonce+-1 controls and rebuild determinism.

F313 note (v7.21): the fixture is HISTORICAL pre-F313 evidence and
is NOT rewritten. The deterministic coinbase now commits to height
1 (+8 B), so its txid/merkle root/header hash differ from the mined
fixture (coinbase txid ab133253... -> c148a3e2..., header
7fba043c... -> 1f31d5c2...); the mined nonce does NOT satisfy PoW
for the new header and no test claims it does. The historical
header's own PoW evidence (hash/nonce/mix/result, prev_hash =
unchanged genesis) is still re-verified as recorded; the rebuilt
F313 block is checked through validate_block (which does not check
PoW) only.
"""
import hashlib
import json
import os

import pytest

from qam_node.consensus import ethash_c as EC
from qam_node.consensus.header import (
    BlockHeader, header_hash, validate_header, verify_header_pow,
)
from qam_node.consensus.transaction import (
    compute_txid, serialize_tx_body, serialize_witness,
)
from qam_node.validation.block import (
    Block, block_reward_qunit, validate_block,
)
from lane1_helpers import FP, genesis_header
from stage5_lane1_helpers import (
    MINER_COINBASE_PAY_QUNIT, build_deterministic_coinbase,
    build_deterministic_h1_block, deterministic_miner_keypair,
)

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "fixtures", "stage5_h1_deterministic.json")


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
    assert fx["nonce"] == 3095445156
    assert fx["header"]["header_hash"] == (
        "7fba043c6c15f1e824b99dd50aaf99452a5cf28e1b4c7c71a76e854c636c9163")
    assert fx["header"]["prev_hash"] == (
        "0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406")
    assert fx["header"]["timestamp"] == 1798761630  # T0 + 30
    assert fx["target"] == "2**224"
    assert fx["header"]["coinbase_txid"] == (
        "ab13325369d830d8847f48597c2b75ef4acc639ae56f26a20760938451b3d654")
    assert fx["mix_hash"] == (
        "7ecf0a80fd555475c5f7c2aa36e4ce49d09b67967d71b2db1d6dd90d9247ee48")
    assert fx["result"] == (
        "00000000c1dce6f7ac16b07c99a0502ecf886aa9d25d2a92669260415440e16b")
    assert int(fx["result"], 16) < 2**224
    assert fx["mining"]["winner_gpu"] == 0
    assert fx["mining"]["dag_sha256"] == (
        "fa6ec5825ba51a1ff621fc584ecb89a6ca1d6f654a82f1af2b99d1e1c01b2993")
    assert fx["mining"]["verify_before_mining"][-1] == "verify_all=PASS 5/5"
    # Evidence file md5 matches the server-side copy.
    ev = os.path.join(os.path.dirname(FIXTURE),
                      "stage5_h1_mine_evidence.json")
    assert hashlib.md5(open(ev, "rb").read()).hexdigest() == (
        fx["mine_evidence_md5"])
    with open(ev) as f:
        mine = json.load(f)
    assert mine["status"] == "FOUND"
    assert mine["nonce"] == fx["nonce"]
    assert mine["winner_gpu"] == 0
    assert mine["header_hash"] == fx["header"]["header_hash"]
    assert mine["elapsed_s"] == fx["mining"]["elapsed_s"]


def test_deterministic_coinbase_rebuilds_f313_format():
    # Rebuild from the fixed seed only, in F313 format: the new body
    # is exactly the historical fixture body with the 8-byte height
    # commitment (uint64le 1) inserted after the miner pubkey.
    import struct
    fx = _load()
    cb = build_deterministic_coinbase()
    assert cb.inputs[0].coinbase_height == 1
    assert compute_txid(serialize_tx_body(cb), FP).hex() == (
        "c148a3e2bdff44ea9299f32538b0f89a4d651af5ae22187c1e3d7ecf0903d370")
    old_body = bytes.fromhex(fx["coinbase"]["tx_body_hex"])
    insert_at = 4 + 4 + 32 + 4 + 1 + 4 + 1952  # end of miner pubkey
    assert serialize_tx_body(cb) == (
        old_body[:insert_at] + struct.pack("<Q", 1) + old_body[insert_at:])
    # Deterministic signature over the new body: differs from the
    # historical witness, identical across rebuilds.
    assert serialize_witness(cb).hex() != fx["coinbase"]["witness_hex"]
    assert cb.inputs[0].pubkeys[0].hex() == fx["miner"]["public_key_hex"]
    assert cb.inputs[0].pubkeys[0].hex().startswith("8d7e1c83")  # Exp 1 anchor
    cb2 = build_deterministic_coinbase()
    assert serialize_tx_body(cb2) == serialize_tx_body(cb)
    assert serialize_witness(cb2) == serialize_witness(cb)


def test_deterministic_h1_block_rebuilds_f313_header():
    # F313 header: same prev_hash (genesis unchanged), new merkle
    # root / header hash. The historical mined nonce is NOT claimed
    # to satisfy PoW for this header.
    fx = _load()
    block, hh, txid = build_deterministic_h1_block()
    assert block.header.prev_hash.hex() == fx["header"]["prev_hash"]
    assert hh.hex() == (
        "1f31d5c27ae251a9e1a67df9fcc41ee50cac9ba1854f4ab7fbf19d04c61c3399")
    assert hh.hex() != fx["header"]["header_hash"]
    assert txid.hex() == (
        "c148a3e2bdff44ea9299f32538b0f89a4d651af5ae22187c1e3d7ecf0903d370")
    assert block.header.merkle_root.hex() == (
        "119c3e9385b380bf1fcbacfba7d2e6992efceb6ee718e6e389a0aaa6f2d4c9ea")


def test_coinbase_pays_exactly_block_reward():
    fx = _load()
    assert block_reward_qunit(1) == MINER_COINBASE_PAY_QUNIT == 250_000_000
    pays = [o for o in fx["coinbase"]["outputs"]
            if o["type_byte"] in ("0x01", "0x02", "0x04", "0x07", "0x08")]
    assert len(pays) == 1
    assert pays[0]["amount_qunit"] == 250_000_000
    assert pays[0]["payload_hex"] == fx["miner"]["address_digest_hex"]
    assert fx["coinbase"]["outputs"][-1]["type_byte"] == "0xC1"  # wtxid commit last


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
    parent = genesis_header()
    assert header_hash(parent).hex() == fx["header"]["prev_hash"]
    res = validate_header(hdr, parent, now=hdr.timestamp + 100)
    assert res.valid is True, res.reason
    assert res.chainwork_delta == 2**32
    assert res.header_hash.hex() == fx["header"]["header_hash"]


def test_h1_full_block_validate_block_accepts():
    # The WHOLE rebuilt F313 block (header + deterministic coinbase)
    # passes validate_block. validate_block does not check PoW; the
    # historical mined nonce is carried only as a placeholder and
    # is not claimed to satisfy PoW for the F313 header.
    fx = _load()
    block, _hh, txid = build_deterministic_h1_block(nonce=fx["nonce"])
    assert txid.hex() == (
        "c148a3e2bdff44ea9299f32538b0f89a4d651af5ae22187c1e3d7ecf0903d370")
    parent = genesis_header()
    res = validate_block(block, parent, 2**224)
    assert res.valid is True, res.reason
    assert res.orphan is False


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
        # And the full block with a bad nonce fails header validation.
        cb = build_deterministic_coinbase()
        res = validate_header(bad, genesis_header(),
                              now=bad.timestamp + 100)
        assert res.valid is False
