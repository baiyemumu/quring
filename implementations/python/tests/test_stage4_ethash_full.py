"""Stage 4 lane 2 — Ethash C full-DAG path vs light path.

``hashimoto_full`` runs the real 1 GiB epoch-0 DAG through libethash
(``qam_ethash_full_compute``); it is NEVER the light path relabelled.
The full DAG takes ~13 minutes to build single-threaded the first
time in a process (measured 790.4 s on 2026-12-09), so the tests that
need it are gated behind ``QAM_TEST_FULL_DAG=1`` and share one
module-scoped DAG build; without the variable they skip with a clear
reason instead of silently passing. The ungated tests (mode validation,
degenerate targets) always run.

Vectors: the two C light vectors from Stage 3 (nonce 0 and 4 on the
zero header hash), plus boundary nonces 1, 2**32-1, 2**32, 2**64-1,
the all-0xFF header hash, and the real mined h=1 head (nonce
9503385187, mix 5092fb9c...). Each group asserts C full == C light
== Python light, byte for byte.
"""
import json
import os

import pytest

from qam_node.consensus import ethash as E
from qam_node.consensus import ethash_c as EC
from qam_node.consensus.header import (
    BlockHeader, verify_header_pow,
)

FULL_DAG = os.environ.get("QAM_TEST_FULL_DAG") == "1"
FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "fixtures", "stage4_h1.json")

# (header_hash_hex, nonce, block_number)
VECTORS = [
    ("00" * 32, 0, 0),
    ("00" * 32, 4, 0),
    ("00" * 32, 1, 0),
    ("00" * 32, 2**32 - 1, 0),
    ("00" * 32, 2**32, 0),
    ("00" * 32, 2**64 - 1, 0),
    ("ff" * 32, 0, 0),
    ("cbe9062773972bb2aa715c8e0fc17af82c11a15537c89bdfe9f4d6914ca38f11",
     9503385187, 1),
]

KNOWN = {
    ("00" * 32, 0): (
        "c763d8572dec8e75534d2007e265fa95f21be2912fa0625842683ef4329f9021",
        "66168636ccf123558a858e585bf81400de28947be61d503c311dbb9d09703eed"),
    ("00" * 32, 4): (
        "cfb6442c0e52662873c86a066e30968ed2a2f5e89b2e14ae2a23d0ab709854f6",
        None),
}


@pytest.fixture(scope="module")
def full_dag_ready():
    if not FULL_DAG:
        pytest.skip(
            "full-DAG tests need QAM_TEST_FULL_DAG=1 (epoch-0 DAG build "
            "takes ~13 min single-threaded; see STAGE4-LANE2-REPORT.md)")
    assert EC.backend_name() == "c", "full DAG requires the C backend"
    yield


@pytest.fixture(scope="module")
def py_cache():
    cache, n_cache = E.get_cache(0)
    return cache, n_cache


def test_verify_header_pow_rejects_bad_mode():
    hdr = BlockHeader(1, bytes(32), 1798761630, 2**224, 0, bytes(32))
    with pytest.raises(ValueError, match="mode"):
        verify_header_pow(hdr, mode="bogus")


def test_verify_pow_full_degenerate_target():
    ok, mix, result = EC.verify_pow_full(bytes(32), 0, 0)
    assert ok is False
    assert mix == bytes(32) and result == bytes(32)


@pytest.mark.parametrize("hh_hex,nonce,block_number", VECTORS)
def test_c_full_equals_c_light_and_python_light(
        full_dag_ready, py_cache, hh_hex, nonce, block_number):
    hh = bytes.fromhex(hh_hex)
    mix_f, res_f = EC.hashimoto_full(hh, nonce, block_number)
    mix_c, res_c = EC.hashimoto_light(hh, nonce, block_number)
    assert mix_f == mix_c, (hh_hex, nonce)
    assert res_f == res_c, (hh_hex, nonce)
    cache, n_cache = py_cache
    mix_p, res_p = E.hashimoto_light(
        hh, nonce, cache, n_cache, E.get_datasize(0))
    assert mix_f == mix_p, (hh_hex, nonce)
    assert res_f == res_p, (hh_hex, nonce)
    known = KNOWN.get((hh_hex, nonce))
    if known is not None:
        assert mix_f.hex() == known[0]
        if known[1] is not None:
            assert res_f.hex() == known[1]


def test_h1_head_verifies_through_full_path(full_dag_ready):
    with open(FIXTURE) as f:
        fx = json.load(f)
    h = fx["header"]
    hdr = BlockHeader(
        height=h["height"], prev_hash=bytes.fromhex(h["prev_hash"]),
        timestamp=h["timestamp"], target=int(h["target_hex"], 16),
        nonce=fx["nonce"], merkle_root=bytes.fromhex(h["merkle_root"]))
    assert verify_header_pow(hdr, mode="full") is True
    mix, result = EC.hashimoto_full(
        bytes.fromhex(h["header_hash"]), fx["nonce"], 1)
    assert mix.hex() == fx["mix_hash"]
    assert result.hex() == fx["result"]
    bad = BlockHeader(
        height=h["height"], prev_hash=bytes.fromhex(h["prev_hash"]),
        timestamp=h["timestamp"], target=int(h["target_hex"], 16),
        nonce=fx["nonce"] + 1,
        merkle_root=bytes.fromhex(h["merkle_root"]))
    assert verify_header_pow(bad, mode="full") is False


def test_full_dag_free_and_rebuild(full_dag_ready):
    # Freeing must not corrupt the light path, and a second full
    # compute must rebuild the DAG and agree with light again.
    EC.free_full()
    mix_f, res_f = EC.hashimoto_full(bytes(32), 0, 0)
    mix_c, res_c = EC.hashimoto_light(bytes(32), 0, 0)
    assert mix_f == mix_c and res_f == res_c
