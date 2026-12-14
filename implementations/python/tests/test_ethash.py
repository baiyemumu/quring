"""Ethash reference tests (lane 1).

Values are copied from ``qam-bench/ethash_verify.py`` /
``ethash_verify.log`` (Python <-> C cross-validation 8/8 PASS, libethash
C on a private test machine) — NOT invented here. ``dag_sample.py`` holds no Ethash
values (it is a SHA3-throughput sampler) and is not used.
"""
import pytest

from qam_node.consensus import ethash as E

# C ground truth (ethash_verify.py): header = 32 zero bytes, block 0.
C_DAG_ITEM = {
    0: "22db2229cc516c46d2210086f1ab417e0bd1c3827c5ecc6af7d3a33f8dae332bab5aa31fc58e71cff27666e81bf418775e74839743ca9d410fdf514d009bcec2",
    1: "e5263184c4985ca0570d1ebdf507049e427dc86c7e96485739c0960a2ce4e6eb386d5aa39471876225c23c5b69443f6d5db8120fe3204cedcfefd0347f69ec1d",
    2: "5032bb01e2f49e791d56e1fe216bea4887ec06b1859e2f025f6cd029d9144620f0d1e805a94e662720bac97da59c0a0189a64b0c492f18cab4a99e27b37ab7d5",
}
C_LIGHT = {
    0: ("c763d8572dec8e75534d2007e265fa95f21be2912fa0625842683ef4329f9021",
        "66168636ccf123558a858e585bf81400de28947be61d503c311dbb9d09703eed"),
    1: ("fa321566c7a4a577cfb1da824bd0559fef18b9581be8541f438c27c0d95aee89",
        "cc1db6e8454bd7194c2cfb4695c21346ea355ef9134f954cd2232c5eb0cbd34c"),
    2: ("f205d4cb655e1374322edd64a899af748785db440c4d404d97b758ffbec133fb",
        "c03d9bb7fe57aeb7fc351f23cbdb5d658c5be09fcead67700354ef5da510500f"),
    3: ("e4d49d0e1db5a9d8d19241e630d159acba35430043a5c06fd6aa00a8860a80b4",
        "a8ab313d32dbbb30a6bfd40e6fe5a35c84afd23fedf27e60fc8ba30f8d284610"),
    4: ("cfb6442c0e52662873c86a066e30968ed2a2f5e89b2e14ae2a23d0ab709854f6",
        "a719906778aa3774ea55f25f4ffcf54ec9e1b6a0198ea3aa4fc0809f2f344f2c"),
}


@pytest.fixture(scope="module")
def epoch0_cache():
    # ~10 s once per pytest process (mkcache(0), ethash_verify.log: 10.05 s).
    cache, n = E.mkcache(0)
    return cache, n


def test_keccak_vectors():
    assert E.keccak_256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    # Keccak != FIPS SHA3: same input, different output.
    import hashlib
    assert E.keccak_256(b"") != hashlib.sha3_256(b"").digest()


def test_sizes_and_seedhash():
    assert E.get_cachesize(0) == 16_776_896
    assert E.get_datasize(0) == 1_073_739_904  # 16,777,186 nodes (draft §3.2)
    assert E.get_seedhash(0) == bytes(32)
    assert E.get_seedhash(30_000) == E.keccak_256(bytes(32))


def test_fnv():
    assert E.fnv(0, 0) == 0
    assert E.fnv(1, 0) == 0x01000193
    assert E.fnv(0x01000193, 0) == (0x01000193 * 0x01000193) & 0xFFFFFFFF


def test_calc_dataset_item_vs_c(epoch0_cache):
    cache, n = epoch0_cache
    assert n == 262_139
    for idx, want in C_DAG_ITEM.items():
        assert E.calc_dataset_item(cache, n, idx).hex() == want


def test_hashimoto_light_vs_c(epoch0_cache):
    cache, n = epoch0_cache
    full_size = E.get_datasize(0)
    for nonce, (want_mix, want_res) in C_LIGHT.items():
        mix, res = E.hashimoto_light(bytes(32), nonce, cache, n, full_size)
        assert mix.hex() == want_mix
        assert res.hex() == want_res


def test_hashimoto_small_synthetic_dataset_end_to_end():
    """Injected small synthetic cache/dataset: light and full modes must
    agree (same pages -> same mix/result), exercising the mixing logic
    without a 1 GiB DAG.

    Deterministic cache: the synthetic cache is derived from a fixed
    seed (random.Random(20261208)) instead of os.urandom — the old
    version built a fresh random cache on every run, so a failure could
    not be reproduced and a pass did not pin the input. Semantics
    unchanged: any fixed 16-node cache exercises the same mixing logic.
    """
    import random
    rng = random.Random(20261208)  # fixed seed: reproducible cache
    n_cache = 16
    cache = [rng.randbytes(64) for _ in range(n_cache)]
    # Full dataset = calc_dataset_item for 16 items (2 pages per access
    # need 16 items for 8 pages of 128 B).
    dataset = b"".join(E.calc_dataset_item(cache, n_cache, i)
                       for i in range(16))
    full_size = 8 * 128
    for nonce in (0, 1, 7):
        m1, r1 = E.hashimoto_light(bytes(32), nonce, cache, n_cache, full_size)
        m2, r2 = E.hashimoto_full(bytes(32), nonce, dataset, full_size)
        assert (m1, r1) == (m2, r2)
        assert len(m1) == 32 and len(r1) == 32


def test_verify_pow_easy_vs_hard_target():
    """Deterministic form: verify_pow must agree with hashimoto_full and
    with the big-endian comparison for the SAME result — no coin flip on
    a random synthetic dataset (an earlier version asserted ok is True
    for target 2**255, which fails ~50% of the time)."""
    import os
    n_cache = 16
    cache = [os.urandom(64) for _ in range(n_cache)]
    dataset = b"".join(E.calc_dataset_item(cache, n_cache, i)
                       for i in range(16))
    _, expected = E.hashimoto_full(bytes(32), 0, dataset, 8 * 128)
    for target in (2**255, 1):
        ok, mix, res = E.verify_pow(bytes(32), 0, target, dataset=dataset,
                                    full_size=8 * 128)
        assert res == expected
        assert ok == (int.from_bytes(res, "big") < target)
    # target <= 0 never verifies and short-circuits to zero hashes.
    ok0, _, res0 = E.verify_pow(bytes(32), 0, 0, dataset=dataset,
                                full_size=8 * 128)
    assert ok0 is False and res0 == bytes(32)
