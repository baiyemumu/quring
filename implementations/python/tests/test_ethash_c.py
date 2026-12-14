"""Ethash C 边界测试（Stage 3 lane 2）。

真值来源：``qam-bench/ethash_verify.py`` 的 ``C_DAG_ITEM`` / ``C_LIGHT``
（libethash C 在 a private test machine 上 8/8 PASS，见 ``ethash_verify.log``）——
不是本文件编造的值。C 后端与 Python 参考对同一组向量逐字节比对；
C 库缺失时测试走 ``backend="python-reference"`` 路径并如实报告
（不把 Python 参考冒充成生产校验）。

epoch 0 缓存（Python 参考路径）约 10 秒，模块级夹具只建一次。
"""
import os

import pytest

from qam_node.consensus import ethash as E
from qam_node.consensus import ethash_c as EC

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
    # 仅 Python 参考路径需要（C 路径不建 Python 缓存）。
    cache, n = E.mkcache(0)
    return cache, n


def test_backend_matches_library_presence():
    lib_path = os.path.join(
        os.path.dirname(os.path.abspath(EC.__file__)), "libqam_ethash.so")
    if os.path.exists(lib_path):
        assert EC.backend_name() == "c"
        assert EC.c_available() is True
        assert EC.lib_error() is None
    else:
        assert EC.backend_name() == "python-reference"
        assert EC.c_available() is False
        assert EC.lib_error() is not None
        with pytest.raises(RuntimeError, match="C backend unavailable"):
            EC.require_c_backend()


def test_sizes_match_python_reference():
    assert EC.cachesize(0) == E.get_cachesize(0) == 16_776_896
    assert EC.datasize(0) == E.get_datasize(0) == 1_073_739_904


def test_dag_item_matches_c_vectors():
    for idx, want in C_DAG_ITEM.items():
        assert EC.dag_item(0, idx).hex() == want


def test_hashimoto_light_matches_c_vectors():
    for nonce, (want_mix, want_res) in C_LIGHT.items():
        mix, res = EC.hashimoto_light(bytes(32), nonce, 0)
        assert mix.hex() == want_mix
        assert res.hex() == want_res


@pytest.mark.skipif(EC.backend_name() != "c",
                    reason="C backend unavailable; python-reference covered above")
def test_c_agrees_with_python_reference(epoch0_cache):
    """C 后端与 Python 参考在同一向量上逐字节一致（双向交叉验证）。"""
    cache, n = epoch0_cache
    full_size = E.get_datasize(0)
    for idx in C_DAG_ITEM:
        assert EC.dag_item(0, idx) == E.calc_dataset_item(cache, n, idx)
    for nonce in C_LIGHT:
        mix_c, res_c = EC.hashimoto_light(bytes(32), nonce, 0)
        mix_py, res_py = E.hashimoto_light(bytes(32), nonce, cache, n,
                                           full_size)
        assert (mix_c, res_c) == (mix_py, res_py)


def test_verify_pow_consistent_with_result():
    # target 2**256：任何 result 都通过；target 0：永不通过。
    ok, mix, res = EC.verify_pow(bytes(32), 0, 2**256, block_number=0)
    assert ok is True and len(mix) == 32 and len(res) == 32
    ok0, _, res0 = EC.verify_pow(bytes(32), 0, 0, block_number=0)
    assert ok0 is False and res0 == bytes(32)
    ok1, _, res1 = EC.verify_pow(bytes(32), 1, 2**255, block_number=0)
    assert ok1 == (int.from_bytes(res1, "big") < 2**255)


def test_invalid_inputs_rejected():
    with pytest.raises(ValueError, match="32 bytes"):
        EC.hashimoto_light(bytes(31), 0, 0)
    with pytest.raises(ValueError, match="uint64"):
        EC.hashimoto_light(bytes(32), 2**64, 0)
