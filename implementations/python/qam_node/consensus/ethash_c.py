"""Ethash C 边界（F233 Stage 3 lane 2）——已实现。

把生产 Ethash 校验接到借用的 libethash C 实现（ethereum/ethash），
与纯 Python 参考（:mod:`qam_node.consensus.ethash`）并行：

- ``backend == "c"``：``libqam_ethash.so`` 已编译且加载成功，调用经
  ctypes 走 C 轻客户端（建缓存 + DAG 项 + hashimoto_light）。
- ``backend == "python-reference"``：C 库缺失（未编译 / 加载失败），
  回退到 Python 参考实现。**回退是正确性验证，不是生产校验**——
  Python 参考约个位数尝试/秒（实测见 ``LANE3-2-REPORT.md``），相对
  GPU 143.3 MH/s（4×V100，MVP 实测）差 7 个数量级；调用方须先查
  :func:`backend_name`，不得把 Python 参考冒充成生产校验。
  :func:`require_c_backend` 供生产调用点在 C 不可用时直接抛错。

C 库构建见 ``qam_node/consensus/_ethash_c/``（``build.sh`` +
``README.md``）：libethash 源码不上游取、不随仓库分发（GPL-3.0，
QAM 自有代码为 Apache-2.0）；编译产物 ``libqam_ethash.so`` 与本文件
同目录。C 真值：``qam-bench/ethash_verify.py`` 的 ``C_DAG_ITEM`` /
``C_LIGHT``（libethash C 在 a private test machine 上 8/8 PASS）；本模块的 C 路径
与 Python 路径在 ``tests/test_ethash_c.py`` 中对同一组向量逐字节比对。

本模块做轻客户端 + 完整 DAG 两条路径：轻客户端不建完整 1 GiB DAG
（生产校验也不需要——轻客户端按需重算 DAG 项）；完整 DAG 路径
（Stage 4 lane 2，:func:`hashimoto_full` / :func:`verify_pow_full`）
经 libethash ``ethash_full_new`` 建完整 DAG 后读页计算，生产校验
可强制 full + :func:`require_c_backend`。``block_number`` 只用于定
epoch（cache 规模与 seed），C 侧的轻客户端句柄按 block_number
缓存，Python 侧的 epoch 缓存复用
:func:`qam_node.consensus.ethash.get_cache`。
"""

from __future__ import annotations

import ctypes
from pathlib import Path

from qam_node.consensus import ethash as _py

_LIB_NAME = "libqam_ethash.so"
_LIB_PATH = Path(__file__).resolve().parent / _LIB_NAME

_lib: ctypes.CDLL | None = None
_lib_error: str | None = None
try:
    _lib = ctypes.CDLL(str(_LIB_PATH))
    _lib.qam_ethash_init.argtypes = [ctypes.c_uint64]
    _lib.qam_ethash_init.restype = ctypes.c_int
    _lib.qam_ethash_free.argtypes = []
    _lib.qam_ethash_free.restype = None
    _lib.qam_ethash_dag_item.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
    _lib.qam_ethash_dag_item.restype = ctypes.c_int
    _lib.qam_ethash_light_compute.argtypes = [
        ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p]
    _lib.qam_ethash_light_compute.restype = ctypes.c_int
    _lib.qam_ethash_cachesize.argtypes = [ctypes.c_uint64]
    _lib.qam_ethash_cachesize.restype = ctypes.c_uint64
    _lib.qam_ethash_datasize.argtypes = [ctypes.c_uint64]
    _lib.qam_ethash_datasize.restype = ctypes.c_uint64
    _lib.qam_ethash_full_init.argtypes = [ctypes.c_uint64]
    _lib.qam_ethash_full_init.restype = ctypes.c_int
    _lib.qam_ethash_full_free.argtypes = []
    _lib.qam_ethash_full_free.restype = None
    _lib.qam_ethash_full_compute.argtypes = [
        ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p]
    _lib.qam_ethash_full_compute.restype = ctypes.c_int
except OSError as _e:  # C 库缺失 / 加载失败 → 回退到 Python 参考
    _lib = None
    _lib_error = str(_e)

#: 当前后端：``"c"`` 或 ``"python-reference"``。调用方须查它。
BACKEND: str = "c" if _lib is not None else "python-reference"


def backend_name() -> str:
    """当前后端：``"c"`` 或 ``"python-reference"``。"""
    return BACKEND


def c_available() -> bool:
    """C 后端是否可用（libqam_ethash.so 已加载）。"""
    return _lib is not None


def lib_error() -> str | None:
    """C 库加载失败的原因（可用时为 None）。"""
    return _lib_error


def require_c_backend() -> None:
    """生产调用点用：C 后端不可用时抛 RuntimeError，拒绝把 Python 参考
    当作生产校验。正确性测试与离线验证可直接用回退路径。"""
    if _lib is None:
        raise RuntimeError(
            "Ethash C backend unavailable "
            f"({_lib_error}); refusing to present the Python reference "
            "as production verification. Build libqam_ethash.so "
            "(see qam_node/consensus/_ethash_c/README.md)."
        )


def cachesize(block_number: int) -> int:
    """Epoch cache 字节数（与 Python 参考 :func:`ethash.get_cachesize`
    同值；C 侧直接问 libethash）。"""
    if _lib is not None:
        return int(_lib.qam_ethash_cachesize(block_number))
    return _py.get_cachesize(block_number // _py.EPOCH_LENGTH)


def datasize(block_number: int) -> int:
    """完整 DAG 字节数（与 Python 参考 :func:`ethash.get_datasize`
    同值；C 侧直接问 libethash）。"""
    if _lib is not None:
        return int(_lib.qam_ethash_datasize(block_number))
    return _py.get_datasize(block_number // _py.EPOCH_LENGTH)


def dag_item(block_number: int, index: int) -> bytes:
    """一个 64 字节 DAG 项（与 libethash ``ethash_calculate_dag_item``
    / Python 参考 ``calc_dataset_item`` 同值）。"""
    if _lib is not None:
        if _lib.qam_ethash_init(block_number) != 0:
            raise RuntimeError(
                f"C light client init failed for block {block_number}")
        out = ctypes.create_string_buffer(64)
        if _lib.qam_ethash_dag_item(index, out) != 0:
            raise RuntimeError("C dag_item failed (no light client?)")
        return bytes(out.raw)
    cache, n_cache = _py.get_cache(block_number)
    return _py.calc_dataset_item(cache, n_cache, index)


def hashimoto_light(header_hash: bytes, nonce: int,
                    block_number: int = 0) -> tuple[bytes, bytes]:
    """轻量 hashimoto，返回 ``(mix_hash, result)``（各 32 字节）。

    C 后端走 libethash 轻客户端；Python 回退走
    :func:`qam_node.consensus.ethash.hashimoto_light`（须先建 epoch
    缓存，约 10 秒，见 ``ethash.get_cache``）。
    """
    if len(header_hash) != 32:
        raise ValueError("header_hash must be 32 bytes")
    if nonce < 0 or nonce >= 2**64:
        raise ValueError("nonce must fit in uint64")
    if _lib is not None:
        if _lib.qam_ethash_init(block_number) != 0:
            raise RuntimeError(
                f"C light client init failed for block {block_number}")
        mix = ctypes.create_string_buffer(32)
        result = ctypes.create_string_buffer(32)
        rc = _lib.qam_ethash_light_compute(header_hash, nonce, mix, result)
        if rc != 0:
            raise RuntimeError(f"C hashimoto_light failed (rc={rc})")
        return bytes(mix.raw), bytes(result.raw)
    cache, n_cache = _py.get_cache(block_number)
    return _py.hashimoto_light(
        header_hash, nonce, cache, n_cache,
        _py.get_datasize(block_number // _py.EPOCH_LENGTH))


def verify_pow(header_hash: bytes, nonce: int, target: int, *,
               block_number: int = 0) -> tuple[bool, bytes, bytes]:
    """一次 Ethash 尝试：返回 ``(ok, mix_hash, result)``，``ok`` 当且仅当
    ``int(result, 'big') < target``。

    注意：本函数在哪个后端上跑由 :func:`backend_name` 决定；Python
    参考后端上的 ``ok`` 只具正确性验证意义，生产校验须先调
    :func:`require_c_backend`。
    """
    if target <= 0:
        return False, bytes(32), bytes(32)
    mix, result = hashimoto_light(header_hash, nonce, block_number)
    return int.from_bytes(result, "big") < target, mix, result


def hashimoto_full(header_hash: bytes, nonce: int,
                   block_number: int = 0) -> tuple[bytes, bytes]:
    """完整-DAG hashimoto，返回 ``(mix_hash, result)``（各 32 字节）。

    Stage 4 lane 2：C 侧经 ``ethash_full_new`` 建完整 1 GiB DAG
    （epoch 0 单线程约 3 分钟，进程内按 epoch 缓存，见
    :func:`free_full`），再经 ``ethash_full_compute`` 从 DAG 读页
    计算——**不是** light 路径的重算。C 后端不可用时抛
    ``RuntimeError``（不回退到 Python 参考：Python 侧建 1 GiB
    数据集不可行，把 light 冒充成 full 是错的；小数据集的
    full/light 一致性用纯 Python 参考
    :func:`qam_node.consensus.ethash.hashimoto_full` 直接测）。
    """
    if len(header_hash) != 32:
        raise ValueError("header_hash must be 32 bytes")
    if nonce < 0 or nonce >= 2**64:
        raise ValueError("nonce must fit in uint64")
    require_c_backend()
    assert _lib is not None
    if _lib.qam_ethash_full_init(block_number) != 0:
        raise RuntimeError(
            f"C full-DAG init failed for block {block_number}")
    mix = ctypes.create_string_buffer(32)
    result = ctypes.create_string_buffer(32)
    rc = _lib.qam_ethash_full_compute(header_hash, nonce, mix, result)
    if rc != 0:
        raise RuntimeError(f"C hashimoto_full failed (rc={rc})")
    return bytes(mix.raw), bytes(result.raw)


def verify_pow_full(header_hash: bytes, nonce: int, target: int, *,
                    block_number: int = 0) -> tuple[bool, bytes, bytes]:
    """一次完整-DAG Ethash 尝试（生产校验路径）。

    C 后端不可用时抛 ``RuntimeError``（见 :func:`hashimoto_full`）。
    """
    if target <= 0:
        return False, bytes(32), bytes(32)
    mix, result = hashimoto_full(header_hash, nonce, block_number)
    return int.from_bytes(result, "big") < target, mix, result


def free_full() -> None:
    """释放 C 侧缓存的完整 DAG（约 1 GiB）；无 DAG 时为空操作。"""
    if _lib is not None:
        _lib.qam_ethash_full_free()
