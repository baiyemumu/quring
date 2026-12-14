"""Pure-Python Ethash reference implementation (F233 Stage 2, lane 1).

Draft basis: v7.13 §3.2 (Ethash spec, borrowed unchanged from the Ethereum
Yellow Paper / libethash), §3.4 (Python <-> C cross-validation 8/8),
Appendix A.2 (dag_item 0-2 + hashimoto_light nonce 0-4 vectors).

Algorithm (no QAM constant changed):
  - Keccak-256 / Keccak-512 with ORIGINAL Keccak padding (0x01), NOT
    FIPS 202 SHA3 (0x06). Uses ``Crypto.Hash.keccak`` from pycryptodome
    (``pycryptodome==4.7.0``, pinned in requirements.txt).
  - node = 64 B = 16 little-endian uint32 words; MIX = 128 B = 32 words;
    dataset page = 128 B = 2 nodes.
  - epoch length 30,000 blocks; cache/DAG sizes prime-adjusted
    (epoch 0: cache 16,776,896 B / 262,139 nodes, DAG 1,073,739,904 B /
    16,777,186 nodes — the draft §3.2 value; the 16,777,184 figure in the
    ``ethash_ref.py`` header comment is the old wrong value, see §3.2).
  - ``fnv(a, b) = ((a * 0x01000193) mod 2**32) ^ b``.
  - cache[0] = Keccak-512(seedhash); cache[i] = Keccak-512(cache[i-1]);
    3 rounds of RandMemoHash.
  - ``calc_dataset_item``: 256 parent rounds, FNV mixing, Keccak-512.
  - hashimoto: ``s = header_hash || nonce LE64``; ``s_mix = Keccak-512(s)``;
    64 accesses, 2 DAG nodes per access; 32 words -> 8 words chained-FNV
    compression; ``result = Keccak-256(s_mix || mix_hash)``; difficulty
    comparison is big-endian: ``result < target``.

Performance boundary (honest, do NOT present this as production):
  - Python full-mode hashimoto: ~1,326 attempts/s (``qam-bench``
    ``ethash_ref_mine.log``: 100,000 nonces in 75.40 s); light mode
    ~5.9 attempts/s (168 ms/attempt, ``ethash_light_rate.log``).
  - GPU (CUDA miner, MVP verified): ~143.3 MH/s over 4x V100, ~34.7 MH/s
    per card — about 5 orders of magnitude faster than this Python path.
  - This module is ONLY for small-vector correctness verification.
    Full 1 GiB DAG generation is NOT done in Python here (C single-thread
    took 187.05 s, §3.4); production Ethash verification goes through the
    C/CUDA boundary (MVP verified path). Building that C boundary is a
    Stage 3+ TODO, not done in this lane.

Cross-checks (values copied from ``qam-bench/ethash_verify.py`` /
``ethash_verify.log``, which record the Python <-> C 8/8 PASS):
  - ``calc_dataset_item`` indices 0-2, ``hashimoto_light`` nonces 0-4
    with header = 32 zero bytes, block 0. See ``tests/test_ethash.py``.
"""

from __future__ import annotations

import struct

try:
    from Crypto.Hash import keccak as _keccak
except ImportError as _keccak_err:  # pragma: no cover - import-time guard
    _keccak = None
    _KECCAK_IMPORT_ERROR = _keccak_err
else:
    _KECCAK_IMPORT_ERROR = None

FNV_PRIME = 0x01000193
MASK32 = 0xFFFFFFFF
EPOCH_LENGTH = 30000
CACHE_ROUNDS = 3
DATASET_PARENTS = 256
ACCESSES = 64
NODE_BYTES = 64
NODE_WORDS = 16
MIX_BYTES = 128
MIX_WORDS = 32


def _require_keccak():
    if _keccak is None:
        raise RuntimeError(
            "pycryptodome is required for the Ethash reference implementation "
            "(Crypto.Hash.keccak, original Keccak padding 0x01). Install it "
            "into the node venv: pip install -r requirements.txt "
            f"(pycryptodome==4.7.0). Original error: {_KECCAK_IMPORT_ERROR}"
        )


def keccak_256(data: bytes) -> bytes:
    """Original Keccak-256 (padding 0x01), NOT FIPS SHA3-256."""
    _require_keccak()
    return _keccak.new(digest_bits=256, data=data).digest()


def keccak_512(data: bytes) -> bytes:
    """Original Keccak-512 (padding 0x01), NOT FIPS SHA3-512."""
    _require_keccak()
    return _keccak.new(digest_bits=512, data=data).digest()


def fnv(a: int, b: int) -> int:
    """32-bit FNV-1a step: ((a * 0x01000193) mod 2**32) ^ b."""
    return ((a * FNV_PRIME) & MASK32) ^ b


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    i = 3
    while i * i <= n:
        if n % i == 0:
            return False
        i += 2
    return True


def _largest_prime_leq(n: int) -> int:
    while not _is_prime(n):
        n -= 1
    return n


def get_cachesize(epoch: int) -> int:
    """Cache size in bytes for an epoch (epoch 0: 16,776,896)."""
    return _largest_prime_leq((2**24 + 2**17 * epoch) // 64) * 64


def get_datasize(epoch: int) -> int:
    """Full DAG size in bytes for an epoch (epoch 0: 1,073,739,904)."""
    return _largest_prime_leq((2**30 + 2**23 * epoch) // 128) * 128


def get_seedhash(block_number: int) -> bytes:
    """seedhash: 32 zero bytes at epoch 0, Keccak-256 iterated per epoch."""
    seed = bytes(32)
    for _ in range(block_number // EPOCH_LENGTH):
        seed = keccak_256(seed)
    return seed


def mkcache(block_number: int):
    """Build the epoch cache.

    Returns ``(cache_nodes, n)`` where ``cache_nodes`` is a list of ``n``
    64-byte nodes. Slow in Python (~10 s for epoch 0, ``ethash_verify.log``:
    ``mkcache(0) 10.05s nodes=262139``); callers that verify many headers
    should build the cache once and reuse it — see :func:`get_cache`,
    which memoizes per epoch (the returned list must not be mutated).
    """
    epoch = block_number // EPOCH_LENGTH
    seed = get_seedhash(block_number)
    n = get_cachesize(epoch) // NODE_BYTES
    nodes: list[bytes] = [b""] * n
    nodes[0] = keccak_512(seed)
    for i in range(1, n):
        nodes[i] = keccak_512(nodes[i - 1])
    for _ in range(CACHE_ROUNDS):
        for i in range(n):
            idx = struct.unpack("<I", nodes[i][0:4])[0] % n
            data = int.from_bytes(nodes[(n - 1 + i) % n], "little") ^ int.from_bytes(
                nodes[idx], "little"
            )
            nodes[i] = keccak_512(data.to_bytes(64, "little"))
    return nodes, n


_CACHE_MEMO: dict[int, tuple[list[bytes], int]] = {}


def get_cache(block_number: int):
    """Memoized :func:`mkcache` per epoch (same list object is returned
    on repeat calls; treat it as read-only)."""
    epoch = block_number // EPOCH_LENGTH
    if epoch not in _CACHE_MEMO:
        _CACHE_MEMO[epoch] = mkcache(block_number)
    return _CACHE_MEMO[epoch]


def calc_dataset_item(cache, n_cache: int, node_index: int) -> bytes:
    """One 64-byte DAG node, per libethash ``ethash_calculate_dag_item``.

    ``cache`` is the list returned by :func:`mkcache`; ``n_cache`` its
    length. ``ret = cache[i % n]``; ``ret[0] ^= i``; Keccak-512; then 256
    rounds of parent FNV mixing; final Keccak-512.
    """
    ret = bytearray(cache[node_index % n_cache])
    ret[0:4] = struct.pack(
        "<I", struct.unpack("<I", ret[0:4])[0] ^ node_index
    )
    ret = bytearray(keccak_512(bytes(ret)))
    words = list(struct.unpack("<16I", bytes(ret)))
    for i in range(DATASET_PARENTS):
        parent_index = fnv(node_index ^ i, words[i % NODE_WORDS]) % n_cache
        parent = struct.unpack("<16I", cache[parent_index])
        words = [fnv(words[w], parent[w]) for w in range(NODE_WORDS)]
    return keccak_512(struct.pack("<16I", *words))


def _hashimoto(header_hash: bytes, nonce: int, get_page, num_pages: int):
    """Core hashimoto; ``get_page(index)`` returns a 128-byte dataset page.

    Returns ``(mix_hash, result)``. ``result`` is compared big-endian
    against the target by the caller.
    """
    if len(header_hash) != 32:
        raise ValueError("header_hash must be 32 bytes")
    s = header_hash + struct.pack("<Q", nonce)
    s_mix = keccak_512(s)
    s_words = struct.unpack("<16I", s_mix)
    mix = [s_words[w % NODE_WORDS] for w in range(MIX_WORDS)]
    for i in range(ACCESSES):
        index = fnv(s_words[0] ^ i, mix[i % MIX_WORDS]) % num_pages
        page = get_page(index)
        if len(page) != MIX_BYTES:
            raise ValueError("dataset page must be 128 bytes")
        for n in range(2):
            node_words = struct.unpack("<16I", page[n * 64:(n + 1) * 64])
            base = n * NODE_WORDS
            for w in range(NODE_WORDS):
                mix[base + w] = fnv(mix[base + w], node_words[w])
    out = []
    for w in range(0, MIX_WORDS, 4):
        r = mix[w]
        r = fnv(r, mix[w + 1])
        r = fnv(r, mix[w + 2])
        r = fnv(r, mix[w + 3])
        out.append(r)
    mix_hash = struct.pack("<8I", *out)
    result = keccak_256(s_mix + mix_hash)
    return mix_hash, result


def hashimoto_light(header_hash: bytes, nonce: int, cache, n_cache: int,
                    full_size: int):
    """Light hashimoto: DAG items recomputed on demand from ``cache``.

    ``full_size`` is the full DAG size in bytes (``get_datasize(epoch)``);
    it fixes the number of 128-byte pages. ~5.9 attempts/s in Python —
    verification only, never mining.
    """
    num_pages = full_size // MIX_BYTES

    def get_page(index: int) -> bytes:
        return (
            calc_dataset_item(cache, n_cache, index * 2)
            + calc_dataset_item(cache, n_cache, index * 2 + 1)
        )

    return _hashimoto(header_hash, nonce, get_page, num_pages)


def hashimoto_full(header_hash: bytes, nonce: int, dataset: bytes,
                   full_size: int):
    """Full hashimoto: pages read from an in-memory ``dataset`` (bytes).

    ``dataset`` must be at least ``full_size`` bytes. This is the mode
    tests use with a small synthetic dataset: ``full_size`` may be small
    (it only fixes the page count), which exercises the mixing logic
    end-to-end without a 1 GiB DAG.
    """
    num_pages = full_size // MIX_BYTES

    def get_page(index: int) -> bytes:
        off = index * MIX_BYTES
        return dataset[off:off + MIX_BYTES]

    return _hashimoto(header_hash, nonce, get_page, num_pages)


def verify_pow(header_hash: bytes, nonce: int, target: int, *,
               dataset: bytes | None = None,
               cache=None, n_cache: int | None = None,
               full_size: int | None = None,
               block_number: int = 0):
    """One Ethash attempt: returns ``(ok, mix_hash, result)``.

    ``ok`` is True iff ``int.from_bytes(result, 'big') < target``.
    Exactly one of ``dataset`` (full mode) or ``cache`` (light mode) must
    be supplied; otherwise the epoch cache for ``block_number`` is built
    lazily (slow, ~10 s for epoch 0 — see :func:`mkcache`).
    ``target <= 0`` never verifies.
    """
    if target <= 0:
        return False, bytes(32), bytes(32)
    if dataset is not None:
        size = full_size if full_size is not None else len(dataset)
        mix_hash, result = hashimoto_full(header_hash, nonce, dataset, size)
    else:
        if cache is None:
            cache, n_cache = get_cache(block_number)
        size = full_size if full_size is not None else get_datasize(
            block_number // EPOCH_LENGTH)
        mix_hash, result = hashimoto_light(
            header_hash, nonce, cache, n_cache, size)
    ok = int.from_bytes(result, "big") < target
    return ok, mix_hash, result
