# SPDX-License-Identifier: Apache-2.0
"""T-13 parser fuzz harness: tx/block/header/gossip/announce decoders.

Deterministic seeded fuzzing + adversarial boundary corpus (truncated buffers,
huge uint32 counts, malformed magic/versions, trailing bytes, random mutations).
Every malformed byte string MUST raise ValueError (or TypeError), never an
unhandled exception, MemoryError, or hang.
"""
from __future__ import annotations

import random
import struct

import pytest

from qam_node.p2p import gossip
from qam_node.validation import announce


def _adversarial_corpus(seed: int = 20261221, count: int = 5000) -> list[bytes]:
    rng = random.Random(seed)
    corpus: list[bytes] = [
        b"",
        b"\x00",
        b"\xff" * 4,
        b"\xff" * 16,
        b"\xff" * 200,
        # Huge uint32 counts (n_in, n_out, n_tx, sig_count, payload_len)
        struct.pack("<II", 1, 0xFFFFFFFF) + b"\x00" * 64,
        struct.pack("<III", 1, 0, 0xFFFFFFFF) + b"\x00" * 64,
        struct.pack("<I", 12) + struct.pack("<III", 1, 0, 0) + struct.pack("<I", 0),
        struct.pack("<I", 12) + struct.pack("<III", 1, 0, 0) + struct.pack("<I", 4) + struct.pack("<I", 0xFFFFFFFF),
        b"\x00" * 112 + struct.pack("<I", 0) + struct.pack("<Q", 0) + struct.pack("<I", 0xFFFFFFFF),
        b"\x00" * 112 + struct.pack("<I", 33) + b"\x00" * 64,  # extra_len > 32
        b"QAMGSP\x01" + b"\x00" * 81 + struct.pack("<I", 0xFFFFFFFF),
        b"QAMGSP\x01" + b"\x00" * 85 + struct.pack("<I", 0xFFFFFFFF),
        # Coinbase height commitment edge cases (F313)
        struct.pack("<II", 1, 1) + b"\x00" * 36 + b"\x00" + struct.pack("<I", 0) + struct.pack("<I", 0),
        struct.pack("<II", 1, 1) + b"\x00" * 36 + b"\x00" + struct.pack("<I", 1) + b"\xaa" + struct.pack("<Q", 123) + struct.pack("<I", 0),
        # Dual-key 0x04 input truncated second pubkey
        struct.pack("<II", 1, 1) + b"\x00" * 36 + b"\x04" + struct.pack("<II", 4, 0xFFFFFFFF) + b"abcd",
    ]
    for _ in range(count):
        n = rng.randint(0, 512)
        corpus.append(rng.randbytes(n))
    return corpus


_CORPUS = _adversarial_corpus()


@pytest.mark.parametrize(
    "name,fn",
    [
        ("decode_tx_payload", gossip.decode_tx_payload),
        ("decode_block_payload", gossip.decode_block_payload),
        ("decode_gossip_envelope", gossip.decode_gossip_envelope),
        ("_parse_tx_body", gossip._parse_tx_body),
        ("_parse_header", gossip._parse_header),
    ],
)
def test_fuzz_gossip_and_consensus_parsers(name, fn):
    for idx, data in enumerate(_CORPUS):
        try:
            fn(data)
        except ValueError:
            pass
        except Exception as exc:  # pragma: no cover - failure diagnostics
            pytest.fail(
                f"{name} raised unexpected {type(exc).__name__} on corpus[{idx}] "
                f"(len={len(data)}, head={data[:32].hex()}): {exc}"
            )


def test_fuzz_witness_parser():
    rng = random.Random(99)
    for n_inputs in (0, 1, 2, 10):
        for data in _CORPUS[:1000]:
            try:
                gossip._parse_witness(data, n_inputs)
            except ValueError:
                pass
            except Exception as exc:  # pragma: no cover
                pytest.fail(f"_parse_witness unexpected {type(exc).__name__}: {exc}")
    # Huge signature count with tiny witness must fail cleanly without OOM.
    with pytest.raises(ValueError):
        gossip._parse_witness(struct.pack("<I", 0xFFFFFFFF), 1)


def test_fuzz_announce_sig_parser():
    # NOTE: _parse_sigs requires single_len/dual_len; calling it with
    # only (data, offset, count) raises TypeError before any parsing,
    # which made this test vacuous. Use the withdraw layout
    # (M_withdraw 96 B || sig_count || sig(s) [|| envelope]) and add
    # exact-length payloads so the length gate is actually entered.
    corpus = list(_CORPUS[:1500])
    for total, count in ((announce.WITHDRAW_PAYLOAD_SINGLE, 1),
                         (announce.WITHDRAW_PAYLOAD_DUAL, 2)):
        payload = bytearray(b"\x77" * total)
        payload[announce.M_WITHDRAW_LEN] = count
        corpus.append(bytes(payload))
    for data in corpus:
        for count in (1, 2):
            try:
                announce._parse_sigs(
                    data, announce.M_WITHDRAW_LEN + 1, count,
                    announce.WITHDRAW_PAYLOAD_SINGLE,
                    announce.WITHDRAW_PAYLOAD_DUAL)
            except ValueError:
                pass
            except Exception as exc:  # pragma: no cover
                pytest.fail(
                    f"announce._parse_sigs unexpected "
                    f"{type(exc).__name__}: {exc}")
