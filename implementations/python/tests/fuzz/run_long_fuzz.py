# SPDX-License-Identifier: Apache-2.0
"""T-13 long-run mutation fuzzer for the Python parsers.

Deterministic (fixed seed per worker), multi-process, time-budgeted.
Seeds: the adversarial corpus from test_fuzz_parsers.py plus valid
encodings (tx payload / block payload / gossip envelope / witness)
built with the production encoders, so mutations start near the
accepting region instead of only in the reject region.

Verdict per target: clean at the stated budget, or a crash record
(target, exception type, input hex) written to --crash-dir. Only
ValueError/TypeError are acceptable parser refusals; anything else
(incl. MemoryError, struct.error, IndexError, hang via worker
timeout) is a finding.

Usage (from implementations/python):
    python tests/fuzz/run_long_fuzz.py --seconds 600 --workers 8
CPU budget = seconds * workers. T-13 acceptance is >=1 CPU-hour per
target; e.g. --seconds 450 --workers 8 = 3600 CPU-seconds total
across targets (each exec hits one target, round-robin).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import random
import struct
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from qam_node import config  # noqa: E402
from qam_node.consensus.transaction import Transaction, TxInput, TxOutput  # noqa: E402
from qam_node.p2p import gossip  # noqa: E402
from qam_node.validation import announce  # noqa: E402
from qam_node.validation.block import Block  # noqa: E402
from qam_node.consensus.header import BlockHeader  # noqa: E402


def _valid_seeds() -> list[bytes]:
    pk = b"\x11" * 1952
    sig = b"\x33" * 3309
    tx = Transaction(
        1,
        (TxInput(b"\x01" * 32, 0, b"", 0x01, (pk,), (sig,)),),
        (TxOutput(0x01, 1000, b"\x44" * 32),
         TxOutput(0xB4, 0, bytes([0x02]) + b"\x55" * 64)),
    )
    seeds = [gossip.encode_tx_payload(tx)]
    header = BlockHeader(
        height=1, prev_hash=b"\x00" * 32, timestamp=1_700_000_000,
        target=2**228, nonce=7, merkle_root=b"\x22" * 32, extra_data=b"",
    )
    coinbase = Transaction(
        1,
        (TxInput(b"\x00" * 32, 0xFFFFFFFF, b"", 0x00, (pk,), (sig,),
                 coinbase_height=1),),
        (TxOutput(0x01, 250_000_000, b"\x44" * 32),),
    )
    seeds.append(gossip.encode_block_payload(Block(header, (coinbase, tx))))
    seeds.append(gossip.encode_gossip_envelope(
        chain_fingerprint=config.CHAIN_FINGERPRINT_MAINNET, msg_type=0x01,
        sender_node_id=b"\x66" * 32, seq=1, timestamp=1_700_000_000,
        payload=seeds[0], signature=sig))
    from qam_node.consensus.transaction import serialize_tx_body, serialize_witness
    seeds += [serialize_tx_body(tx), serialize_witness(tx)]
    # Exact-length announce/withdraw payloads (sig_count byte set), so
    # _parse_sigs mutations start inside its accepting length gate.
    for total, count in ((announce.WITHDRAW_PAYLOAD_SINGLE, 1),
                         (announce.WITHDRAW_PAYLOAD_DUAL, 2)):
        payload = bytearray(b"\x77" * total)
        payload[announce.M_WITHDRAW_LEN] = count
        seeds.append(bytes(payload))
    return seeds


def _adversarial_seeds() -> list[bytes]:
    return [
        b"", b"\x00", b"\xff" * 4, b"\xff" * 200,
        struct.pack("<II", 1, 0xFFFFFFFF) + b"\x00" * 64,
        struct.pack("<III", 1, 0, 0xFFFFFFFF) + b"\x00" * 64,
        b"\x00" * 112 + struct.pack("<I", 0) + struct.pack("<Q", 0)
        + struct.pack("<I", 0xFFFFFFFF),
        b"QAMGSP\x01" + b"\x00" * 81 + struct.pack("<I", 0xFFFFFFFF),
        struct.pack("<I", 0xFFFFFFFF),
    ]


TARGETS = {
    "decode_tx_payload": lambda d: gossip.decode_tx_payload(d),
    "decode_block_payload": lambda d: gossip.decode_block_payload(d),
    "decode_gossip_envelope": lambda d: gossip.decode_gossip_envelope(d),
    "_parse_tx_body": lambda d: gossip._parse_tx_body(d),
    "_parse_header": lambda d: gossip._parse_header(d),
    "_parse_witness1": lambda d: gossip._parse_witness(d, 1),
    "_parse_witness2": lambda d: gossip._parse_witness(d, 2),
    # Withdraw layout: M_withdraw(96) || sig_count || sig(s) [|| envelope].
    "announce._parse_sigs1": lambda d: announce._parse_sigs(
        d, announce.M_WITHDRAW_LEN + 1, 1,
        announce.WITHDRAW_PAYLOAD_SINGLE, announce.WITHDRAW_PAYLOAD_DUAL),
    "announce._parse_sigs2": lambda d: announce._parse_sigs(
        d, announce.M_WITHDRAW_LEN + 1, 2,
        announce.WITHDRAW_PAYLOAD_SINGLE, announce.WITHDRAW_PAYLOAD_DUAL),
}


def _mutate(rng: random.Random, data: bytes) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.random()
        if not b:
            b = bytearray(rng.randbytes(rng.randint(1, 64)))
            continue
        i = rng.randrange(len(b))
        if op < 0.45:  # byte flip / set interesting value
            b[i] = rng.choice([0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)])
        elif op < 0.60 and i + 4 <= len(b):  # uint32 count attack
            b[i:i + 4] = struct.pack(
                "<I", rng.choice([0, 1, 2, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF,
                                  rng.randrange(2**32)]))
        elif op < 0.75:  # truncate
            b = b[:rng.randrange(len(b) + 1)]
        elif op < 0.90:  # extend
            b += rng.randbytes(rng.randint(1, 128))
        else:  # splice a chunk from elsewhere in the buffer
            j = rng.randrange(len(b))
            b[i:i] = b[j:j + rng.randint(1, 64)]
    return bytes(b)


def _worker(wid: int, seconds: float, crash_dir: str, q: mp.Queue) -> None:
    rng = random.Random(20261224 + wid)
    seeds = _valid_seeds() + _adversarial_seeds()
    names = list(TARGETS)
    counts: Counter = Counter()
    outcomes: Counter = Counter()
    errors: Counter = Counter()
    crashes = []
    deadline = time.monotonic() + seconds
    n = 0
    while time.monotonic() < deadline:
        name = names[n % len(names)]
        n += 1
        data = _mutate(rng, rng.choice(seeds)) if rng.random() < 0.9 \
            else rng.randbytes(rng.randint(0, 1024))
        counts[name] += 1
        try:
            TARGETS[name](data)
            outcomes[(name, "parsed")] += 1
        except (ValueError, TypeError) as exc:
            outcomes[(name, "refused")] += 1
            errors[(name, str(exc)[:80])] += 1
        except BaseException as exc:  # finding: record and stop worker
            rec = {
                "target": name, "worker": wid,
                "exception": type(exc).__name__, "message": str(exc)[:500],
                "input_len": len(data), "input_hex": data.hex(),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            crashes.append(rec)
            Path(crash_dir).mkdir(parents=True, exist_ok=True)
            (Path(crash_dir) / f"crash-{name}-{rec['sha256'][:16]}.json") \
                .write_text(json.dumps(rec, indent=2))
            break
    q.put({"worker": wid, "counts": dict(counts),
           "outcomes": {f"{k[0]}|{k[1]}": v for k, v in outcomes.items()},
           "distinct_errors": len(errors), "crashes": crashes})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--crash-dir", default="fuzz-crashes")
    args = ap.parse_args()
    q: mp.Queue = mp.Queue()
    procs = [mp.Process(target=_worker,
                         args=(i, args.seconds, args.crash_dir, q))
             for i in range(args.workers)]
    t0 = time.monotonic()
    for p in procs:
        p.start()
    results = []
    for _ in procs:
        results.append(q.get(timeout=args.seconds + 120))
    for p in procs:
        p.join(timeout=30)
    wall = time.monotonic() - t0
    total: Counter = Counter()
    outcomes: Counter = Counter()
    crashes = []
    for r in results:
        total.update(r["counts"])
        outcomes.update(r["outcomes"])
        crashes += r["crashes"]
    execs = sum(total.values())
    print(json.dumps({
        "wall_seconds": round(wall, 1),
        "cpu_seconds_budget": args.seconds * args.workers,
        "workers": args.workers,
        "total_execs": execs,
        "exec_per_sec_wall": round(execs / wall),
        "exec_per_sec_per_cpu": round(execs / (args.seconds * args.workers)),
        "per_target_execs": dict(sorted(total.items())),
        "outcomes": dict(sorted(outcomes.items())),
        "distinct_error_messages_sum_over_workers":
            sum(r["distinct_errors"] for r in results),
        "crashes": crashes,
        "pid": os.getpid(),
    }, indent=2))
    return 1 if crashes else 0


if __name__ == "__main__":
    raise SystemExit(main())
