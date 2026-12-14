#!/usr/bin/env python3
"""Verify Go's txid / block-hash computation against Python (D-1 item 2).

Runs `go run ./cmd/oqs-xcheck --mode hash` (Go recomputes txids,
header hashes and roots from the fixture bodies) and recomputes the
same values with the Python node, then compares field by field.
Exit 0 only when every field agrees.

Run from qam-node-go/ with the Python node's venv:
    ../python/.venv/bin/python scripts/xcheck_hash.py
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GO_ROOT = HERE.parent
PY_ROOT = GO_ROOT.parent / "python"
sys.path.insert(0, str(PY_ROOT))
sys.path.insert(0, str(PY_ROOT / "tests"))

from qam_node import config  # noqa: E402
from qam_node.consensus.header import header_hash, serialize_header  # noqa: E402
from qam_node.consensus.transaction import (  # noqa: E402
    compute_txid, compute_wtxid, serialize_tx_body, serialize_witness,
)
from qam_node.validation.block import (  # noqa: E402
    compute_tx_root, compute_wtxid_root,
)
from lane1_helpers import FP  # noqa: E402

FIXTURE = GO_ROOT / "internal" / "crosscheck" / "testdata" / "d1-golden.json"


def go_env():
    home = Path.home()
    oqs_root = os.environ.get("OQS_ROOT", str(home / "_oqs"))
    env = dict(os.environ)
    env["CGO_ENABLED"] = "1"
    env["CGO_CFLAGS"] = f"-I{oqs_root}/include"
    env["CGO_LDFLAGS"] = f"-L{oqs_root}/lib -Wl,-rpath,{oqs_root}/lib"
    env["LD_LIBRARY_PATH"] = oqs_root + "/lib"
    env["PATH"] = str(home / ".local" / "go" / "bin") + ":" + env.get("PATH", "")
    return env


def tx_from_rec(rec):
    body = bytes.fromhex(rec["body"])
    wit = bytes.fromhex(rec["witness"])
    # Rebuild via the p2p payload codec (body_len || body || wit_len || wit).
    from qam_node.p2p.gossip import decode_tx_payload
    payload = (len(body).to_bytes(4, "little") + body
               + len(wit).to_bytes(4, "little") + wit)
    return decode_tx_payload(payload, FP), body


def header_from_rec(rec):
    from qam_node.consensus.header import BlockHeader
    return BlockHeader(
        int(rec["height"]), bytes.fromhex(rec["prev_hash"]),
        int(rec["timestamp"]), int(rec["target"]), int(rec["nonce"]),
        bytes.fromhex(rec["merkle_root"]),
        bytes.fromhex(rec["extra_data"]))


def main():
    fixture = json.loads(FIXTURE.read_text())
    g = fixture["golden"]
    proc = subprocess.run(
        ["go", "run", "./cmd/oqs-xcheck", "--mode", "hash",
         "--fixture", str(FIXTURE)],
        cwd=GO_ROOT, env=go_env(), capture_output=True, text=True,
        timeout=300)
    if proc.returncode != 0:
        print("oqs-xcheck --mode hash FAILED:")
        print(proc.stdout)
        print(proc.stderr)
        return 1
    got = json.loads(proc.stdout)

    expected = {}
    genesis_tx, _ = tx_from_rec(g["genesis"]["tx"])
    expected["genesis_txid"] = compute_txid(
        serialize_tx_body(genesis_tx), FP).hex()
    expected["genesis_header_hash"] = header_hash(
        header_from_rec(g["genesis"]["header"])).hex()
    h1_tx, _ = tx_from_rec(g["h1"]["tx_coinbase"])
    expected["h1_coinbase_txid"] = compute_txid(
        serialize_tx_body(h1_tx), FP).hex()
    expected["h1_header_hash"] = header_hash(
        header_from_rec(g["h1"]["header"])).hex()
    h2_cb, _ = tx_from_rec(g["h2"]["tx_coinbase"])
    h2_pay, _ = tx_from_rec(g["h2"]["tx_payment"])
    expected["h2_coinbase_txid"] = compute_txid(
        serialize_tx_body(h2_cb), FP).hex()
    expected["h2_payment_txid"] = compute_txid(
        serialize_tx_body(h2_pay), FP).hex()
    expected["h2_header_hash"] = header_hash(
        header_from_rec(g["h2"]["header"])).hex()
    expected["h2_tx_root"] = compute_tx_root(
        [bytes.fromhex(expected["h2_coinbase_txid"]),
         bytes.fromhex(expected["h2_payment_txid"])], FP).hex()
    expected["h2_wtxid_root"] = compute_wtxid_root(
        [bytes(32), compute_wtxid(h2_pay, FP)], FP).hex()

    ok = True
    for key, want in expected.items():
        have = got.get(key)
        status = "PASS" if have == want else "FAIL"
        if have != want:
            ok = False
        print(f"{status} {key}: go={have} py={want}")
    # Cross-check against the frozen fixture values too.
    frozen = {
        "genesis_txid": g["genesis"]["tx"]["txid"],
        "genesis_header_hash": g["genesis"]["header"]["header_hash"],
        "h1_coinbase_txid": g["h1"]["coinbase_txid"],
        "h1_header_hash": g["h1"]["header_hash"],
        "h2_coinbase_txid": g["h2"]["coinbase_txid"],
        "h2_payment_txid": g["h2"]["payment_txid"],
        "h2_header_hash": g["h2"]["header_hash"],
        "h2_tx_root": g["h2"]["tx_root"],
        "h2_wtxid_root": g["h2"]["wtxid_root"],
    }
    for key, want in frozen.items():
        if expected[key] != want:
            print(f"FAIL fixture-vs-python {key}: py={expected[key]} frozen={want}")
            ok = False
    print("xcheck_hash: " + ("ALL 9 FIELDS AGREE" if ok else "MISMATCH"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
