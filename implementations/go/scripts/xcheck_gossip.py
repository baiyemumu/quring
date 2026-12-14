#!/usr/bin/env python3
"""Verify a Go-made QAMGSP envelope with the Python node (D-1 item 5,
reverse direction: Go -> Python).

Runs `go run ./cmd/oqs-xcheck --mode gossip` (Go builds one envelope
for the fixture's h2 payment-tx payload with a fresh ML-DSA-65
keypair), then decodes the envelope with the Python node, verifies the
signature, and checks the payload is byte-identical to the fixture's
h2 payment payload. Exit 0 only on full agreement.

Run from qam-node-go/ with the Python node's venv:
    ../python/.venv/bin/python scripts/xcheck_gossip.py
"""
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
from qam_node.consensus.transaction import serialize_tx_body  # noqa: E402
from qam_node.crypto import keys  # noqa: E402
from qam_node.p2p.gossip import (  # noqa: E402
    decode_gossip_envelope, decode_tx_payload, node_id_for_public_key,
)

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


def main():
    fixture = json.loads(FIXTURE.read_text())
    proc = subprocess.run(
        ["go", "run", "./cmd/oqs-xcheck", "--mode", "gossip",
         "--fixture", str(FIXTURE)],
        cwd=GO_ROOT, env=go_env(), capture_output=True, text=True,
        timeout=300)
    if proc.returncode != 0:
        print("oqs-xcheck --mode gossip FAILED:")
        print(proc.stdout)
        print(proc.stderr)
        return 1
    got = json.loads(proc.stdout)
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name + (f" ({detail})" if detail and not cond else ""))
        if not cond:
            ok = False

    env = decode_gossip_envelope(bytes.fromhex(got["envelope"]))
    check("envelope decodes", True)
    check("msg_type == 0x01 (tx)", env["msg_type"] == 0x01)
    check("seq == 1", env["seq"] == 1)
    check("sender_node_id == node_id_for_public_key(pk)",
          env["sender_node_id"] == node_id_for_public_key(bytes.fromhex(got["pk"])))
    check("payload == fixture h2 payment payload",
          env["payload"].hex() == fixture["golden"]["h2"]["tx_payment_payload"])
    sig_ok = keys.verify(keys.ALG_ML_DSA_65, bytes.fromhex(got["pk"]),
                         env["message"], env["signature"], b"QAM/v6/p2p")
    check("Python verifies Go ML-DSA-65 gossip signature", sig_ok)
    tx = decode_tx_payload(env["payload"], config.CHAIN_FINGERPRINT_MAINNET)
    check("payload decodes to the golden h2 payment tx",
          serialize_tx_body(tx).hex() == fixture["golden"]["h2"]["tx_payment"]["body"])
    print("xcheck_gossip: " + ("ALL CHECKS PASS" if ok else "MISMATCH"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
