#!/usr/bin/env python3
"""Regenerate internal/oqs/testdata/python_vectors.json.

Produces one fresh keypair + signature per algorithm with the Python node
(qam_node.crypto.keys, liboqs-python 0.16.0.2 / liboqs 0.16.0), for the Go
test TestVerifyPythonSignatures. Signatures are hedged-randomized, so the
bytes change on every regeneration — that is expected; the test only
asserts that the Go binding verifies them.

Usage: <qam-node>/.venv/bin/python scripts/gen_python_vectors.py
"""
import json
import os
from pathlib import Path
import sys

NODE_DIR = os.environ.get("QAM_PYTHON_NODE", str(Path(__file__).resolve().parents[2] / "python"))
sys.path.insert(0, NODE_DIR)
from qam_node.crypto import keys  # noqa: E402

OUT = os.path.join(os.path.dirname(__file__), "..", "internal", "oqs",
                   "testdata", "python_vectors.json")

def main() -> None:
    out = {}
    for alg_id, name in ((keys.ALG_ML_DSA_65, "ml-dsa-65"),
                         (keys.ALG_SLH_DSA_SHAKE_192S, "slh-dsa-shake-192s")):
        ctx = b"QAM/v6/tx" if alg_id == keys.ALG_ML_DSA_65 else b"QAM/v7/nodeid-v2"
        msg = b"QAM-v6-test-message"
        pk, sk = keys.generate_keypair(alg_id)
        sig = keys.sign(alg_id, sk, msg, ctx)
        assert keys.verify(alg_id, pk, msg, sig, ctx), name
        out[name] = {"alg": keys.LIBOQS_ALG[alg_id], "ctx": ctx.decode(),
                     "msg": msg.decode(), "pk": pk.hex(), "sk": sk.hex(),
                     "sig": sig.hex()}
        print(f"{name}: pk {len(pk)} sk {len(sk)} sig {len(sig)} py-verify OK")
    with open(OUT, "w") as f:
        json.dump(out, f, indent=1)
    print("wrote", os.path.normpath(OUT))

if __name__ == "__main__":
    main()
