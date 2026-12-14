#!/usr/bin/env python3
"""Verify Go-made signatures with the Python node (reverse interop check).

Reads JSON on stdin (output of `go run ./cmd/oqs-xcheck`) and verifies
each signature with qam_node.crypto.keys.verify — the Python side of the
D-1 interop loop. Exits 0 only if every signature verifies.

Usage (from qam-node-go/):
  ./scripts/build.sh build   # or: go run ./cmd/oqs-xcheck > /tmp/go_sigs.json
  go run ./cmd/oqs-xcheck | <path-to-qam-node>/.venv/bin/python scripts/xcheck_python.py

The Python venv path is taken from QAM_NODE_PY (default:
implementations/python/.venv/bin/python).
"""
import json
import os
from pathlib import Path
import subprocess
import sys

VENV_PY = os.environ.get(
    "QAM_NODE_PY",
    str(Path(os.environ.get("QAM_PYTHON_NODE", Path(__file__).resolve().parents[2] / "python")) / ".venv" / "bin" / "python"),
)
NODE_DIR = os.environ.get("QAM_PYTHON_NODE", str(Path(__file__).resolve().parents[2] / "python"))

CHECK = r"""
import json, sys
sys.path.insert(0, ".")
from qam_node.crypto import keys
vecs = json.load(sys.stdin)
ALG = {"ML-DSA-65": keys.ALG_ML_DSA_65,
       "SLH_DSA_PURE_SHAKE_192S": keys.ALG_SLH_DSA_SHAKE_192S}
for name, v in vecs.items():
    ok = keys.verify(ALG[v["alg"]], bytes.fromhex(v["pk"]),
                     v["msg"].encode(), bytes.fromhex(v["sig"]),
                     v["ctx"].encode())
    print(f"{name}: python-verify={'OK' if ok else 'FAIL'}")
    if not ok:
        sys.exit(1)
"""

def main() -> int:
    data = sys.stdin.read()
    if not data.strip():
        print("xcheck_python: empty stdin (pipe `go run ./cmd/oqs-xcheck` into me)", file=sys.stderr)
        return 2
    proc = subprocess.run(
        [VENV_PY, "-c", CHECK], input=data, text=True, cwd=NODE_DIR,
        capture_output=True)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode

if __name__ == "__main__":
    raise SystemExit(main())
