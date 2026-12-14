#!/usr/bin/env python3
"""Live TLS interop, both directions (D-1 item 5).

  A: Go client  -> Python server (TLS 1.3 + ML-DSA-65 RPK)
  B: Python client -> Go server

Each side generates its own ML-DSA-65 identity (OpenSSL 3.5.10);
SPKI DERs are exchanged via temp files (the pin). The delivered
payload in both directions is the fixture's Python-signed gossip tx
envelope: the receiver must get byte-identical bytes, and the
handshake details must show TLS 1.3 (version 0x0304), a 1,952-byte
peer RPK and the peer's node_id.

Exit 0 only when both directions pass. Run from qam-node-go/ with
the Python node's venv:
    ../python/.venv/bin/python scripts/tls_interop.py
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
GO_ROOT = HERE.parent
PY_ROOT = GO_ROOT.parent / "python"
sys.path.insert(0, str(PY_ROOT))
sys.path.insert(0, str(PY_ROOT / "tests"))

from qam_node.p2p.tls_transport import (  # noqa: E402
    TLSConnection, TLSIdentity, TLSServer,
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


def write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    os.chmod(path, 0o600)
    return path


def check_handshake(name, details, want_peer_node_id: bytes, ok_ref):
    def check(label, cond, detail=""):
        print(("PASS " if cond else "FAIL ") + f"{name} {label}"
              + (f" ({detail})" if detail and not cond else ""))
        if not cond:
            ok_ref[0] = False
    check("TLS version 0x0304", details.get("version") == 0x0304,
          f"got {details.get('version')!r}")
    check("peer RPK raw length 1952",
          details.get("peer_rpk_raw_len") == 1952,
          f"got {details.get('peer_rpk_raw_len')!r}")
    check("peer node_id matches",
          details.get("peer_node_id") == want_peer_node_id.hex(),
          f"got {details.get('peer_node_id')!r} "
          f"want {want_peer_node_id.hex()!r}")


def main():
    fixture = json.loads(FIXTURE.read_text())
    payload = bytes.fromhex(fixture["gossip"]["tx_envelope"])
    ok_ref = [True]

    def check(label, cond, detail=""):
        print(("PASS " if cond else "FAIL ") + label
              + (f" ({detail})" if detail and not cond else ""))
        if not cond:
            ok_ref[0] = False

    with tempfile.TemporaryDirectory(prefix="qam_tls_xcheck_") as td:
        td = Path(td)
        py_id = TLSIdentity.generate()
        go_id = TLSIdentity.generate()
        py_key = write(td / "py-key.pem", py_id.private_pem)
        py_spki = write(td / "py-spki.der", py_id.spki_der)
        go_key = write(td / "go-key.pem", go_id.private_pem)
        go_spki = write(td / "go-spki.der", go_id.spki_der)
        payload_file = write(td / "payload.bin", payload)
        print(f"py node_id={py_id.node_id.hex()[:16]}.. "
              f"go node_id={go_id.node_id.hex()[:16]}..")

        # ---- Direction A: Go client -> Python server ----
        received_a: list[bytes] = []
        peer_a: list[bytes] = []
        server = TLSServer(
            lambda raw, _addr, peer: (received_a.append(raw),
                                      peer_a.append(peer)),
            py_id, go_id.spki_der)
        server.start()
        try:
            proc = subprocess.run(
                ["go", "run", "./cmd/tls-xcheck", "--mode", "client",
                 "--key-pem", str(go_key), "--spki", str(go_spki),
                 "--peer-spki", str(py_spki),
                 "--host", "127.0.0.1", "--port", str(server.port),
                 "--payload", str(payload_file)],
                cwd=GO_ROOT, env=go_env(), capture_output=True, text=True,
                timeout=120)
            if proc.returncode != 0:
                print("FAIL A go client exited non-zero:")
                print(proc.stdout)
                print(proc.stderr)
                ok_ref[0] = False
            else:
                details_a = json.loads(proc.stdout)
                check_handshake("A go->py", details_a, py_id.node_id, ok_ref)
            deadline = time.monotonic() + 10
            while not received_a and time.monotonic() < deadline:
                time.sleep(0.05)
            check("A python server received exactly 1 frame",
                  len(received_a) == 1, f"got {len(received_a)}")
            if received_a:
                check("A frame bytes identical to sent payload",
                      received_a[0] == payload,
                      f"got {len(received_a[0])} B want {len(payload)} B")
                check("A peer node_id == go node_id",
                      peer_a[0] == go_id.node_id if peer_a else False)
            check("A python server handshake_errors empty",
                  server.handshake_errors == [],
                  f"{server.handshake_errors}")
            if server.handshakes:
                check_handshake("A py-server-side", server.handshakes[0],
                                go_id.node_id, ok_ref)
            else:
                check("A python server recorded a handshake", False)
        finally:
            server.stop()

        # ---- Direction B: Python client -> Go server ----
        out_b = td / "go-server-out.json"
        proc_b = subprocess.Popen(
            ["go", "run", "./cmd/tls-xcheck", "--mode", "server",
             "--key-pem", str(go_key), "--spki", str(go_spki),
             "--peer-spki", str(py_spki),
             "--port", "0", "--out", str(out_b), "--timeout", "30"],
            cwd=GO_ROOT, env=go_env(), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        try:
            line = proc_b.stdout.readline()
            port_b = json.loads(line)["port"]
            print(f"B go server listening on port {port_b}")
            conn = TLSConnection.connect(
                py_id, go_id.spki_der, "127.0.0.1", port_b, timeout=15.0)
            try:
                check_handshake("B py->go", conn.details or {},
                                go_id.node_id, ok_ref)
                conn.send_frame(payload)
            finally:
                conn.close()
            rc = proc_b.wait(timeout=60)
            if rc != 0:
                print("FAIL B go server exited non-zero:")
                print(proc_b.stderr.read() if proc_b.stderr else "")
                ok_ref[0] = False
            else:
                res_b = json.loads(out_b.read_text())
                frames_b = res_b.get("frames", [])
                check("B go server received exactly 1 frame",
                      len(frames_b) == 1, f"got {len(frames_b)}")
                if frames_b:
                    check("B frame bytes identical to sent payload",
                          bytes.fromhex(frames_b[0]) == payload)
                check("B go server peer node_id == py node_id",
                      res_b.get("peer_node_ids") == [py_id.node_id.hex()],
                      f"got {res_b.get('peer_node_ids')}")
                check("B go server handshake_errors empty",
                      (res_b.get("handshake_errors") or []) == [],
                      f"{res_b.get('handshake_errors')}")
                if res_b.get("handshakes"):
                    check_handshake("B go-server-side",
                                    res_b["handshakes"][0],
                                    py_id.node_id, ok_ref)
                else:
                    check("B go server recorded a handshake", False)
        finally:
            if proc_b.poll() is None:
                proc_b.kill()

    print("tls_interop: " + ("BOTH DIRECTIONS PASS"
                             if ok_ref[0] else "MISMATCH / FAILURE"))
    return 0 if ok_ref[0] else 1


if __name__ == "__main__":
    sys.exit(main())
