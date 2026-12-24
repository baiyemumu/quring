"""TLS production transport for QAM P2P (Stage 4 lane 2).

Production replacement for the plaintext :mod:`qam_node.p2p.transport`
(loopback dev transport, now deprecated). Every node-to-node connection
is a real TLS 1.3 handshake with mutual ML-DSA-65 raw-public-key (RPK)
authentication, following the MVP-verified route
(prototype route; C helper source is included under ``_tls_c``):

- TLS 1.3 only, cipher suite ``TLS_AES_256_GCM_SHA384`` only.
- Key exchange group ``X25519MLKEM768`` (0x11EC).
- Certificate type 2 (RFC 7250 raw public key) on both sides. Known
  peers: the peer's SPKI DER is pinned exactly — a handshake with any
  other key fails. Unknown peers (nodeapp seed / inbound): any
  ML-DSA-65 RPK is accepted at the TLS layer and the identity is
  learned from the handshake (``peer_public_key`` / ``peer_node_id`` /
  ``transcript_hash`` on the connection); the caller MUST bind it via
  the NODEID + hello exchange and disconnect on any mismatch
  (``qam_node.nodeapp.peer`` does). No other key type or sigalg is
  accepted in either mode (sigalg list pinned to mldsa65 = 0x0905).
- Identity key algorithm: ML-DSA-65, signature algorithm 0x0905.
  node_id = SHA3-256(0x03 || raw ML-DSA-65 public key), the same
  formula as :mod:`qam_node.p2p.nodeid` and the gossip layer.
- No session resumption, no tickets, no X.509 certificates anywhere.
- Handshake timeout: **10 seconds** (spec; was 15 s before the nodeapp
  wiring). On timeout/failure the helper is killed and the connection
  dropped — there is no plaintext fallback and no downgrade switch.

SLH-DSA track: NOT provided (F282). oqs-provider exposes no SLH-DSA,
libssl has no 0x0919 signature scheme, and the RPK vehicle itself does
not work for SLH. Any mention of SLH here is a statement that it is
unavailable pending oqs-provider support; 0xFF01 is a testnet-only
placeholder in the draft and is never negotiated.

Implementation note — why a helper process: the TLS handshake cannot
run in-process from Python in this repo. The Python process already
has the system OpenSSL 3.0.13 libcrypto loaded (via ``hashlib`` /
liboqs), and loading the 3.5.10 libssl against it fails with
``version OPENSSL_3.3.0 not found``; ``dlmopen`` into a fresh
namespace segfaulted in scratch testing (2026-12-09). The handshake
therefore lives in ``qam_node/p2p/_tls_c/qam_tls_link`` (C, built
against the OpenSSL 3.5.10 install selected by QAM_OPENSSL35 — see its README and
``build.sh``), spawned per connection with the accepted/connected
TCP socket passed as an fd. Python frames bytes on the helper's
stdin/stdout (uint32be length prefix) and reads the handshake evidence
the helper prints. The TLS byte stream itself carries a second
uint32be length prefix per application frame: SSL_read chunk
boundaries are arbitrary (records may coalesce or split under load),
so helper stdout chunks must never be mistaken for message frames.

If the helper binary is missing, every constructor raises
:exc:`RuntimeError` (fail closed — never fall back to plaintext or to
the system OpenSSL 3.0.13).
"""
from __future__ import annotations

import json
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Optional

from qam_node.crypto import keys as _keys
from qam_node.p2p.gossip import node_id_for_public_key

OPENSSL35_DEFAULT = "/opt/openssl-3.5.10"
_EXE = ".exe" if os.name == "nt" else ""
_HELPER_NAME = "qam_tls_link" + _EXE
# 4.5 MB cap: accommodates full 2 MB consensus blocks in both binary gossip
# and JSON-hex sync messages without stalling IBD (P0-2).
MAX_FRAME_BYTES = 4_500_000
# Handshake timeout spec: 10 seconds (changed from the earlier 15 s
# default when TLS was wired into the nodeapp peer layer).
HANDSHAKE_TIMEOUT_SECONDS = 10.0


def find_openssl35_dir() -> str:
    """Directory of the OpenSSL 3.5.10 install selected by QAM_OPENSSL35 install."""
    return os.environ.get("QAM_OPENSSL35", OPENSSL35_DEFAULT)


def _helper_path() -> str:
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "_tls_c", _HELPER_NAME)
    if not os.path.isfile(p) or not os.access(p, os.X_OK):
        raise RuntimeError(
            f"TLS helper binary missing: {p} — build it with "
            "qam_node/p2p/_tls_c/build.sh (OpenSSL 3.5.10 required); "
            "refusing to fall back to plaintext or system OpenSSL 3.0.13")
    return p


def _helper_env() -> dict:
    env = dict(os.environ)
    d = find_openssl35_dir()
    env["OPENSSL_CONF"] = os.environ.get(
        "QAM_OPENSSL_CONF",
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "_tls_c", "openssl35.cnf"))
    env["OPENSSL_MODULES"] = os.path.join(d, "lib64", "ossl-modules")
    libdir = os.path.join(d, "lib64")
    if os.name == "nt":  # DLL search via PATH on Windows
        env["PATH"] = libdir + os.pathsep + env.get("PATH", "")
    elif sys.platform == "darwin":
        env["DYLD_LIBRARY_PATH"] = libdir + os.pathsep + env.get(
            "DYLD_LIBRARY_PATH", "")
    else:
        env["LD_LIBRARY_PATH"] = libdir + os.pathsep + env.get(
            "LD_LIBRARY_PATH", "")
    return env


class TLSIdentity:
    """A node's TLS identity: an ML-DSA-65 key pair (OpenSSL-generated).

    The private key is kept as PEM bytes (OpenSSL PKCS#8). The public
    key is kept both as raw bytes (1,952 B, ML-DSA-65) and as SPKI DER
    (the exact bytes pinned by peers). ``node_id`` follows the gossip
    formula SHA3-256(0x03 || raw_pk).
    """

    def __init__(self, private_pem: bytes, raw_public_key: bytes,
                 spki_der: bytes):
        self.private_pem = private_pem
        self.raw_public_key = raw_public_key
        self.spki_der = spki_der
        self.public_key = raw_public_key  # alias for gossip-layer callers
        self.node_id = node_id_for_public_key(raw_public_key)

    @classmethod
    def generate(cls) -> "TLSIdentity":
        """Generate a fresh ML-DSA-65 identity with OpenSSL 3.5.10."""
        d = find_openssl35_dir()
        binp = os.path.join(d, "bin", "openssl" + _EXE)
        if not os.path.isfile(binp):
            raise RuntimeError(
                f"OpenSSL 3.5.10 binary not found at {binp}; "
                "TLS identities require it (system OpenSSL 3.0.13 has "
                "no ML-DSA-65)")
        with tempfile.TemporaryDirectory() as td:
            keyf = os.path.join(td, "key.pem")
            env = _helper_env()
            subprocess.run(
                [binp, "genpkey", "-algorithm", "ML-DSA-65", "-out", keyf],
                check=True, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            with open(keyf, "rb") as f:
                private_pem = f.read()
            pub = subprocess.run(
                [binp, "pkey", "-in", keyf, "-pubout", "-outform", "DER"],
                check=True, env=env, capture_output=True)
            spki_der = pub.stdout
            raw = _keys.der_to_raw_public_key(spki_der)
        return cls(private_pem, raw, spki_der)

    @classmethod
    def from_raw_keypair(cls, raw_public_key: bytes,
                         secret_key: bytes) -> "TLSIdentity":
        """Build the TLS identity from an existing ML-DSA-65 key pair.

        This is how the nodeapp reuses its ``keys_store`` node identity
        (raw liboqs-format pk/sk) as the TLS RPK identity — same key,
        same node_id, no second identity. The SPKI DER and the PKCS#8
        PEM (expanded-key form: OCTET STRING wrapping OCTET STRING(sk))
        are constructed directly; verified 2026-12-11 that OpenSSL
        3.5.10 loads this form, signs with it, and liboqs verifies
        (the seed+expanded "both" form with a fabricated seed is
        rejected by OpenSSL, as ``crypto.keys`` notes).
        """
        import base64

        _keys._check_lengths(_keys.ALG_ML_DSA_65,
                             public_key=raw_public_key,
                             secret_key=secret_key)
        # AlgorithmIdentifier: SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }
        # (id-ml-dsa-65). SPKI = SEQUENCE { algId, BIT STRING 0x00||pk }.
        alg_id = _der_tlv(0x30, bytes.fromhex("0609608648016503040312"))
        spki_der = _der_tlv(0x30, alg_id + _der_tlv(0x03, b"\x00" +
                                                    raw_public_key))
        if _keys.der_to_raw_public_key(spki_der) != raw_public_key:
            raise ValueError("constructed SPKI does not round-trip")
        # PKCS#8: SEQUENCE { INTEGER 0, algId,
        #                    OCTET STRING { OCTET STRING { sk } } }
        pkcs8 = _der_tlv(0x30, _der_tlv(0x02, b"\x00") + alg_id +
                         _der_tlv(0x04, _der_tlv(0x04, secret_key)))
        b64 = base64.encodebytes(pkcs8)
        private_pem = (b"-----BEGIN PRIVATE KEY-----\n" + b64 +
                       b"-----END PRIVATE KEY-----\n")
        return cls(private_pem, raw_public_key, spki_der)


def _der_tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 128:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def _write_temp(data: bytes, suffix: str) -> str:
    fd, path = tempfile.mkstemp(prefix="qam_tls_", suffix=suffix)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path


def _read_info_line(proc: subprocess.Popen, timeout: float) -> dict:
    """Read the helper's single ``[tls-info] {...}`` stderr line.

    Uses a daemon reader thread + queue so it works identically on POSIX
    and Windows (Windows select.select() only supports sockets, never
    pipe fds, and raises WinError 10038). Raises TimeoutError /
    RuntimeError on failure.
    """
    assert proc.stderr is not None
    lines_q: "queue.Queue[Optional[str]]" = queue.Queue(maxsize=256)

    def _reader() -> None:
        try:
            for raw_line in iter(proc.stderr.readline, b""):
                try:
                    line = raw_line.decode(errors="replace").rstrip("\r\n")
                    # The [tls-info] JSON carries peer_public_key_hex
                    # (3,904 chars) + peer_spki_der_hex (~3,948 chars),
                    # so the whole line is ~8.1k chars; truncating it
                    # at 2,000 broke json.loads and no peer could ever
                    # connect (issue #16). Allow that one line up to
                    # 64 Ki chars; ordinary diagnostics stay bounded
                    # at 2,000 so a noisy helper cannot grow memory.
                    cap = 65536 if line.startswith("[tls-info] ") else 2000
                    lines_q.put_nowait(line[:cap])
                except queue.Full:
                    pass  # bounded: drop excess helper diagnostics
        except (OSError, ValueError):
            pass
        finally:
            lines_q.put(None)

    t = threading.Thread(target=_reader, daemon=True, name="qam-tls-stderr")
    t.start()
    diag: list[str] = []
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                "timed out waiting for TLS handshake info line"
                + ("; diagnostics: " + " | ".join(diag) if diag else ""))
        try:
            item = lines_q.get(timeout=min(remaining, 0.2))
        except queue.Empty:
            if proc.poll() is not None:
                # Drain any queued diagnostic lines briefly before failing.
                try:
                    while True:
                        extra_item = lines_q.get_nowait()
                        if extra_item is None:
                            break
                        if extra_item.startswith("[tls-info] "):
                            return json.loads(extra_item[len("[tls-info] "):])
                        diag.append(extra_item)
                except queue.Empty:
                    pass
                extra = " | ".join(diag)
                raise RuntimeError(
                    f"TLS handshake failed (helper exited rc="
                    f"{proc.returncode}): {extra[:800]}")
            continue
        if item is None:
            # EOF on stderr before [tls-info] line.
            proc.poll()
            extra = " | ".join(diag)
            raise RuntimeError(
                f"TLS handshake failed (helper exited rc="
                f"{proc.returncode}): {extra[:800]}")
        if item.startswith("[tls-info] "):
            return json.loads(item[len("[tls-info] "):])
        diag.append(item)
        del diag[:-20]  # bounded diagnostics


class TLSConnection:
    """One TLS connection, backed by a ``qam_tls_link`` helper process.

    Frames are the same uint32be-length-prefixed envelopes as the
    plaintext transport, so the gossip layer above is unchanged.
    """

    def __init__(self, identity: TLSIdentity,
                 peer_spki_der: Optional[bytes],
                 sock: socket.socket, *, is_server: bool,
                 idle_timeout: float = 30.0):
        """``peer_spki_der=None`` = accept any ML-DSA-65 RPK and learn
        the peer identity from the handshake (caller must bind it via
        NODEID/hello and disconnect on mismatch). A bytes value pins
        that exact SPKI (known peer)."""
        if peer_spki_der is not None and len(peer_spki_der) < 100:
            raise ValueError("peer_spki_der looks truncated")
        self.identity = identity
        self.peer_spki_der = peer_spki_der
        self.sock = sock
        self.is_server = is_server
        self.idle_timeout = idle_timeout
        self._proc: Optional[subprocess.Popen] = None
        self._key_file: Optional[str] = None
        self._spki_file: Optional[str] = None
        self._send_lock = threading.Lock()
        self._recv_buf = bytearray()
        self._recv_eof = False
        self.details: Optional[dict] = None
        self.peer_node_id: Optional[bytes] = None
        self.peer_public_key: Optional[bytes] = None
        self.peer_spki_der_actual: Optional[bytes] = None
        self.transcript_hash: Optional[bytes] = None

    def _handshake(self, timeout: float = HANDSHAKE_TIMEOUT_SECONDS) -> dict:
        """Spawn the helper, run the handshake, return its details.

        Any failure (timeout included) kills the helper and drops the
        connection — fail closed, never a plaintext fallback."""
        helper = _helper_path()
        self._key_file = _write_temp(self.identity.private_pem, ".pem")
        argv = [helper, "--mode", "server" if self.is_server else "client",
                "--fd", str(self.sock.fileno()), "--key", self._key_file,
                "--idle-timeout", str(int(self.idle_timeout))]
        if self.peer_spki_der is not None:
            self._spki_file = _write_temp(self.peer_spki_der, ".der")
            argv += ["--peer-spki", self._spki_file]
        try:
            # NOTE: pass_fds keeps the socket at its OWN fd number in
            # the child (it does NOT renumber it to 3), so the helper
            # must be told the real number.
            if os.name == "nt":
                # pass_fds is unsupported on Windows. Make the Winsock
                # handle inheritable AND set close_fds=False so Python's
                # STARTUPINFOEX handle_list does not strip the socket handle
                # before the child starts (P1-2).
                self.sock.set_inheritable(True)
                popen_kw = {"close_fds": False}
            else:
                popen_kw = {"close_fds": True,
                            "pass_fds": (self.sock.fileno(),)}
            self._proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=_helper_env(), **popen_kw)
        except Exception:
            self._cleanup_files()
            raise
        # The helper owns the socket now; close our copy.
        try:
            self.sock.close()
        except OSError:
            pass
        try:
            self.details = _read_info_line(self._proc, timeout)
            self._validate_details()
        except Exception:
            self._kill_helper()
            self._cleanup_files()
            raise
        return self.details

    def _validate_details(self) -> None:
        d = self.details or {}
        problems = []
        if d.get("version") != 0x0304:
            problems.append(f"version={d.get('version')!r} != TLS 1.3")
        if d.get("cipher") != "TLS_AES_256_GCM_SHA384":
            problems.append(f"cipher={d.get('cipher')!r}")
        if d.get("group") != "X25519MLKEM768":
            problems.append(f"group={d.get('group')!r} != X25519MLKEM768")
        if d.get("server_cert_type") != 2 or d.get("client_cert_type") != 2:
            problems.append("cert type != 2 (RFC 7250 RPK) on a side")
        if d.get("peer_x509_present") is not False:
            problems.append("peer presented an X.509 certificate")
        if d.get("peer_rpk_raw_len") != 1952:
            problems.append(f"peer RPK len={d.get('peer_rpk_raw_len')!r}")
        try:
            self.peer_public_key = bytes.fromhex(d["peer_public_key_hex"])
            self.peer_spki_der_actual = bytes.fromhex(
                d["peer_spki_der_hex"])
            self.transcript_hash = bytes.fromhex(d["transcript_hash_hex"])
            self.peer_node_id = bytes.fromhex(d["peer_node_id"])
        except (KeyError, ValueError) as e:
            problems.append(f"missing/invalid identity fields: {e}")
        if not problems:
            assert self.peer_public_key is not None
            if node_id_for_public_key(self.peer_public_key) != \
                    self.peer_node_id:
                problems.append("peer_node_id != SHA3-256(0x03 || RPK)")
            if _keys.der_to_raw_public_key(
                    self.peer_spki_der_actual or b"") != \
                    self.peer_public_key:
                problems.append("peer SPKI does not contain the RPK")
            if self.peer_spki_der is not None and \
                    self.peer_spki_der_actual != self.peer_spki_der:
                problems.append("peer SPKI != pinned SPKI")
            if len(self.transcript_hash or b"") != 48:
                problems.append("transcript_hash != 48 bytes (SHA-384)")
        if problems:
            raise RuntimeError("TLS handshake parameters rejected: " +
                               "; ".join(problems))

    def _kill_helper(self) -> None:
        if self._proc is not None:
            try:
                self._proc.kill()
                self._proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
            self._proc = None

    @classmethod
    def connect(cls, identity: TLSIdentity,
                peer_spki_der: Optional[bytes],
                host: str, port: int,
                timeout: float = HANDSHAKE_TIMEOUT_SECONDS,
                idle_timeout: float = 30.0) -> "TLSConnection":
        sock = socket.create_connection((host, port), timeout=timeout)
        conn = cls(identity, peer_spki_der, sock, is_server=False,
                   idle_timeout=idle_timeout)
        conn._handshake(timeout)
        return conn

    @classmethod
    def accept_from(cls, identity: TLSIdentity,
                    peer_spki_der: Optional[bytes],
                    listen_sock: socket.socket,
                    timeout: float = HANDSHAKE_TIMEOUT_SECONDS,
                    idle_timeout: float = 30.0) -> "TLSConnection":
        sock, _ = listen_sock.accept()
        return cls.accept_socket(identity, peer_spki_der, sock,
                                 timeout=timeout,
                                 idle_timeout=idle_timeout)

    @classmethod
    def accept_socket(cls, identity: TLSIdentity,
                      peer_spki_der: Optional[bytes],
                      sock: socket.socket,
                      timeout: float = HANDSHAKE_TIMEOUT_SECONDS,
                      idle_timeout: float = 30.0) -> "TLSConnection":
        conn = cls(identity, peer_spki_der, sock, is_server=True,
                   idle_timeout=idle_timeout)
        conn._handshake(timeout)
        return conn

    def send_frame(self, payload: bytes) -> None:
        if self._proc is None:
            raise RuntimeError("TLSConnection not handshaken")
        if len(payload) > MAX_FRAME_BYTES:
            raise ValueError("frame too large")
        # Inner length prefix travels inside the TLS stream. The
        # helper strips only the outer stdin prefix; SSL_write/read
        # chunk boundaries on the wire are arbitrary, so the inner
        # prefix is what preserves application-frame boundaries.
        framed = len(payload).to_bytes(4, "big") + payload
        with self._send_lock:
            self._proc.stdin.write(len(framed).to_bytes(4, "big"))
            self._proc.stdin.write(framed)
            self._proc.stdin.flush()

    def _read_helper_chunk(self) -> Optional[bytes]:
        """One arbitrary chunk from helper stdout; None on clean EOF."""
        assert self._proc is not None and self._proc.stdout is not None
        hdr = self._proc.stdout.read(4)
        if len(hdr) == 0:
            return None
        if len(hdr) < 4:
            raise RuntimeError("truncated frame header from TLS helper")
        n = int.from_bytes(hdr, "big")
        if n > MAX_FRAME_BYTES + 4:
            raise RuntimeError(f"frame too large: {n}")
        data = self._proc.stdout.read(n) if n else b""
        if len(data) < n:
            raise RuntimeError("truncated frame from TLS helper")
        return data

    def recv_frame(self) -> Optional[bytes]:
        """Read one application frame; None on clean connection close.

        Reassembles the inner length-prefixed frames from arbitrary
        SSL_read chunks (coalesced or split), buffering any bytes of
        the next frame already received.
        """
        if self._proc is None:
            raise RuntimeError("TLSConnection not handshaken")
        while True:
            if len(self._recv_buf) >= 4:
                n = int.from_bytes(self._recv_buf[:4], "big")
                if n > MAX_FRAME_BYTES:
                    raise RuntimeError(f"frame too large: {n}")
                if len(self._recv_buf) >= 4 + n:
                    payload = bytes(self._recv_buf[4:4 + n])
                    del self._recv_buf[:4 + n]
                    return payload
            if self._recv_eof:
                if self._recv_buf:
                    raise RuntimeError(
                        "truncated frame from TLS peer at close")
                return None
            chunk = self._read_helper_chunk()
            if chunk is None:
                self._recv_eof = True
            else:
                self._recv_buf += chunk

    def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
            except (OSError, ValueError):
                pass
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
            self._proc = None
        self._cleanup_files()

    def _cleanup_files(self) -> None:
        for p in (self._key_file, self._spki_file):
            if p:
                try:
                    os.unlink(p)
                except OSError:
                    pass
        self._key_file = None
        self._spki_file = None

    def __enter__(self) -> "TLSConnection":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class TLSServer:
    """TLS server mirroring the plaintext ``LoopbackServer`` API.

    ``on_message(raw, addr, peer_node_id)`` is called for every frame
    received on an accepted connection (addr is None — TLS connections
    are identified by authenticated peer node_id, not by socket
    address). ``handshakes`` records each successful handshake's
    negotiated parameters; ``handshake_errors`` records failures.
    """

    def __init__(self, on_message: Callable[[bytes, object, bytes], None],
                 identity: TLSIdentity,
                 peer_spki_der: Optional[bytes],
                 host: str = "127.0.0.1", port: int = 0,
                 handshake_timeout: float = HANDSHAKE_TIMEOUT_SECONDS):
        _helper_path()  # fail closed at construction if helper missing
        if peer_spki_der is not None and len(peer_spki_der) < 100:
            raise ValueError("peer_spki_der looks truncated")
        self.on_message = on_message
        self.identity = identity
        self.peer_spki_der = peer_spki_der
        self.host = host
        self.port = port
        self.handshake_timeout = handshake_timeout
        self._listen: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.handshakes: list[dict] = []
        self.handshake_errors: list[str] = []
        self.errors: list[str] = []

    def start(self) -> "TLSServer":
        self._listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen.bind((self.host, self.port))
        self._listen.listen(16)
        self.port = self._listen.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        assert self._listen is not None
        self._listen.settimeout(0.2)
        while not self._stop.is_set():
            try:
                sock, _addr = self._listen.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            # Handshake in its own thread: a slow/silent peer must not
            # block the accept loop (handshake timeout drops it).
            t = threading.Thread(target=self._accept_one, args=(sock,),
                                 daemon=True)
            t.start()

    def _accept_one(self, sock: socket.socket) -> None:
        try:
            conn = TLSConnection.accept_socket(
                self.identity, self.peer_spki_der, sock,
                timeout=self.handshake_timeout)
        except Exception as e:  # noqa: BLE001 - recorded, conn dropped
            self.handshake_errors.append(str(e))
            try:
                sock.close()
            except OSError:
                pass
            return
        self.handshakes.append(dict(conn.details or {}))
        self._pump(conn)

    def _pump(self, conn: TLSConnection) -> None:
        try:
            while not self._stop.is_set():
                frame = conn.recv_frame()
                if frame is None:
                    break
                self.on_message(frame, None, conn.peer_node_id or b"")
        except Exception as e:
            self.errors.append(str(e))
        finally:
            conn.close()

    def stop(self) -> None:
        self._stop.set()
        if self._listen is not None:
            try:
                self._listen.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)

    def __enter__(self) -> "TLSServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


def tls_send_to(host: str, port: int, payload: bytes, *,
                identity: TLSIdentity,
                peer_spki_der: Optional[bytes],
                timeout: float = HANDSHAKE_TIMEOUT_SECONDS) -> dict:
    """One-shot TLS client: connect, send one frame, close, return the
    handshake details (negotiated parameters) as evidence."""
    conn = TLSConnection.connect(identity, peer_spki_der, host, port,
                                 timeout=timeout)
    try:
        conn.send_frame(payload)
        # TLS 1.3 client auth is asynchronous: the server may reject
        # our certificate AFTER our SSL_connect already returned
        # success (its alert arrives on the wire a moment later). Give
        # the helper a short grace window to die on that alert before
        # we report success — otherwise a rejected client would look
        # like a delivered message.
        assert conn._proc is not None
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            rc = conn._proc.poll()
            if rc is None:
                time.sleep(0.02)
                continue
            if rc != 0:
                raise RuntimeError(
                    "TLS handshake failed (peer rejected our key; "
                    f"helper exited rc={rc})")
            break
        return dict(conn.details or {})
    finally:
        conn.close()
