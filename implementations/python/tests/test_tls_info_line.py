# SPDX-License-Identifier: Apache-2.0
"""Regression test for issue #16 (no liboqs required).

_read_info_line truncated every helper stderr line at 2,000 chars, but
the [tls-info] JSON line is ~8.1k chars (peer_public_key_hex is 3,904
chars and peer_spki_der_hex ~3,948), so json.loads always failed and
the Python node could not connect to any peer.
"""
from __future__ import annotations

import io
import json

from qam_node.p2p.tls_transport import _read_info_line


class _FakeProc:
    def __init__(self, stderr_bytes: bytes):
        self.stderr = io.BytesIO(stderr_bytes)
        self.returncode = None

    def poll(self):
        return None


def _info() -> dict:
    return {
        "version": 0x0304,
        "cipher": "TLS_AES_256_GCM_SHA384",
        "group": "X25519MLKEM768",
        "peer_public_key_hex": "ab" * 1952,   # 3,904 hex chars
        "peer_spki_der_hex": "cd" * 1974,     # 3,948 hex chars
        "transcript_hash_hex": "ef" * 32,
        "peer_node_id": "12" * 32,
    }


def test_tls_info_line_longer_than_2000_chars_parses():
    line = ("[tls-info] " + json.dumps(_info()) + "\n").encode()
    assert len(line) > 8000  # the size that used to be truncated
    got = _read_info_line(_FakeProc(line), timeout=2.0)
    assert got == _info()


def test_tls_info_line_after_diagnostic_lines_parses():
    payload = b"helper starting\nsome diagnostic\n" + (
        "[tls-info] " + json.dumps(_info()) + "\n").encode()
    got = _read_info_line(_FakeProc(payload), timeout=2.0)
    assert got["peer_public_key_hex"] == "ab" * 1952
