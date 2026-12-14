"""Stdlib-only release verification script checks."""

import base64
import hashlib
import importlib.util
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parents[3] / "scripts" / "verify-release.py")
SPEC = importlib.util.spec_from_file_location("verify_release", SCRIPT)
verify_release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_release)


def _write_manifest(root: Path, files: dict[str, bytes]) -> None:
    lines = []
    for rel, data in sorted(files.items()):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
    (root / "SHA256SUMS").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")


def test_manifest_pass_and_tamper_detection(tmp_path):
    _write_manifest(tmp_path, {"a.txt": b"alpha", "dir/b.txt": b"beta"})
    entries, errors = verify_release.verify_manifest(tmp_path)
    assert len(entries) == 2
    assert errors == []

    (tmp_path / "a.txt").write_bytes(b"tampered")
    _, errors = verify_release.verify_manifest(tmp_path)
    assert any("hash mismatch: a.txt" in error for error in errors)


def test_unlisted_file_detection(tmp_path):
    _write_manifest(tmp_path, {"a.txt": b"alpha"})
    (tmp_path / "extra.txt").write_text("extra", encoding="utf-8")
    _, errors = verify_release.verify_manifest(tmp_path)
    assert "unlisted release file: extra.txt" in errors


def test_proof_base64_and_binary_must_agree(tmp_path):
    proof = b"fake-ots-proof-for-unit-test"
    proof_hash = hashlib.sha256(proof).hexdigest()
    b64_rel = "docs/provenance/example.ots.b64"
    ots_rel = "docs/provenance/example.ots"
    path = tmp_path / b64_rel
    path.parent.mkdir(parents=True)
    path.write_bytes(base64.encodebytes(proof))

    errors = verify_release._verify_proof(
        tmp_path,
        b64_rel=b64_rel,
        ots_rel=ots_rel,
        recorded_proof_hash=proof_hash,
        label="example",
    )
    assert errors == []

    (tmp_path / ots_rel).write_bytes(b"different")
    errors = verify_release._verify_proof(
        tmp_path,
        b64_rel=b64_rel,
        ots_rel=ots_rel,
        recorded_proof_hash=proof_hash,
        label="example",
    )
    assert any("binary proof differs" in error for error in errors)


def test_official_constants_are_pinned():
    assert verify_release.PROJECT_NAME == "Quring"
    assert verify_release.TICKER == "QUR"
    assert verify_release.OFFICIAL_FINGERPRINTS["mainnet"].startswith(
        "21d6db10")
    assert verify_release.OFFICIAL_FINGERPRINTS["testnet"].startswith(
        "3466b0fe")
    assert verify_release.TOTAL_SUPPLY_QUR == "20,999,996.954"
