#!/usr/bin/env python3
"""Verify a Quring public-review release tree using only the stdlib.

Checks performed:

1. Every file listed in ``SHA256SUMS`` exists and matches its SHA-256.
2. No unlisted release files are present, apart from the explicitly
   self-referential provenance artifacts documented below and local runtime
   caches/datadirs.
3. ``docs/provenance/FINGERPRINTS.md`` contains the official Quring
   constants and the correct SHA-256 of the design draft, ``SHA256SUMS``,
   and both OpenTimestamps proofs.
4. Base64 copies of the OpenTimestamps proofs decode to bytes with the
   recorded proof hashes.  If the binary ``.ots`` files are also present,
   they must be byte-identical to the decoded base64 copies.

Why some files are not listed in ``SHA256SUMS``: a manifest cannot contain
its own hash; ``FINGERPRINTS.md`` records the manifest hash, so listing it
in the manifest would be circular; and the proof *of* ``SHA256SUMS`` cannot
be created until the manifest is final.  Those artifacts are instead
cross-checked against each other and against constants pinned in this
script, which *is* listed in the manifest.  Binary ``.ots`` files are
transport duplicates of the listed/recorded base64 copies.

This script proves internal consistency with the pinned constants.  It does
not by itself prove that a tree came from the official repository: compare
the ``SHA256SUMS`` hash and OpenTimestamps proofs with the official
repository / provenance page obtained through a channel you trust.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import re
import sys
from pathlib import Path

PROJECT_NAME = "Quring"
PROJECT_NAME_ZH = "量子图灵"
TICKER = "QUR"
HISTORICAL_CODENAME = "QAM"
TOTAL_SUPPLY_QUR = "20,999,996.954"
DEFAULT_P2P_PORT = "31415"

DRAFT_PATH = "docs/design/qac-pow-gpu-design-v7.24-draft.md"
FINGERPRINTS_PATH = "docs/provenance/FINGERPRINTS.md"
DRAFT_OTS_PATH = (
    "docs/provenance/qac-pow-gpu-design-v7.24-draft.md.ots")
DRAFT_OTS_B64_PATH = DRAFT_OTS_PATH + ".b64"
MANIFEST_OTS_PATH = "docs/provenance/SHA256SUMS.ots"
MANIFEST_OTS_B64_PATH = MANIFEST_OTS_PATH + ".b64"

OFFICIAL_FINGERPRINTS = {
    "mainnet": (
        "21d6db1009755ae2ed3916c6faabb9ea33c246c1bbdc295f7008a161bb8484a9"),
    "testnet": (
        "3466b0fe4a3c468db71679826f5c5aa924b3cbe4f16966893f8d50b331e456c8"),
    "regtest": (
        "00e94446178af20805715e947357929051aabd9e87d29e05c8a27e524b15b004"),
}
OFFICIAL_LOCAL_GENESIS_HASHES = {
    "testnet": (
        "69e506717fd1d2ce356eaddfebd1bd63d72203283543d8931b691c27f304ff5a"),
    "regtest": (
        "9d2085bc8d7de100d151c7c76faa3e31e828815a473333db7c072570a5f649a4"),
}
DISTINCTIVE_TERMS = (
    "H_L2",
    "R-FREEZE",
    "OP_ANNOUNCE",
    "OP_WITHDRAW",
    "OP_REVOKE",
    "OP_ROTATE",
    "OP_BIND",
)

# Files intentionally absent from SHA256SUMS; see module docstring.
MANIFEST_EXCLUSIONS = {
    "SHA256SUMS",
    FINGERPRINTS_PATH,
    DRAFT_OTS_PATH,
    MANIFEST_OTS_PATH,
    MANIFEST_OTS_B64_PATH,
}

IGNORED_DIR_NAMES = {".git", "__pycache__", ".venv", ".pytest_cache"}
IGNORED_RUNTIME_PREFIXES = (
    "qam-testnet-data/",
    "implementations/python/data-a/",
    "implementations/python/data-b/",
)

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_manifest(text: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    errors: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            errors.append(f"SHA256SUMS:{lineno}: malformed line")
            continue
        digest, rel = match.groups()
        if rel.startswith("/") or rel.startswith("../") or "/../" in rel:
            errors.append(f"SHA256SUMS:{lineno}: unsafe path {rel!r}")
            continue
        if rel in entries:
            errors.append(f"SHA256SUMS:{lineno}: duplicate path {rel!r}")
            continue
        entries[rel] = digest
    return entries, errors


def _release_files(root: Path) -> set[str]:
    files: set[str] = set()
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        parts = rel.split("/")
        if any(part in IGNORED_DIR_NAMES for part in parts[:-1]):
            continue
        if rel.endswith(".pyc"):
            continue
        if rel.startswith(IGNORED_RUNTIME_PREFIXES):
            continue
        files.add(rel)
    return files


def verify_manifest(root: Path) -> tuple[dict[str, str], list[str]]:
    manifest = root / "SHA256SUMS"
    if not manifest.is_file():
        return {}, ["SHA256SUMS is missing"]
    entries, errors = parse_manifest(
        manifest.read_text(encoding="utf-8"))

    for rel, expected in sorted(entries.items()):
        path = root / rel
        if not path.is_file():
            errors.append(f"missing listed file: {rel}")
            continue
        actual = sha256_file(path)
        if actual != expected:
            errors.append(
                f"hash mismatch: {rel} expected {expected} got {actual}")

    present = _release_files(root)
    unlisted = present - set(entries) - MANIFEST_EXCLUSIONS
    for rel in sorted(unlisted):
        errors.append(f"unlisted release file: {rel}")
    return entries, errors


def _recorded_hash(text: str, label: str) -> str | None:
    match = re.search(
        rf"^{re.escape(label)}:\s*`([0-9a-f]{{64}})`\s*$",
        text,
        flags=re.MULTILINE,
    )
    return match.group(1) if match else None


def _verify_proof(
    root: Path,
    *,
    b64_rel: str,
    ots_rel: str,
    recorded_proof_hash: str | None,
    label: str,
) -> list[str]:
    errors: list[str] = []
    b64_path = root / b64_rel
    if not b64_path.is_file():
        return [f"{label} base64 proof is missing: {b64_rel}"]
    try:
        decoded = base64.b64decode(
            b64_path.read_bytes(), validate=False)
    except (binascii.Error, ValueError) as exc:
        return [f"{label} base64 proof does not decode: {exc}"]
    if not decoded:
        errors.append(f"{label} base64 proof decodes to empty bytes")
    actual_hash = sha256_bytes(decoded)
    if recorded_proof_hash is None:
        errors.append(f"FINGERPRINTS.md does not record {label} proof hash")
    elif actual_hash != recorded_proof_hash:
        errors.append(
            f"{label} proof hash mismatch: recorded "
            f"{recorded_proof_hash} got {actual_hash}")
    ots_path = root / ots_rel
    if ots_path.is_file() and ots_path.read_bytes() != decoded:
        errors.append(
            f"{label} binary proof differs from its base64 copy: {ots_rel}")
    return errors


def verify_provenance(root: Path) -> list[str]:
    errors: list[str] = []
    fingerprints_path = root / FINGERPRINTS_PATH
    if not fingerprints_path.is_file():
        return [f"{FINGERPRINTS_PATH} is missing"]
    text = fingerprints_path.read_text(encoding="utf-8")

    required = [
        PROJECT_NAME,
        PROJECT_NAME_ZH,
        TICKER,
        HISTORICAL_CODENAME,
        TOTAL_SUPPLY_QUR,
        DEFAULT_P2P_PORT,
        *OFFICIAL_FINGERPRINTS.values(),
        *(value[:8] for value in OFFICIAL_FINGERPRINTS.values()),
        *OFFICIAL_LOCAL_GENESIS_HASHES.values(),
        *DISTINCTIVE_TERMS,
    ]
    for needle in required:
        if needle not in text:
            errors.append(
                f"FINGERPRINTS.md is missing official constant {needle!r}")

    draft = root / DRAFT_PATH
    recorded_draft = _recorded_hash(text, "Design draft SHA-256")
    if not draft.is_file():
        errors.append(f"design draft is missing: {DRAFT_PATH}")
    elif recorded_draft is None:
        errors.append("FINGERPRINTS.md does not record design draft hash")
    elif sha256_file(draft) != recorded_draft:
        errors.append("design draft hash differs from FINGERPRINTS.md")

    manifest = root / "SHA256SUMS"
    recorded_manifest = _recorded_hash(text, "SHA256SUMS SHA-256")
    if not manifest.is_file():
        errors.append("SHA256SUMS is missing")
    elif recorded_manifest is None:
        errors.append("FINGERPRINTS.md does not record SHA256SUMS hash")
    elif sha256_file(manifest) != recorded_manifest:
        errors.append("SHA256SUMS hash differs from FINGERPRINTS.md")

    errors.extend(_verify_proof(
        root,
        b64_rel=DRAFT_OTS_B64_PATH,
        ots_rel=DRAFT_OTS_PATH,
        recorded_proof_hash=_recorded_hash(
            text, "Design draft OpenTimestamps proof SHA-256"),
        label="design draft OpenTimestamps",
    ))
    errors.extend(_verify_proof(
        root,
        b64_rel=MANIFEST_OTS_B64_PATH,
        ots_rel=MANIFEST_OTS_PATH,
        recorded_proof_hash=_recorded_hash(
            text, "SHA256SUMS OpenTimestamps proof SHA-256"),
        label="SHA256SUMS OpenTimestamps",
    ))
    return errors


def verify_release(root: Path) -> tuple[int, list[str]]:
    entries, errors = verify_manifest(root)
    errors.extend(verify_provenance(root))
    return len(entries), errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a Quring public-review release tree.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="release tree root (default: parent of this script's directory)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    count, errors = verify_release(root)
    if errors:
        print(f"QURING RELEASE VERIFICATION FAILED ({root})")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(
        f"QURING RELEASE VERIFICATION PASS: {count} manifest files, "
        "official fingerprints, draft/manifest hashes, and "
        "OpenTimestamps proof copies all match.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
