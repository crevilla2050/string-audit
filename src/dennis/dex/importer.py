"""
DEX Artifact Importer
Dennis v1

Safe loader for .dex artifacts.
"""

import tarfile
import gzip
import json
import io
from pathlib import Path

from dennis.core.hash import canonical_hash
from dennis.dex.validate import (
    validate_manifest,
    _validate_regions,
)

ALLOWED_FILES = {
    "manifest.json",
}


def _safe_member_name(name: str):
    """
    Prevent path traversal attacks.
    """

    from pathlib import PurePosixPath
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name:
        raise ValueError("Invalid archive member path")
    p = PurePosixPath(name)
    if p.is_absolute() or any(part in ("", ".", "..") for part in name.split("/")) or p.as_posix() != name:
        raise ValueError(f"Unsafe or noncanonical archive path: {name}")
    return name


def _validate_structure(members):
    """
    Ensure expected archive layout (v1 + v2 compatible).
    """

    files = {m.name for m in members}

    if "manifest.json" not in files:
        raise ValueError("DEX missing manifest.json")

    # ----------------------------------------
    # Detect payload/plan.json
    # ----------------------------------------

    if "payload/plan.json" not in files:
        raise ValueError("DEX missing payload/plan.json")

    # ----------------------------------------
    # Detect mode
    # ----------------------------------------

    has_files = any(f.startswith("payload/files/") for f in files)

    if has_files:
        return "state", "payload/plan.json"

    return "plan", "payload/plan.json"


def import_dex(path, *, include_members=False):
    """
    Inspect and verify a DEX artifact.

    Returns:
        manifest, payload_bytes
    """

    from dennis.dex.archive_reader import MAX_CAPTURE, open_staged_archive

    with open_staged_archive(path) as (manifest, payload_bytes, members):
        if include_members:
            total = sum(member.stat().st_size for member in members.values())
            if total > MAX_CAPTURE:
                raise ValueError("DEX member capture exceeds 64 MiB; use open_staged_archive")
            return manifest, payload_bytes, {name: member.read_bytes() for name, member in members.items()}
        return manifest, payload_bytes


def is_xdex(path):
    try:
        with open(path, "rb") as f:
            magic = f.read(5)
            return magic == b"XDEX1"
    except Exception:
        return False
    

def load_xdex(path):
    import hashlib
    from nacl.pwhash import argon2id

    path = Path(path)

    with open(path, "rb") as f:
        magic = f.read(5)

        if magic != b"XDEX1":
            raise SystemExit("Invalid XDEX file")

        header_hash = f.read(32)
        salt = f.read(argon2id.SALTBYTES)

        expected = hashlib.sha256(magic + salt).digest()

        if header_hash != expected:
            raise SystemExit("XDEX header is INVALID. The file may be corrupted or tampered with.")

    return {
        "type": "xdex",
        "encrypted": True,
        "header_valid": True,
        "path": str(path)
    }
