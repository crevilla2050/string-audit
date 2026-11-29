# core/rehydrate.py
from datetime import datetime
from .sort import sort_changes
from pathlib import Path
import json
import tarfile
import tempfile


def rehydrate_from_csv(changes):
    """
    Reconstruct a minimal plan structure from CSV changes.

    This function is intentionally NON-canonical.
    It produces a projection-level plan that must be
    canonicalized by forge.canonical layers.
    
    This function must remain entropy-free.
    Do not inject timestamps or version fields here.
    Canonical layers handle identity.
    """

    return {
        "meta": {
            # Canonicalizer will fill these deterministically
            "generated_at": None,
            "source": "csv",
        },
        "changes": sort_changes(changes),
    }



def _populate_verified_members(members, output_dir, *, include_helpers=True):
    import os
    import shutil

    output_dir = Path(output_dir)
    root = output_dir.resolve()
    targets = []
    names = set()
    for name, source in members.items():
        if name.startswith("payload/files/"):
            relative = name[len("payload/files/"):]
        elif include_helpers and name.startswith("payload/helpers/"):
            relative = "helpers/" + name[len("payload/helpers/"):]
        else:
            continue
        target = output_dir / relative
        resolved = target.resolve()
        if not resolved.is_relative_to(root) or resolved in names:
            raise ValueError("Unsafe or conflicting recovery destination")
        names.add(resolved)
        cursor = target
        while cursor != output_dir.parent:
            if cursor.is_symlink():
                raise ValueError("Recovery destination contains a symbolic link")
            cursor = cursor.parent
        if target.exists():
            raise FileExistsError(f"Recovery destination already exists: {target}")
        targets.append((Path(relative), source))
    # Exclusive creation and no-follow directory descriptors prevent
    # a replaced symlink from redirecting a verified member.
    output_dir.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(output_dir, flags)
    try:
        for relative, source in targets:
            current = os.dup(root_fd)
            try:
                for component in relative.parts[:-1]:
                    try:
                        os.mkdir(component, 0o755, dir_fd=current)
                    except FileExistsError:
                        pass
                    child = os.open(component, flags, dir_fd=current)
                    os.close(current)
                    current = child
                fd = os.open(relative.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o644, dir_fd=current)
                with os.fdopen(fd, "wb") as destination, source.open("rb") as verified:
                    shutil.copyfileobj(verified, destination, 1024 * 1024)
            finally:
                os.close(current)
    finally:
        os.close(root_fd)


def _publish_noreplace(parent_fd, staging_name, destination_name):
    """Publish a sibling directory atomically without replacement on Linux."""
    import ctypes
    import errno
    import os
    import sys
    if not sys.platform.startswith("linux"):
        raise OSError(errno.ENOTSUP, "Atomic no-replace recovery requires Linux")
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise OSError(errno.ENOTSUP, "renameat2 is unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent_fd, os.fsencode(staging_name), parent_fd, os.fsencode(destination_name), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination_name)


def recover_verified_members(members, output_dir, *, include_helpers=True, extra_files=None):
    """Prepare a private sibling and atomically publish to an absent destination.

    Existing directories, including empty ones, are rejected: replacing them
    would require deleting or changing a caller-owned directory.
    """
    import errno
    import hashlib
    import os
    import secrets
    import shutil
    import sys

    if not sys.platform.startswith("linux") or not Path("/proc/self/fd").is_dir():
        raise OSError(errno.ENOTSUP, "Atomic recovery requires Linux and /proc/self/fd")
    output = Path(os.path.abspath(output_dir))
    if not output.name or output.name in (".", ".."):
        raise ValueError("Recovery requires a new named destination")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open(os.path.sep, flags)
    stage = None
    try:
        for part in output.parent.parts[1:]:
            child = os.open(part, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child
        try:
            os.stat(output.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("Recovery requires an absent destination; existing directories are not merged")
        for _ in range(100):
            candidate = ".dennis-recovery-" + secrets.token_hex(16)
            try:
                os.mkdir(candidate, 0o700, dir_fd=parent_fd)
                stage = candidate
                break
            except FileExistsError:
                continue
        if stage is None:
            raise FileExistsError("Cannot allocate private recovery staging directory")
        stage_path = Path(f"/proc/self/fd/{parent_fd}") / stage
        _populate_verified_members(members, stage_path, include_helpers=include_helpers)
        for name, data in (extra_files or {}).items():
            if Path(name).name != name or name in ("", ".", ".."):
                raise ValueError("Unsafe generated recovery filename")
            with (stage_path / name).open("xb") as target:
                target.write(data)
        # Compare the bytes actually staged with the verified source bytes.
        for name, source in members.items():
            if name.startswith("payload/files/"):
                relative = name[len("payload/files/"):]
            elif include_helpers and name.startswith("payload/helpers/"):
                relative = "helpers/" + name[len("payload/helpers/"):]
            else:
                continue
            hashes = []
            for path in (source, stage_path / relative):
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(block)
                hashes.append(digest.digest())
            expected = getattr(members, "sha256", {}).get(name)
            if hashes[0] != hashes[1] or (expected is not None and hashes[1].hex() != expected):
                raise ValueError("Recovered member hash mismatch")
        _publish_noreplace(parent_fd, stage, output.name)
        stage = None
    finally:
        if stage is not None:
            shutil.rmtree(stage, dir_fd=parent_fd)
        os.close(parent_fd)

def rehydrate(dex_path, output_dir: Path, *, plan_source_root=None):
    """
    Reconstruct filesystem from DEX artifact.
    v2:
        - If payload/files exists → copy directly
    v1:
        - Fallback to plan-based reconstruction
    """

    dex_path = Path(dex_path)

    if not dex_path.exists():
        raise FileNotFoundError(f"DEX not found: {dex_path}")

    # Keep the independently verified member files alive during recovery.
    from dennis.dex.archive_reader import open_staged_archive
    with open_staged_archive(dex_path) as (manifest, payload_bytes, members):
        if manifest.get("meta", {}).get("version") in (1, 2):
            if manifest.get("meta", {}).get("version") == 1 and not any(name.startswith("payload/files/") for name in members):
                raise ValueError("Legacy plan-only recovery is unsupported until its destination paths can be validated safely")
            extra_files = None
            if plan_source_root is not None:
                plan = json.loads(payload_bytes)
                if not isinstance(plan.get("meta"), dict):
                    plan["meta"] = {}
                plan["meta"]["source_root"] = str(plan_source_root)
                extra_files = {"rehydrated-plan.json": (json.dumps(plan, indent=2, ensure_ascii=False) + "\n").encode("utf-8")}
            recover_verified_members(members, output_dir, extra_files=extra_files)
            return manifest, payload_bytes

    raise ValueError("Unsupported DEX format")


    payload_dir = output_dir / "payload"
    files_dir = payload_dir / "files"
    plan_path = payload_dir / "plan.json"

    # ----------------------------------------
    # MODE: STATE (v2)
    # ----------------------------------------

    helpers_dir = payload_dir / "helpers"

    has_files = files_dir.exists() and any(p.is_file() for p in files_dir.rglob("*"))
    has_helpers = helpers_dir.exists() and any(helpers_dir.glob("*.py"))

    if has_files or has_helpers:

        print("[Dennis] Rehydrate mode: STATE")

        # ----------------------------------------
        # Copy files
        # ----------------------------------------

        for file_path in files_dir.rglob("*"):

            if not file_path.is_file():
                continue

            rel = file_path.relative_to(files_dir)
            target = output_dir / rel

            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(file_path.read_bytes())

        print("[Dennis] Files restored")

        # ----------------------------------------
        # Normalize helpers location
        # ----------------------------------------

        helpers_src = payload_dir / "helpers"
        helpers_dst = output_dir / "helpers"

        # print(f"[DEBUG] helpers_src exists: {helpers_src.exists()}")

        if helpers_src.exists():

            print(f"[Dennis] Found helpers in payload → {helpers_src}")

            helpers_dst.mkdir(parents=True, exist_ok=True)

            copied = 0

            for f in helpers_src.glob("*.py"):
                # print(f"[DEBUG] copying {f}")
                target = helpers_dst / f.name
                target.write_bytes(f.read_bytes())
                copied += 1

            print(f"[Dennis] Helpers restored: {copied} → {helpers_dst}")

        else:
            print("[Dennis] No helpers found in payload")

        return

    # ----------------------------------------
    # MODE: PLAN (v1 fallback)
    # ----------------------------------------

    print("[Dennis] Rehydrate mode: PLAN")

    if not plan_path.exists():
        raise SystemExit("Invalid DEX: missing payload/plan.json")

    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    changes = plan.get("changes", [])

    files = {}

    for change in changes:
        file_path = change["file"]

        if file_path not in files:
            files[file_path] = []

        lines = files[file_path]
        idx = change["line"] - 1

        while len(lines) <= idx:
            lines.append("")

        if change.get("type") == "delete":
            if idx < len(lines):
                lines.pop(idx)
            continue

        replacement = change.get("replacement")

        if replacement is not None:
            lines[idx] = replacement

    # ----------------------------------------
    # Write reconstructed files
    # ----------------------------------------

    for file_path, lines in files.items():
        full_path = output_dir / file_path
        full_path.parent.mkdir(parents=True, exist_ok=True)

        full_path.write_text("\n".join(lines), encoding="utf-8")

    # ----------------------------------------
    # Apply helpers (first-class model)
    # ----------------------------------------

    helpers_dir = output_dir / "helpers"

    if helpers_dir.exists() and plan_path.exists():

        plan = json.loads(plan_path.read_text(encoding="utf-8"))

        helper_changes = [
            ch for ch in plan.get("changes", [])
            if ch.get("type") == "helper"
        ]

        # ----------------------------------------
        # Fallback (legacy safety)
        # ----------------------------------------

        if not helper_changes:

            print("[Dennis] Reconstructing helper changes from payload")

            for helper_file in helpers_dir.glob("*.py"):
                helper_id = helper_file.stem.replace("helper_", "")

                helper_changes.append({
                    "type": "helper",
                    "file": None,
                    "line": 1,
                    "helper_ref": f"helpers/{helper_file.name}",
                    "helper_id": helper_id,
                })

        # ----------------------------------------
        # APPLY HELPERS
        # ----------------------------------------

        for change in helper_changes:

            target_file = output_dir / change.get("file")

            if not change.get("file"):
                print(f"[Dennis] WARNING: helper {change['helper_id']} has no target file")
                continue

            if not target_file.exists():
                print(f"[Dennis] WARNING: target file missing → {change['file']}")
                continue

            # normalize helper_ref
            helper_ref = change["helper_ref"]
            helper_name = Path(helper_ref).name

            helper_path = helpers_dir / helper_name

            if not helper_path.exists():
                raise SystemExit(f"[Dennis] ERROR: Missing helper: {helper_path}")

            helper_lines = helper_path.read_text(encoding="utf-8").splitlines()
            target_lines = target_file.read_text(encoding="utf-8").splitlines()

            insert_line = change.get("line") or 1
            idx = max(0, min(len(target_lines), insert_line - 1))

            helper_id = change.get("helper_id", "unknown")

            wrapped = [
                f"# >>> DENNIS HELPER START: {helper_id}",
                *helper_lines,
                f"# <<< DENNIS HELPER END: {helper_id}",
            ]

            target_lines = target_lines[:idx] + wrapped + target_lines[idx:]

            target_file.write_text("\n".join(target_lines), encoding="utf-8")

    
