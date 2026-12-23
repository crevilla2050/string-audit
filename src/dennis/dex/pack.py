"""
DEX Artifact Packer
Dennis v1

Creates deterministic .dex artifacts (tar.gz).
"""

import tarfile
import gzip
import io
import json
import os
import shutil
import tempfile
from functools import wraps
from hashlib import sha256
from pathlib import Path
from pathspec import PathSpec
from pathspec.patterns import GitWildMatchPattern

from dennis.dex.manifest import (
    build_manifest,
    validate_lineage_structure,
    build_root_lineage,
    build_derived_lineage,
    build_detached_lineage,
)
from dennis.core.hash import canonical_hash
from dennis.dex.packaging import (
    PACKAGING_PATH,
    profile_for_output,
    validate_relative_path,
    external_file_entry,
    is_binary_payload,
    build_packaging,
    encode_packaging,
)
from dennis.core.regions import detect_regions, REGION_VERSION

DEFAULT_IGNORES = [
    ".git",
    ".git/*",
    "__pycache__/",
    "*.pyc",
    "*.pyo",
    "*.log",
    ".DS_Store",
    "node_modules/",
    "Thumbs.db",
    ".staging-dir/",
    "venv/",
    ".venv/",
    ".gitignore",
    ".env",

    # 🔥 CRITICAL ADDITIONS
    "payload/",
    "helpers/",
    "*.dex",
    "*.bdex",
    "dennis-plan*",
    "dictionary*",
]

# ------------------------------------------------------------
# Internal helpers
# ------------------------------------------------------------

def _tarinfo_for_bytes(name: str, data: bytes) -> tarfile.TarInfo:
    """
    Create deterministic TarInfo metadata.
    """
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mtime = 0
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    ti.mode = 0o644
    return ti


def load_gitignore(root: Path):
    gitignore = root / ".gitignore"

    if not gitignore.exists():
        return None

    lines = gitignore.read_text(encoding="utf-8").splitlines()
    return PathSpec.from_lines(GitWildMatchPattern, lines)

def load_dexscope(root_dir):
    """
    Load .dexscope file.

    Returns:
        None if .dexscope does not exist.

        Otherwise returns:
        {
            "active": [...],
            "inactive": [...]
            "comments": [...]
        }
    """
    scope_file = root_dir / ".dexscope"

    if not scope_file.exists():
        return None

    active = []
    inactive = []
    comments = []

    for raw_line in scope_file.read_text(
        encoding="utf-8"
    ).splitlines():

        line = raw_line.rstrip()

        if not line.strip():
            continue

        if line.strip() == "# Dennis Scope v1":
            continue

        if line.lstrip().startswith("#"):

            candidate = line.lstrip()[1:].strip()

            candidate_path = root_dir / candidate

            if candidate and candidate_path.exists():
                inactive.append(candidate)
            else:
                comments.append(candidate)

            continue

        active.append(line.strip())

    return {
        "active": active,
        "inactive": inactive,
        "comments": comments
    }


def collect_scoped_files(root_dir, scope=None):
    """
    Return files listed in .dexscope.

    Returns:
        None if .dexscope does not exist.
    """

    if scope is None:
        scope = load_dexscope(root_dir)

    if scope is None:
        return None

    files = []

    for path_str in scope["active"]:
        if (path_str in (".dennis/workspace.json", ".dennis/workspace.lock") or path_str.startswith(".dennis/.workspace-")) or any(part == ".staging-dir" or part.startswith(".directory_") for part in Path(path_str).parts):
            continue
        path = root_dir / path_str
        if not path.exists():
            print(
                f"[Dennis] WARNING: Missing scope file: {path}"
            )
            continue

        if not path.is_file():
            continue

        files.append(path)

    return sorted(files)

def collect_project_files(root_dir):
    """
    Collect files belonging to a Dennis project.

    The .dennis directory is mandatory Dennis project context and
    is always included in the collection, regardless of generic
    ignore rules.

    Returns:
        Sorted list of project file Paths.

    Raises:
        RuntimeError:
            If the required .dennis directory does not exist.
    """

    root_dir = Path(root_dir)

    # --------------------------------------------------------
    # Dennis project context is mandatory
    # --------------------------------------------------------

    dennis_dir = root_dir / ".dennis"

    if not dennis_dir.is_dir():
        raise RuntimeError(
            "[Dennis] ERROR: Dennis project context not found.\n"
            "\n"
            "The required '.dennis/' directory is missing.\n"
            "\n"
            "Run 'dennis plan <path>' to recreate the project "
            "environment files needed."
        )

    # --------------------------------------------------------
    # Ignore specifications
    # --------------------------------------------------------

    gitignore_spec = load_gitignore(root_dir)

    default_spec = PathSpec.from_lines(
        GitWildMatchPattern,
        DEFAULT_IGNORES
    )

    def is_ignored(path_str):
        if default_spec.match_file(path_str):
            return True

        if gitignore_spec and gitignore_spec.match_file(path_str):
            return True

        return False

    files = []

    # --------------------------------------------------------
    # Normal project filesystem collection
    # --------------------------------------------------------

    for file_path in sorted(root_dir.rglob("*")):

        if not file_path.is_file() or any(part == ".staging-dir" or part.startswith(".directory_") for part in file_path.relative_to(root_dir).parts):
            continue

        # Existing DEX artifacts are not project input.
        if file_path.suffix.lower() in (".dex", ".bdex"):
            continue

        rel_path = file_path.relative_to(root_dir)
        if rel_path.as_posix() in (".dennis/workspace.json", ".dennis/workspace.lock") or rel_path.as_posix().startswith(".dennis/.workspace-"):
            continue

        if is_ignored(str(rel_path)):
            continue

        files.append(file_path)

    # --------------------------------------------------------
    # Dennis project context
    #
    # This is deliberately added AFTER generic filtering.
    # .dennis belongs to Dennis and therefore overrides
    # generic project ignore rules.
    # --------------------------------------------------------

    for file_path in sorted(dennis_dir.rglob("*")):

        if (file_path.name in ("workspace.json", "workspace.lock") or file_path.name.startswith(".workspace-")) and file_path.parent == dennis_dir:
            continue
        if any(part == ".staging-dir" or part.startswith(".directory_") for part in file_path.relative_to(root_dir).parts):
            continue
        if not file_path.is_file():
            continue

        if file_path not in files:
            files.append(file_path)

    return sorted(files)


def export_dexscope_json(root_dir):

    root_dir = Path(root_dir)

    scope = load_dexscope(root_dir)

    if scope is None:
        raise SystemExit(
            "[Dennis] ERROR: .dexscope not found."
        )

    output = {
        "version": 1,
        "generated": True,
        "canonical_source": ".dexscope",
        "active": sorted(scope["active"]),
        "inactive": sorted(scope["inactive"]),
        "comments": scope["comments"]
    }

    output_file = root_dir / ".dexscope.json"

    output_file.write_text(
        json.dumps(
            output,
            indent=2,
            ensure_ascii=False
        ) + "\n",
        encoding="utf-8"
    )

    print(
        f"[Dennis] Scope JSON exported → {output_file}"
    )

def build_dexscope_json(root_dir):

    scope = load_dexscope(root_dir)

    if scope is None:
        return None

    return {
        "version": 1,
        "generated": True,
        "canonical_source": ".dexscope",
        "active": sorted(scope["active"]),
        "inactive": sorted(scope["inactive"]),
        "comments": scope["comments"]
    }

def _build_regions_manifest(root_dir, files_to_scan):
    """
    Build the canonical Regions component for a DEX.

    Region file paths are stored relative to the project root so the
    manifest remains portable and deterministic across machines.
    """

    region_files = []

    for file_path in sorted(files_to_scan):
        if not file_path.is_file():
            continue

        try:
            text = file_path.read_bytes().decode("utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        regions, errors = detect_regions(file_path, text)

        if errors:
            raise ValueError(
                f"Region detection failed for {file_path}: "
                + "; ".join(error.message for error in errors)
            )

        if not regions:
            continue

        relative_file = file_path.relative_to(root_dir).as_posix()

        region_files.append({
            "file": relative_file,
            "regions": [
                {
                    **region.to_dict(),
                    "file": relative_file,
                }
                for region in regions
            ],
        })

    if not region_files:
        return None

    return {
        "version": REGION_VERSION,
        "files": region_files,
    }


# ------------------------------------------------------------
# Main packer
# ------------------------------------------------------------

def _with_snapshot(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        from dennis.dex.staging import operation_staging
        keep = kwargs.pop('keep_generated_files', False)
        with operation_staging(keep=keep) as directory:
            return function(*args, _snapshot_root=directory, **kwargs)
    return wrapped


@_with_snapshot
def pack_dex(
    payload_path,
    output_path,
    payload_type="dennis.plan.v2",
    include_files=True,
    parent_manifest=None,          # NEW
    force_detached=False,          # NEW
    parent_path=None,
    workspace_root=None,
    _snapshot_root=None
):
    """
    Create a .dex artifact from a payload file.

    v2:
    - includes full filesystem snapshot (payload/files/)
    - keeps plan.json as transformation layer
    """
    
    payload_path = Path(payload_path)
    output_path = Path(output_path)

    from dennis.generic.opaque import OPAQUE_TYPE, MAX_ENVELOPE, validate_envelope
    opaque = payload_type == OPAQUE_TYPE

    if opaque and output_path.suffix.lower() == ".bdex":
        raise ValueError(
            "Opaque payloads use the existing DEX profile"
        )

    profile = None if opaque else profile_for_output(output_path)
    external_files = []

    if opaque:
        with payload_path.open('rb') as source:
            payload_obj = validate_envelope(source.read(MAX_ENVELOPE + 1))
        if include_files:
            raise ValueError("Opaque payloads cannot include project files")
    else:
        payload_obj = json.loads(payload_path.read_text())

    # A manifest passed by a caller is not proof that the parent archive is
    # intact. Re-import the actual parent before accepting its identity.
    if parent_manifest is not None and parent_path is None:
        raise ValueError("A parent artifact path is required for verified parent binding")
    if parent_path is not None:
        from dennis.dex.importer import import_dex
        verified_parent, _ = import_dex(parent_path)
        if verified_parent.get("meta", {}).get("version") != 2:
            raise ValueError("Parent binding requires a verified DEX v2 artifact")
        if parent_manifest is not None and parent_manifest != verified_parent:
            raise ValueError("Parent manifest does not match verified artifact")
        parent_manifest = verified_parent
    binding = payload_obj.get("meta", {}).get("parent_binding")
    if binding is None:
        if parent_manifest is not None:
            raise ValueError("Unbound legacy plan cannot accept a parent; regenerate the plan")
        print("[Dennis] WARNING: Legacy unbound plan treated as a root baseline")
    elif not isinstance(binding, dict) or set(binding) != {"version", "kind", "parent_identity"} or binding.get("version") != "dennis.plan.parent.v1":
        raise ValueError("Invalid plan parent binding")
    elif binding.get("kind") == "root":
        if binding.get("parent_identity") is not None or parent_manifest is not None:
            raise ValueError("Root plan cannot have a parent")
    elif binding.get("kind") == "derived":
        expected = binding.get("parent_identity")
        if not isinstance(expected, str) or len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise ValueError("Invalid bound parent identity")
        if parent_manifest is None:
            raise ValueError("Plan requires its bound parent artifact")
        if parent_manifest.get("identity", {}).get("value") != expected:
            raise ValueError("Parent identity does not match plan binding")
    else:
        raise ValueError("Invalid plan parent binding kind")

    root_dir = Path(workspace_root).resolve(strict=True) if workspace_root is not None else payload_path.parent.resolve()
    if not root_dir.is_dir():
        raise ValueError("Workspace root is not a directory")
    workspace = payload_obj.get("meta", {}).get("workspace")
    if workspace is not None and not isinstance(workspace, dict):
        raise ValueError("Invalid workspace plan metadata")
    if isinstance(workspace, dict):
        locator = workspace.get("root_locator")
        if workspace_root is None and locator != ".":
            raise ValueError("Workspace root is ambiguous; supply workspace_root")
        if locator is not None:
            if not isinstance(locator, str) or not locator or Path(locator).is_absolute() or "\x00" in locator or "\\" in locator:
                raise ValueError("Invalid workspace root locator")
            if (payload_path.resolve().parent / locator).resolve() != root_dir:
                raise ValueError("Workspace root does not match the plan location")

    files_to_pack = []
    regions_manifest = None
    scope_snapshot = None if opaque else load_dexscope(root_dir)
    if scope_snapshot is not None:
        for key in ("active", "inactive"):
            scope_snapshot[key] = [
                value for value in scope_snapshot[key]
                if value not in (".dennis/workspace.json", ".dennis/workspace.lock")
                and not value.startswith(".dennis/.workspace-")
                and not any(part == ".staging-dir" or part.startswith(".directory_")
                           for part in Path(value).parts)
            ]

    if include_files:
        scope_files = collect_scoped_files(root_dir, scope_snapshot) if scope_snapshot is not None else None

        if scope_files is not None:
            print("[Dennis] Using .dexscope")
            files_to_pack = scope_files
        else:
            files_to_pack = collect_project_files(root_dir)

        # BDEX must not silently omit an explicitly selected file.
        if profile == "bdex" and scope_snapshot is not None:
            selected = {
                file.relative_to(root_dir).as_posix()
                for file in files_to_pack
            }
            missing = set(scope_snapshot["active"]) - selected

            if missing:
                raise ValueError(
                    "Missing BDEX scope files: "
                    + ", ".join(sorted(missing))
                )

        captured_files = []
        captured_text_files = []

        for source in files_to_pack:
            if (
                source.suffix.lower() in (".dex", ".bdex")
                and scope_snapshot is None
            ):
                continue

            if (
                source.is_symlink()
                or not source.is_file()
                or not source.resolve().is_relative_to(
                    root_dir.resolve()
                )
            ):
                raise ValueError(f"Unsupported scoped file: {source}")

            relative = validate_relative_path(
                source.relative_to(root_dir).as_posix()
            )

            target = _snapshot_root / "files" / relative
            target.parent.mkdir(parents=True, exist_ok=True)

            with source.open("rb") as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)

            binary = is_binary_payload(target, relative)

            if binary and profile == "dex":
                external_files.append(
                    external_file_entry(relative, target)
                )
                continue

            captured_files.append(target)

            if not binary:
                captured_text_files.append(target)

        files_to_pack = captured_files

        regions_manifest = _build_regions_manifest(
            _snapshot_root / "files",
            captured_text_files,
        )

    helpers_output = []
    if not opaque:
        # --------------------------------------------------------
        # Normalize helpers (v1 → v2)
        # --------------------------------------------------------

    

        legacy_helpers = payload_obj.get("patches", {}).get("helpers", [])

        existing_helpers = {
            (ch.get("helper_id"), ch.get("file"), ch.get("line"))
            for ch in payload_obj.get("changes", [])
            if ch.get("type") == "helper"
        }

        seen_helper_ids = set()
        helper_hashes = {}

        for ch in payload_obj.get("changes", []):
            if ch.get("type") == "helper":
                ref = ch.get("helper_ref")

                if ref and not ref.startswith("helpers/"):
                    ch["helper_ref"] = f"helpers/{Path(ref).name}"


        # remove legacy helpers (important)
        if "patches" in payload_obj:
            payload_obj["patches"].pop("helpers", None)
    
        payload_obj["meta"] = {
            "operation": payload_obj.get("meta", {}).get("operation", "plan"),
            **({"parent_binding": binding} if binding is not None else {}),
        }

        # --------------------------------------------------------
        # NEW: process helpers from changes[] (v2 system)
        # --------------------------------------------------------

        for ch in payload_obj.get("changes", []):
            if ch.get("type") != "helper":
                continue

            helper_source = ch.get("helper_source")


            if helper_source:
                helper_path_fs = (root_dir / helper_source).resolve()
            else:
                helper_source = ch.get("helper_source")

                if not helper_source:
                    raise SystemExit("[Dennis] ERROR: helper_source missing in plan")
                helper_path_fs = (root_dir / helper_source).resolve()
            

            # print("[DEBUG] resolving helper:", helper_path_fs)

            if not helper_path_fs.exists():
                raise SystemExit(f"[Dennis] ERROR: Helper not found: {helper_path_fs}")

            if helper_path_fs.is_symlink() or not helper_path_fs.is_file():
                raise ValueError(f"Unsupported helper file: {helper_path_fs}")
            helper_dir = _snapshot_root / "helpers"
            helper_dir.mkdir(exist_ok=True)
            helper_bytes = helper_dir / str(len(helpers_output))
            digest = sha256()
            with helper_path_fs.open("rb") as source, helper_bytes.open("wb") as target:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    target.write(block)
                    digest.update(block)
            helper_hash = digest.hexdigest()
            helper_id = helper_hash[:12]

            ext = helper_path_fs.suffix or ".txt"
            helper_name = f"helper_{helper_id}{ext}"
            helper_arc_path = f"helpers/{helper_name}"

            if helper_id in helper_hashes and helper_hashes[helper_id] != helper_hash:
                raise ValueError("Conflicting helper identifiers")
            helper_hashes[helper_id] = helper_hash
            if helper_id not in seen_helper_ids:
                helpers_output.append({
                    "id": helper_id,
                    "path": helper_arc_path,
                    "content": helper_bytes
                })
                seen_helper_ids.add(helper_id)

            # normalize plan
            ch["helper_id"] = helper_id
            ch["helper_ref"] = helper_arc_path
        

    payload_bytes = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")
    del payload_obj

    # --------------------------------------------------------
    # Hash
    # --------------------------------------------------------

    payload_hash = canonical_hash(json.loads(payload_bytes))

    # Capture optional metadata before calculating identity; reuse these bytes.
    spec_candidates = [] if opaque else list(root_dir.glob("spec-*.json"))
    spec_bytes = None
    if spec_candidates:
        latest_spec = max(spec_candidates, key=lambda p: p.stat().st_mtime)
        spec_bytes = _snapshot_root / "spec.json"
        with latest_spec.open("rb") as source, spec_bytes.open("xb") as destination:
            shutil.copyfileobj(source, destination, 1024 * 1024)
    scope_json = ({"version": 1, "generated": True, "canonical_source": ".dexscope",
                   "active": sorted(scope_snapshot["active"]),
                   "inactive": sorted(scope_snapshot["inactive"]),
                   "comments": scope_snapshot["comments"]}
                  if scope_snapshot is not None else None)
    scope_bytes = (json.dumps(scope_json, indent=2, ensure_ascii=False).encode("utf-8")
                   if scope_json is not None else None)

    # --------------------------------------------------------
    # Lineage determination (CRITICAL)
    # --------------------------------------------------------
    if force_detached and parent_manifest:
        raise ValueError("Cannot use both parent_manifest and force_detached")

    if force_detached:
        lineage = build_detached_lineage()

    elif parent_manifest:

        if "lineage" not in parent_manifest:
            raise ValueError("Parent manifest missing lineage")

        if parent_manifest["lineage"].get("type") == "detached":
            raise ValueError("Cannot derive from detached artifact")
            
        if not parent_manifest["lineage"].get("lineage_id"):
            raise ValueError("Parent lineage missing lineage_id")

        lineage = build_derived_lineage(parent_manifest, payload_hash)

    else:
        # ROOT artifact
        lineage = build_root_lineage(payload_hash)

    from dennis.dex.identity import IDENTITY_DOMAIN, canonical_dex_identity, canonical_member_inventory
    packaging_bytes = (
        None if opaque else
        encode_packaging(
            build_packaging(profile, external_files)
        )
    )

    inventory_members = []

    if packaging_bytes is not None:
        inventory_members.append(
            (PACKAGING_PATH, packaging_bytes)
        )

    for file_path in files_to_pack:
        relative = file_path.relative_to(_snapshot_root / "files").as_posix()
        inventory_members.append((f"payload/files/{relative}", file_path))
    inventory_members.extend((f"payload/{helper['path']}", helper['content']) for helper in helpers_output)
    if spec_bytes is not None:
        inventory_members.append(("meta/spec.json", spec_bytes))
    if scope_bytes is not None:
        inventory_members.append(("meta/dexscope.json", scope_bytes))
    if force_detached:
        raise ValueError("Detached lineage is not supported by the DEX v2 identity contract")
    if parent_manifest:
        parent_identity = parent_manifest.get("identity", {}).get("value")
        if parent_manifest.get("meta", {}).get("version") != 2 or not parent_identity:
            raise ValueError("DEX v2 requires a verified v2 parent identity")
        lineage["parent"] = parent_identity
    core_identity = canonical_dex_identity(
        payload_hash, payload_type, canonical_member_inventory(inventory_members),
        lineage["type"], lineage.get("parent"),
        lineage["lineage_id"] if lineage["type"] == "derived" else None,
    )
    if lineage["type"] == "root":
        lineage["lineage_id"] = core_identity

    print("[Dennis] Lineage type:", lineage["type"])
    print("[Dennis] Root lineage identity:", lineage["lineage_id"])
    if lineage["parent"] is not None:
        print("[Dennis] Verified parent core identity:", lineage["parent"])
    else:
        print("[Dennis] Parent: None")

    manifest = build_manifest(
        payload_hash_value=payload_hash,
        payload_type=payload_type,
        lineage=lineage,
        regions=regions_manifest,
    )

    manifest["meta"]["version"] = 2
    manifest["identity"] = {"algorithm": "sha256", "version": IDENTITY_DOMAIN, "value": core_identity}
    validate_lineage_structure(manifest)

    manifest_bytes = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    # print(load_dexscope(payload_path.parent))

    # --------------------------------------------------------
    # Tar creation
    # --------------------------------------------------------

    tar_buffer = tempfile.TemporaryFile(dir=_snapshot_root)

    with tarfile.open(fileobj=tar_buffer, mode="w") as tar:

        # ----------------------------------------
        # payload/plan.json
        # ----------------------------------------

        payload_name = "payload/plan.json"
        ti = _tarinfo_for_bytes(payload_name, payload_bytes)
        tar.addfile(ti, io.BytesIO(payload_bytes))

        # ----------------------------------------
        # payload/files/
        # ----------------------------------------

        if include_files:

            # ----------------------------------------
            # FILE SELECTION
            # ----------------------------------------

            for file_path in files_to_pack:

                if not file_path.is_file():
                    continue

                rel_path = file_path.relative_to(_snapshot_root / "files")

                arcname = f"payload/files/{rel_path.as_posix()}"
                ti = _tarinfo_for_bytes(arcname, b"")
                ti.size = file_path.stat().st_size
                with file_path.open("rb") as source:
                    tar.addfile(ti, source)
        
        # ----------------------------------------
        # payload/helpers/
        # ----------------------------------------

        for helper in helpers_output:
            arcname = f"payload/{helper['path']}"
            data = helper["content"]

            ti = _tarinfo_for_bytes(arcname, b"")
            ti.size = data.stat().st_size
            with data.open("rb") as source:
                tar.addfile(ti, source)

        # ----------------------------------------
        # manifest.json
        # ----------------------------------------

        ti = _tarinfo_for_bytes("manifest.json", manifest_bytes)
        tar.addfile(ti, io.BytesIO(manifest_bytes))

        if packaging_bytes is not None:
            ti = _tarinfo_for_bytes(
                PACKAGING_PATH, packaging_bytes
            )
            tar.addfile(ti, io.BytesIO(packaging_bytes))

        # ----------------------------------------
        # OPTIONAL: embed spec.json (meta layer)
        # ----------------------------------------

        if spec_bytes is not None:

            ti = _tarinfo_for_bytes("meta/spec.json", b"")
            ti.size = spec_bytes.stat().st_size
            with spec_bytes.open("rb") as source:
                tar.addfile(ti, source)

            print(f"[Dennis] Embedded spec → {latest_spec}")
        
        # ----------------------------------------
        # OPTIONAL: embed dexscope metadata
        # ----------------------------------------

        if scope_bytes is not None:

            ti = _tarinfo_for_bytes(
                "meta/dexscope.json",
                scope_bytes
            )

            tar.addfile(
                ti,
                io.BytesIO(scope_bytes)
            )

            print(
                "[Dennis] Embedded scope metadata"
            )

    # Validate the finished temporary artifact before publishing it, without
    # replacing an existing destination even if another process creates it.
    from dennis.dex.importer import import_dex
    tar_buffer.seek(0)
    try:
        with tempfile.NamedTemporaryFile(prefix=".dennis-dex-", dir=output_path.parent) as temporary:
            with gzip.GzipFile(fileobj=temporary, mode="wb", compresslevel=9, mtime=0, filename="") as gz:
                shutil.copyfileobj(tar_buffer, gz, 1024 * 1024)
            temporary.flush()
            import_dex(temporary.name)
            os.link(temporary.name, output_path)
    finally:
        tar_buffer.close()

    return output_path
