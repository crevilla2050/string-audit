import json
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List
import shutil
import zipfile

from dennis.core.hash import canonical_hash


SAFE_PATTERNS = [
    re.compile(r'print\((["\'])(.+?)\1\)'),
    re.compile(r'raise\s+(\w+)\((["\'])(.+?)\2\)'),
    re.compile(r'logging\.(info|warning|error|debug)\((["\'])(.+?)\2\)'),
]

HELPER_START = "# >>> DENNIS HELPER START: {helper_id}"
HELPER_END   = "# <<< DENNIS HELPER END: {helper_id}"

ARTIFACT_PATHS = [
    "payload",
    "signatures",
    "manifest.json",
    "rehydrated-plan.json",
    ".dennis",
]
def create_artifact_bundle(payload_hash_short: str, root: Path | None = None):

    cwd = Path(root).resolve() if root is not None else Path.cwd()

    from dennis.dex.staging import operation_staging
    import os

    with operation_staging() as workspace:
        staging = workspace / "contents"
        staging.mkdir(mode=0o700)
        # --------------------------------------
        # copy artifacts into staging
        # --------------------------------------

        for name in ARTIFACT_PATHS:
            src = cwd / name

            if not src.exists():
                continue

            dst = staging / name

            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)

        # --------------------------------------
        # create zip
        # --------------------------------------

        now = datetime.utcnow()
        timestamp = now.strftime("%Y-%m-%dT%H-%M-%S-%f")
        short12 = payload_hash_short[:12]

        cache_dir = Path.home() / ".dennis" / "artifacts_cache" / f"{now.year}" / f"{now.month:02d}"
        cache_dir.mkdir(parents=True, exist_ok=True)

        zip_path = cache_dir / f"artifact_{timestamp}_{short12}.zip"

        bundle_meta = {
            "payload_hash": payload_hash_short,
            "created_at": datetime.utcnow().isoformat() + "Z"
        }

        (staging / "bundle.json").write_text(json.dumps(bundle_meta, indent=2))
    

        with zipfile.ZipFile(workspace / "bundle.zip", "x", zipfile.ZIP_DEFLATED) as z:
            from zipfile import ZipInfo

            seen = set()

            for file in staging.rglob("*"):

                if file.is_dir():
                    continue

                arcname = str(file.relative_to(staging))

                # 🔥 prevent duplicates deterministically
                if arcname in seen:
                    continue

                if ".dennis" in file.relative_to(staging).parts:
                    continue

                seen.add(arcname)

                data = file.read_bytes()

                zinfo = ZipInfo(arcname)
                zinfo.date_time = (1980, 1, 1, 0, 0, 0)

                z.writestr(zinfo, data)

                # --------------------------------------
                # cleanup staging
                # --------------------------------------

        os.link(workspace / "bundle.zip", zip_path)

        print(f"[Dennis] Artifact bundle created → {zip_path}")

        return zip_path


def is_artifact(path: Path) -> bool:
    return path.name in ARTIFACT_PATHS

def get_artifact_cache_dir():
    now = datetime.utcnow()
    base = Path.home() / ".dennis" / "artifacts_cache"
    path = base / f"{now.year}" / f"{now.month:02d}"
    path.mkdir(parents=True, exist_ok=True)
    return path

def load_dictionary(path: Path) -> Dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {v: k for k, v in data.items()}

def register_artifact(path, new_path):
    import json

    registry = Path.home() / ".dennis" / "artifacts_registry.json"
    registry.parent.mkdir(parents=True, exist_ok=True)

    if registry.exists():
        data = json.loads(registry.read_text())
    else:
        data = {}

    data[str(path)] = {
        "isolated": str(new_path),
        "generated_at": datetime.utcnow().isoformat()
    }

    registry.write_text(json.dumps(data, indent=2))

def iter_python_files(root: Path):
    yield from root.rglob("*.py")


def replace_line(line: str, mapping: Dict[str, str]) -> str:
    for pattern in SAFE_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue

        groups = match.groups()
        text = groups[-1]

        if text not in mapping:
            continue

        token = mapping[text]

        new_literal = f't("{token}")'
        return line.replace(f'"{text}"', new_literal).replace(f"'{text}'", new_literal)

    return line


def apply_to_file(path: Path, mapping: Dict[str, str], dry_run: bool = False) -> int:
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    new_lines: List[str] = []
    changes = 0

    for line in lines:
        new_line = replace_line(line, mapping)
        if new_line != line:
            changes += 1
        new_lines.append(new_line)

    if changes and not dry_run:
        path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    return changes


def apply_i18n(root: Path, dict_path: Path, dry_run: bool = False) -> int:
    mapping = load_dictionary(dict_path)
    total_changes = 0

    for py_file in iter_python_files(root):
        total_changes += apply_to_file(py_file, mapping, dry_run)

    return total_changes


def ensure_runtime_support(lines):
    for l in lines:
        if "dictionary.json" in l or "messages =" in l:
            return lines
    return lines


def get_helper_cache_dir():
    now = datetime.utcnow()
    base = Path.home() / ".dennis" / "helpers_cache"
    path = base / f"{now.year}" / f"{now.month:02d}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def register_isolated_helper(helper_id, original_path, new_path):

    registry_path = Path.home() / ".dennis" / "helpers_registry.json"
    registry_path.parent.mkdir(parents=True, exist_ok=True)

    if registry_path.exists():
        data = json.loads(registry_path.read_text())
    else:
        data = {}

    data[helper_id] = {
        "original": str(original_path),
        "isolated": str(new_path),
        "generated_at": datetime.utcnow().isoformat()
    }

    registry_path.write_text(json.dumps(data, indent=2))


# --------------------------------------------------------
# MAIN PLAN APPLY
# --------------------------------------------------------

def _apply_parts(value):
    """Accept only canonical POSIX relative names, never filesystem traversal."""
    if not isinstance(value, str) or not value or '\\' in value or '\x00' in value:
        raise ValueError('Unsafe apply path')
    parts = value.split('/')
    if any(part in ('', '.', '..') for part in parts) or value.startswith('/'):
        raise ValueError(f'Unsafe apply path: {value!r}')
    return parts


def _open_apply_root(path):
    import os
    import sys
    if not sys.platform.startswith('linux') or not hasattr(os, 'O_NOFOLLOW'):
        raise OSError('Secure apply requires Linux and O_NOFOLLOW')
    parts = Path(os.path.abspath(path)).parts
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_apply_file(root_fd, name, *, writable):
    import os
    import stat
    parts = _apply_parts(name)
    parent = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        flags = (os.O_RDWR if writable else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(parts[-1], flags, dir_fd=parent)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            raise ValueError('Apply targets must be regular files with a single link')
        return parent, fd, parts[-1], (info.st_dev, info.st_ino)
    except BaseException:
        os.close(parent)
        raise


def _read_apply_fd(fd):
    import os
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), 'r', encoding='utf-8') as stream:
        return stream.read().splitlines()


def _write_apply_fd(entry, lines):
    """Fail closed: Linux provides no conditional inode replacement primitive."""
    raise ValueError('Apply mutations are disabled: safe publication under concurrent writers is unavailable')


def apply_plan(plan_path: Path, dry_run: bool = False, confirm: str | None = None,
               helper_mode: str = 'keep', artifact_policy: str = 'keep') -> int:
    """Apply supported edits through pinned, no-follow descriptors; not transactional."""
    import os
    import secrets
    import datetime

    plan = json.loads(plan_path.read_text(encoding='utf-8'))
    source_root_value = (plan.get('meta') or {}).get('source_root')
    source_root = Path(os.path.abspath(os.path.expanduser(source_root_value))) if source_root_value else Path.cwd()
    payload_hash = canonical_hash(plan)
    short_hash = payload_hash[:12]
    changes = plan.get('changes', [])
    if confirm is None:
        print('\n[Dennis] PREVIEW MODE — no changes will be applied')
        print(f'Source root: {source_root}\nPayload hash: {payload_hash}\nShort hash:   {short_hash}')
        print(f'Total changes: {len(changes)}\nFile-mutating apply is unavailable in Dennis 0.9.4.2.')
        return 0
    if not isinstance(confirm, str) or confirm != short_hash:
        raise SystemExit('[Dennis] ERROR: Confirmation hash mismatch')
    if helper_mode != 'keep' or artifact_policy != 'keep':
        raise SystemExit('[Dennis] Helper deletion and artifact clean/isolate are disabled: secure containment is not implemented')
    if not isinstance(changes, list):
        raise SystemExit('[Dennis] Invalid apply changes')

    if changes and not dry_run:
        raise SystemExit('[Dennis] File-mutating apply is unavailable in Dennis 0.9.4.2')

    entries = {}
    root_fd = None
    total = 0
    try:
        root_fd = _open_apply_root(source_root)
        # Validate all plan-controlled paths and open every target before mutation.
        for change in changes:
            if not isinstance(change, dict):
                raise ValueError('Invalid apply operation')
            kind = change.get('type')
            if kind not in (None, 'helper', 'helper_remove'):
                raise ValueError(f'Unsupported apply operation: {kind}')
            name = change.get('file')
            target_parts = _apply_parts(name)
            if len(target_parts) != 1:
                raise ValueError('Nested apply targets are disabled: directory relocation cannot be safely excluded')
            if kind is None and ('original' not in change or 'replacement' not in change):
                raise ValueError('Unsupported apply operation')
            if name not in entries:
                entries[name] = _open_apply_file(root_fd, name, writable=not dry_run)
            if kind in ('helper', 'helper_remove'):
                ref = change.get('helper_ref')
                parts = _apply_parts(ref)
                if len(parts) != 2 or parts[0] != 'helpers':
                    raise ValueError('Helper reference must be helpers/<filename>')
                if change.get('helper_source') is not None:
                    _apply_parts(change['helper_source'])
                if kind == 'helper' and ref not in entries:
                    entries[ref] = _open_apply_file(root_fd, ref, writable=False)
        # Build all results in memory before any file is changed.
        results = {name: _read_apply_fd(entry[1]) for name, entry in entries.items()}
        touched = set()
        inserted = set()
        for change in changes:
            name = change['file']
            lines = results[name]
            kind = change.get('type')
            if kind == 'helper':
                helper_id = change.get('helper_id') or change.get('id')
                if not helper_id:
                    raise ValueError('Missing helper identity')
                start = HELPER_START.format(helper_id=helper_id)
                if helper_id in inserted or any(line.strip() == start for line in lines):
                    continue
                idx = max(0, min(len(lines), (change.get('line') or 1) - 1))
                results[name] = lines[:idx] + [start, *results[change['helper_ref']], HELPER_END.format(helper_id=helper_id)] + lines[idx:]
                inserted.add(helper_id)
                touched.add(name)
            elif kind == 'helper_remove':
                helper_id = change.get('helper_id')
                start = HELPER_START.format(helper_id=helper_id)
                end = HELPER_END.format(helper_id=helper_id)
                new, inside, removed = [], False, False
                for line in lines:
                    if line.strip() == start:
                        inside, removed = True, True
                    elif line.strip() == end:
                        inside = False
                    elif not inside:
                        new.append(line)
                if inside:
                    raise ValueError('Unterminated helper block')
                if removed:
                    results[name] = new
                    touched.add(name)
            else:
                expected = change['original'].strip()
                for index, line in enumerate(lines):
                    if line.strip() == expected:
                        lines[index] = change['replacement']
                        total += 1
                        touched.add(name)
                        break
        if not dry_run:
            if touched:
                raise ValueError('Apply mutations are disabled: safe publication under concurrent writers is unavailable')
            # Generated log is confined to root, uniquely named and never replaces a file.
            log_name = f'{source_root.name}-apply-{secrets.token_hex(12)}.json'
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            log_fd = os.open(log_name, flags, 0o600, dir_fd=root_fd)
            with os.fdopen(log_fd, 'w', encoding='utf-8') as stream:
                json.dump({'plan': str(plan_path), 'generated_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'changes_applied': total}, stream, indent=2)
            print(f'Log written → {source_root / log_name}')
        print(f'\nApplied {total} changes.')
        return total
    except (ValueError, OSError, TypeError, KeyError) as exc:
        raise SystemExit(f'[Dennis] Apply rejected: {exc}') from exc
    finally:
        for parent, fd, _, _ in entries.values():
            os.close(fd)
            os.close(parent)
        if root_fd is not None:
            os.close(root_fd)
