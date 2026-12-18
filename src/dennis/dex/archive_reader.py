import zlib
"""Bounded disk-backed tar.gz reading for DEX archives."""
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
import shutil
import tarfile
import unicodedata
from pathlib import Path

from dennis.dex.identity import verify_captured_core
from dennis.dex.staging import operation_staging, MIN_FREE_BYTES

CHUNK = 1024 * 1024
MAX_EXPANDED = 4 * 1024**3
MAX_MEMBER = 2 * 1024**3
MAX_MEMBERS = 10000
MAX_EXTENDED = 64 * 1024
MAX_EXTENDED_TOTAL = 8 * 1024**2
MAX_JSON = 16 * 1024**2
MAX_RATIO = 1000
MAX_NAME = 4096
MAX_CAPTURE = 64 * 1024**2


def _prescan(path):
    count = 0
    extended_total = 0
    with path.open('rb') as stream:
        while True:
            header = stream.read(512)
            if len(header) != 512:
                raise ValueError('Truncated tar header')
            if header == bytes(512):
                for block in iter(lambda: stream.read(CHUNK), b''):
                    if any(block):
                        raise ValueError('Unexpected data after tar end marker')
                return
            try:
                entry = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
            except (tarfile.HeaderError, ValueError, UnicodeError) as exc:
                raise ValueError('Invalid tar header') from exc
            count += 1
            if count > MAX_MEMBERS:
                raise ValueError('Archive entry count limit exceeded')
            if entry.size < 0 or entry.size > MAX_MEMBER:
                raise ValueError('Archive member size limit exceeded')
            if entry.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
                if entry.size > MAX_EXTENDED:
                    raise ValueError('Archive extended-header size limit exceeded')
                extended_total += entry.size
                if extended_total > MAX_EXTENDED_TOTAL:
                    raise ValueError('Archive extended-header total limit exceeded')
            elif not entry.isreg():
                raise ValueError('Archive contains unsupported special entry')
            padded = (entry.size + 511) // 512 * 512
            stream.seek(padded, 1)
            if stream.tell() > path.stat().st_size:
                raise ValueError('Truncated tar member')


@contextmanager
def open_staged_archive(path):
    """Yield validated v2 manifest, payload and member paths for this context."""
    from dennis.dex.validate import validate_manifest, _validate_regions
    path = Path(path)
    with operation_staging() as workspace:
        tar_path = workspace / 'archive.tar'
        expanded = 0
        try:
            with path.open('rb') as compressed_file, tar_path.open('xb') as dest:
                compressed = os.fstat(compressed_file.fileno()).st_size
                if not compressed:
                    raise ValueError('Empty DEX archive')
                source = gzip.GzipFile(fileobj=compressed_file, mode='rb')
                while True:
                    block = source.read(CHUNK)
                    if not block:
                        break
                    expanded += len(block)
                    if expanded > MAX_EXPANDED:
                        raise ValueError('Archive expanded size limit exceeded')
                    if expanded > compressed * MAX_RATIO:
                        raise ValueError('Archive compression ratio limit exceeded')
                    if shutil.disk_usage(workspace).free < MIN_FREE_BYTES + len(block):
                        raise ValueError('Insufficient free staging disk space')
                    dest.write(block)
        except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
            raise ValueError('Invalid or truncated gzip archive') from exc
        _prescan(tar_path)
        members = []
        seen_names = set()
        sizes = {}
        digests = {}
        try:
            with tarfile.open(tar_path, 'r:') as archive:
                for entry in archive:
                    if len(members) >= MAX_MEMBERS:
                        raise ValueError('Archive entry count limit exceeded')
                    if not entry.isfile():
                        raise ValueError('Archive contains unsupported special entry')
                    if len(entry.name.encode('utf-8')) > MAX_NAME:
                        raise ValueError('Archive member name limit exceeded')
                    from dennis.dex.importer import _safe_member_name
                    _safe_member_name(entry.name)
                    normalized = unicodedata.normalize("NFC", entry.name)
                    if normalized in seen_names:
                        raise ValueError("Duplicate or ambiguous archive member")
                    seen_names.add(normalized)
                    if entry.size < 0 or entry.size > MAX_MEMBER:
                        raise ValueError('Archive member size limit exceeded')
                    source = archive.extractfile(entry)
                    target = workspace / f'member-{len(members):08d}'
                    actual = 0
                    digest = hashlib.sha256()
                    with target.open('xb') as dest:
                        while True:
                            block = source.read(CHUNK)
                            if not block:
                                break
                            actual += len(block)
                            if actual > entry.size or actual > MAX_MEMBER:
                                raise ValueError('Archive member size limit exceeded')
                            if shutil.disk_usage(workspace).free < MIN_FREE_BYTES + len(block):
                                raise ValueError('Insufficient free staging disk space')
                            digest.update(block)
                            dest.write(block)
                    if actual != entry.size:
                        raise ValueError('Truncated archive member')
                    sizes[entry.name] = actual
                    digests[entry.name] = digest.hexdigest()
                    members.append((entry.name, target))
        except (tarfile.TarError, OSError, UnicodeError) as exc:
            raise ValueError('Malformed tar archive') from exc
        class StagedMembers(dict):
            pass
        paths = StagedMembers(members)
        paths.sizes = sizes
        paths.sha256 = digests
        try:
            manifest_path, payload_path = paths['manifest.json'], paths['payload/plan.json']
        except KeyError as exc:
            raise ValueError('Missing required DEX member') from exc
        if manifest_path.stat().st_size > MAX_JSON:
            raise ValueError('DEX JSON metadata size limit exceeded')
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        from dennis.generic.opaque import OPAQUE_TYPE, MAX_ENVELOPE, validate_envelope
        opaque = manifest.get('meta', {}).get('version') == 2 and manifest.get('payload', {}).get('type') == OPAQUE_TYPE
        limit = MAX_ENVELOPE if opaque else MAX_JSON
        if payload_path.stat().st_size > limit:
            raise ValueError('DEX JSON metadata size limit exceeded')
        payload = payload_path.read_bytes()
        if opaque:
            validate_envelope(payload)
        capture = [(name, manifest_bytes if name == 'manifest.json' else payload if name == 'payload/plan.json' else file) for name, file in members]
        version = manifest.get('meta', {}).get('version')
        if version == 2:
            verify_captured_core(capture, allow_evidence=True)
            from dennis.dex.evidence_v2 import verify_archive_evidence
            verify_archive_evidence(manifest, paths)
            if 'signature_history' in manifest:
                from dennis.dex.signature_history import verify_history
                verify_history(manifest, paths)
        elif version == 1 and 'identity' not in manifest:
            from dennis.core.hash import canonical_hash
            if len(paths) != len(members):
                raise ValueError('Duplicate archive member')
            if canonical_hash(json.loads(payload)) != manifest['payload']['hash']['value']:
                raise ValueError('Payload hash mismatch')
        else:
            raise ValueError('Unsupported or inconsistent DEX format version')
        validate_manifest(manifest)
        class RegionFiles:
            def get(self, name):
                file = paths.get(name)
                if file is None:
                    return None
                if file.stat().st_size > MAX_JSON:
                    raise ValueError('Region source exceeds size limit')
                return file.read_bytes()
        if not _validate_regions(manifest, RegionFiles()):
            raise ValueError('Regions integrity mismatch')
        yield manifest, payload, paths
