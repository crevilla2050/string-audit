"""Bounded disk-backed tar.gz reading for DEX archives."""
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
import shutil
import tarfile
import unicodedata
import zlib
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
def _open_staged_archive(path, *, report_semantics):
    """Stage and verify the archive; reporting mode is internal to verification."""
    from dennis.dex.validate import validate_manifest, _validate_regions
    path = Path(path)
    with operation_staging() as workspace:
        tar_path = workspace / 'archive.tar'
        expanded = 0
        try:
            with path.open('rb') as compressed_file, tar_path.open('xb') as dest:
                compressed = os.fstat(compressed_file.fileno()).st_size
                if not compressed:
                    raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Empty DEX archive')
                source = gzip.GzipFile(fileobj=compressed_file, mode='rb')
                while True:
                    block = source.read(CHUNK)
                    if not block:
                        break
                    expanded += len(block)
                    if expanded > MAX_EXPANDED:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Archive expanded size limit exceeded')
                    if expanded > compressed * MAX_RATIO:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Archive compression ratio limit exceeded')
                    if shutil.disk_usage(workspace).free < MIN_FREE_BYTES + len(block):
                        raise VerificationStageError('environment', 'INSUFFICIENT_STAGING_SPACE', 'Insufficient free staging disk space')
                    dest.write(block)
        except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
            raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Invalid or truncated gzip archive') from exc
        try:
            _prescan(tar_path)
        except ValueError as exc:
            raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', str(exc)) from exc
        members = []
        seen_names = set()
        sizes = {}
        digests = {}
        try:
            with tarfile.open(tar_path, 'r:') as archive:
                for entry in archive:
                    if len(members) >= MAX_MEMBERS:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Archive entry count limit exceeded')
                    if not entry.isfile():
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Archive contains unsupported special entry')
                    if len(entry.name.encode('utf-8')) > MAX_NAME:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Archive member name limit exceeded')
                    from dennis.dex.importer import _safe_member_name
                    try:
                        _safe_member_name(entry.name)
                    except ValueError as exc:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', str(exc)) from exc
                    normalized = unicodedata.normalize("NFC", entry.name)
                    if normalized in seen_names:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Duplicate or ambiguous archive member')
                    seen_names.add(normalized)
                    if entry.size < 0 or entry.size > MAX_MEMBER:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Archive member size limit exceeded')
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
                                raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Archive member size limit exceeded')
                            if shutil.disk_usage(workspace).free < MIN_FREE_BYTES + len(block):
                                raise VerificationStageError('environment', 'INSUFFICIENT_STAGING_SPACE', 'Insufficient free staging disk space')
                            digest.update(block)
                            dest.write(block)
                    if actual != entry.size:
                        raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Truncated archive member')
                    sizes[entry.name] = actual
                    digests[entry.name] = digest.hexdigest()
                    members.append((entry.name, target))
        except (tarfile.TarError, UnicodeError) as exc:
            raise VerificationStageError('archive_structure', 'ARCHIVE_INVALID', 'Malformed tar archive') from exc
        class StagedMembers(dict):
            pass
        paths = StagedMembers(members)
        paths.sizes = sizes
        paths.sha256 = digests
        try:
            manifest_path, payload_path = paths['manifest.json'], paths['payload/plan.json']
        except KeyError as exc:
            raise VerificationStageError('schema_validation', 'MANDATORY_MEMBER_MISSING', 'Missing required DEX member') from exc
        if manifest_path.stat().st_size > MAX_JSON:
            raise VerificationStageError('schema_validation', 'METADATA_SIZE_INVALID', 'DEX JSON metadata size limit exceeded')
        manifest_bytes = manifest_path.read_bytes()
        try:
            manifest = json.loads(manifest_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise VerificationStageError('schema_validation', 'MANIFEST_JSON_INVALID', 'Invalid DEX manifest') from exc
        import jsonschema
        try:
            validate_manifest(manifest)
        except jsonschema.ValidationError as exc:
            raise VerificationStageError('schema_validation', 'MANIFEST_SCHEMA_INVALID', 'Invalid DEX manifest schema') from exc
        from dennis.generic.opaque import OPAQUE_TYPE, MAX_ENVELOPE, validate_envelope
        opaque = manifest.get('meta', {}).get('version') == 2 and manifest.get('payload', {}).get('type') == OPAQUE_TYPE
        limit = MAX_ENVELOPE if opaque else MAX_JSON
        if payload_path.stat().st_size > limit:
            raise VerificationStageError('schema_validation', 'METADATA_SIZE_INVALID', 'DEX JSON metadata size limit exceeded')
        payload = payload_path.read_bytes()
        # The envelope/plan is JSON even when its embedded opaque bytes are not.
        try:
            json.loads(payload)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise VerificationStageError('schema_validation', 'PAYLOAD_JSON_INVALID', 'Invalid DEX payload JSON') from exc
        if opaque:
            try:
                validate_envelope(payload)
            except ValueError as exc:
                raise VerificationStageError('schema_validation', 'PAYLOAD_INVALID', 'Invalid opaque payload') from exc
        capture = [(name, manifest_bytes if name == 'manifest.json' else payload if name == 'payload/plan.json' else file) for name, file in members]
        version = manifest.get('meta', {}).get('version')
        if version == 2:
            try:
                verify_captured_core(capture, allow_evidence=True)
            except ValueError as exc:
                raise VerificationStageError('core_integrity', 'CORE_INTEGRITY_INVALID', str(exc)) from exc
            from dennis.dex.evidence_v2 import verify_archive_evidence
            try:
                verify_archive_evidence(manifest, paths)
                from dennis.dex.certification import verify_archive_certification
                try:
                    verify_archive_certification(manifest, paths)
                except ValueError as exc:
                    raise ValueError('Certification: ' + str(exc)) from exc
                if 'signature_history' in manifest:
                    from dennis.dex.signature_history import verify_history
                    verify_history(manifest, paths)
            except ValueError as exc:
                raise VerificationStageError('evidence', 'EVIDENCE_INVALID', str(exc)) from exc
        elif version == 1 and 'identity' not in manifest:
            from dennis.core.hash import canonical_hash
            if len(paths) != len(members):
                raise ValueError('Duplicate archive member')
            if canonical_hash(json.loads(payload)) != manifest['payload']['hash']['value']:
                raise VerificationStageError('core_integrity', 'PAYLOAD_HASH_INVALID', 'Payload hash mismatch')
        else:
            raise VerificationStageError('schema_validation', 'FORMAT_UNSUPPORTED', 'Unsupported or inconsistent DEX format version')
        class RegionFiles:
            def get(self, name):
                file = paths.get(name)
                if file is None:
                    return None
                if file.stat().st_size > MAX_JSON:
                    raise ValueError('Region source exceeds size limit')
                return file.read_bytes()
        semantic = _region_semantic_status(manifest, RegionFiles(), _validate_regions)
        if report_semantics:
            yield manifest, payload, paths, semantic
        else:
            if semantic not in ('valid', 'not_applicable'):
                raise ValueError('Regions integrity mismatch' if semantic == 'invalid' else 'Unsupported Regions semantics')
            yield manifest, payload, paths


def _region_semantic_status(manifest, files, validator):
    regions = manifest.get('regions')
    if regions is None:
        return 'not_applicable'
    from dennis.core.regions import REGION_VERSION
    version = regions.get('version')
    if type(version) is int and version > 0 and version != REGION_VERSION:
        return 'unsupported'
    try:
        return 'valid' if validator(manifest, files) else 'invalid'
    except UnsupportedSemanticValidation:
        return 'unsupported'
    except (ValueError, TypeError):
        return 'invalid'


class VerificationStageError(ValueError):
    """Expected failure at a specific verification boundary."""
    def __init__(self, stage, code, message):
        super().__init__(message)
        self.stage, self.code = stage, code


class UnsupportedSemanticValidation(Exception):
    """A recognized semantic capability is not supported by this verifier."""


@contextmanager
def open_staged_archive(path):
    """Yield only fully semantically validated staged archive members."""
    with _open_staged_archive(path, report_semantics=False) as result:
        yield result


@contextmanager
def _open_verification_archive(path):
    """Internal reporting context; never used as an operational authorization."""
    manager = _open_staged_archive(path, report_semantics=True)
    try:
        result = manager.__enter__()
    except VerificationStageError:
        raise
    try:
        yield result
    except BaseException:
        import sys
        manager.__exit__(*sys.exc_info())
        raise
    else:
        manager.__exit__(None, None, None)
