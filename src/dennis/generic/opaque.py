"""Bounded admission checks for untrusted opaque DEX payload envelopes."""
import base64
import binascii
import hashlib
import hmac
import json
import re

OPAQUE_TYPE = 'dennis.payload.opaque.v1'
MAX_ENVELOPE = 96 * 1024 * 1024
MAX_RAW = 64 * 1024 * 1024
MAX_DEPTH = 32
MAX_STRUCTURAL_TOKENS = 10000
_STRING_END = re.compile(rb'["\\]')
_HEX = re.compile(r'^[0-9a-f]{64}$')
_SURROGATE = re.compile('[\ud800-\udfff]')


class UnsupportedOpaque(ValueError):
    """A verified artifact uses a different payload contract."""


def _bounded_structure(raw, *, max_tokens=MAX_STRUCTURAL_TOKENS, max_depth=MAX_DEPTH):
    """Limit nesting and container/field count before the JSON parser allocates."""
    count = depth = pos = 0
    while pos < len(raw):
        ch = raw[pos]
        if ch == 34:
            pos += 1
            while True:
                found = _STRING_END.search(raw, pos)
                if not found:
                    raise ValueError('Malformed opaque JSON string')
                pos = found.end()
                if raw[found.start()] == 34:
                    break
                pos += 1
                if pos > len(raw):
                    raise ValueError('Malformed opaque JSON escape')
            continue
        if ch in (91, 123):
            depth += 1
            if depth > max_depth:
                raise ValueError('Opaque JSON nesting limit exceeded')
        elif ch in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError('Malformed opaque JSON structure')
        if ch in (91, 123, 58, 44):
            count += 1
            if count > max_tokens:
                raise ValueError('Opaque JSON complexity limit exceeded')
        pos += 1
    if depth:
        raise ValueError('Malformed opaque JSON structure')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate opaque JSON key')
        result[key] = value
    return result


def _check_unicode(value):
    if isinstance(value, str):
        if _SURROGATE.search(value):
            raise ValueError('Invalid Unicode scalar value')
    elif isinstance(value, list):
        for item in value:
            _check_unicode(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_unicode(key)
            _check_unicode(item)


def validate_envelope(raw):
    if len(raw) > MAX_ENVELOPE:
        raise ValueError('Opaque envelope size limit exceeded')
    _bounded_structure(raw)
    try:
        obj = json.loads(raw.decode('utf-8', 'strict'), object_pairs_hook=_pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON number')))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError('Malformed opaque envelope') from exc
    _check_unicode(obj)
    required = {'schema', 'meta', 'media_type', 'encoding', 'raw_sha256', 'data'}
    if not isinstance(obj, dict) or not required <= obj.keys() or obj.keys() - (required | {'application_metadata'}):
        raise ValueError('Invalid opaque envelope fields')
    if obj['schema'] != OPAQUE_TYPE or obj['encoding'] != 'base64':
        raise ValueError('Invalid opaque envelope type')
    if not isinstance(obj['meta'], dict) or not isinstance(obj['media_type'], str) or not obj['media_type']:
        raise ValueError('Invalid opaque envelope metadata')
    meta = obj['meta']
    binding = meta.get('parent_binding')
    if (set(meta) != {'parent_binding'} or not isinstance(binding, dict)
            or set(binding) != {'version', 'kind', 'parent_identity'}
            or binding.get('version') != 'dennis.plan.parent.v1'):
        raise ValueError('Invalid opaque parent binding')
    if binding.get('kind') == 'root':
        if binding.get('parent_identity') is not None:
            raise ValueError('Invalid opaque root binding')
    elif binding.get('kind') == 'derived':
        identity = binding.get('parent_identity')
        if not isinstance(identity, str) or not _HEX.fullmatch(identity):
            raise ValueError('Invalid opaque derived binding')
    else:
        raise ValueError('Invalid opaque lineage type')
    if 'application_metadata' in obj and not isinstance(obj['application_metadata'], dict):
        raise ValueError('Invalid application metadata')
    digest = obj['raw_sha256']
    data = obj['data']
    if not isinstance(digest, str) or not _HEX.fullmatch(digest) or not isinstance(data, str):
        raise ValueError('Invalid opaque data descriptor')
    if len(data) > ((MAX_RAW + 2) // 3) * 4 or len(data) % 4:
        raise ValueError('Opaque raw size limit exceeded')
    try:
        actual = hashlib.sha256()
        total = 0
        step = 1024 * 1024
        for pos in range(0, len(data), step):
            chunk = data[pos:pos + step].encode('ascii')
            decoded = base64.b64decode(chunk, validate=True)
            if base64.b64encode(decoded) != chunk or (pos + step < len(data) and b'=' in chunk):
                raise ValueError('Noncanonical base64')
            total += len(decoded)
            if total > MAX_RAW:
                raise ValueError('Opaque raw size limit exceeded')
            actual.update(decoded)
    except (UnicodeError, binascii.Error) as exc:
        raise ValueError('Invalid base64') from exc
    if not hmac.compare_digest(actual.hexdigest(), digest):
        raise ValueError('Opaque raw hash mismatch')
    return obj


def package_opaque(input_path, output_path, *, media_type, parent_path=None):
    """Package application bytes using only explicit root or verified parent lineage."""
    from pathlib import Path
    from dennis.dex.staging import operation_staging
    from dennis.dex.pack import pack_dex
    from dennis.dex.importer import import_dex
    with Path(input_path).open('rb') as stream:
        raw = stream.read(MAX_RAW + 1)
    if len(raw) > MAX_RAW:
        raise ValueError('Opaque raw size limit exceeded')
    parent_manifest = None
    if parent_path is None:
        binding = {'version':'dennis.plan.parent.v1','kind':'root','parent_identity':None}
    else:
        parent_manifest, _ = import_dex(parent_path)
        binding = {'version':'dennis.plan.parent.v1','kind':'derived',
                   'parent_identity':parent_manifest['identity']['value']}
    obj = {'schema':OPAQUE_TYPE, 'meta':{'parent_binding':binding}, 'media_type':media_type,
           'encoding':'base64', 'raw_sha256':hashlib.sha256(raw).hexdigest(),
           'data':base64.b64encode(raw).decode('ascii')}
    del raw
    encoded = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    del obj
    with operation_staging() as staging:
        payload = staging / 'envelope.json'
        payload.write_bytes(encoded)
        del encoded
        pack_dex(payload, output_path, payload_type=OPAQUE_TYPE, include_files=False,
                 parent_manifest=parent_manifest, parent_path=parent_path)
    manifest, _ = import_dex(output_path)
    return manifest['identity']['value']


def extract_opaque(artifact, destination):
    """Verify a private snapshot before exclusively publishing decoded bytes."""
    import os
    import shutil
    import tempfile
    from pathlib import Path
    from dennis.dex.staging import operation_staging
    from dennis.dex.archive_reader import open_staged_archive
    from dennis.dex.validate import validate_dex_file
    with operation_staging() as staging:
        snapshot = staging / 'input.dex'
        with Path(artifact).open('rb') as source, snapshot.open('xb') as dest:
            shutil.copyfileobj(source, dest, 1024 * 1024)
        result = validate_dex_file(snapshot)
        if not result['valid']:
            raise ValueError('Artifact verification failed')
        with open_staged_archive(snapshot) as (manifest, payload, _):
            if manifest.get('payload', {}).get('type') != OPAQUE_TYPE:
                raise UnsupportedOpaque('Artifact is not an opaque payload')
            obj = validate_envelope(payload)
            target = Path(destination)
            fd, tmp = tempfile.mkstemp(prefix='.dennis-opaque-', dir=target.parent)
            try:
                with os.fdopen(fd, 'wb') as out:
                    data = obj['data']
                    for pos in range(0, len(data), 1024 * 1024):
                        out.write(base64.b64decode(data[pos:pos + 1024 * 1024].encode('ascii'), validate=True))
                os.link(tmp, target)
            finally:
                os.unlink(tmp)
            return manifest['identity']['value'], obj['raw_sha256'], result['signature_status']
