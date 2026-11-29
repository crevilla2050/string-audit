"""Versioned Ed25519 signatures for verified DEX v2 cores."""
import base64
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import gzip
import tempfile
from pathlib import Path

from dennis.dex.archive_reader import open_staged_archive

PROFILE = 'dennis-dex-core-signature-v2'
FINALIZATION_PROFILE = 'dennis-dex-evidence-finalization-v2'
_KEY_ID = re.compile(r'^[0-9a-f]{16}$')
_FIELDS = ('profile', 'algorithm', 'key_id', 'derived_key_id', 'created_at')


def signature_statement(manifest, entry):
    """Canonical domain-separated statement including the complete core identity."""
    if manifest.get('meta', {}).get('version') != 2:
        raise ValueError('DEX v2 core signature requires a v2 artifact')
    if entry.get('profile') not in {PROFILE, FINALIZATION_PROFILE} or entry.get('algorithm') != 'ed25519':
        raise ValueError('Unsupported beta signature profile for DEX v2')
    key_id = entry.get('key_id')
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id) or not isinstance(entry.get('derived_key_id'), str) or not _KEY_ID.fullmatch(entry['derived_key_id']):
        raise ValueError('Invalid DEX v2 signing key identity')
    if not isinstance(entry.get('created_at'), str) or not entry['created_at']:
        raise ValueError('Invalid DEX v2 signature timestamp')
    if set(entry) != set(_FIELDS) | {'signature'}:
        raise ValueError('Invalid DEX v2 signature envelope')
    document = {'domain': entry['profile'], 'identity': manifest['identity'],
                'signer': {field: entry[field] for field in _FIELDS}}
    if entry['profile'] == FINALIZATION_PROFILE:
        descriptor = manifest.get('trust_evidence')
        if not isinstance(descriptor, dict) or descriptor.get('profile') != 'dennis-dex-trust-evidence-2.0':
            raise ValueError('DEX v2 finalization requires v2 evidence')
        document['evidence_descriptor'] = descriptor
    return json.dumps(document, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def sign_verified_v2(dex_path, signing_key, key_id, timestamp, *, enable_history=False, authorized_actors=None):
    """Append a v2 signature without changing verified core bytes or identity."""
    dex_path = Path(dex_path)
    if dex_path.is_symlink():
        raise ValueError('Refusing to replace a symlinked DEX')
    original = dex_path.stat()
    from dennis.dex.sign import verify_manifest_signatures
    with open_staged_archive(dex_path) as (manifest, _, paths):
        if manifest.get('meta', {}).get('version') != 2:
            return False
        public = bytes(signing_key.verify_key)
        derived = hashlib.sha256(public).hexdigest()[:16]
        from dennis.core.hash import canonical_hash
        generated_id = canonical_hash(base64.b64encode(public).decode('ascii'))[:16]
        if key_id not in {derived, generated_id}:
            raise ValueError('DEX v2 key ID must match the public key')
        old = {}
        for sig in manifest.get('signatures', []):
            name = f"signatures/{sig.get('key_id')}.pub"
            if name in paths:
                if paths[name].stat().st_size != 32:
                    raise ValueError('Invalid embedded Ed25519 public key')
                old[name] = paths[name].read_bytes()
        if any(not item['valid'] for item in verify_manifest_signatures(manifest, old)):
            raise ValueError('Cannot append to invalid or unsupported DEX v2 signature history')
        existing = paths.get(f'signatures/{key_id}.pub')
        if existing is not None and existing.read_bytes() != public:
            raise ValueError('Conflicting embedded signing key')
        if enable_history:
            from dennis.dex.signature_history import initialize
            initialize(manifest)
        entry = {'key_id': key_id, 'derived_key_id': derived, 'algorithm': 'ed25519',
                 'created_at': timestamp, 'profile': FINALIZATION_PROFILE if manifest.get('trust_evidence') else PROFILE, 'signature': ''}
        entry['signature'] = base64.b64encode(signing_key.sign(signature_statement(manifest, entry)).signature).decode('ascii')
        manifest.setdefault('signatures', []).append(entry)
        if 'signature_history' in manifest:
            from dennis.dex.signature_history import append_event
            kind = 'evidence-finalization' if entry['profile'] == FINALIZATION_PROFILE else 'core-signature'
            append_event(manifest, kind, entry, signing_key, authorized_actors=authorized_actors)
        new_manifest = json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        captured = dex_path.stat()
        if (captured.st_dev, captured.st_ino, captured.st_size, captured.st_mtime_ns) != (original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns):
            raise ValueError('DEX changed while reading; refusing to sign')
        with tempfile.TemporaryDirectory(prefix='.dennis-sign-', dir=dex_path.parent) as tempdir:
            temporary = Path(tempdir) / 'artifact.dex'
            with temporary.open('w+b') as output:
                os.fchmod(output.fileno(), stat.S_IMODE(original.st_mode))
                with gzip.GzipFile(fileobj=output, mode='wb', filename='', mtime=0, compresslevel=9) as compressed:
                    with tarfile.open(fileobj=compressed, mode='w|') as archive:
                        new_key = f'signatures/{key_id}.pub'
                        for name in sorted(set(paths) | {new_key}):
                            data = new_manifest if name == 'manifest.json' else public if name == new_key else paths[name]
                            info = tarfile.TarInfo(name)
                            info.size = len(data) if isinstance(data, bytes) else data.stat().st_size
                            info.mtime = info.uid = info.gid = 0
                            info.mode = 0o644
                            if isinstance(data, bytes):
                                archive.addfile(info, io.BytesIO(data))
                            else:
                                with data.open('rb') as source:
                                    archive.addfile(info, source)
                output.flush()
                with open_staged_archive(temporary) as (checked, _, checked_paths):
                    if checked['identity'] != manifest['identity']:
                        raise ValueError('Signing changed the DEX core identity')
                    keys = {}
                    for signed in checked.get('signatures', []):
                        name = f"signatures/{signed.get('key_id')}.pub"
                        path = checked_paths.get(name)
                        if path is not None:
                            if path.stat().st_size != 32:
                                raise ValueError('Invalid embedded Ed25519 public key')
                            keys[name] = path.read_bytes()
                    if any(not item['valid'] for item in verify_manifest_signatures(checked, keys)):
                        raise ValueError('Produced DEX signature failed verification')
                current = dex_path.stat()
                if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns):
                    raise ValueError('DEX changed during signing; refusing replacement')
                os.replace(temporary, dex_path)
    return True
