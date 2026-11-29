"""Offline portable evidence bound to a verified DEX v2 core identity."""
import base64
import hashlib
import io
import json
import os
import stat
import tarfile
import gzip
import tempfile
from pathlib import Path

import rfc8785
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from dennis.dex.identity import EVIDENCE_V2_PATH

PROFILE = 'dennis-dex-trust-evidence-2.0'
DOMAIN = 'dennis.dex.portable-evidence.v2'
MAX_EVIDENCE = 1024 * 1024


def _canonical(value):
    try:
        return rfc8785.dumps(value)
    except (ValueError, TypeError, OverflowError) as exc:
        raise ValueError('Evidence statement cannot be canonicalized') from exc


def _read_document(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate evidence JSON key')
            result[key] = value
        return result
    if not isinstance(data, bytes) or len(data) > MAX_EVIDENCE:
        raise ValueError('Evidence exceeds size limit')
    try:
        return json.loads(data.decode('utf-8'), object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('Invalid evidence JSON') from exc


def issue_evidence(dex_path, signing_key, *, purpose, claims):
    """Sign a statement only after independently verifying the source DEX."""
    from dennis.dex.archive_reader import open_staged_archive
    if not isinstance(purpose, str) or not purpose or not isinstance(claims, dict):
        raise ValueError('Evidence purpose and claims are required')
    public = bytes(signing_key.verify_key)
    with open_staged_archive(dex_path) as (manifest, _, _):
        if manifest.get('meta', {}).get('version') != 2:
            raise ValueError('Evidence v2 requires a DEX v2')
        statement = {'domain': DOMAIN, 'evidence_type': 'portable-attestation', 'core_identity': manifest['identity'],
                     'purpose': purpose, 'claims': claims,
                     'issuer': {'algorithm': 'Ed25519',
                                'key_id': hashlib.sha256(public).hexdigest(),
                                'public_key': base64.b64encode(public).decode('ascii')}}
        signature = signing_key.sign(_canonical(statement)).signature
        document = _canonical({'version': '2.0', 'statement': statement,
                               'signature': base64.b64encode(signature).decode('ascii')})
        if len(document) > MAX_EVIDENCE:
            raise ValueError('Evidence exceeds size limit')
        return document


def verify_document(data, core_identity):
    """Verify evidence cryptography; embedded keys do not establish trust."""
    document = _read_document(data)
    if not isinstance(document, dict) or set(document) != {'version', 'statement', 'signature'} or document['version'] != '2.0':
        raise ValueError('Unsupported evidence document')
    statement = document['statement']
    if not isinstance(statement, dict) or set(statement) != {'domain', 'evidence_type', 'core_identity', 'purpose', 'claims', 'issuer'}:
        raise ValueError('Invalid evidence statement')
    if statement['domain'] != DOMAIN or statement['evidence_type'] != 'portable-attestation' or statement['core_identity'] != core_identity:
        raise ValueError('Evidence core identity mismatch')
    if not isinstance(statement['purpose'], str) or not statement['purpose'] or not isinstance(statement['claims'], dict):
        raise ValueError('Invalid evidence purpose or claims')
    issuer = statement['issuer']
    if not isinstance(issuer, dict) or set(issuer) != {'algorithm', 'key_id', 'public_key'} or issuer['algorithm'] != 'Ed25519':
        raise ValueError('Invalid evidence issuer')
    try:
        public = base64.b64decode(issuer['public_key'], validate=True)
        signature = base64.b64decode(document['signature'], validate=True)
        if len(public) != 32 or len(signature) != 64 or hashlib.sha256(public).hexdigest() != issuer['key_id']:
            raise ValueError('Evidence issuer key identity mismatch')
        VerifyKey(public).verify(_canonical(statement), signature)
    except (ValueError, TypeError, BadSignatureError) as exc:
        raise ValueError('Invalid evidence signature or issuer') from exc
    return statement, public


def descriptor_for(data, statement):
    return {'profile': PROFILE, 'path': EVIDENCE_V2_PATH,
            'document_type': 'ILP-TRUST-EVIDENCE', 'document_version': '2.0',
            'sha256': hashlib.sha256(data).hexdigest(),
            'evidence_id': hashlib.sha256(_canonical(statement)).hexdigest()}


def verify_archive_evidence(manifest, paths):
    """Verify the optional evidence against an already verified core."""
    descriptor = manifest.get('trust_evidence')
    evidence = paths.get(EVIDENCE_V2_PATH)
    if descriptor is None and evidence is None:
        return None
    if descriptor is None or evidence is None:
        raise ValueError('Evidence descriptor and attachment must both be present')
    if evidence.stat().st_size > MAX_EVIDENCE:
        raise ValueError('Evidence exceeds size limit')
    data = evidence.read_bytes()
    statement, public = verify_document(data, manifest['identity'])
    if descriptor != descriptor_for(data, statement):
        raise ValueError('Evidence descriptor mismatch')
    return statement, public


def attach_evidence(dex_path, document_bytes, *, history_signing_key=None, authorized_actors=None):
    """Attach valid core-bound evidence using verified staged archive bytes."""
    from dennis.dex.archive_reader import open_staged_archive
    from dennis.dex.sign import verify_manifest_signatures
    artifact = Path(dex_path)
    if artifact.is_symlink():
        raise ValueError('Refusing to replace a symlinked DEX')
    original = artifact.stat()
    with open_staged_archive(artifact) as (manifest, _, paths):
        if manifest.get('meta', {}).get('version') != 2:
            raise ValueError('Evidence v2 requires a DEX v2')
        if manifest.get('trust_evidence') is not None or EVIDENCE_V2_PATH in paths:
            raise ValueError('DEX already has evidence')
        statement, _ = verify_document(document_bytes, manifest['identity'])
        # Preserve existing signatures only when their cryptography verifies.
        keys = {}
        for sig in manifest.get('signatures', []):
            name = f"signatures/{sig.get('key_id')}.pub"
            key = paths.get(name)
            if key is not None:
                if key.stat().st_size != 32:
                    raise ValueError('Invalid public key size')
                keys[name] = key.read_bytes()
        if any(not item['valid'] for item in verify_manifest_signatures(manifest, keys)):
            raise ValueError('Cannot attach evidence to invalid signature history')
        manifest['trust_evidence'] = descriptor_for(document_bytes, statement)
        if 'signature_history' in manifest:
            if history_signing_key is None:
                raise ValueError('History-enabled DEX requires an explicit evidence event signing key')
            from dennis.dex.signature_history import append_event
            append_event(manifest, 'evidence-attachment', manifest['trust_evidence'], history_signing_key, authorized_actors=authorized_actors)
        manifest_bytes = _canonical(manifest)
        with tempfile.TemporaryDirectory(prefix='.dennis-evidence-', dir=artifact.parent) as directory:
            temporary = Path(directory) / 'artifact.dex'
            with temporary.open('w+b') as output:
                os.fchmod(output.fileno(), stat.S_IMODE(original.st_mode))
                with gzip.GzipFile(fileobj=output, mode='wb', filename='', mtime=0) as compressed:
                    with tarfile.open(fileobj=compressed, mode='w|') as archive:
                        for name in sorted(set(paths) | {EVIDENCE_V2_PATH}):
                            data = manifest_bytes if name == 'manifest.json' else document_bytes if name == EVIDENCE_V2_PATH else paths[name]
                            info = tarfile.TarInfo(name)
                            info.size = len(data) if isinstance(data, bytes) else data.stat().st_size
                            info.mtime = info.uid = info.gid = 0; info.mode = 0o644
                            if isinstance(data, bytes):
                                archive.addfile(info, io.BytesIO(data))
                            else:
                                with data.open('rb') as source:
                                    archive.addfile(info, source)
                output.flush()
                with open_staged_archive(temporary) as (checked, _, _):
                    if checked['identity'] != manifest['identity']:
                        raise ValueError('Evidence changed core identity')
                current = artifact.stat()
                if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns):
                    raise ValueError('DEX changed during attachment')
                os.replace(temporary, artifact)
    return descriptor_for(document_bytes, statement)


def issue_evidence_file(dex_path, private_key_path, output_path, *, purpose, claims):
    """Issue local evidence with an encrypted Dennis key and exclusive output."""
    import getpass
    from nacl.pwhash import argon2id
    from nacl.secret import SecretBox
    from nacl.signing import SigningKey
    from dennis.dex.archive_reader import open_staged_archive
    with open_staged_archive(dex_path) as (manifest, _, _):
        if manifest.get('meta', {}).get('version') != 2:
            raise ValueError('Evidence v2 requires a DEX v2')
    with Path(private_key_path).open('rb') as source:
        if source.readline() != b'DENNIS-KEY-V1\n':
            raise ValueError('Unsupported Dennis private key format')
        salt = source.read(argon2id.SALTBYTES)
        encrypted = source.read()
    password = getpass.getpass('Enter evidence issuer key passphrase: ')
    try:
        derived = argon2id.kdf(SecretBox.KEY_SIZE, password.encode(), salt,
                               opslimit=argon2id.OPSLIMIT_MODERATE,
                               memlimit=argon2id.MEMLIMIT_MODERATE)
        signing_key = SigningKey(SecretBox(derived).decrypt(encrypted))
    except Exception as exc:
        raise ValueError('Invalid passphrase or corrupted private key') from exc
    document = issue_evidence(dex_path, signing_key, purpose=purpose, claims=claims)
    destination = Path(output_path)
    with tempfile.TemporaryDirectory(prefix='.dennis-evidence-', dir=destination.parent) as directory:
        staged = Path(directory) / 'evidence.json'
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(document)
        os.link(staged, destination)
    return hashlib.sha256(document).hexdigest()


def load_history_signing_key(private_key_path):
    """Unlock the explicitly selected event-actor key without storing it."""
    import getpass
    from nacl.pwhash import argon2id
    from nacl.secret import SecretBox
    from nacl.signing import SigningKey
    with Path(private_key_path).open('rb') as source:
        if source.readline() != b'DENNIS-KEY-V1\n':
            raise ValueError('Unsupported Dennis private key format')
        salt = source.read(argon2id.SALTBYTES)
        encrypted = source.read()
    password = getpass.getpass('Enter evidence event actor key passphrase: ')
    try:
        derived = argon2id.kdf(SecretBox.KEY_SIZE, password.encode(), salt,
                               opslimit=argon2id.OPSLIMIT_MODERATE,
                               memlimit=argon2id.MEMLIMIT_MODERATE)
        return SigningKey(SecretBox(derived).decrypt(encrypted))
    except Exception as exc:
        raise ValueError('Invalid passphrase or corrupted private key') from exc
