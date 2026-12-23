"""Institutional certification claims carried by existing portable evidence v2."""
import base64
import hashlib
import hmac
import json
import re
from datetime import datetime
from pathlib import Path

import rfc8785
from dennis.dex.evidence_v2 import MAX_EVIDENCE, issue_evidence, verify_document

PURPOSE = 'dennis.institutional-certification.v1'
CERTIFICATION_PATH = 'evidence/institutional-certification-v1.json'
PROFILE = 'dennis-institutional-certification-v1'
_HEX = re.compile(r'^[0-9a-f]{64}$')
_CLAIM_FIELDS = {'version', 'authority_id', 'organization_id', 'signatory_fingerprint',
                 'signature_sha256', 'lineage_id', 'parent_identity', 'operation',
                 'policy_id', 'certified_at'}


def _signature_hash(signature):
    return hashlib.sha256(rfc8785.dumps(signature)).hexdigest()


def _signature_keys(manifest, paths):
    from dennis.dex.sign import verify_manifest_signatures
    signatures = manifest.get('signatures', [])
    if not isinstance(signatures, list): raise ValueError('Invalid DEX signature list')
    keys = {}
    for sig in signatures:
        if not isinstance(sig, dict): raise ValueError('Invalid DEX signature')
        name = 'signatures/' + str(sig.get('key_id')) + '.pub'
        key = paths.get(name)
        if key is None or key.stat().st_size != 32: raise ValueError('Missing signing key')
        keys[name] = key.read_bytes()
    results = verify_manifest_signatures(manifest, keys)
    return signatures, keys, results


def _validated_claims(statement, manifest, paths):
    if statement['purpose'] != PURPOSE:
        raise ValueError('Unsupported certification purpose')
    claims = statement['claims']
    if not isinstance(claims, dict) or set(claims) != _CLAIM_FIELDS or type(claims['version']) is not int or claims['version'] != 1:
        raise ValueError('Unsupported or malformed certification claims')
    for field in ('authority_id', 'organization_id', 'operation', 'policy_id', 'certified_at'):
        if not isinstance(claims[field], str) or not claims[field] or len(claims[field]) > 256:
            raise ValueError('Invalid certification claim')
    for field in ('signatory_fingerprint','signature_sha256','lineage_id'):
        if not isinstance(claims[field], str) or not _HEX.fullmatch(claims[field]):
            raise ValueError('Invalid certification digest')
    try:
        when = datetime.fromisoformat(claims['certified_at'].replace('Z', '+00:00'))
        if when.tzinfo is None or when.utcoffset() is None: raise ValueError()
    except ValueError:
        raise ValueError('Invalid certification timestamp') from None
    lineage = manifest.get('lineage', {})
    if claims['lineage_id'] != lineage.get('lineage_id') or claims['parent_identity'] != lineage.get('parent'):
        raise ValueError('Certification lineage binding mismatch')
    signatures, keys, results = _signature_keys(manifest, paths)
    matches = [(sig, detail) for sig, detail in zip(signatures, results) if _signature_hash(sig) == claims['signature_sha256']]
    if len(matches) != 1 or not matches[0][1].get('valid'):
        raise ValueError('Certification does not bind one valid signature')
    signature = matches[0][0]
    public = keys['signatures/' + signature['key_id'] + '.pub']
    if hashlib.sha256(public).hexdigest() != claims['signatory_fingerprint']:
        raise ValueError('Certification signatory fingerprint mismatch')
    return claims


def issue_certification(dex_path, authority_key, *, signature_sha256, authority_id,
                        organization_id, operation, policy_id, certified_at):
    """Construct existing v2 evidence using an explicitly supplied issuer key."""
    from dennis.dex.archive_reader import open_staged_archive
    with open_staged_archive(dex_path) as (manifest, _, paths):
        signatures, keys, details = _signature_keys(manifest, paths)
        matches = [(sig, detail) for sig,detail in zip(signatures,details) if _signature_hash(sig)==signature_sha256]
        if len(matches)!=1 or not matches[0][1].get('valid'):
            raise ValueError('Certification requires one valid selected signature')
        sig=matches[0][0]; public=keys['signatures/'+sig['key_id']+'.pub']
        claims={'version':1, 'authority_id':authority_id, 'organization_id':organization_id,
                'signatory_fingerprint':hashlib.sha256(public).hexdigest(),
                'signature_sha256':signature_sha256, 'lineage_id':manifest['lineage']['lineage_id'],
                'parent_identity':manifest['lineage']['parent'], 'operation':operation,
                'policy_id':policy_id, 'certified_at':certified_at}
        _validated_claims({'purpose':PURPOSE, 'claims':claims}, manifest, paths)
    return issue_evidence(dex_path, authority_key, purpose=PURPOSE, claims=claims)


def verify_archive_certification(manifest, paths):
    descriptor=manifest.get('certification_evidence'); file=paths.get(CERTIFICATION_PATH)
    if descriptor is None and file is None: return None
    if descriptor is None or file is None or not isinstance(descriptor, dict):
        raise ValueError('Certification descriptor and attachment must both exist')
    if set(descriptor) != {'profile','path','sha256','evidence_id'} or descriptor['profile'] != PROFILE or descriptor['path'] != CERTIFICATION_PATH:
        raise ValueError('Unsupported certification descriptor')
    if file.stat().st_size > MAX_EVIDENCE: raise ValueError('Certification exceeds size limit')
    data=file.read_bytes()
    if not isinstance(descriptor['sha256'], str) or not hmac.compare_digest(descriptor['sha256'],hashlib.sha256(data).hexdigest()):
        raise ValueError('Certification descriptor hash mismatch')
    statement, public = verify_document(data,manifest['identity'])
    expected=hashlib.sha256(rfc8785.dumps(statement)).hexdigest()
    if not isinstance(descriptor['evidence_id'], str) or not hmac.compare_digest(descriptor['evidence_id'],expected):
        raise ValueError('Certification evidence identity mismatch')
    return _validated_claims(statement,manifest,paths), public


def certification_descriptor(data, statement):
    return {'profile':PROFILE,'path':CERTIFICATION_PATH, 'sha256':hashlib.sha256(data).hexdigest(),
            'evidence_id':hashlib.sha256(rfc8785.dumps(statement)).hexdigest()}


def _snapshot_source(path, destination):
    """Capture one source version and detect ordinary concurrent replacement."""
    import os
    import shutil
    import stat
    source_path=Path(path)
    fd=os.open(source_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode): raise ValueError('Certification source is not a regular file')
        with os.fdopen(fd,'rb') as source, destination.open('xb') as output:
            fd=None
            shutil.copyfileobj(source,output,1024*1024)
            after=os.fstat(source.fileno())
        fields=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if fields(before)!=fields(after) or fields(before)!=fields(source_path.stat(follow_symlinks=False)):
            raise ValueError('Certification source changed during capture')
        return before
    finally:
        if fd is not None: os.close(fd)


def verify_certification(dex_path, *, trusted_authorities, organization_id, operation, policy_id, ancestors=(), required_identity=None):
    """Offline certification verdict; trust anchors are caller-supplied public keys."""
    from dennis.dex.archive_reader import open_staged_archive
    from dennis.dex.signed_lineage import verify_signed_ancestry
    result={'core_integrity':'not_evaluated','certification':'not_evaluated','certification_authenticity':'not_evaluated','signature':'not_evaluated','ancestry':'not_evaluated',
            'authority_trust':'not_evaluated','current_revocation_status':'unknown',
            'certified_at_basis':'issuer_asserted','errors':[]}
    from dennis.dex.staging import operation_staging
    try:
        with operation_staging() as workspace:
            snapshot=workspace/'certification-source.dex'
            before=_snapshot_source(dex_path,snapshot)
            def finish(value):
                current=Path(dex_path).stat(follow_symlinks=False)
                if (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns,current.st_ctime_ns)!=(before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns):
                    raise ValueError('Certification source changed during verification')
                return value
            with open_staged_archive(snapshot) as (manifest, _, paths):
                result['core_integrity']='valid'
                signatures, _, details = _signature_keys(manifest, paths)
                result['signature'] = 'absent' if not signatures else ('valid' if all(d.get('valid') for d in details) else 'invalid')
                attached=verify_archive_certification(manifest, paths)
                result['core_identity']=manifest['identity']['value']
                if attached is None:
                    result['certification']='absent'
                    return finish(result)
                claims, public=attached
                result['certification_authenticity']='valid'
                result['claims']=claims
                authority=trusted_authorities.get(claims['authority_id']) if isinstance(trusted_authorities,dict) else None
                required={'keys','organizations','operations','policies','lineages'}
                if not isinstance(authority,dict) or set(authority) != required or any(not isinstance(authority[k], (list,tuple)) or not authority[k] for k in required):
                    result['errors'].append('Certification authority configuration unavailable or incomplete')
                    return finish(result)
                if not any(isinstance(key, bytes) and hmac.compare_digest(public,key) for key in authority['keys']):
                    result['errors'].append('Certification authority is not independently trusted')
                    return finish(result)
                result['authority_trust']='valid'
                if (claims['organization_id'] != organization_id or claims['operation'] != operation or claims['policy_id'] != policy_id
                        or claims['organization_id'] not in authority['organizations']
                        or claims['operation'] not in authority['operations'] or claims['policy_id'] not in authority['policies']
                        or claims['lineage_id'] not in authority['lineages']):
                    result['certification']='invalid';result['errors'].append('Certification scope mismatch');return finish(result)
                result['certification']='valid'
                try:
                    verify_signed_ancestry(snapshot, ancestors, required_identity=required_identity)
                except (ValueError, OSError) as exc:
                    result['errors'].append(str(exc))
                    if isinstance(exc, ValueError) and not str(exc).startswith('Missing signed ancestor'):
                        result['ancestry']='invalid'
                    return finish(result)
                result['ancestry']='valid'
                return finish(result)
    except (ValueError, OSError) as exc:
        result['errors'].append(str(exc))
        message = str(exc)
        if isinstance(exc, OSError) or message.startswith('Certification source changed'):
            for field in ('core_integrity','certification','certification_authenticity','signature','ancestry','authority_trust'):
                result[field]='not_evaluated'
            result.pop('claims',None)
        elif message.startswith('Certification: '):
            result['core_integrity']='valid'
            result['certification']='unsupported' if message.startswith('Certification: Unsupported certification') else 'invalid'
        elif result.get('core_integrity')=='valid': result['certification']='invalid'
        return result


def attach_certification(dex_path, document_bytes):
    """Atomically attach one independently signed certification without replacing evidence."""
    import gzip
    import io
    import os
    import stat
    import tarfile
    import tempfile
    from dennis.dex.archive_reader import open_staged_archive
    artifact=Path(dex_path)
    if artifact.is_symlink(): raise ValueError('Refusing to replace a symlinked DEX')
    original=artifact.stat()
    with open_staged_archive(artifact) as (manifest, _, paths):
        if manifest.get('meta',{}).get('version') != 2: raise ValueError('Certification requires DEX v2')
        if manifest.get('certification_evidence') is not None or CERTIFICATION_PATH in paths:
            raise ValueError('DEX already has certification evidence')
        statement,_=verify_document(document_bytes, manifest['identity'])
        _validated_claims(statement,manifest,paths)
        signatures,_,details=_signature_keys(manifest,paths)
        if not signatures or any(not d.get('valid') for d in details): raise ValueError('Invalid existing DEX signatures')
        previous_signatures=list(signatures)
        previous_history=manifest.get('signature_history')
        previous_evidence=manifest.get('trust_evidence')
        manifest['certification_evidence']=certification_descriptor(document_bytes,statement)
        manifest_bytes=rfc8785.dumps(manifest)
        with tempfile.TemporaryDirectory(prefix='.dennis-cert-',dir=artifact.parent) as directory:
            staged=Path(directory)/'artifact.dex'
            with staged.open('w+b') as output:
                os.fchmod(output.fileno(),stat.S_IMODE(original.st_mode))
                with gzip.GzipFile(fileobj=output,mode='wb',filename='',mtime=0) as compressed:
                    with tarfile.open(fileobj=compressed,mode='w|') as archive:
                        for name in sorted(set(paths)|{CERTIFICATION_PATH}):
                            data=manifest_bytes if name=='manifest.json' else document_bytes if name==CERTIFICATION_PATH else paths[name]
                            info=tarfile.TarInfo(name);info.size=len(data) if isinstance(data,bytes) else data.stat().st_size
                            info.mtime=info.uid=info.gid=0;info.mode=0o644
                            if isinstance(data,bytes): archive.addfile(info,io.BytesIO(data))
                            else:
                                with data.open('rb') as source: archive.addfile(info,source)
                output.flush();os.fsync(output.fileno())
                with open_staged_archive(staged) as (checked,_,_):
                    if (checked['identity']!=manifest['identity'] or checked.get('signatures')!=previous_signatures
                        or checked.get('signature_history')!=previous_history or checked.get('trust_evidence')!=previous_evidence):
                        raise ValueError('Certification changed existing artifact information')
                current=artifact.stat()
                if (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns)!=(original.st_dev,original.st_ino,original.st_size,original.st_mtime_ns):
                    raise ValueError('DEX changed during certification attachment')
                os.replace(staged,artifact)
    return certification_descriptor(document_bytes,statement)


def load_trusted_authorities(config_path):
    """Load operator-selected public-key and authorization-scope configuration."""
    import os
    import stat
    path=Path(os.path.abspath(config_path))
    current=Path(path.anchor)
    for part in path.parts[1:-1]:
        current=current/part
        info=current.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError('Unsafe authority configuration path')
        if info.st_mode & 0o022 and not (info.st_uid==0 and info.st_mode & stat.S_ISVTX):
            raise ValueError('Unsafe writable authority configuration directory')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid not in (0,os.getuid()) or info.st_mode & 0o022:
            raise ValueError('Unsafe authority configuration')
        with os.fdopen(fd,'rb') as stream:
            fd=None
            raw=stream.read(1024*1024+1)
        if len(raw)>1024*1024: raise ValueError('Authority configuration exceeds size limit')
    finally:
        if fd is not None: os.close(fd)
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result: raise ValueError('Duplicate authority configuration key')
            result[key]=value
        return result
    try:
        obj=json.loads(raw,object_pairs_hook=unique)
        if not isinstance(obj,dict) or set(obj)!={'version','authorities'} or type(obj['version']) is not int or obj['version']!=1 or not isinstance(obj['authorities'],list): raise ValueError()
        result={}
        for entry in obj['authorities']:
            if not isinstance(entry,dict) or set(entry)!={'authority_id','public_keys','organizations','operations','policies','lineages'}: raise ValueError()
            ident=entry['authority_id']
            if not isinstance(ident,str) or not ident or ident in result: raise ValueError()
            for field in ('public_keys','organizations','operations','policies','lineages'):
                if not isinstance(entry[field],list) or not entry[field] or not all(isinstance(v,str) and v for v in entry[field]): raise ValueError()
            keys=[base64.b64decode(value,validate=True) for value in entry['public_keys']]
            if any(len(key)!=32 for key in keys): raise ValueError()
            result[ident]={'keys':keys,'organizations':entry['organizations'],'operations':entry['operations'],'policies':entry['policies'],'lineages':entry['lineages']}
        return result
    except (ValueError,TypeError,KeyError,UnicodeDecodeError) as exc:
        raise ValueError('Invalid authority configuration') from exc
