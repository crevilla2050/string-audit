"""Verified workspace ancestor references and read-only document observation."""
import fcntl
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from dennis.core.regions import REGION_PATTERN, detect_regions
from dennis.dex.archive_reader import open_staged_archive
from dennis.dex.importer import import_dex
from dennis.dex.packaging import (
    external_inventory,
    is_binary_payload,
)
from dennis.dex.pack import load_dexscope, collect_scoped_files, collect_project_files


def _digest(data):
    return hashlib.sha256(data).hexdigest()


_MAX_OBSERVED_TEXT = 16 * 1024 * 1024

def _capture(path):
    digest = hashlib.sha256()
    chunks = []
    total = 0
    with path.open('rb') as source:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk: break
            digest.update(chunk)
            total += len(chunk)
            if total <= _MAX_OBSERVED_TEXT: chunks.append(chunk)
            else: chunks = None
            if chunks is None:
                for chunk in iter(lambda: source.read(1024 * 1024), b''):
                    digest.update(chunk)
                break
    return digest.hexdigest(), b''.join(chunks) if chunks is not None else None


def _parse_head(head):
    if head is None:
        return None
    if not isinstance(head, dict) or set(head) != {'path', 'core_identity'}:
        raise ValueError()
    ref, identity = head['path'], head['core_identity']
    if not isinstance(ref, str) or not ref or '\x00' in ref or '\\' in ref:
        raise ValueError()
    if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{64}', identity):
        raise ValueError()
    candidate = Path(ref)
    if candidate.as_posix() != ref or os.path.normpath(ref) != ref or any(x in ('.', '..') for x in candidate.parts) or (not candidate.is_absolute() and any(x in ('', '.', '..') for x in ref.split('/'))):
        raise ValueError()
    return head


def _workspace(root):
    path = root / '.dennis' / 'workspace.json'
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError('Unsafe workspace metadata path')
    if not path.exists():
        return {'version': 2, 'working_head': None, 'official_head': None}, None
    if not path.is_file(): raise ValueError('Unsafe workspace metadata type')
    with path.open('rb') as stream:
        raw = stream.read(65537)
    if len(raw) > 65536: raise ValueError('Workspace metadata is too large')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError('Duplicate metadata key')
            result[key] = value
        return result
    try:
        obj = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(obj, dict) or type(obj.get('version')) is not int:
            raise ValueError()
        # Read the R.3 reference without modifying it; the next successful pack
        # writes the current two-head form. No bulk migration is performed.
        if obj['version'] == 1 and set(obj) == {'version', 'ancestor'}:
            result = {'version': 2, 'working_head': _parse_head(obj['ancestor']), 'official_head': None}
        elif obj['version'] == 2 and set(obj) == {'version', 'working_head', 'official_head'}:
            result = {'version': 2, 'working_head': _parse_head(obj['working_head']), 'official_head': _parse_head(obj['official_head'])}
        else:
            raise ValueError()
    except (ValueError, TypeError, KeyError, json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError('Malformed workspace ancestor metadata') from None
    return result, _digest(raw)


def _metadata(root):
    workspace, token = _workspace(root)
    return workspace['working_head'], token


def _safe_existing_file(path):
    path = Path(os.path.abspath(path))
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError('Symlinks are not allowed in ancestor references')
    if not path.is_file():
        raise ValueError('Ancestor artifact is missing or unsafe')
    return path


def _verify_official_claim(root, head):
    """Check a stored claim's integrity; this does not authorize acceptance."""
    if head is None: return None
    path = Path(head['path'])
    if not path.is_absolute(): path = root / path
    path = _safe_existing_file(path)
    manifest, _ = import_dex(path)
    if manifest.get('meta', {}).get('version') != 2 or manifest['identity']['value'] != head['core_identity']:
        raise ValueError('Official-head claim identity mismatch')
    from dennis.dex.validate import validate_dex_file
    result = validate_dex_file(path)
    if not result.get('complete_validation') or result.get('signature_status') != 'valid':
        raise ValueError('Official-head claim requires a valid signature and verified DEX')
    return manifest


def _reference_path(root, head):
    path = Path(head['path'])
    return _safe_existing_file(path if path.is_absolute() else root / path)


def working_baseline(root):
    """Return the verified working artifact for observation, including unsigned work."""
    root = Path(root).resolve()
    workspace, _ = _workspace(root)
    head = workspace['working_head']
    if head is None: return None
    path = _reference_path(root, head)
    manifest, _ = import_dex(path)
    if manifest.get('meta', {}).get('version') != 2 or manifest['identity']['value'] != head['core_identity']:
        raise ValueError('Recorded working-head identity mismatch')
    return path


def select_parent(root, explicit=None, acknowledge=False, ancestors=()):
    root = Path(root).resolve()
    workspace, token = _workspace(root)
    recorded = workspace['working_head']
    official = _verify_official_claim(root, workspace['official_head'])
    if official is not None and recorded is None:
        raise ValueError('Working head is missing while an official-head claim exists')
    recorded_path = working_baseline(root)
    recorded_manifest = import_dex(recorded_path)[0] if recorded_path else None
    recorded_id = recorded['core_identity'] if recorded else None
    from dennis.dex.validate import validate_dex_file
    from dennis.dex.signed_lineage import verify_signed_ancestry
    recorded_status = validate_dex_file(recorded_path)['signature_status'] if recorded_path else None
    if recorded_status == 'invalid':
        raise ValueError('Working artifact has an invalid signature')
    proposed_parent = recorded_manifest['lineage'].get('parent') if recorded_manifest else None
    if explicit:
        path = _safe_existing_file(explicit)
    elif recorded_status == 'valid':
        path = recorded_path
    elif recorded_status == 'unsigned' and proposed_parent is not None:
        if official is not None and official['identity']['value'] == proposed_parent:
            path = _reference_path(root, workspace['official_head'])
        else:
            raise ValueError('Unsigned working head requires its explicit signed parent')
    else:
        # An unsigned root is a proposal, not established ancestry.
        return None, None, token
    manifest, _ = import_dex(path)
    identity = manifest['identity']['value']
    follows_proposal = recorded_status == 'unsigned' and identity == proposed_parent
    if follows_proposal and recorded_manifest['lineage']['lineage_id'] != manifest['lineage']['lineage_id']:
        raise ValueError('Unsigned proposal and signed parent have inconsistent lineage')
    if recorded_id and identity != recorded_id and not follows_proposal and not acknowledge:
        raise ValueError('Explicit parent differs from recorded ancestor; use --acknowledge-parent-change')
    official_id = official['identity']['value'] if official else None
    verify_signed_ancestry(path, ancestors, required_identity=official_id)
    return path, identity, token


def _current_files(root):
    scope = load_dexscope(root)
    if scope is None:
        files = collect_project_files(root)
        result = {}
        for path in files:
            if '.dennis' in path.relative_to(root).parts: continue
            _safe_existing_file(path)
            result[path.relative_to(root).as_posix()] = path
        return result, None
    names = set()
    for name in scope['active']:
        p = Path(name)
        if p.is_absolute() or any(x in ('', '.', '..') for x in name.split('/')):
            raise ValueError('Unsafe workspace scope entry')
        if p.as_posix() in ('.dennis/workspace.json', '.dennis/workspace.lock') or p.as_posix().startswith('.dennis/.workspace-'):
            continue
        names.add(p.as_posix())
    files = {}
    for path in collect_scoped_files(root, scope):
        relative = path.relative_to(root)
        if relative.as_posix() in ('.dennis/workspace.json', '.dennis/workspace.lock') or relative.as_posix().startswith('.dennis/.workspace-'): continue
        _safe_existing_file(path)
        files[relative.as_posix()] = path
    return files, names


def _regions(path, data):
    try: text = data.decode('utf-8')
    except UnicodeDecodeError: return None
    regions, errors = detect_regions(Path(path), text)
    if any(not e.message.startswith('duplicate region identifier') for e in errors):
        raise ValueError('Invalid Region declarations in ' + path)
    stored = {}
    for match in REGION_PATTERN.finditer(text):
        stored.setdefault(match.group(2), []).append(match.group(1))
    result = {}
    for region in regions:
        if region.id in result:
            result[region.id] = {'id': region.id, 'ambiguous': True}
        else:
            result[region.id] = {'id': region.id, 'state': region.state,
                'stored_state': stored[region.id][0],
                'content_sha256': _digest(region.original.encode('utf-8')),
                'position': [region.start_line, region.start_column, region.end_line, region.end_column]}
    return result


def observe(root, parent):
    root = Path(root).resolve()
    current, scope = _current_files(root)
    documents = []
    with open_staged_archive(parent) as (manifest, _, members):
        identity = manifest['identity']['value']
        before = {n[len('payload/files/'):]: p for n, p in members.items() if n.startswith('payload/files/') and '.dennis' not in Path(n[len('payload/files/'):]).parts}
        external = {
            name: digest
            for name, digest in external_inventory(members).items()
            if '.dennis' not in Path(name).parts
        }

        for name in sorted(
            set(before) | set(external) | set(current) | (scope or set())
        ):
            old, new = before.get(name), current.get(name)

            old_hash = (
                external[name] if name in external
                else members.sha256['payload/files/'+name] if old
                else None
            )

            old_present = old_hash is not None
            new_hash, new_bytes = _capture(new) if new else (None, None)

            if old_present and not new:
                status = 'missing' if scope is not None and name in scope else 'outside_comparable_scope'
            elif new and not old_present:
                status = 'added'
            elif not old_present and not new:
                continue
            else:
                status = 'unchanged' if old_hash == new_hash else 'modified'

            entry = {'path': name, 'status': status, 'regions': []}

            if old_present:
                entry['parent_sha256'] = old_hash

            if new:
                entry['current_sha256'] = new_hash

            if name in external:
                entry['regions_status'] = 'not_comparable_binary'
                documents.append(entry)
                continue

            if old and new:
                _, old_bytes = _capture(old)
                a = (
                    _regions(name, old_bytes)
                    if old_bytes is not None
                    and not is_binary_payload(old_bytes, name)
                    else None
                )
                b = (
                    _regions(name, new_bytes)
                    if new_bytes is not None
                    and not is_binary_payload(new_bytes, name)
                    else None
                )
                if a is None or b is None:
                    entry['regions_status'] = 'not_evaluated_size_limit' if old_bytes is None or new_bytes is None else 'not_comparable_binary'
                else:
                    for key in sorted(set(a) | set(b)):
                        x,y=a.get(key),b.get(key)
                        if (x and x.get('ambiguous')) or (y and y.get('ambiguous')): categories=['ambiguous']
                        elif x is None: categories=['added']
                        elif y is None: categories=['missing']
                        else:
                            categories=[]
                            if x['content_sha256'] != y['content_sha256']: categories.append('content_modified')
                            if x['state'] != y['state']: categories.append('flags_changed')
                            if x['position'][:2] != y['position'][:2]: categories.append('position_changed')
                            if not categories: categories=['unchanged']
                        entry['regions'].append({'id': key, 'changes': categories, 'parent': x, 'current': y})
            elif status in ('added', 'missing'):
                single_bytes = new_bytes if new else _capture(old)[1]
                single = (
                    _regions(name, single_bytes)
                    if single_bytes is not None
                    and not is_binary_payload(single_bytes, name)
                    else None
                )
                if single is None:
                    entry['regions_status'] = 'not_evaluated_size_limit' if single_bytes is None else 'not_comparable_binary'
                else:
                    for key in sorted(single):
                        entry['regions'].append({'id': key, 'changes': ['ambiguous' if single[key].get('ambiguous') else status],
                                                 'parent': single[key] if old else None,
                                                 'current': single[key] if new else None})
            documents.append(entry)
    return {'version': 1, 'ancestor_identity': identity, 'documents': documents,
            'ambiguities': ['Unpaired document paths may represent renames or scope differences; no ancestry inferred.'] if any(d['status'] in ('added','missing','outside_comparable_scope') for d in documents) else []}


def _certified_adoption(root, artifact, manifest, workspace, options):
    """Validate certification and prior official ancestry under the workspace lock."""
    if not isinstance(options, dict) or set(options) != {'confirmed','trusted_authorities','organization_id','policy_id','ancestors'} or options['confirmed'] is not True:
        raise PermissionError('Explicit local confirmation is required')
    from dennis.dex.certification import verify_archive_certification, verify_certification
    official_head = workspace['official_head']
    official_id = official_head['core_identity'] if official_head else None
    args={'trusted_authorities':options['trusted_authorities'], 'organization_id':options['organization_id'],
          'operation':'certify-generation', 'policy_id':options['policy_id']}
    report=verify_certification(artifact, ancestors=options['ancestors'], required_identity=official_id, **args)
    if any(report.get(k) != 'valid' for k in ('core_integrity','signature','certification','authority_trust','ancestry')):
        raise ValueError('Certified official adoption rejected: ' + '; '.join(report.get('errors',[]) or ['required verification is incomplete']))
    if report.get('core_identity') != manifest['identity']['value']:
        raise ValueError('Artifact changed during certified adoption')
    if official_head:
        prior=_reference_path(root,official_head)
        with open_staged_archive(prior) as (prior_manifest, _, paths):
            previous=verify_archive_certification(prior_manifest, paths)
            if previous is None: raise ValueError('Previous official head has no certification')
            previous_claims,_=previous
        remaining=[]
        for item in options['ancestors']:
            path=_safe_existing_file(item)
            item_manifest,_=import_dex(path)
            if item_manifest['identity']['value'] != official_id: remaining.append(path)
        prior_args=dict(args); prior_args['policy_id']=previous_claims['policy_id']
        prior_report=verify_certification(prior, ancestors=remaining, **prior_args)
        if any(prior_report.get(k) != 'valid' for k in ('core_integrity','signature','certification','authority_trust','ancestry')):
            raise ValueError('Previous official certification cannot be independently verified')
    working=workspace['working_head']
    if working:
        working_path=_reference_path(root,working)
        working_manifest,_=import_dex(working_path)
        if (working_manifest['identity']['value'] != working['core_identity'] or
                working_manifest['lineage']['lineage_id'] != manifest['lineage']['lineage_id']):
            raise ValueError('Working head is inconsistent with certified lineage')


def adopt_official(root, artifact, expected_token, *, trusted_authorities, organization_id, policy_id, ancestors=(), confirmed=False):
    if confirmed is not True:
        raise PermissionError('Explicit local confirmation is required')
    return advance(root, artifact, expected_token, official_adoption={
        'confirmed':confirmed, 'trusted_authorities':trusted_authorities,
        'organization_id':organization_id, 'policy_id':policy_id, 'ancestors':tuple(ancestors)})


def advance(root, artifact, expected_token, *, expected_parent_identity=None, official_adoption=None):
    root=Path(root).resolve(); artifact=_safe_existing_file(artifact)
    manifest,_=import_dex(artifact); identity=manifest['identity']['value']
    directory=root/'.dennis'
    if directory.is_symlink(): raise ValueError('Unsafe workspace directory')
    directory.mkdir(mode=0o700,exist_ok=True)
    lockfd=os.open(directory/'workspace.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(lockfd,'r+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            workspace, token = _workspace(root)
            if token != expected_token: raise ValueError('Workspace ancestor changed since planning')
            official = _verify_official_claim(root, workspace['official_head'])
            if official is not None and manifest['lineage']['lineage_id'] != official['lineage']['lineage_id']:
                raise ValueError('Artifact differs from the official-head claim lineage')
            working = workspace['working_head']
            try: ref=artifact.relative_to(root).as_posix()
            except ValueError: ref=str(artifact)
            next_head={'path':ref,'core_identity':identity}
            if official_adoption is not None:
                _certified_adoption(root, artifact, manifest, workspace, official_adoption)
                next_workspace={'version':2,'working_head':working if working is not None else next_head,'official_head':next_head}
            else:
                current_identity = working['core_identity'] if working else None
                parent_identity = manifest.get('lineage', {}).get('parent')
                if identity != current_identity:
                    required_parent = expected_parent_identity if expected_parent_identity is not None else current_identity
                    if parent_identity is None and expected_parent_identity is None and working is not None:
                        current_path = _reference_path(root, working)
                        current_manifest, _ = import_dex(current_path)
                        from dennis.dex.validate import validate_dex_file
                        if (current_manifest['lineage'].get('parent') is None and
                                validate_dex_file(current_path)['signature_status'] == 'unsigned'):
                            required_parent = None
                    if parent_identity != required_parent:
                        raise ValueError('Artifact parent does not match the authorized working ancestry')
                next_workspace={'version':2,'working_head':next_head,'official_head':workspace['official_head']}
            data=(json.dumps(next_workspace,sort_keys=True,indent=2)+'\n').encode()
            metadata_path = directory / 'workspace.json'
            previous = metadata_path.read_bytes() if token is not None else None
            if previous is not None and _digest(previous) != token:
                raise ValueError('Workspace ancestor changed during preparation')
            fd, name = tempfile.mkstemp(prefix='.workspace-', dir=directory)
            backup = None
            installed = False
            preserve_backup = False
            try:
                with os.fdopen(fd, 'wb') as f:
                    f.write(data); f.flush(); os.fsync(f.fileno())
                if previous is not None:
                    backupfd, backup = tempfile.mkstemp(prefix='.workspace-', dir=directory)
                    with os.fdopen(backupfd, 'wb') as f:
                        f.write(previous); f.flush(); os.fsync(f.fileno())
                _, current = _metadata(root)
                if current != token: raise ValueError('Workspace ancestor changed during publication')
                dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(dirfd)
                    os.replace(name, metadata_path)
                    installed = True
                    try:
                        os.fsync(dirfd)
                    except OSError as sync_error:
                        try:
                            _, observed = _metadata(root)
                            if observed != _digest(data):
                                raise OSError('Workspace changed while recovering from sync failure')
                            if backup is not None:
                                os.replace(backup, metadata_path)
                                backup = None
                            else:
                                os.unlink(metadata_path)
                            installed = False
                            os.fsync(dirfd)
                        except (OSError, ValueError) as rollback_error:
                            preserve_backup = backup is not None
                            raise OSError('Workspace update and rollback could not be durably confirmed; inspect workspace and any backup') from rollback_error
                        raise OSError('Workspace update synchronization failed; previous reference restored') from sync_error
                finally:
                    os.close(dirfd)
            finally:
                if os.path.exists(name): os.unlink(name)
                if backup is not None and not preserve_backup and os.path.exists(backup): os.unlink(backup)

    except Exception:
        raise
    return identity
