"""Verify explicit signed DEX ancestry without conferring trust or authority."""
from pathlib import Path

from dennis.dex.archive_reader import open_staged_archive
from dennis.dex.sign import verify_manifest_signatures
from dennis.dex.signature_history import verify_history


def _signed_manifest(path):
    with open_staged_archive(Path(path)) as (manifest, _, members):
        if manifest.get('meta', {}).get('version') != 2:
            raise ValueError('Signed lineage requires a verified DEX v2')
        signatures = manifest.get('signatures', [])
        if not signatures:
            raise ValueError('Unsigned artifact cannot establish a signed lineage link')
        keys = {}
        for signature in signatures:
            name = f"signatures/{signature.get('key_id')}.pub"
            key = members.get(name)
            if key is None or key.stat().st_size != 32:
                raise ValueError('Signed lineage has a missing or invalid public key')
            keys[name] = key.read_bytes()
        details = verify_manifest_signatures(manifest, keys)
        if not details or any(not detail.get('valid') for detail in details):
            raise ValueError('Signed lineage contains an invalid signature')
        history = verify_history(manifest, members)
        return manifest, history['status']


def verify_signed_ancestry(target, ancestors=(), *, required_identity=None):
    """Verify every signed link to the root, optionally requiring an identity."""
    manifests = {}
    target_id = None
    for index, path in enumerate((target, *ancestors)):
        manifest, history = _signed_manifest(path)
        identity = manifest['identity']['value']
        if identity in manifests:
            raise ValueError('Ambiguous duplicate artifact identity in ancestry evidence')
        manifests[identity] = (manifest, history)
        if index == 0: target_id = identity
    chain = []
    seen = set()
    identity = target_id
    while True:
        if identity in seen: raise ValueError('Cyclic signed ancestry')
        seen.add(identity)
        if identity not in manifests: raise ValueError('Missing signed ancestor evidence for ' + identity)
        manifest, history = manifests[identity]
        lineage = manifest.get('lineage', {})
        chain.append({'identity': identity, 'signature_history': history})
        parent = lineage.get('parent')
        if parent is None:
            if lineage.get('type') != 'root' or lineage.get('lineage_id') != identity:
                raise ValueError('Signed lineage has inconsistent root')
            break
        if lineage.get('type') != 'derived': raise ValueError('Invalid signed lineage relationship')
        identity = parent
    root_id = chain[-1]['identity']
    for item in chain:
        if manifests[item['identity']][0]['lineage']['lineage_id'] != root_id:
            raise ValueError('Signed lineage root mismatch')
    if required_identity is not None and required_identity not in seen:
        raise ValueError('Signed ancestry does not contain the required official-head identity')
    return {'status':'verified', 'generations': list(reversed(chain)),
            'signer_trust':'not_evaluated', 'official_authorization':'not_evaluated'}
