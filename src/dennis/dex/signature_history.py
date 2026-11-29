"""Authenticated DEX event history; actor trust is an external policy."""
import base64
import hashlib
import hmac
import re
from collections import Counter

import rfc8785
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

VERSION = 'dennis.dex.signature-history.v1'
DOMAIN = 'dennis.dex.signature-event.v1'
GENESIS = 'dennis.dex.signature-history.genesis.v1'
KINDS = {'core-signature', 'evidence-attachment', 'evidence-finalization'}
_HEX = re.compile(r'^[0-9a-f]{64}$')


def _hash(value):
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def genesis(identity):
    return _hash({'domain': GENESIS, 'identity': identity})


def envelope_digest(envelope):
    return _hash(envelope)


def append_event(manifest, event_type, envelope, signing_key, *, authorized_actors=None):
    if event_type not in KINDS:
        raise ValueError('Unsupported event type')
    history = manifest.get('signature_history')
    if history is None:
        raise ValueError('History must be initialized explicitly')
    events = history['events']
    public = bytes(signing_key.verify_key)
    actor_id = hashlib.sha256(public).hexdigest()
    if authorized_actors is not None and event_type not in authorized_actors.get(actor_id, set()):
        raise PermissionError('Actor is not authorized for this event type')
    statement = {'domain': DOMAIN, 'core_identity': manifest['identity']['value'],
                 'sequence': len(events) + 1,
                 'previous_hash': events[-1]['hash'] if events else history['genesis'],
                 'type': event_type, 'envelope_sha256': envelope_digest(envelope),
                 'actor': {'algorithm': 'Ed25519', 'key_id': actor_id,
                           'public_key': base64.b64encode(public).decode('ascii')}}
    signed = {'statement': statement,
              'signature': base64.b64encode(signing_key.sign(rfc8785.dumps(statement)).signature).decode('ascii')}
    events.append({**signed, 'hash': _hash(signed)})


def initialize(manifest):
    if manifest.get('signatures') or manifest.get('trust_evidence') or 'signature_history' in manifest:
        raise ValueError('Cannot infer authenticated history for existing envelopes')
    manifest['signature_history'] = {'version': VERSION, 'genesis': genesis(manifest['identity']), 'events': []}


def verify_history(manifest, paths, *, trusted_head=None, authorized_actors=None):
    """Verify supplied chain and exact envelope mapping; do not infer trust."""
    history = manifest.get('signature_history')
    if history is None:
        if 'signature_history' in manifest:
            raise ValueError('Malformed DEX event history')
        if trusted_head is not None:
            raise ValueError('Trusted checkpoint cannot be verified for unchained history')
        return {'status': 'legacy_unchained', 'chain_integrity': None,
                'historical_completeness': 'unknown', 'checkpoint_authenticated': False}
    if not isinstance(history, dict) or set(history) != {'version', 'genesis', 'events'} or history['version'] != VERSION or not isinstance(history['events'], list):
        raise ValueError('Malformed DEX event history')
    if not history['events']:
        raise ValueError('History has no authenticated events')
    expected_genesis = genesis(manifest['identity'])
    if history['genesis'] != expected_genesis:
        raise ValueError('History genesis mismatch')
    from dennis.dex.sign import verify_manifest_signatures
    signatures = manifest.get('signatures', [])
    if not isinstance(signatures, list) or not all(isinstance(x, dict) for x in signatures):
        raise ValueError('Invalid signature envelopes')
    keys = {}
    references = {}
    for sig in signatures:
        name = f"signatures/{sig.get('key_id')}.pub"
        path = paths.get(name)
        if path is None or path.stat().st_size != 32:
            raise ValueError('Missing or invalid signature key')
        keys[name] = path.read_bytes()
        digest = envelope_digest(sig)
        if digest in references:
            raise ValueError('Duplicate signature envelope')
        references[digest] = (sig, keys[name])
    if any(not d['valid'] for d in verify_manifest_signatures(manifest, keys)):
        raise ValueError('Invalid signature envelope')
    descriptor = manifest.get('trust_evidence')
    if descriptor is not None:
        digest = envelope_digest(descriptor)
        if digest in references:
            raise ValueError('Duplicate envelope reference')
        references[digest] = (descriptor, None)
    expected = Counter(references.keys())
    seen = Counter()
    previous = expected_genesis
    actor_results = []
    for index, event in enumerate(history['events'], 1):
        if not isinstance(event, dict) or set(event) != {'statement', 'signature', 'hash'}:
            raise ValueError('Malformed history event')
        statement = event['statement']
        required = {'domain','core_identity','sequence','previous_hash','type','envelope_sha256','actor'}
        if not isinstance(statement, dict) or set(statement) != required or statement['domain'] != DOMAIN or statement['core_identity'] != manifest['identity']['value'] or type(statement['sequence']) is not int or statement['sequence'] != index or statement['previous_hash'] != previous or statement['type'] not in KINDS:
            raise ValueError('Invalid history event binding or order')
        actor = statement['actor']
        if not isinstance(actor, dict) or set(actor) != {'algorithm','key_id','public_key'} or actor['algorithm'] != 'Ed25519':
            raise ValueError('Invalid history actor')
        try:
            public = base64.b64decode(actor['public_key'], validate=True)
            signature = base64.b64decode(event['signature'], validate=True)
            if len(public) != 32 or len(signature) != 64 or actor['key_id'] != hashlib.sha256(public).hexdigest():
                raise ValueError('Invalid history actor key')
            VerifyKey(public).verify(rfc8785.dumps(statement), signature)
        except (BadSignatureError, ValueError, TypeError) as exc:
            raise ValueError('Invalid history event authentication') from exc
        digest = statement['envelope_sha256']
        if not isinstance(digest, str) or not _HEX.fullmatch(digest) or digest not in references:
            raise ValueError('History envelope reference missing')
        envelope, envelope_key = references[digest]
        if statement['type'] == 'evidence-attachment':
            if envelope_key is not None:
                raise ValueError('History event type mismatch')
        elif envelope_key is None or public != envelope_key or (statement['type'] == 'evidence-finalization') != (envelope.get('profile') == 'dennis-dex-evidence-finalization-v2'):
            raise ValueError('History signature event actor or type mismatch')
        seen[digest] += 1
        if seen[digest] > 1:
            raise ValueError('Duplicate history envelope reference')
        signed = {'statement': statement, 'signature': event['signature']}
        previous = _hash(signed)
        if not isinstance(event['hash'], str) or not hmac.compare_digest(previous, event['hash']):
            raise ValueError('History event hash mismatch')
        allowed = None if authorized_actors is None else statement['type'] in authorized_actors.get(actor['key_id'], set())
        actor_results.append({'key_id': actor['key_id'], 'event_type': statement['type'],
                              'signature_valid': True, 'trusted': None, 'authorized': allowed})
    if seen != expected:
        raise ValueError('History does not represent every envelope')
    if trusted_head is not None and (not isinstance(trusted_head, str) or not hmac.compare_digest(previous, trusted_head)):
        raise ValueError('Trusted history checkpoint mismatch')
    return {'status': 'valid', 'chain_integrity': True, 'head': previous, 'actors': actor_results,
            'actor_trust': 'unknown',
            'authorization': 'unknown' if authorized_actors is None else ('authorized' if all(x['authorized'] for x in actor_results) else 'denied'),
            'checkpoint_authenticated': None,
            'checkpoint_matches_supplied': True if trusted_head is not None else None,
            'historical_completeness': 'matches_supplied_head_only' if trusted_head is not None else 'unknown'}
