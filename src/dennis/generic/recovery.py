"""Declarative generic-plan validation and conservative inverse proposals.

No filesystem paths in supplied plans are accessed or normalized here.
Physical-identity objects are application-owned opaque claims, compared as JSON.
"""
import hashlib
import json
from functools import lru_cache
from importlib.resources import files

import jsonschema
from dennis.generic.canonical import canonicalize, canonicalize_with_value


class Rejected(ValueError):
    """Invalid plan or inconsistent execution evidence."""


@lru_cache(maxsize=3)
def _validator(kind):
    schema = json.loads(files('dennis.schemas').joinpath(f'generic-{kind}.v1.schema.json').read_text())
    return jsonschema.Draft202012Validator(schema)


def _schema(kind, document):
    error = next(_validator(kind).iter_errors(document), None)
    if error:
        raise Rejected(f'Invalid {kind} document')


def load_document(path, profile):
    from dennis.generic.canonical import MAX_INPUT_BYTES
    with open(path, 'rb') as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    value, canonical = canonicalize_with_value(raw, profile)
    del raw
    return value, {'profile': profile, 'sha256': hashlib.sha256(canonical).hexdigest()}


def _states(items):
    result = {}
    for item in items:
        path = item['path']
        if path in result:
            raise Rejected('Duplicate condition path')
        if item['presence'] == 'present' and item.get('object_type') not in ('file', 'directory'):
            raise Rejected('Unsupported object type')
        result[path] = item
    return result


def _matches(expected, actual):
    for key, value in expected.items():
        if key in ('metadata', 'execution_created'):
            continue
        if key == 'physical_identity':
            if key not in actual or _identity_value(value) != _identity_value(actual[key]):
                return False
        elif actual.get(key) != value:
            return False
    return True


def _same_content(a, b):
    if a['object_type'] != b['object_type']:
        return False
    if a['object_type'] == 'file' and (a['sha256'], a['size']) != (b['sha256'], b['size']):
        return False
    x, y = _identity(a), _identity(b)
    return not (x and y and x != y)


def validate_plan(plan):
    _schema('plan', plan)
    seen = set()
    for op in plan['operations']:
        if op['id'] in seen:
            raise Rejected('Duplicate operation ID')
        seen.add(op['id'])
        pre, post = _states(op['preconditions']), _states(op['postconditions'])
        kind, src, dst = op['type'], op.get('source'), op.get('destination')
        paths = {p for p in (src, dst) if p is not None}
        if src is not None and src == dst:
            raise Rejected('Source and destination must differ')
        if set(pre) != paths or set(post) != paths:
            raise Rejected('Conditions must cover exactly the operation paths')
        expected_type = 'directory' if kind in ('CREATE_DIRECTORY', 'REMOVE_DIRECTORY') else 'file'
        if kind in ('MOVE', 'COPY', 'DELETE', 'REMOVE_DIRECTORY'):
            if pre[src]['presence'] != 'present' or pre[src].get('object_type') != expected_type:
                raise Rejected('Invalid source precondition')
        if kind in ('MOVE', 'COPY', 'CREATE_DIRECTORY'):
            if pre[dst]['presence'] != 'absent' or post[dst]['presence'] != 'present' or post[dst].get('object_type') != expected_type:
                raise Rejected('Invalid destination transition')
        if kind in ('MOVE', 'DELETE', 'REMOVE_DIRECTORY') and post[src]['presence'] != 'absent':
            raise Rejected('Source must be absent after operation')
        if kind == 'COPY' and (post[src]['presence'] != 'present' or not _same_content(pre[src], post[src])):
            raise Rejected('COPY must preserve source')
        if kind in ('MOVE', 'COPY'):
            a, b = pre[src], post[dst]
            if (a['sha256'], a['size']) != (b['sha256'], b['size']):
                raise Rejected('Source and destination content differ')
            # Cross-filesystem moves may have different physical identities.
            # Inversion still requires proven same-identity continuity below.
    return plan


def _check_observations(expected, observed):
    if set(expected) != set(observed) or any(not _matches(item, observed[path]) for path, item in expected.items()):
        raise Rejected('Execution observations contradict required state')


def validate_evidence(plan, plan_identity, evidence):
    # This public entry point must not rely on a caller having validated the
    # plan. Inversion delegates here and therefore receives the same check.
    if not isinstance(plan_identity, dict) or set(plan_identity) != {'profile', 'sha256'}:
        raise Rejected('Invalid plan identity')
    if plan_identity['profile'] == 'rfc8785-strict-v1':
        # Match the public CLI's canonicalized document representations before
        # comparing application-owned identity claims, including numeric types.
        plan = json.loads(canonicalize(json.dumps(plan, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8'), plan_identity['profile']))
        evidence = json.loads(canonicalize(json.dumps(evidence, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8'), plan_identity['profile']))
    validate_plan(plan)
    _schema('evidence', evidence)
    plan_bytes = json.dumps(plan, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')
    verified_digest = hashlib.sha256(canonicalize(plan_bytes, plan_identity['profile'])).hexdigest()
    del plan_bytes
    if verified_digest != plan_identity['sha256']:
        raise Rejected('Plan identity does not match plan contents')
    if evidence['plan_identity'] != plan_identity:
        raise Rejected('Evidence plan identity mismatch')
    operations = {op['id']: op for op in plan['operations']}
    outcomes = {}; sequences = set()
    for outcome in evidence['outcomes']:
        ident = outcome['operation_id']
        if ident not in operations or ident in outcomes:
            raise Rejected('Duplicate or unknown outcome')
        outcomes[ident] = outcome
        pre = _states(outcome['preconditions_observed'])
        post = _states(outcome['postconditions_observed'])
        status = outcome['status']
        if status == 'completed':
            seq = outcome['actual_sequence']
            if seq in sequences:
                raise Rejected('Duplicate completion sequence')
            sequences.add(seq)
            _check_observations(_states(operations[ident]['preconditions']), pre)
            _check_observations(_states(operations[ident]['postconditions']), post)
        elif status == 'failed':
            expected = _states(operations[ident]['preconditions'])
            _check_observations(expected, pre)
            _check_observations(expected, post)
            for path, before in pre.items():
                after = post[path]
                if before['presence'] == 'present' and (not _identity(before) or _identity(before) != _identity(after)):
                    raise Rejected('Failed outcome does not establish physical identity continuity')
            if outcome['created_object_identity'] is not None:
                raise Rejected('Failed operation claims residual created object')
        elif status == 'unattempted' and outcome['created_object_identity'] is not None:
            raise Rejected('Unattempted operation cannot create an object')
        created = outcome['created_object_identity']
        if created is not None:
            _states([created])
            op = operations[ident]
            if status == 'completed' and created['path'] != op.get('destination'):
                raise Rejected('Created identity has wrong destination')
            actual = post.get(created['path'])
            if status == 'completed' and (actual is None or not _matches(created, actual)):
                raise Rejected('Created identity contradicts observation')
            if status == 'completed' and actual is not None and created.get('execution_created') is True and actual.get('execution_created') is False:
                raise Rejected('Created ownership contradicts observation')
    if len(outcomes) != len(operations):
        raise Rejected('Missing operation outcome')
    uncertain_paths = set()
    uncertain_ids = set()
    for outcome in outcomes.values():
        if outcome['status'] == 'unresolved':
            uncertain_paths.update(_paths(operations[outcome['operation_id']]))
            for claim in outcome['preconditions_observed'] + outcome['postconditions_observed']:
                identity = _identity(claim)
                if identity:
                    uncertain_ids.add(identity)
    uncertain_ancestors = set()
    for path in uncertain_paths:
        uncertain_ancestors.update(_ancestors(path))
    previous = {}
    completed = sorted((outcome for outcome in outcomes.values() if outcome['status'] == 'completed'),
                       key=lambda outcome: outcome['actual_sequence'])
    for outcome in completed:
        for path, observed in _states(outcome['preconditions_observed']).items():
            old = previous.get(path)
            affected = (path in uncertain_paths or path in uncertain_ancestors
                        or bool(_ancestors(path) & uncertain_paths)
                        or _identity(observed) in uncertain_ids
                        or (old is not None and _identity(old) in uncertain_ids))
            if old is not None and not affected and (not _matches(old, observed) or not _matches(observed, old)):
                raise Rejected('Sequential observations contradict each other')
        previous.update(_states(outcome['postconditions_observed']))
    return outcomes


def _identity_value(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def _identity(claim):
    value = claim.get('physical_identity') if claim else None
    return _identity_value(value) if isinstance(value, dict) and value else None


def _paths(op):
    return {value for value in (op.get('source'), op.get('destination')) if value is not None}


def _ancestors(path):
    # Literal slash components only: no filesystem resolution or normalization.
    parts = path.split('/')
    return {'/'.join(parts[:i]) for i in range(1, len(parts)) if '/'.join(parts[:i])}


def _ambiguous(path):
    parts = path.split('/')
    return ('\\' in path or any(part in ('.', '..') for part in parts)
            or any(part == '' for part in parts[1:]))


def inverse_proposal(plan, plan_identity, evidence, evidence_identity):
    outcomes = validate_evidence(plan, plan_identity, evidence)
    if plan_identity['profile'] == 'rfc8785-strict-v1':
        plan = json.loads(canonicalize(json.dumps(plan, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8'), plan_identity['profile']))
    if not isinstance(evidence_identity, dict) or set(evidence_identity) != {'profile', 'sha256'}:
        raise Rejected('Invalid evidence identity')
    evidence_bytes = json.dumps(evidence, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')
    verified_evidence = hashlib.sha256(canonicalize(evidence_bytes, evidence_identity['profile'])).hexdigest()
    del evidence_bytes
    if verified_evidence != evidence_identity['sha256']:
        raise Rejected('Evidence identity does not match evidence contents')
    by_id = {op['id']: op for op in plan['operations']}
    blocked_paths = set(); blocked_ancestors = set(); blocked_ids = set()
    # Do not normalize opaque paths. Ambiguous syntax prevents proving that
    # ostensibly different paths are independent.
    unknown = any(_ambiguous(path) for op in plan['operations'] for path in _paths(op))
    def block(op, outcome):
        nonlocal unknown
        for path in _paths(op):
            blocked_paths.add(path); blocked_ancestors.update(_ancestors(path))
        claims = outcome['preconditions_observed'] + outcome['postconditions_observed']
        present = [claim for claim in claims if claim['presence'] == 'present']
        identities = [_identity(claim) for claim in present]
        blocked_ids.update(i for i in identities if i)
        if not present or any(i is None for i in identities):
            unknown = True
    for op in plan['operations']:
        outcome = outcomes[op['id']]
        if outcome['status'] == 'unresolved':
            block(op, outcome)
    reversible=[]; unresolved=[]; irreversible=[]; dispositions=[]; later_id_paths={}
    for op in plan['operations']:
        status=outcomes[op['id']]['status']
        if status in ('unattempted','failed'):
            dispositions.append({'original_operation_id':op['id'],'status':'no_reversal_needed','reason':status})
        elif status == 'unresolved':
            entry={'original_operation_id':op['id'],'reason':'uncertain or partial effects','metadata':{}}
            unresolved.append(entry);dispositions.append({'original_operation_id':op['id'],'status':'unresolved','reason':entry['reason']})
    completed=sorted((outcomes[op['id']] for op in plan['operations'] if outcomes[op['id']]['status']=='completed'),key=lambda x:x['actual_sequence'],reverse=True)
    for outcome in completed:
        ident=outcome['operation_id'];op=by_id[ident];kind=op['type'];post=_states(outcome['postconditions_observed']);pre=_states(outcome['preconditions_observed'])
        if kind in ('DELETE','REMOVE_DIRECTORY'):
            entry={'original_operation_id':ident,'reason':'no approved restoration preimage','metadata':{}};irreversible.append(entry);dispositions.append({'original_operation_id':ident,'status':'irreversible','reason':entry['reason']});block(op,outcome);continue
        paths=_paths(op);ids={_identity(c) for c in list(pre.values())+list(post.values()) if c['presence']=='present'}
        overlap=unknown or bool(paths & blocked_paths) or any(p in blocked_ancestors or bool(_ancestors(p)&blocked_paths) for p in paths) or bool((ids-{None})&blocked_ids)
        reason=None
        if overlap:reason='blocked by uncertain or irreversible effects'
        elif None in ids:reason='physical identity for an observed object is missing'
        elif any(i in later_id_paths and not (paths & later_id_paths[i]) for i in ids):
            reason='physical identity overlaps an unsupported path interaction'
        elif kind == 'MOVE':
            if not _identity(pre[op['source']]) or _identity(pre[op['source']]) != _identity(post[op['destination']]):reason='physical identity continuity not established'
        else:
            created=outcome['created_object_identity'];observed=post[op['destination']]
            if not created or created.get('presence')!='present' or created.get('execution_created') is not True or observed.get('execution_created') is not True or not _identity(created) or _identity(created)!=_identity(observed):reason='execution-created ownership not established'
            elif kind == 'COPY' and _identity(pre[op['source']]) == _identity(observed):reason='COPY destination is not an independent object'
        if reason:
            entry={'original_operation_id':ident,'reason':reason,'metadata':{}};unresolved.append(entry);dispositions.append({'original_operation_id':ident,'status':'unresolved','reason':reason});block(op,outcome);continue
        item={'original_operation_id':ident,'type':'MOVE' if kind=='MOVE' else 'DELETE' if kind=='COPY' else 'REMOVE_DIRECTORY','source':op['destination'],'current_state_preconditions':outcome['postconditions_observed'],'postconditions':outcome['preconditions_observed'],'metadata':op['metadata']}
        if kind=='MOVE':item['destination']=op['source']
        if kind=='CREATE_DIRECTORY':item['external_checks']={'directory_empty':True}
        reversible.append(item);dispositions.append({'original_operation_id':ident,'status':'reversible','reason':'sufficient evidence supplied'})
        for identity in ids:
            later_id_paths.setdefault(identity, set()).update(paths)
    proposal={'schema':'dennis.generic.inverse.v1','plan_identity':plan_identity,'evidence_identity':evidence_identity,'status':'incomplete' if unresolved or irreversible else 'complete','operations':reversible,'unresolved':unresolved,'irreversible':irreversible,'dispositions':dispositions,'metadata':{}}
    _schema('inverse', proposal)
    return proposal
