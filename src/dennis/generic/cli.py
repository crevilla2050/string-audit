"""Versioned, offline automation commands."""
import json
import sys

from dennis.generic.canonical import InvalidInput, UnsupportedProfile, hash_file
from dennis.generic.opaque import UnsupportedOpaque


def register(subparsers):
    generic = subparsers.add_parser('generic', help='Versioned machine-readable operations')
    commands = generic.add_subparsers(dest='generic_command', required=True)
    command = commands.add_parser('hash', help='Strict JSON canonicalization and SHA-256')
    command.add_argument('--profile', required=True, help='legacy-json-v1 or rfc8785-strict-v1')
    command.add_argument('--digest-only', action='store_true', help='Omit canonical JSON bytes from the result')
    command.add_argument('input', help='UTF-8 JSON file')
    package = commands.add_parser('pack', help='Package opaque application bytes')
    package.add_argument('input')
    package.add_argument('output')
    package.add_argument('--media-type', required=True)
    lineage = package.add_mutually_exclusive_group(required=True)
    lineage.add_argument('--root', action='store_true')
    lineage.add_argument('--parent')
    extract = commands.add_parser('extract', help='Verify and recover opaque application bytes')
    extract.add_argument('artifact')
    extract.add_argument('output')
    plan = commands.add_parser('validate-plan', help='Validate a generic plan')
    plan.add_argument('--profile', required=True)
    plan.add_argument('plan')
    evidence = commands.add_parser('validate-evidence', help='Validate evidence against a plan')
    evidence.add_argument('--profile', required=True)
    evidence.add_argument('--plan', required=True)
    evidence.add_argument('evidence')
    inverse = commands.add_parser('inverse', help='Create a declarative inverse proposal')
    inverse.add_argument('--profile', required=True)
    inverse.add_argument('--plan', required=True)
    inverse.add_argument('--evidence', required=True)
    inverse.add_argument('--output', required=True)


def run(args):
    result = {'schema': 'dennis.cli.result.v1', 'operation': 'generic.' + args.generic_command}
    try:
        if args.generic_command == 'hash':
            canonical, digest = hash_file(args.input, args.profile)
            result.update(ok=True, profile=args.profile, sha256=digest, canonical_size=len(canonical))
            if args.digest_only:
                result['digest_only'] = True
            else:
                result['canonical_utf8'] = canonical.decode('utf-8')
        elif args.generic_command in ('validate-plan', 'validate-evidence', 'inverse'):
            import hashlib
            import json as _json
            import os
            import tempfile
            from pathlib import Path
            from dennis.generic.recovery import load_document, validate_plan, validate_evidence, inverse_proposal
            from dennis.generic.canonical import canonicalize
            plan_doc, plan_identity = load_document(args.plan, args.profile)
            if args.generic_command == 'validate-plan':
                validate_plan(plan_doc)
            result.update(ok=True, plan_identity=plan_identity)
            if args.generic_command != 'validate-plan':
                evidence_doc, evidence_identity = load_document(args.evidence, args.profile)
                if args.generic_command == 'validate-evidence':
                    validate_evidence(plan_doc, plan_identity, evidence_doc)
                result['evidence_identity'] = evidence_identity
                if args.generic_command == 'inverse':
                    proposal = inverse_proposal(plan_doc, plan_identity, evidence_doc, evidence_identity)
                    data = canonicalize(_json.dumps(proposal, ensure_ascii=False, separators=(',', ':')).encode('utf-8'), args.profile)
                    target = Path(args.output)
                    with tempfile.NamedTemporaryFile(prefix='.dennis-proposal-', dir=target.parent) as temporary:
                        temporary.write(data); temporary.flush(); os.link(temporary.name, target)
                    result.update(status=proposal['status'], proposal_path=str(target),
                                  proposal_identity={'profile': args.profile, 'sha256': hashlib.sha256(data).hexdigest()})
                    if proposal['status'] == 'incomplete':
                        status = 6
        else:
            from contextlib import redirect_stdout
            from dennis.generic.opaque import package_opaque, extract_opaque
            with redirect_stdout(sys.stderr):
                if args.generic_command == 'pack':
                    identity = package_opaque(args.input, args.output, media_type=args.media_type, parent_path=args.parent)
                    result.update(ok=True, identity=identity)
                else:
                    identity, raw_hash, signatures = extract_opaque(args.artifact, args.output)
                    result.update(ok=True, identity=identity, raw_sha256=raw_hash,
                                  signature_status=signatures, trust_status='not_evaluated')
        if args.generic_command != 'inverse' or result.get('status') != 'incomplete':
            status = 0
    except UnsupportedProfile as exc:
        result.update(ok=False, error={'code': 'unsupported_profile', 'message': str(exc)})
        status = 3
    except UnsupportedOpaque:
        result.update(ok=False, error={'code': 'unsupported_contract', 'message': 'Artifact payload contract is unsupported'})
        status = 3
    except InvalidInput as exc:
        result.update(ok=False, error={'code': 'invalid_json', 'message': str(exc)})
        status = 1
    except ValueError:
        if args.generic_command in ('validate-plan', 'validate-evidence', 'inverse'):
            result = {'schema': 'dennis.cli.result.v1', 'operation': 'generic.' + args.generic_command,
                      'ok': False, 'error': {'code': 'invalid_document', 'message': 'Plan or execution evidence rejected'}}
        elif args.generic_command == 'pack':
            result.update(ok=False, error={'code': 'invalid_input', 'message': 'Input or parent rejected'})
        else:
            result.update(ok=False, error={'code': 'integrity_rejection', 'message': 'Artifact integrity verification failed'})
        status = 1
    except OSError:
        result.update(ok=False, error={'code': 'io_error', 'message': 'Unable to read or write the requested file'})
        status = 4
    except Exception:
        result.update(ok=False, error={'code': 'internal_error', 'message': 'Requested operation failed'})
        status = 4
    if not result['ok']:
        result = {'schema': 'dennis.cli.result.v1', 'operation': 'generic.' + args.generic_command,
                  'ok': False, 'error': result['error']}
    if status and not result['ok']:
        print(result['error']['message'], file=sys.stderr)
    elif status == 6:
        print('Inverse proposal is incomplete', file=sys.stderr)
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':'), allow_nan=False))
    return status
