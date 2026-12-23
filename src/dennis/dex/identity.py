"""Canonical, signature-independent identity for a complete DEX generation.

This module only calculates an identity; callers must independently validate
archive structure, supplied payload bytes, and signatures before trusting it.
"""

import hashlib
import json
import re
import unicodedata
import hmac
from pathlib import Path, PurePosixPath

from dennis.core.hash import canonical_hash
from dennis.dex.packaging import (
    PACKAGING_PATH,
    validate_packaging,
    is_binary_payload,
)


IDENTITY_DOMAIN = 'dennis.dex.identity.v2'
EVIDENCE_V2_PATH = 'evidence/ilpresim-trust-evidence-2.0.json'
CERTIFICATION_PATH = 'evidence/institutional-certification-v1.json'
LEGACY_EVIDENCE_PATH = 'evidence/ilpresim-trust-evidence-1.0.json'
_SHA256 = re.compile(r'^[0-9a-f]{64}$')


def canonical_member_inventory(members):
    """Hash authorized archive members from captured bytes, rejecting ambiguity.

    The manifest is validated separately to avoid hashing the identity into
    itself. Signature public-key and versioned evidence envelopes are excluded
    from identity; callers must validate those attachments independently. The
    canonical JSON payload is hashed separately by the caller. All other
    authorized content is represented by its archive path and exact-byte hash.
    Input is an iterable, not a mapping, so duplicate names cannot disappear.
    """
    inventory = {}
    seen = set()
    for name, data in members:
        if not isinstance(name, str) or not name or '\\' in name or '\x00' in name:
            raise ValueError('Invalid archive member path')
        path = PurePosixPath(name)
        if path.is_absolute() or any(part in ('', '.', '..') for part in name.split('/')) or path.as_posix() != name:
            raise ValueError('Noncanonical archive member path')
        normalized = unicodedata.normalize('NFC', name)
        if normalized in seen:
            raise ValueError('Duplicate or ambiguous archive member')
        seen.add(normalized)
        if not isinstance(data, (bytes, Path)):
            raise ValueError('Archive member must contain captured bytes or a staged file')
        if name in {'manifest.json', 'payload/plan.json'}:
            continue
        if name == LEGACY_EVIDENCE_PATH:
            raise ValueError('Legacy trust evidence binds only the payload; v2 requires core-bound evidence')
        if name in {EVIDENCE_V2_PATH, CERTIFICATION_PATH}:
            continue
        if name.startswith('signatures/') and len(path.parts) == 2 and name.endswith('.pub'):
            continue
        if not (name.startswith('payload/files/') or name.startswith('payload/helpers/') or
                name in {'meta/spec.json', 'meta/dexscope.json', PACKAGING_PATH}):
            raise ValueError('Unauthorized archive member')
        if name in {'payload/files/', 'payload/helpers/'}:
            raise ValueError('Invalid archive member path')
        digest = hashlib.sha256()
        if isinstance(data, Path):
            with data.open("rb") as source:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(block)
        else:
            digest.update(data)
        inventory[normalized] = digest.hexdigest()
    return inventory


def canonical_dex_identity(payload_hash, payload_type, files, lineage_type, parent=None, root=None):
    """Return the SHA-256 of domain-separated canonical complete-state metadata.

    ``files`` maps canonical relative POSIX paths to SHA-256 hex digests of
    their exact bytes. Root identity uses null parent/root to avoid self-reference;
    the resulting digest is the root lineage ID. A derived identity includes
    both its immediate parent's identity and the root lineage identity.
    """
    if not isinstance(payload_type, str) or not payload_type or not isinstance(payload_hash, str) or not _SHA256.fullmatch(payload_hash):
        raise ValueError('Invalid payload identity')
    if lineage_type == 'root':
        if parent is not None or root is not None:
            raise ValueError('Root identity cannot specify parent or root')
    elif lineage_type == 'derived':
        if not isinstance(parent, str) or not _SHA256.fullmatch(parent) or not isinstance(root, str) or not _SHA256.fullmatch(root):
            raise ValueError('Derived identity requires parent and root identities')
    else:
        raise ValueError('Unsupported identity lineage type')
    if not isinstance(files, dict):
        raise ValueError('Files must be a path-to-hash mapping')
    normalized = {}
    for name, digest in files.items():
        if not isinstance(name, str) or not name or '\\' in name or '\x00' in name:
            raise ValueError('Invalid scoped file path')
        path = PurePosixPath(name)
        if path.is_absolute() or any(part in ('.', '..') for part in name.split('/')) or path.as_posix() != name:
            raise ValueError('Noncanonical scoped file path')
        canonical_name = unicodedata.normalize('NFC', name)
        if canonical_name in normalized:
            raise ValueError('Duplicate normalized scoped path')
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ValueError('Invalid scoped file hash')
        normalized[canonical_name] = digest
    document = {'domain': IDENTITY_DOMAIN, 'payload': {'hash': payload_hash, 'type': payload_type},
                'files': [{'path': key, 'sha256': normalized[key]} for key in sorted(normalized)],
                'lineage': {'type': lineage_type, 'parent': parent, 'root': root}}
    encoded = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def verify_captured_core(members, *, allow_evidence=False):
    """Validate a captured v2 core without trusting its recorded identity.

    Evidence envelopes are deliberately rejected until independent core-bound
    evidence verification is integrated. This function does not verify signer
    authenticity or trust and is not yet wired into the legacy DEX lifecycle.
    """
    captured = list(members)
    inventory = canonical_member_inventory(captured)
    files = dict(captured)
    if (EVIDENCE_V2_PATH in files or CERTIFICATION_PATH in files) and not allow_evidence:
        raise ValueError('Core-bound evidence verification is not yet supported')

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON object key')
            result[key] = value
        return result

    try:
        if PACKAGING_PATH in files:
            data = files[PACKAGING_PATH]

            if isinstance(data, Path):
                with data.open("rb") as stream:
                    data = stream.read(16 * 1024**2 + 1)

            if len(data) > 16 * 1024**2:
                raise ValueError("Packaging metadata too large")

            packaging = validate_packaging(
                json.loads(
                    data.decode("utf-8"),
                    object_pairs_hook=unique_object,
                )
            )

            embedded = {
                unicodedata.normalize(
                    "NFC", name[len("payload/files/"):]
                ): content
                for name, content in files.items()
                if name.startswith("payload/files/")
            }

            external = {
                unicodedata.normalize("NFC", entry["path"])
                for entry in packaging["external_files"]
            }

            if external.intersection(embedded):
                raise ValueError(
                    "External and embedded file inventories overlap"
                )

            if packaging["profile"] == "dex":
                for name, content in embedded.items():
                    if is_binary_payload(content, name):
                        raise ValueError(
                            f"Binary content embedded in DEX: {name}"
                        )

        manifest = json.loads(files['manifest.json'].decode('utf-8'), object_pairs_hook=unique_object)
        payload = json.loads(files['payload/plan.json'].decode('utf-8'), object_pairs_hook=unique_object)
        if manifest['meta']['format'] != 'dex' or manifest['meta']['version'] != 2:
            raise ValueError('Unsupported DEX format: complete-state identity requires DEX v2')
        payload_descriptor = manifest['payload']
        if payload_descriptor['hash']['algorithm'] != 'sha256':
            raise ValueError('Unsupported payload hash algorithm')
        payload_hash = canonical_hash(payload)
        if not hmac.compare_digest(payload_hash, payload_descriptor['hash']['value']):
            raise ValueError('Payload hash mismatch')
        lineage = manifest['lineage']
        lineage_type = lineage['type']
        binding = payload.get('meta', {}).get('parent_binding')
        if binding is None:
            if lineage_type == 'derived':
                raise ValueError('Derived DEX lacks a plan parent binding')
        elif (not isinstance(binding, dict) or set(binding) != {'version', 'kind', 'parent_identity'}
              or binding.get('version') != 'dennis.plan.parent.v1'
              or binding.get('kind') != lineage_type
              or binding.get('parent_identity') != lineage.get('parent')):
            raise ValueError('Plan parent binding does not match DEX lineage')
        root = None if lineage_type == 'root' else lineage['lineage_id']
        calculated = canonical_dex_identity(payload_hash, payload_descriptor['type'], inventory,
                                            lineage_type, lineage.get('parent'), root)
        identity = manifest['identity']
        if set(identity) != {'algorithm', 'version', 'value'} or identity['algorithm'] != 'sha256' or identity['version'] != IDENTITY_DOMAIN:
            raise ValueError('Unsupported identity descriptor')
        if not hmac.compare_digest(calculated, identity['value']):
            raise ValueError('DEX core identity mismatch')
        if lineage_type == 'root' and not hmac.compare_digest(calculated, lineage['lineage_id']):
            raise ValueError('Root lineage identity mismatch')
        return calculated
    except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('Malformed DEX v2 core') from exc
