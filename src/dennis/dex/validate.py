"""
DEX Manifest Validation
Dennis v1
"""

import json
from pathlib import Path
from importlib import resources

import jsonschema

import gzip
import tarfile
import io
import base64
import hashlib

from dennis.dex.manifest import verify_signatures, semantic_subset
from dennis.core.hash import canonical_hash
from dennis.core.regions import detect_regions, REGION_VERSION
from dennis.dex.trust_evidence import verify_attachment, load_document
from dennis.core.trust_resolution import TrustStatus, resolve_trust

XDEX_MAGIC = b"XDEX1"
HEADER_HASH_SIZE = 32


def load_schema():
    """
    Load the DEX manifest JSON schema.
    """

    with resources.files("dennis.schemas").joinpath("dex.manifest.schema.json").open("r") as f:
        return json.load(f)


def validate_manifest(manifest):
    """
    Validate a manifest dictionary against schema.
    """

    schema = load_schema()

    jsonschema.validate(
        instance=manifest,
        schema=schema
    )


def validate_manifest_file(path):
    """
    Validate a manifest file from disk.
    """

    path = Path(path)
    manifest = json.loads(path.read_text())
    validate_manifest(manifest)

    return True

# ------------------------------------------------------------
# DEX Loader
# ------------------------------------------------------------

def _load_xdex(path: Path, *, out_path=None):
    """
    Load and validate XDEX header, then decrypt payload.
    """

    from dennis.dex.crypto import decrypt_xdex

    with open(path, "rb") as f:
        magic = f.read(len(XDEX_MAGIC))

        if magic != XDEX_MAGIC:
            return None  # not XDEX

        header_hash = f.read(HEADER_HASH_SIZE)
        salt = f.read(16)

        expected = hashlib.sha256(magic + salt).digest()

        if header_hash != expected:
            raise SystemExit("Invalid XDEX header (tampered or corrupted)")

    # If header is valid → decrypt
    decrypted_path = decrypt_xdex(path, out_path=out_path)

    return decrypted_path

def _load_dex(path: Path):
    import gzip
    import tarfile
    import io
    import json

    with gzip.open(path, "rb") as gz:
        tar_bytes = gz.read()

    tar_buffer = io.BytesIO(tar_bytes)

    files = {}

    with tarfile.open(fileobj=tar_buffer, mode="r") as tar:
        for m in tar.getmembers():
            f = tar.extractfile(m)
            if f:
                files[m.name] = f.read()

    manifest = json.loads(files["manifest.json"])

    return manifest, files

# ------------------------------------------------------------
# External Keys
# ------------------------------------------------------------

def _load_external_keys(signature_files):
    keys = {}

    if not signature_files:
        return keys

    for file in signature_files:
        p = Path(file)

        if not p.exists():
            raise SystemExit(f"Signature file not found: {p}")

        key_id = p.stem  # dev.pub → dev
        keys[key_id] = p.read_bytes()

    return keys


# ------------------------------------------------------------
# Embedded Key Discovery
# ------------------------------------------------------------

def _find_embedded_key(files, key_id):
    for name in files:
        if name.endswith(".pub") and key_id in name:
            return files[name]
    return None


# ------------------------------------------------------------
# Verifier Builder
# ------------------------------------------------------------

def _build_verifier(files, external_keys=None):
    from nacl.signing import VerifyKey

    external_keys = external_keys or {}

    def verifier(subset, sig):
        key_id = sig["key_id"]

        # Priority 1: external
        pubkey = external_keys.get(key_id)

        # Fallback: embedded
        if not pubkey:
            pubkey = _find_embedded_key(files, key_id)

        if not pubkey:
            return False

        try:
            verify_key = VerifyKey(pubkey)
            signature = base64.b64decode(sig["signature"])

            # compute first
            subset_bytes = json.dumps(
                subset,
                sort_keys=True,
                separators=(",", ":")
            ).encode()

            verify_key.verify(subset_bytes, signature)

            return True

        except Exception:
            return False

    return verifier

# ------------------------------------------------------------
# Regions Validation
# ------------------------------------------------------------

def _validate_regions(manifest, files):
    """
    Validate the Regions component against the files embedded in the DEX.

    Regions are semantic metadata, but their source content must still
    correspond exactly to the Region declarations carried by the manifest.
    """

    regions_manifest = manifest.get("regions")

    # Regions are optional.
    if regions_manifest is None:
        return True

    if regions_manifest.get("version") != REGION_VERSION:
        return False

    expected_files = regions_manifest.get("files", [])

    # Build the canonical Region representation from the embedded files.
    actual_files = []

    for file_entry in expected_files:
        relative_file = file_entry.get("file")

        if not relative_file:
            return False

        archive_path = f"payload/files/{relative_file}"
        file_bytes = files.get(archive_path)

        if file_bytes is None:
            return False

        try:
            text = file_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return False

        regions, errors = detect_regions(relative_file, text)

        if errors:
            return False

        actual_regions = []

        for region in regions:
            region_data = region.to_dict()
            region_data["file"] = relative_file
            actual_regions.append(region_data)

        actual_files.append({
            "file": relative_file,
            "regions": actual_regions,
        })

    expected = {
        "version": regions_manifest["version"],
        "files": expected_files,
    }

    actual = {
        "version": REGION_VERSION,
        "files": actual_files,
    }

    return canonical_hash(expected) == canonical_hash(actual)

# ------------------------------------------------------------
# Provenance (minimal for 0.7.0)
# ------------------------------------------------------------

def _validate_provenance_chain(provenance):
    if not isinstance(provenance, list):
        return False

    for step in provenance:
        if not isinstance(step, dict):
            return False

        required = ["step", "actor", "action", "generated_at"]
        for r in required:
            if r not in step:
                return False

    return True



# ------------------------------------------------------------
# MAIN VALIDATOR
# ------------------------------------------------------------

def validate_dex_file(path: str, signature_files=None, *, trusted_head=None, authorized_actors=None):

    path = Path(path)

    if not path.exists():
        raise SystemExit(f"File not found: {path}")

    # --------------------------------------------------
    # Detect XDEX
    # --------------------------------------------------

    # Encrypted artifacts are decrypted into an operation-owned workspace;
    # never overwrite a sibling .dex during validation.
    from contextlib import ExitStack
    from dennis.dex.staging import operation_staging
    stack = ExitStack()
    try:
        with path.open("rb") as source:
            is_xdex = source.read(len(XDEX_MAGIC)) == XDEX_MAGIC
        if is_xdex:
            workspace = stack.enter_context(operation_staging())
            path = Path(_load_xdex(path, out_path=workspace / "decrypted.dex"))
        return _validate_path(path, signature_files, trusted_head, authorized_actors, is_xdex)
    finally:
        stack.close()


def _staged_bytes(paths, manifest):
    """Expose bounded metadata reads while the verified staging context lives."""
    from collections.abc import Mapping
    from dennis.dex.archive_reader import MAX_JSON
    class StagedBytes(Mapping):
        def __init__(self, paths):
            self.paths = paths

        def __iter__(self):
            return iter(self.paths)

        def __len__(self):
            return len(self.paths)

        def __getitem__(self, name):
            member = self.paths[name]
            from dennis.generic.opaque import OPAQUE_TYPE, MAX_ENVELOPE
            limit = MAX_ENVELOPE if name == 'payload/plan.json' and manifest.get('payload', {}).get('type') == OPAQUE_TYPE else MAX_JSON
            if member.stat().st_size > limit:
                raise ValueError(f"Validation metadata exceeds size limit: {name}")
            return member.read_bytes()

    return StagedBytes(paths)


def _validate_path(path, signature_files, trusted_head, authorized_actors, is_xdex):
    # Keep the verified staged inventory alive throughout validation.
    from collections.abc import Mapping
    from dennis.dex.archive_reader import MAX_JSON, _open_verification_archive

    with _open_verification_archive(path) as (manifest, _, paths, semantic):
        from dennis.dex.signature_history import verify_history
        history = verify_history(manifest, paths, trusted_head=trusted_head, authorized_actors=authorized_actors) if manifest.get("meta", {}).get("version") == 2 else None
        return _validate_staged(manifest, _staged_bytes(paths, manifest), signature_files, history, is_xdex, semantic, core_verified=True)


def _validate_staged(manifest, files, signature_files=None, history=None, is_xdex=False, semantic=None, *, core_verified=False):
    results = {}

    payload_bytes = files.get("payload/plan.json")

    if payload_bytes:
        actual_hash = canonical_hash(json.loads(payload_bytes))
        declared_hash = manifest.get("payload", {}).get("hash", {}).get("value")

        results["payload_integrity"] = (actual_hash == declared_hash)
    else:
        results["payload_integrity"] = False

    # --------------------------------------------------
    # 1. Schema
    # --------------------------------------------------
    try:
        validate_manifest(manifest)
        results["schema"] = True
    except Exception:
        results["schema"] = False

    # --------------------------------------------------
    # 2. Regions
    # --------------------------------------------------
    if semantic is None:
        from dennis.dex.archive_reader import _region_semantic_status
        semantic = _region_semantic_status(manifest, files, _validate_regions)
    results["semantic_validation"] = semantic
    results["regions"] = semantic in ("valid", "not_applicable")
    # --------------------------------------------------
    # 3. Signatures
    # --------------------------------------------------
    external_keys = _load_external_keys(signature_files)
    from collections import ChainMap
    from dennis.dex.sign import verify_manifest_signatures
    overrides = {f"signatures/{key_id}.pub": key for key_id, key in external_keys.items()}
    details = verify_manifest_signatures(manifest, ChainMap(overrides, files))
    sig_results = list(zip(manifest.get("signatures", []), (d["valid"] for d in details)))
    results["signature_details"] = details
    results["signatures"] = sig_results
    results["signature_status"] = ("unsigned" if not sig_results else
                                   "valid" if all(ok for _, ok in sig_results) else "invalid")
    results["signature_valid"] = None if not sig_results else all(ok for _, ok in sig_results)
    results["signer_trust"] = "not_evaluated"
    if manifest.get("meta", {}).get("version") == 2:
        results["signature_history"] = history

    # Portable authority evidence is intentionally outside the canonical
    # payload hash.  Its own signature binds it back to that payload identity.
    # Resolve key trust independently from mathematical evidence verification.
    # Resolver failures remain visible rather than degrading a security error
    # into a favourable SQLite result.
    evidence_path = "evidence/ilpresim-trust-evidence-1.0.json"
    trust_resolution = None
    try:
        document = load_document(files[evidence_path]) if evidence_path in files else None
        if document is not None:
            evidence = document.get("evidence", {})
            key_id = document.get("signature", {}).get("key_id")
            if isinstance(key_id, str) and key_id:
                trust_resolution = resolve_trust(key_id, evidence_timestamp=evidence.get("timestamp"))
    except Exception as exc:
        # Attachment parsing is reported by verify_attachment below; resolver
        # configuration failures are separately visible to callers.
        trust_resolution = None
    key_resolver = None
    if trust_resolution is not None and trust_resolution.public_key is not None:
        key_resolver = lambda key_id: trust_resolution.public_key if key_id == trust_resolution.key_id else None
    trust_evidence = verify_attachment(manifest, files, key_resolver)
    results["trust_evidence"] = {
        "present": trust_evidence.present,
        "valid": trust_evidence.valid,
        "signature_valid": trust_evidence.signature_valid,
        "key_trusted": trust_evidence.key_trusted,
        "evidence_id": trust_evidence.evidence_id,
        "key_id": trust_evidence.key_id,
        "error": trust_evidence.error,
    }
    if trust_resolution is not None:
        results["trust_resolution"] = {
            "status": trust_resolution.status.value,
            "source": trust_resolution.source,
            "freshness_confirmed": trust_resolution.freshness_confirmed,
            "error": trust_resolution.error,
        }
        results["trust_evidence"]["policy_accepted"] = (
            trust_evidence.valid
            and trust_resolution.status is TrustStatus.TRUSTED
        )
    else:
        results["trust_resolution"] = {"status": "UNKNOWN", "source": "not-applicable", "freshness_confirmed": False}
        results["trust_evidence"]["policy_accepted"] = trust_evidence.valid and not trust_evidence.present

    # --------------------------------------------------
    # 4. Provenance
    # --------------------------------------------------
    provenance = manifest.get("provenance", [])
    results["provenance"] = _validate_provenance_chain(provenance)
    results["provenance_steps"] = len(provenance)
    
    # --------------------------------------------------
    # 5. Identity
    # --------------------------------------------------
    results["payload_hash"] = manifest.get("payload", {}).get("hash", {}).get("value")
    results["container"] = "xdex" if is_xdex else "dex"
    results["provenance_hash"] = canonical_hash(provenance)
    results["header_valid"] = True if is_xdex else None
    results["archive_structure"] = "valid"
    results["core_identity_status"] = ("valid" if core_verified else "not_evaluated") if manifest.get("meta", {}).get("version") == 2 else "not_applicable"
    results["schema_validation"] = "valid" if results["schema"] else "invalid"
    results["core_integrity"] = results["core_identity_status"]
    results["signature"] = {"unsigned": "absent", "valid": "valid", "invalid": "invalid"}[results["signature_status"]]
    # The existing validate command accepts unsigned artifacts, but an unsigned
    # artifact has not passed signature verification. Trust remains separate.
    results["valid"] = bool(results["payload_integrity"] and results["schema"] and (manifest.get("meta", {}).get("version") != 2 or core_verified) and results["regions"] and results["provenance"]
                            and results["signature_status"] != "invalid"
                            and results["trust_evidence"]["valid"]
                            and (history is None or history.get("authorization") != "denied"))
    results["complete_validation"] = results["valid"]
    return results


def verify_dex_report(path, signature_files=None, *, trusted_head=None, authorized_actors=None):
    """Report expected failures without weakening strict archive consumers."""
    from dennis.dex.archive_reader import VerificationStageError
    from dennis.dex.staging import InsufficientStagingSpace, StagingUnavailable
    import errno
    fields = ('archive_structure', 'schema_validation', 'core_integrity', 'signature', 'semantic_validation')
    result = {key: 'not_evaluated' for key in fields}
    result.update(complete_validation=False, valid=False, errors=[])
    try:
        file = Path(path)
        try:
            file.stat()
        except FileNotFoundError:
            result['errors'].append({'stage': 'input', 'code': 'INPUT_NOT_FOUND', 'message': 'Artifact not found'})
            return result
        return validate_dex_file(path, signature_files, trusted_head=trusted_head, authorized_actors=authorized_actors)
    except VerificationStageError as exc:
        stage = exc.stage
        if stage not in ('archive_structure', 'environment'):
            result['archive_structure'] = 'valid'
        if stage in ('core_integrity', 'evidence'):
            result['schema_validation'] = 'valid'
        if stage == 'evidence':
            result['core_integrity'] = 'valid'
        elif stage != 'environment':
            result[stage] = 'invalid'
        result['errors'].append({'stage': stage, 'code': exc.code, 'message': str(exc)})
        return result
    except InsufficientStagingSpace:
        result['errors'].append({'stage': 'environment', 'code': 'INSUFFICIENT_STAGING_SPACE', 'message': 'Insufficient free staging disk space'})
        return result
    except StagingUnavailable:
        result['errors'].append({'stage': 'environment', 'code': 'STAGING_UNAVAILABLE', 'message': 'Secure staging is unavailable'})
        return result
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            result['errors'].append({'stage': 'environment', 'code': 'INSUFFICIENT_STAGING_SPACE', 'message': 'Insufficient free staging disk space'})
        else:
            result['errors'].append({'stage': 'environment', 'code': 'FILESYSTEM_UNAVAILABLE', 'message': 'Artifact or staging storage unavailable'})
        return result
