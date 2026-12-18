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


def _validate_path(path, signature_files, trusted_head, authorized_actors, is_xdex):
    # Keep the verified staged inventory alive throughout validation.
    from collections.abc import Mapping
    from dennis.dex.archive_reader import MAX_JSON, open_staged_archive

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

    with open_staged_archive(path) as (manifest, _, paths):
        from dennis.dex.signature_history import verify_history
        history = verify_history(manifest, paths, trusted_head=trusted_head, authorized_actors=authorized_actors) if manifest.get("meta", {}).get("version") == 2 else None
        return _validate_staged(manifest, StagedBytes(paths), signature_files, history, is_xdex)


def _validate_staged(manifest, files, signature_files=None, history=None, is_xdex=False):
    results = {}

    payload_bytes = files.get("payload/plan.json")

    if payload_bytes:
        actual_hash = canonical_hash(json.loads(payload_bytes))
        declared_hash = manifest.get("payload", {}).get("hash", {}).get("value")

        results["payload_integrity"] = (actual_hash == declared_hash)
    else:
        results["payload_integrity"] = False

    if results.get("payload_integrity"):
        print("[OK] Payload integrity verified")
    else:
        print("[FAIL] Payload integrity mismatch")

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
    results["regions"] = _validate_regions(manifest, files)

    if results["regions"]:
        print("[OK] Regions integrity verified")
    else:
        print("[FAIL] Regions integrity mismatch")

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
    results["core_integrity"] = results["payload_integrity"] and results["schema"] and results["regions"]
    # The existing validate command accepts unsigned artifacts, but an unsigned
    # artifact has not passed signature verification. Trust remains separate.
    results["valid"] = bool(results["core_integrity"] and results["provenance"]
                            and results["signature_status"] != "invalid"
                            and results["trust_evidence"]["valid"]
                            and (history is None or history.get("authorization") != "denied"))
    return results
