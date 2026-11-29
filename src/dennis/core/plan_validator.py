import os
import json


def validate_plan_from_artifact(path: str) -> dict:
    """
    Validate transformation plan inside a DEX artifact
    """

    errors = []
    warnings = []

    if not os.path.exists(path):
        return {
            "valid": False,
            "errors": ["Artifact not found"],
            "warnings": []
        }

    # The bounded importer verifies the entire archive before exposing the
    # payload or helper inventory. No archive entries are extracted to paths.
    from dennis.dex.archive_reader import open_staged_archive
    try:
        with open_staged_archive(path) as (_, payload, members):
            plan = json.loads(payload)
            if not isinstance(plan, dict):
                raise ValueError("Invalid plan object")
            available_helpers = {
                name.rsplit("/", 1)[-1] for name in members
                if name.startswith("payload/helpers/")
            }
    except (ValueError, OSError, KeyError, TypeError):
        return {"valid": False, "errors": ["Invalid or corrupted DEX archive"], "warnings": []}

    changes = plan.get("changes", [])
    if not isinstance(changes, list) or not all(isinstance(change, dict) for change in changes):
        return {"valid": False, "errors": ["Invalid plan changes"], "warnings": []}
    if any(not isinstance(change.get("file"), (str, type(None))) or
           not isinstance(change.get("line"), (int, type(None))) or
           not isinstance(change.get("type", "replace"), str) for change in changes):
        return {"valid": False, "errors": ["Invalid plan change fields"], "warnings": []}

    if not changes:
        errors.append("Plan has no changes")

    seen = set()
    helper_refs = set()

    for idx, change in enumerate(changes):

        file = change.get("file")
        line = change.get("line")
        ctype = change.get("type", "replace")

        # --- basic structure ---
        if not file:
            errors.append(f"Change {idx}: missing 'file'")

        if line is None:
            errors.append(f"Change {idx}: missing 'line'")

        # --- duplicate detection ---
        key = (file, line, ctype)

        if key in seen:
            errors.append(f"Duplicate change at {file}:{line} ({ctype})")
        else:
            seen.add(key)

        # --- type-specific checks ---
        if ctype == "replace":
            if "replacement" not in change:
                errors.append(f"{file}:{line} missing replacement")

        elif ctype == "helper":
            ref = change.get("helper_ref") or change.get("helper_id")

            if not ref:
                errors.append(f"{file}:{line} helper missing reference")
            else:
                helper_refs.add(ref)

    # --- helper existence check ---
    for ref in helper_refs:
        ref_name = os.path.basename(ref)
        if ref_name not in available_helpers:
            errors.append(f"Missing helper file: {ref}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "stats": {
            "changes": len(changes),
            "files": len(set(c.get("file") for c in changes if c.get("file")))
        }
    }