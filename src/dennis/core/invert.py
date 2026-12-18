from copy import deepcopy
from .sort import sort_changes
import json
import sys
from .serialize import dump_json
import datetime


def invert_plan(plan: dict) -> dict:

    if not isinstance(plan, dict) or not isinstance(plan.get('meta', {}), dict):
        raise ValueError('Plan and metadata must be objects')
    if not isinstance(plan.get('changes', []), list):
        raise ValueError('Plan changes must be an array')
    if any(not isinstance(change, dict) for change in plan.get('changes', [])):
        raise ValueError('Each plan change must be an object')

    new_plan = {}

    # --------------------------------------
    # meta
    # --------------------------------------

    meta = deepcopy(plan.get("meta", {}))
    meta["generated_at"] = datetime.datetime.utcnow().isoformat() + "Z"
    meta["operation"] = "invert"

    new_plan["meta"] = meta

    # --------------------------------------
    # invert transformations
    # --------------------------------------

    inverted = []

    for c in plan.get("changes", []):
    
        # --------------------------------------
        # Skip helper changes (handled via patches)
        # --------------------------------------
        if c.get("type") == "helper":
            inverted.append({
                "type": "helper_remove",
                "helper_id": c.get("helper_id") or c.get("id"),
                "file": c.get("file"),
                "line": c.get("line"),
                "helper_ref": c.get("helper_ref"),   # ← THIS IS THE FIX
            })
            continue

        if c.get("type", "replace") != "replace":
            raise ValueError(f"Unsupported inversion operation: {c.get('type')}")
        if "original" not in c or "replacement" not in c:
            raise ValueError("Replacement inversion requires original and replacement")
        inv = dict(c)

        inv["original"], inv["replacement"] = c["replacement"], c["original"]

        if "id" in inv:
            inv["id"] = f"{inv['id']}-inv"

        inverted.append(inv)

    new_plan["changes"] = sort_changes(inverted)

    return new_plan

    
def _cmd_invert_generic(path, plan, stdout=False):
    """Generate a deterministic generic recovery plan."""
    import os
    import tempfile
    from pathlib import Path

    from dennis.generic.canonical import canonicalize
    from dennis.generic.invert import invert_generic_plan

    profile = "legacy-json-v1"
    inverse = invert_generic_plan(plan, profile)

    raw = json.dumps(
        inverse,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    canonical = canonicalize(raw, profile)
    del raw

    if stdout:
        sys.stdout.write(canonical.decode("utf-8") + "\n")
        return

    target = Path(path)

    if target.suffix == ".json":
        target = target.with_suffix(".undo.json")
    else:
        target = target.with_name(target.name + ".undo.json")

    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix="." + target.name + ".",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(canonical)
            stream.write(b"\n")
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary, target)

    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()

    print(f"Generated {target}")


def cmd_invert(path, stdout=False):
    try:
        from dennis.generic.canonical import (
            MAX_INPUT_BYTES,
            canonicalize_with_value,
        )

        with open(path, "rb") as f:
            raw = f.read(MAX_INPUT_BYTES + 1)

        plan, canonical = canonicalize_with_value(
            raw, "legacy-json-v1"
        )
        del raw, canonical
        if not isinstance(plan, dict):
            raise ValueError("Plan must be a JSON object")
        if plan.get("schema") == "dennis.generic.plan.v1":
            return _cmd_invert_generic(path, plan, stdout)

        if "schema" in plan:
            raise ValueError("Unsupported plan schema")

        inv = invert_plan(plan)
    except (ValueError, OSError, UnicodeError) as exc:
        raise SystemExit(
            f"[Dennis] Inversion rejected: {exc}. "
            "Generate a new plan using the current version."
        ) from None

    if stdout:
        dump_json(inv, sys.stdout)
    else:
        import os
        import tempfile
        from pathlib import Path

        source = Path(path)
        out = (source.with_suffix(".undo.json") if source.suffix == ".json"
               else source.with_name(source.name + ".undo.json"))
        if out.resolve() == source.resolve() or (out.exists() and os.path.samefile(source, out)):
            raise SystemExit("[Dennis] Inversion rejected: output aliases input")
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=out.parent,
                                             prefix="." + out.name + ".", delete=False) as f:
                temporary = Path(f.name)
                dump_json(inv, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, out)
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink()
        print(f"Generated {out}")
