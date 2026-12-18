"""Deterministic, plan-only inversion of generic operation plans.

Execution, ownership verification and recovery decisions belong
to the consuming application.
"""

import hashlib
import json
from copy import deepcopy

from dennis.generic.canonical import canonicalize_with_value
from dennis.generic.recovery import validate_plan


def _restored_state(state):
    """Describe a restored state without promising historical identity."""
    result = deepcopy(state)
    result.pop("physical_identity", None)
    result.pop("execution_created", None)
    return result


def invert_generic_plan(plan, profile="legacy-json-v1"):
    raw = json.dumps(
        plan,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    plan, canonical = canonicalize_with_value(raw, profile)
    del raw

    identity = {
        "profile": profile,
        "sha256": hashlib.sha256(canonical).hexdigest(),
    }
    del canonical

    validate_plan(plan)

    operations = []
    irreversible = []

    for op in reversed(plan["operations"]):
        kind = op["type"]
        src = op.get("source")
        dst = op.get("destination")

        pre = {
            state["path"]: state
            for state in op["preconditions"]
        }
        post = {
            state["path"]: state
            for state in op["postconditions"]
        }

        inv = {
            "id": op["id"],
            "metadata": deepcopy(op["metadata"]),
        }

        if kind == "MOVE":
            inv.update(
                type="MOVE",
                source=dst,
                destination=src,
                preconditions=deepcopy(op["postconditions"]),
                postconditions=[
                    _restored_state(state)
                    for state in op["preconditions"]
                ],
            )

        elif kind == "COPY":
            inv.update(
                type="DELETE",
                source=dst,
                preconditions=[deepcopy(post[dst])],
                postconditions=[deepcopy(pre[dst])],
            )

        elif kind == "CREATE_DIRECTORY":
            inv.update(
                type="REMOVE_DIRECTORY",
                source=dst,
                preconditions=[deepcopy(post[dst])],
                postconditions=[deepcopy(pre[dst])],
            )

        elif kind == "REMOVE_DIRECTORY":
            inv.update(
                type="CREATE_DIRECTORY",
                destination=src,
                preconditions=[deepcopy(post[src])],
                postconditions=[_restored_state(pre[src])],
            )

        elif kind == "DELETE":
            irreversible.append({
                "original_operation_id": op["id"],
                "reason": "No restoration source in original plan",
                "operation": deepcopy(op),
            })
            continue

        operations.append(inv)

    result = {
        "schema": "dennis.generic.plan.v1",
        "operations": operations,
        "metadata": {
            "operation": "invert",
            "original_plan_identity": identity,
            "original_metadata": deepcopy(plan["metadata"]),
            "irreversible_operations": irreversible,
        },
    }

    validate_plan(result)
    return result
