"""Resolve a yettagam yType to an effective JSON Schema (base ⊕ the type) and validate yObjs.

The repo validates yObjs against the REAL yettagam schema from a local checkout when present and skips
cleanly otherwise (see ../../../tests/test_commit_validates_against_base.py). A concrete inventory type
(`address`, `credential`) inherits `/ytypes/base/`, so a genuine yObj must satisfy BOTH base's required
fields AND the type's own schema. We resolve that by merging `base.schema` with the type's `schema`
(type properties win on conflict; the `required` sets union), then validate with jsonschema.

The checkout location defaults to the same path the rest of the repo uses and is overridable with
`YETTAGAM_CHECKOUT`. `available(name)` is the skip-guard: it is True only when both jsonschema is
importable AND the type resolves from a local checkout, so CI without the schema repo (or without
jsonschema) still passes on the pure structural tests.
"""
from __future__ import annotations

import json
import os

YETTAGAM_ROOT = os.environ.get("YETTAGAM_CHECKOUT", os.path.expanduser("~/Projects/yettagam-net-website"))
_YTYPES = os.path.join(YETTAGAM_ROOT, "ytypes")


def _have_jsonschema() -> bool:
    try:
        import jsonschema  # noqa: F401
        return True
    except Exception:
        return False


def _ytype_path(name: str) -> str:
    return os.path.join(_YTYPES, name, "latest.ytype")


def available(name: str) -> bool:
    """True iff we can validate `name` here: jsonschema importable AND a local checkout resolves it."""
    return _have_jsonschema() and os.path.exists(_ytype_path(name))


def _load(name: str) -> dict:
    with open(_ytype_path(name), encoding="utf-8") as f:
        return json.load(f)


def resolve_schema(name: str) -> dict:
    """`base.schema ⊕ … ⊕ type.schema` — the effective JSON Schema a real `name` yObj must satisfy.

    Walks the FULL `inherits_from` chain (root→…→name), not just one level — e.g. `device → hardware →
    base` — merging properties (descendants win) and unioning the `required` lists."""
    merged: dict = {"type": "object", "properties": {}, "required": []}
    seen: set = set()
    for tname in _chain(name):
        if tname in seen:
            continue
        seen.add(tname)
        schema = _load(tname)["schema"]
        merged["properties"].update(schema.get("properties", {}))
        for req in schema.get("required", []):
            if req not in merged["required"]:
                merged["required"].append(req)
    return merged


def _chain(name: str) -> list:
    """The full inheritance chain ancestors-first then `name` (e.g. base, hardware, device)."""
    out: list = []
    for parent in _load(name).get("inherits_from", []):
        out.extend(_chain(parent.strip("/").split("/")[-1]))
    out.append(name)
    return out


def stamp(name: str, instance: dict) -> dict:
    """Add `ytype_version` (base 4.0.0 / YIP-0026) so a raw builder yObj — never passed through the
    production gate `mnem_core.schema.validate_yobj`, which stamps this automatically — matches what a
    REAL written object carries. Mutates and returns `instance`. Idempotent (no-op if already stamped)."""
    if "ytype_version" not in instance:
        instance["ytype_version"] = _load(name)["$version"]
    return instance


def validate(name: str, instance) -> None:
    """Validate `instance` against the resolved schema. Raises jsonschema.ValidationError on failure."""
    import jsonschema

    jsonschema.validate(instance=instance, schema=resolve_schema(name))


def is_valid(name: str, instance) -> bool:
    import jsonschema

    try:
        validate(name, instance)
        return True
    except jsonschema.ValidationError:
        return False
