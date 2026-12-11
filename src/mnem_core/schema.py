"""The validation gate — `validate_yobj(yobj)` (book-agnostic; every book's yObjs pass through here).

Resolves a yObj's ytype to its effective JSON Schema (`base ⊕ … ⊕ type` over the FULL inheritance chain)
from the IN-REPO bundled yettagam snapshot (`schemas/yettagam/`, refreshed by `ops/mirror-schema.py`), so
validation works in production with no yettagam checkout — the gap that let the uuid-less root and the
hand-rolled service/device yObjs through. Always enforces the embedded invariants (closed edge predicates);
adds full jsonschema validation when jsonschema is importable, else a structural required-field check (so it
NEVER silently passes everything). Pair with `content.factory.make_yobj` for create→validate in one place.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache

from .predicates import validate_graph_predicates

_BUNDLE = os.path.join(os.path.dirname(__file__), "schemas", "yettagam")


class YObjValidationError(ValueError):
    """A yObj failed the validation gate (bad predicate, missing required field, or schema violation)."""


def ytype_name(ytype: str) -> str:
    """`/ytypes/service/` -> `service`."""
    return (ytype or "").strip("/").split("/")[-1]


def _bundle_path(name: str) -> str:
    return os.path.join(_BUNDLE, f"{name}.ytype")


def available(name: str) -> bool:
    """True iff `name` resolves from the bundled snapshot (so it can be schema-validated here)."""
    return os.path.exists(_bundle_path(name))


@lru_cache(maxsize=None)
def _load(name: str) -> dict:
    """Load a type doc from the bundled snapshot (the default loader)."""
    with open(_bundle_path(name), encoding="utf-8") as f:
        return json.load(f)


# A `load` is `name -> type-doc`. The default reads the in-repo bundle; a BOOK-LOCAL loader
# (content.book_local_types.book_local_resolver) reads a book's /.ytypes/ first, then falls back
# to the bundle — so a book can define + inherit its own types without touching the global snapshot.
def _chain(name: str, load=_load, _seen: "tuple" = ()) -> list:
    """The full inheritance chain ancestors-first then `name` (e.g. base, hardware, device).

    `_seen` is the ancestry being walked, and a repeat in it is an INHERITANCE CYCLE — refused here rather
    than left to blow the Python stack. `_resolve`'s own `seen` set cannot catch this: it dedupes what
    `_chain` RETURNS, so it runs only after the recursion has already terminated. A cycle is unreachable in
    the bundled snapshot (curated, acyclic) but reachable through a BOOK-LOCAL `load`: a book's
    `/.ytypes/<name>.ytype` is written by whoever holds the seat, so a self- or mutually-inheriting type doc
    is ordinary untrusted input the moment a write path validates against it."""
    if name in _seen:
        raise YObjValidationError(
            f"inheritance cycle in ytype {name!r}: {' -> '.join(_seen + (name,))} — a type cannot inherit "
            f"from itself, directly or through its ancestors")
    out: list = []
    for parent in load(name).get("inherits_from", []):
        out.extend(_chain(ytype_name(parent), load, _seen + (name,)))
    out.append(name)
    return out


def ytype_ref(ytype: str) -> str:
    """A ytype in its REF form, ``/ytypes/<name>/`` — the spelling `ancestry` emits, and so the one a
    fact-bearing leaf is filed under. ``"dbnote"``, ``"/ytypes/dbnote"`` → ``"/ytypes/dbnote/"``."""
    return f"/ytypes/{ytype_name(ytype)}/"


def ancestry(ytype: str, load=None) -> list:
    """The ytype and every ancestor it inherits from, NEAREST FIRST, as ``/ytypes/<name>/`` strings —
    e.g. ``["/ytypes/image/", "/ytypes/imedia/", "/ytypes/ibase/", "/ytypes/base/"]``.

    It is `_chain` reversed: the same walk (and the same cycle refusal) `resolve_schema` merges over, so
    the list names exactly the types a record validated against, in the reverse of the merge order.
    Deduplicated on first appearance in that merge order, so a diamond (two parents sharing an ancestor)
    names the shared ancestor once, after both parents.

    What a writer records in the record's folder entry (`cascade.Leaf.ytypes`): the index cannot read a
    book-local type doc (sealed in `/.ytypes/`), so the writer that just resolved the chain to validate
    the record is the one party that can state it. `load` is the resolver that validation used (a
    book-local one, or the bundle when None). Raises whatever the resolver raises for an unknown type."""
    load = load or _load
    merged: list = []
    for tname in _chain(ytype_name(ytype), load):
        if tname not in merged:
            merged.append(tname)
    return [f"/ytypes/{n}/" for n in reversed(merged)]


def _resolve(name: str, load) -> dict:
    """`base ⊕ … ⊕ type` over the FULL inheritance chain (descendants win on a property; `required`
    lists union), resolving each node via `load`."""
    merged: dict = {"type": "object", "properties": {}, "required": []}
    seen: set = set()
    for tname in _chain(name, load):
        if tname in seen:
            continue
        seen.add(tname)
        schema = load(tname).get("schema", {})
        merged["properties"].update(schema.get("properties", {}))
        for req in schema.get("required", []):
            if req not in merged["required"]:
                merged["required"].append(req)
    return merged


@lru_cache(maxsize=None)
def _resolve_bundle(name: str) -> dict:
    return _resolve(name, _load)


def resolve_schema(name: str, *, load=None) -> dict:
    """The effective JSON Schema a real `name` yObj must satisfy. With no `load`, resolves from the
    bundle (cached — the hot path). With a custom `load` (e.g. a book-local resolver), resolves
    against that loader (uncached — per-book)."""
    return _resolve_bundle(name) if load is None else _resolve(name, load)


def _variant(schema: dict, *, strict: bool, grandfather: bool) -> dict:
    """The effective schema a single `validate_yobj` call checks against: the resolved schema, plus the
    two per-call modifications. ONE definition, used by the cached and the uncached path alike, so the
    compiled validator can never be built from a different schema than the one a cache-miss would use."""
    if strict:
        # don't mutate the lru_cached schema; close only the TOP level (nested objects keep their own rule)
        schema = {**schema, "additionalProperties": False}
    if grandfather:
        # an already-sealed pre-4.0.0 leaf can never be retroactively stamped
        schema = {**schema, "required": [r for r in schema["required"] if r != "ytype_version"]}
    return schema


@lru_cache(maxsize=None)
def _bundle_validator(name: str, strict: bool, grandfather: bool):
    """The COMPILED jsonschema validator for one bundled ytype's effective schema — built ONCE per
    (ytype, strict, grandfather), which is the whole optimization.

    `jsonschema.validate(instance, schema)` re-runs `cls.check_schema(schema)` — validating the SCHEMA
    against the JSON-Schema META-schema — on every single call, and then compiles a fresh validator.
    That is not a per-instance cost, it is a fixed ~4.6 ms per call that dwarfs checking the instance,
    and the cascade pays it for EVERY folder yObj it builds (`content.tree.build_list_yobj`), which made
    schema validation ~96% of all cascade CPU and a full `TreeBook._recascade` at 100k members a
    ~13-minute job. Nothing about it varies per yObj, so nothing about it needs repeating.

    Only the BUNDLE path is cached: `resolve_schema(name)` with no `load` returns the same lru_cached
    dict every time, so `name` is a sound cache key. A call with a custom `load` (a book-local resolver)
    resolves a per-book schema that this key cannot name, and takes the uncached path instead.

    This is a pure caching change. It reproduces `jsonschema.validate`'s own sequence — `validator_for`,
    `check_schema`, `cls(schema)`, then `best_match(iter_errors(...))` (validate raises the BEST match,
    not the first, so the raised error's `.message` is unchanged too). `lru_cache` does not memoize
    exceptions, so a genuinely malformed bundled schema still raises `SchemaError` on every call."""
    import jsonschema

    schema = _variant(_resolve_bundle(name), strict=strict, grandfather=grandfather)
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def clear_schema_caches() -> None:
    """Drop EVERY memo derived from the bundled ytypes — the raw loads, the resolved schemas, AND the
    compiled validators. Call this, never `_load.cache_clear()` alone.

    There is no in-process bundle refresh in the repo today, so nothing calls this yet. It exists because
    the day one is added, clearing only `_load` would leave `_bundle_validator` serving a validator compiled
    from the PRE-refresh schema — a silently stale write gate, which is worse than no refresh at all. The
    coupling belongs here, next to the caches, rather than in the memory of whoever adds the refresher."""
    _load.cache_clear()
    _resolve_bundle.cache_clear()
    _bundle_validator.cache_clear()


def _resolvable(name: str, load) -> bool:
    try:
        load(name)
        return True
    except (FileNotFoundError, KeyError, ValueError):
        return False


def validate_yobj(yobj: dict, *, require_schema: bool = False, strict: bool = False, load=None,
                  stamp: bool = True) -> None:
    """Validate a yObj before it is sealed. ALWAYS enforces closed edge predicates; validates against the
    resolved (bundled) schema for its ytype. Raises `YObjValidationError` on any failure.

    If the ytype isn't in the bundle: raises when `require_schema=True`, else returns after the predicate
    check (an unknown/experimental type can't be schema-checked, but its edges still are). If jsonschema
    isn't importable, falls back to a required-field presence check (never a silent full pass).

    `strict=True` closes the TOP-LEVEL shape (`additionalProperties: false`) so a typo'd or stray field is
    rejected rather than silently sealed into an immutable yObj — the write-path safety net. It is top-level
    ONLY by design: nested objects keep their own schema (e.g. a media leaf's open `extracted_metadata`
    stays extensible). Strict closes only what it can: an experimental/unbundled ytype has nothing to close
    against, so it stays lenient there (predicate check only) unless `require_schema=True` is ALSO set.

    `stamp=True` (default) MUTATES `yobj` in place before checking it: fills `ytype_version` from the
    resolved leaf type's own `$version` (base 4.0.0, YIP-0026), and `ytype_uri` (the canonical versioned
    permalink) when the resolved LEAF type IS the global bundle type of that name — never for a book-local
    type (which has no permalink), INCLUDING a book-local type that shadows a bundled name (see the leaf-
    identity check below). Because this runs BEFORE the required-fields check, every fresh write that reaches this
    gate ends up version-stamped automatically; the field can't be silently skipped the way a per-builder
    stamp could be. Pass `stamp=False` to RE-validate a yObj that was already sealed before base 4.0.0
    (e.g. `physical.integrity.book_integrity`'s founding-ceremony audit of existing book content) — it
    neither mutates nor requires `ytype_version`, since an already-immutable pre-4.0.0 leaf can never be
    retroactively stamped."""
    validate_graph_predicates(yobj)   # embedded invariant — always; raises UnknownPredicate (a ValueError)

    ytype = yobj.get("ytype")
    if not ytype:
        raise YObjValidationError("yObj has no `ytype`")
    name = ytype_name(ytype)
    load_fn = load or _load
    if not _resolvable(name, load_fn):
        if require_schema:
            raise YObjValidationError(f"no schema for ytype {ytype!r}; "
                                      f"run ops/mirror-schema.py, define it locally, or check the ytype")
        return
    type_doc = load_fn(name)
    # An ABSTRACT type (`kind: abstract` — base, media, hardware, ibase, imedia, …) exists ONLY to be
    # inherited; it is not instantiable. A yObj's OWN ytype must be concrete — enforced unconditionally
    # (independent of `strict`), since instantiating an abstract type is never valid. This is the gap that
    # let the commit yObj masquerade as `/ytypes/base/`. (Ancestors in the chain are abstract by design —
    # only the leaf type is checked.)
    if type_doc.get("kind") == "abstract":
        raise YObjValidationError(
            f"ytype {ytype!r} is ABSTRACT (kind=abstract) — abstract types exist only to be inherited and "
            f"cannot be instantiated; a yObj must declare a concrete subtype")
    if stamp:
        if "ytype_version" not in yobj and "$version" in type_doc:
            yobj["ytype_version"] = type_doc["$version"]
        # `ytype_uri` is a GLOBAL permalink — stamp it only when the resolved LEAF type is the bundle type
        # of that name, NOT merely when a bundle type of the name exists. A `load` (e.g. a book-local
        # resolver) can SHADOW a bundled name with a book-local type: stamping then would mint a permalink
        # (`…/ytypes/{name}/{local_version}/{name}.ytype`) that resolves to the WRONG (global) schema. The
        # value-equality check `type_doc == _load(name)` holds for a real global type (identical cached
        # doc) AND for a local loader's bundle fallback (same doc), but fails for a local shadow — so a
        # shadow's leaf is left with no `ytype_uri` (it has no global permalink), exactly as intended.
        if ("ytype_uri" not in yobj and available(name) and "$version" in type_doc
                and type_doc == _load(name)):
            yobj["ytype_uri"] = f"https://yettagam.net/ytypes/{name}/{type_doc['$version']}/{name}.ytype"
    resolved = resolve_schema(name, load=load)
    grandfather = not stamp and "ytype_version" in resolved.get("required", [])
    schema = _variant(resolved, strict=strict, grandfather=grandfather)

    try:
        import jsonschema
    except Exception:  # noqa: BLE001 — degrade to a presence check, never a silent pass
        missing = [r for r in schema.get("required", []) if r not in yobj]
        if missing:
            raise YObjValidationError(f"{name}: missing required field(s) {missing} "
                                      f"(jsonschema not installed — structural check only)")
        return

    # `jsonschema.validate(instance, schema)`, minus the per-call `check_schema` + validator compile it
    # repeats for a schema that never changes — see `_bundle_validator`. A book-local `load` resolves a
    # schema no cache key can name, so it takes the same steps inline, exactly as before.
    if load is None:
        validator = _bundle_validator(name, strict, grandfather)
    else:
        cls = jsonschema.validators.validator_for(schema)
        cls.check_schema(schema)
        validator = cls(schema)
    error = jsonschema.exceptions.best_match(validator.iter_errors(yobj))
    if error is not None:
        raise YObjValidationError(f"{name}: {error.message}") from error


def validate_yobj_strict(yobj: dict, *, load=None, stamp: bool = True) -> None:
    """THE forward-facing gate — `validate_yobj` with both safety rails ON and no way to switch them off.

    Equivalent to `validate_yobj(yobj, require_schema=True, strict=True, ...)`, which closes the two
    silent-pass holes in the lax defaults:

      · `require_schema=True` — an UNRESOLVABLE ytype RAISES instead of returning after the
        predicate-only check (`validate_yobj` line ~127). This is what makes "every yObj's yType is
        DEFINED (globally bundled or book-local)" an enforced condition rather than a hope.
      · `strict=True` — the TOP LEVEL is closed, so a typo'd or stray field is rejected instead of being
        sealed into an immutable, content-addressed leaf forever.

    Note the two flags are NOT independent: `strict=True` alone is a no-op for an unbundled ytype (there
    is nothing to close against), so the pair must travel together. Passing them together is the whole
    reason this function exists — a call site cannot get one without the other.

    **New write paths MUST call this, not `validate_yobj`.** The lax defaults on `validate_yobj` remain
    only so pre-existing call sites keep working while they are migrated one at a time; see
    `ops/strict-validation-ledger.py` for the outstanding queue and the ratchet that stops the count
    going back up.

    `stamp=False` is still available for the one legitimate case — RE-validating a leaf that was sealed
    before base 4.0.0 and so can never be retroactively stamped (`physical.integrity.book_integrity`'s
    audit of existing book content).

    Some call sites legitimately want `require_schema` WITHOUT `strict` — a leaf whose top level is
    deliberately open so it can carry extra descriptive fields (`content.leaf`). Those are not failures to
    migrate: mark them at the call site with a `# strict-exempt: <reason>` pragma and the ledger will
    account for them instead of queueing them.
    """
    validate_yobj(yobj, require_schema=True, strict=True, load=load, stamp=stamp)
