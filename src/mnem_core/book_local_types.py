"""Book-local yType scoping — the one new primitive for project mode.

A book defines its OWN yTypes in a reserved `/.ytypes/` namespace and resolves them LOCAL-FIRST, then
falls back to the global bundled snapshot. So a book can mint + inherit its own types (`movie_shot`,
`edition`, …) — inheriting global OR other local types — without touching the shared schema. Local types
never collide across books (they live in each book's tree) and never enter the global snapshot.

`inherits_from` uses the meta-schema-valid `/ytypes/<name>/` form; resolution is by name, local-first, so a
local type shadows a global of the same name. Wire `book_local_resolver(book, key=…)` into
`schema.resolve_schema`/`validate_yobj` as `load=…`.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Callable, Optional

from .navigate import NotInTree
from .schema import _load, ytype_name

LOCAL_TYPES_PREFIX = "/.ytypes/"

_log = logging.getLogger(__name__)

# The verdicts `local_type_state` can return — what registering a type doc into a book should DO.
TYPE_ABSENT = "absent"    # the book has no copy       -> file it
TYPE_STALE = "stale"      # the book's copy is OLDER   -> supersede it (an UPGRADE)
TYPE_CURRENT = "current"  # same $version              -> nothing to do
TYPE_AHEAD = "ahead"      # the book's copy is NEWER   -> leave it alone (see `local_type_state`)
# SUPERSEDES the original four-verdict model: STALE/AHEAD both assume the version gap is ADDITIVE (a MINOR
# bump — the newer doc is a superset, so upgrading up OR proceeding read-only down is safe). That assumption
# breaks across a MAJOR boundary, which is explicitly NON-additive (property REMOVAL — the removal
# `book_registration`'s own description schedules for Phase 4). So a MAJOR gap is NOT folded into STALE
# (auto-upgrade would STRIP properties the book's existing records validate against) NOR into AHEAD (the
# newer major is not a guaranteed superset); it gets its OWN verdict and NO auto-reconcile in either
# direction — leave the book's copy untouched, warn loudly, and defer to an explicit (Phase-4) migration.
TYPE_MAJOR_MISMATCH = "major_mismatch"  # $version differs in MAJOR (either way) -> non-additive; hands off


def local_type_path(name: str) -> str:
    return f"{LOCAL_TYPES_PREFIX}{ytype_name(name)}.ytype"


def _semver(raw: Any) -> tuple:
    """`"1.2.3"` -> `(1, 2, 3)` for ordering. A missing/unparseable `$version` sorts as `(0, 0, 0)` — the
    OLDEST possible, so a book carrying a pre-versioning doc is treated as stale and gets upgraded (which
    is exactly the older `book_registration` docs in the field)."""
    parts: list = []
    for chunk in str(raw or "").split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            parts.append(0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _version_declared(raw: Any) -> bool:
    """True iff `raw` is a DECLARED, PARSEABLE `$version` — i.e. `_semver` reads it FAITHFULLY rather than
    silently substituting 0 for a component it cannot parse.

    This is the gate the MAJOR verdict needs, and it must test PARSEABILITY, not mere non-emptiness (gate
    review finding F4). `_semver`'s contract is that a missing **or unparseable** `$version` sorts as the OLDEST
    possible, so a book carrying a pre-versioning (or malformed) doc is treated as STALE and gets upgraded.
    A non-emptiness gate breaks that: a stored `"v1.1.0"` is non-blank but `_semver`s to `(0, 1, 0)`, whose
    major (0) differs from ours (1) — so it would return `TYPE_MAJOR_MISMATCH` and be pinned there FOREVER
    (hands-off in both directions, and per `Databook.file_record` the next record write then hard-fails)
    where the pre-MAJOR-verdict behaviour correctly UPGRADED it. Parseability keeps the two in agreement:
    only two genuinely-declared versions can differ in MAJOR."""
    text = str(raw or "").strip()
    if not text:
        return False
    for chunk in text.split("."):
        try:
            int(chunk)
        except ValueError:
            return False
    return True


def read_local_type(book: Any, name: str, *, key: bytes) -> Optional[dict]:
    """The book's OWN copy of a local type doc, or None when it holds none. Reads the book's tree only —
    never the global bundle (`book_local_resolver`'s fallback), because the question here is what THIS
    book's `/.ytypes/` namespace says, which is what `file_record`'s strict validation resolves against."""
    try:
        raw = book.retrieve(local_type_path(name), key=key)
    except NotInTree:
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):   # a corrupt/unreadable doc is as good as absent — re-file over it
        return None


def local_type_state(book: Any, type_doc: dict, *, key: bytes) -> str:
    """Compare `type_doc`'s `$version` with the book's OWN copy and say what registration should do —
    `TYPE_ABSENT` / `TYPE_STALE` / `TYPE_CURRENT` / `TYPE_AHEAD`.

    THIS IS THE FIX FOR IF-ABSENT-ONLY REGISTRATION. Every book-local type used to be registered with
    `try: resolve(...) except NotInTree: define(...)`, so a book that already held v1 NEVER learned a new
    field — and `Databook.file_record` validates `strict=True` (`additionalProperties: False`) against the
    BOOK's copy, so the first record carrying the new field is REJECTED on every pre-existing ledger. That
    bit `book_registration.origin_request` and was queued to bite `keygrants.purpose`. Bump a
    type doc's `$version` when you add a field and registration upgrades the book's copy in place.

    A book whose copy is NEWER than ours is left ALONE (`TYPE_AHEAD`), never downgraded, and does not
    raise. Two reasons: (a) writing our older doc back would strip properties that the newer code's
    already-filed records depend on, so a "downgrade" silently invalidates real data; (b) refusing
    outright would hard-break exactly the deployments that are AHEAD of this build — the same live-break
    shape this mechanism exists to prevent, just pointed the other way. Type-doc evolution here is
    additive (new optional properties), so the newer doc is a superset and our own records still validate
    against it; proceeding read-only is both safe and the only option that keeps a mixed-version fleet
    working. It logs a warning so the drift is visible.

    SUPERSEDES the plain three-way tuple comparison: STALE/AHEAD are only sound when the gap is
    ADDITIVE (a MINOR/PATCH bump — the newer doc is a superset). A MAJOR difference is by definition
    non-additive (property REMOVAL is scheduled behind a MAJOR bump), so it is caught BEFORE STALE/AHEAD
    and returned as `TYPE_MAJOR_MISMATCH` in EITHER direction — auto-upgrading over the book's copy could
    strip properties its filed records validate against, and treating a newer-major book as an additive
    superset is unfounded. Callers must NOT auto-reconcile a `TYPE_MAJOR_MISMATCH`; they leave the book's
    copy alone (as with AHEAD) and defer to an explicit migration.

    BEHAVIOUR CHANGE THE MAJOR VERDICT BUYS, SAID OUT LOUD: on a MAJOR-STALE book (ours the newer major) the
    pre-verdict code returned `TYPE_STALE` and SELF-HEALED — it overwrote the book's copy, after which the
    record write validated fine. Now the register step is a no-op and the caller proceeds straight to
    `validate_yobj(..., load=book_local_resolver(...))` (`Databook.file_record`; `keygrants._ensure_type`'s
    caller), which **RAISES** `YObjValidationError` against the book's own older copy. That is the intent —
    a non-additive gap must not be papered over silently — but note it converts a silent heal into a HARD
    WRITE FAILURE: the operator gets the loud log line AND a failed write, rather than a quiet strip."""
    name = type_doc.get("name")
    if not name:
        raise ValueError("local type doc has no name")
    theirs = read_local_type(book, name, key=key)
    if theirs is None:
        return TYPE_ABSENT
    ours_raw, theirs_raw = type_doc.get("$version"), theirs.get("$version")
    ours_v, theirs_v = _semver(ours_raw), _semver(theirs_raw)
    if theirs_v == ours_v:
        return TYPE_CURRENT
    # A MISSING/blank/UNPARSEABLE `$version` on either side is NOT a MAJOR mismatch — it is a pre-versioning
    # (or malformed) doc, which `_semver` sorts as the OLDEST (0,0,0) so it UPGRADES (STALE), never a
    # hands-off `TYPE_MAJOR_MISMATCH`. The MAJOR verdict is only for two DECLARED, PARSEABLE versions whose
    # major components genuinely differ — gating on non-emptiness alone would pin a stored `"v1.1.0"` at
    # MAJOR_MISMATCH forever (see `_version_declared`).
    both_versioned = _version_declared(ours_raw) and _version_declared(theirs_raw)
    if both_versioned and theirs_v[0] != ours_v[0]:
        # A MAJOR gap (either direction) is non-additive — do not fold it into STALE (would strip) or AHEAD
        # (not a guaranteed superset). Hand off with a loud, distinct signal. SCOPE OF THE HANDS-OFF (gate
        # review finding F5 — the earlier "no auto-write in any caller" overstated it): every caller that ASKS this
        # function honours it (`Databook.define_type(if_absent=True)`, `keygrants._ensure_type`,
        # `app_install._ensure_local_type`), but `define_type(if_absent=False)` never consults it at all — so
        # the ~22 `_define_record_type` callers plus `commission.py`'s cloudrun define and `stack.py`'s
        # `define_local_type` still supersede VERSION-BLIND across a MAJOR boundary, including a DOWNGRADE
        # when an `ops/` script re-defines a type on a book that is ahead. That is what `if_absent=False`
        # means ("a deliberate re-definition"); tightening it into a downgrade REFUSAL is a separate,
        # behaviour-changing decision, deliberately not taken here.
        _log.warning(
            "book-local yType %r: book's copy is at $version %s, this build ships %s — a MAJOR difference "
            "(non-additive). NOT auto-reconciling in either direction (an upgrade could strip properties "
            "the book's records depend on; a newer major is not a guaranteed superset). Leaving the book's "
            "copy in place; an explicit migration must reconcile it.",
            name, theirs.get("$version"), type_doc.get("$version"))
        return TYPE_MAJOR_MISMATCH
    if theirs_v < ours_v:
        return TYPE_STALE
    _log.warning(
        "book-local yType %r in this book is at $version %s, NEWER than this build's %s — leaving the "
        "book's copy in place (never downgrade a type doc; records filed by the newer build depend on it)",
        name, theirs.get("$version"), type_doc.get("$version"))
    return TYPE_AHEAD


def define_local_type(book: Any, type_doc: dict, *, key: bytes, signer: Any,
                      file_arikuri: bool = True) -> str:
    """File a book-local yType definition into the book's `/.ytypes/` namespace. Returns the leaf kuri.

    `type_doc` must carry `name`, `inherits_from` (the meta-schema `/ytypes/<name>/` form; may reference a
    local OR global parent), and `schema`. It is stored as a sealed leaf like any other; resolution reads
    it back local-first. `file_arikuri=False` defers the chain placement — kilai's anchored `vcs_init`:
    the sealed leaf's kuri rides that ONE op commit's arikuri loop instead of being filed here."""
    name = type_doc.get("name")
    if not name:
        raise ValueError("local type doc has no name")
    if "schema" not in type_doc:
        raise ValueError(f"local type {name!r} has no schema")
    if not type_doc.get("inherits_from"):
        raise ValueError(f"local type {name!r} must inherit_from a parent (ultimately /ytypes/base/)")
    return book.file(local_type_path(name), json.dumps(type_doc).encode("utf-8"),
                     key=key, signer=signer, ytype="/ytypes/ytype/", file_arikuri=file_arikuri)


def book_local_resolver(book: Any, *, key: bytes) -> Callable[[str], dict]:
    """A `load` (name -> type-doc) that reads the book's `/.ytypes/<name>.ytype` first, then falls back to
    the global bundle. Pass to `schema.resolve_schema(..., load=…)` / `validate_yobj(..., load=…)`."""

    def load(name: str) -> dict:
        try:
            raw = book.retrieve(local_type_path(name), key=key)
        except NotInTree:
            return _load(ytype_name(name))  # global fallback (raises FileNotFoundError if neither)
        return json.loads(raw)

    return load
