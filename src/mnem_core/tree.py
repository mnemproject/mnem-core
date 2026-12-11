"""The tree model: content is organized as a tree of ``/ytypes/list/`` yObjs (the reference mnem app's design),
the operator-chosen replacement for a flat path→kuri index.

A folder is a ``/ytypes/list/`` yObj whose ``items`` reference its children — subfolders (themselves
list yObjs) and files — each carrying the child's ``kuri`` (its content address). The folder's OWN
kuri is ``blake3://<hex>`` of its canonical JSON, so embedding child kuris makes the folder hash a
pure function of its whole subtree: change a leaf and the change cascades up to a single ``root_kuri``
(the whole-book version). Listing then reads one folder yObj (its direct children) — O(folder), not
O(book) — so it scales where enumerating a channel's arikuris does not.

This module is the *atom*: build a schema-correct list yObj and compute its kuri. The bottom-up
cascade over a whole tree, storing yObjs content-addressed, and anchoring the root_kuri on-chain are
later slices (T2+). Canonical JSON + kuri formatting match the reference mnem app (``content_hash.py``) so the two
systems hash a yObj identically.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Iterable
from uuid import UUID, uuid5

KURI_SCHEME = "blake3"
LIST_YTYPE = "/ytypes/list/"
# `/ytypes/list/` inherits base, which REQUIRES uuid — so a folder yObj must carry one (a real
# browse caught its absence). Deterministic uuid5 of the folder label keeps the bytes reproducible.
_LIST_UUID_NAMESPACE = UUID("4c0f9d2a-6b18-4e3a-9f55-1d2c3b4a5e6f")

# Required fields of the yettagam /ytypes/list/ 1.0.0 schema — asserted by the builder's tests.
LIST_REQUIRED = ("ytype", "ytype_label", "name", "label", "description", "uuid", "items")
ITEM_REQUIRED = ("yobj_name", "ytype", "ytype_name", "ytype_label", "yobj", "yobj_label")

_NAME_RE = re.compile(r"[^A-Za-z0-9_]+")


def canonical_json(obj) -> str:
    """The one canonical JSON serialization — sorted keys, no whitespace — the exact bytes a yObj is
    hashed over and stored as, so a kuri always addresses the bytes the server serves. Byte-identical
    to the reference mnem app's ``canonical_json``."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def yobj_kuri(yobj) -> str:
    """The content address of a yObj: ``blake3://<hex>`` of its canonical JSON."""
    import blake3  # lazy: keep the dep off non-hashing import paths

    digest = blake3.blake3(canonical_json(yobj).encode("utf-8")).hexdigest()
    return f"{KURI_SCHEME}://{digest}"


def _ytype_name(ytype: str) -> str:
    return ytype.strip("/").split("/")[-1] or "yobj"


def _safe_name(label: str) -> str:
    """A schema-valid ``name`` (``^[a-zA-Z0-9_-]+$``) derived from a folder label's last segment."""
    seg = label.rstrip("/").split("/")[-1]
    return _NAME_RE.sub("_", seg).strip("_") or "root"


_EDGE_TARGET_RE = re.compile(r"^hmac:[0-9a-f]{64}$")


def norm_ytypes(value) -> "tuple | None":
    """A leaf's type ancestry in its one in-memory form: a tuple of ytype strings, or None (UNKNOWN —
    the leaf was placed by a writer that did not resolve its chain, or predates the field).

    Only a list/tuple is an ancestry. A bare string is NOT one (iterating it would split it into
    characters and write them as ytypes), so it reads as unknown; a non-string member raises."""
    if value is None or isinstance(value, (str, bytes)):
        return None
    out = tuple(value)
    if not all(isinstance(t, str) and t for t in out):
        raise ValueError(f"an ancestry is a list of ytype refs, got {value!r}")
    return out


def norm_graph(value) -> "tuple | None":
    """A leaf's edges in their one in-memory form: a SORTED, deduplicated tuple of ``(predicate, target)``
    pairs, or None (UNKNOWN). Accepts the JSON form (``[{"predicate", "target"}]``, as a folder entry and an
    action row carry it) or 2-item pairs; anything else in the list (a string, a 3-tuple) is not an edge
    and is skipped. Sorting HERE is what makes two cascades of the same record give the same folder bytes
    whichever order its edges were listed in. `()` is KNOWN-EMPTY, not unknown.

    **A TARGET MUST BE A KEYED HASH** (`predicates.edge_target_hash`: ``hmac:<64 hex>``), and anything else
    RAISES. The folder entry is plaintext, and an edge's object is whatever a record says — another book's
    URI, a hostname, free text — so this is the last line between a writer that forgot to hash and a leak
    sealed into the tree forever. A string cannot be a pair here either: a 2-character string would
    otherwise unpack as one."""
    if value is None or isinstance(value, (str, bytes)):
        return None
    pairs = set()
    for e in value:
        if isinstance(e, dict):
            p, t = e.get("predicate"), e.get("target")
        elif isinstance(e, (tuple, list)) and len(e) == 2:
            p, t = e
        else:
            continue
        if not isinstance(p, str) or not p:
            continue
        if not isinstance(t, str) or not _EDGE_TARGET_RE.match(t):
            raise ValueError(f"edge target {t!r} is not a keyed hash (`predicates.edge_target_hash`): a "
                             f"plaintext target in a folder entry would publish what the record seals")
        pairs.add((p, t))
    return tuple(sorted(pairs))


@dataclass(frozen=True)
class Entry:
    """A child reference in a folder listing: a subfolder (another list yObj) or a file/leaf.

    ``kuri`` is the child's content address (``blake3://<hex>``); ``None`` when not yet computed (a
    fresh subfolder before its own cascade) — then the item omits ``kuri`` rather than carry a null."""

    name: str
    ytype: str
    yobj: str
    kuri: str | None = None
    label: str | None = None
    size: int | None = None   # the leaf's logical (plaintext) byte size; carried so the book total is
    #                           computable from the tree alone (recoverable after a load). None on folders.
    leaf_count: int | None = None   # a SUBFOLDER's subtree leaf total (`/ytypes/list/` 2.1.0). None means
    #                                 UNKNOWN on a folder entry, and nothing at all on a leaf entry (a leaf
    #                                 counts as 1 and never carries the field) — `ytype` tells them apart.
    ytypes: tuple | None = None     # a RECORD leaf's ytype then every ancestor (IX1a entry facts). None =
    #                                 unknown → the item omits it. Never on a folder entry.
    graph: tuple | None = None      # a RECORD leaf's edges as sorted ((predicate, hmac target), …); None =
    #                                 unknown → omitted, `()` = known none → `"graph": []`. Never on a folder.


def list_item(entry: Entry, order: int) -> dict:
    """One ``items[]`` entry of a list yObj — the child's reference plus (when known) its kuri."""
    name = _NAME_RE.sub("_", entry.name).strip("_") or "item"
    ytn = _ytype_name(entry.ytype)
    item = {
        "yobj_name": name,
        "ytype": entry.ytype,
        "ytype_name": ytn,
        "ytype_label": ytn.title(),
        "yobj": entry.yobj,
        "yobj_label": entry.label or entry.yobj,
        "order": order,
    }
    if entry.kuri:
        item["kuri"] = entry.kuri  # the Merkle link: child content address embedded in the parent
    if entry.size is not None:
        item["size"] = entry.size  # leaf logical bytes — makes the book's total a function of the tree
    if entry.ytype == LIST_YTYPE and entry.leaf_count is not None:
        # A SUBFOLDER's subtree leaf total, copied verbatim so a parent can be refolded without reading
        # its children — the same reason `kuri` is embedded here. Omitted when unknown; absence never
        # means zero (see `fold_leaf_count`).
        #
        # The `ytype` guard keeps the field OFF leaf entries, where it would be meaningless noise in the
        # bytes. It is not load-bearing for the count: an earlier version of this comment claimed a stray
        # `leaf_count` on a leaf "would silently replace that 1", and that is FALSE — `fold_leaf_count`
        # branches on `ytype`, not on the field's presence, so the `else` adds a literal 1 and never reads
        # it. Removing this guard leaves every content test green. Kept for the bytes, not for the fold.
        item["leaf_count"] = entry.leaf_count
    if entry.ytype != LIST_YTYPE:
        # THE ENTRY FACTS: a validated record's type ancestry and edges, in plaintext beside its
        # kuri, so a keyless reader of the tree (the index) learns what a SEALED leaf is and what it points
        # at without its key. Emitted only when the writer knew them — absent is UNKNOWN (every entry
        # written before the fields, and every media/raw leaf), and the bytes of such an entry are exactly
        # what they were before. `/ytypes/list/` 2.1.0 leaves its items open, so both validate as extras.
        if entry.ytypes is not None:
            item["ytypes"] = list(entry.ytypes)
        if entry.graph is not None:
            item["graph"] = [{"predicate": p, "target": t} for p, t in entry.graph]
    return item


def fold_leaf_count(entries: Iterable[Entry]) -> int | None:
    """The `/ytypes/list/` 2.1.0 fold: how many NON-FOLDER yObjs lie beneath a folder with these children.

    A folder is not a leaf, so it contributes nothing for itself and contributes its own subtree total —
    which makes the number TRANSPARENT to sharding: re-shard a folder (change the style, the width, the
    depth) and this total is unchanged, because no intermediate folder was ever counted. A direct-child
    count would move. That invariance is the whole reason the quantity is leaves rather than items.

    A pure function of the entries in hand, so a rebuild computes it with NO extra reads — it rides the
    rail that already carries sibling kuris verbatim. RECOMPUTED, never incremented: a removal needs no
    special case and a wrong value self-heals the next time the folder is touched. It is a materialized
    fold, not a counter.

    Returns None for UNKNOWN, which is ABSORBING: one unaccounted subfolder makes the whole total
    unknown. Absent must never read as zero — every folder written before 2.1.0 omits the field, and
    treating that as 0 yields an undercount indistinguishable from a correct answer."""
    total = 0
    for e in entries:
        if e.ytype == LIST_YTYPE:
            if e.leaf_count is None:
                return None                 # an unaccounted subfolder — unknown, and it propagates
            total += e.leaf_count
        else:
            total += 1                      # a leaf: exactly one, whatever its ytype or size
    return total


def build_list_yobj(folder_label: str, entries: Iterable[Entry]) -> dict:
    """Build a schema-correct ``/ytypes/list/`` yObj for a folder from its child entries.

    Items are emitted in the given order with a stable ``order`` index; the caller pre-sorts entries
    (e.g. subfolders then files, each by name) so the folder hash is deterministic. The cascade slice
    supplies that canonical ordering when it assembles the tree."""
    # MATERIALIZE. `entries` is an Iterable and is consumed TWICE below — once building `items`, once
    # folding. Given a generator, the fold would see an exhausted iterator and return 0 rather than None,
    # and `build_list_yobj` would write that as a real, KNOWN count of zero on a folder that is not empty.
    # That is the one place this design's forbidden outcome (absent-read-as-zero, inverted) is actually
    # reachable, and no caller passes a generator today — so nothing but this line and the test named for
    # it stands between here and a silently wrong total.
    entries = list(entries)
    items = [list_item(e, i) for i, e in enumerate(entries)]
    yobj = {
        "ytype": LIST_YTYPE,
        "ytype_label": "List",
        "name": _safe_name(folder_label),
        "label": folder_label,
        "description": f"Folder listing for {folder_label}.",
        "uuid": str(uuid5(_LIST_UUID_NAMESPACE, folder_label)),   # base-required (list inherits base)
        "items": items,
        "graph": [],
    }
    leaves = fold_leaf_count(entries)
    if leaves is not None:
        yobj["leaf_count"] = leaves            # omitted when unknown — absence is how unknown is spelled
    # The folder yObj is the book's STRUCTURAL skeleton — every commit re-cascades it into the root_kuri,
    # so a malformed/typo'd folder yObj corrupts the whole tree, not one leaf. Validate it strictly at
    # construction (the cascade builds one per folder): closed predicates + the bundled `/ytypes/list/`
    # schema + a closed top level. `/ytypes/list/` is a published, bundled type, so require_schema holds.
    from .schema import validate_yobj   # local import: keep tree.py free of a hard schema dep at module load
    validate_yobj(yobj, strict=True, require_schema=True)
    return yobj
