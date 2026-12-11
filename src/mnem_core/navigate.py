"""Tree navigation / listing: read the tree the cascade built — resolve a logical path to a kuri,
list a folder's direct children, and walk every leaf out of a `root_kuri`.

This is the O(folder) listing surface that replaces flat `list_arikuris` enumeration: listing a folder
reads exactly ONE folder yObj (its direct children), and resolving a path reads one yObj per level
(O(depth)) — never the whole channel. `walk_leaves` reconstructs the full path→kuri set from a
`root_kuri` alone, which is the property that lets the lookup-path index be a rebuildable cache rather
than a source of truth.

Reads only — the store is used by `.get` (duck-typed); no chain, no signer.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterator

from .files import parse_ypath
from .store import ContentError
from .tree import LIST_YTYPE, norm_graph, norm_ytypes


class NotInTree(Exception):
    """A path doesn't exist in the tree, or a kuri isn't a folder (`/ytypes/list/`) yObj."""


@dataclass(frozen=True)
class Child:
    """A direct child of a folder, as listed in its yObj."""

    name: str          # yobj_name (normalized segment)
    label: str         # yobj_label (the child's logical path)
    ytype: str
    kuri: str | None   # the child's content address; None if the cascade hasn't computed it
    is_folder: bool
    size: int          # the leaf's logical byte size from its list item (0 on folders / pre-size trees)
    leaf_count: int | None = None   # a SUBFOLDER's subtree leaf total (`/ytypes/list/` 2.1.0), so a
    #                                 rebuild can carry an untouched sibling's count verbatim. None means
    #                                 UNKNOWN — deliberately NOT 0 like `size` above, because a folder
    #                                 written before 2.1.0 omits the field and reading that as zero is an
    #                                 undercount indistinguishable from a correct answer.
    has_size: bool = True    # False only for a FILE item written before `size` existed.
    #                          `size` above reads such an item as 0, which is indistinguishable from a
    #                          genuinely empty file — so the delta could not tell a legacy manifest from
    #                          a correct one without walking the whole book to find out in advance.
    ytypes: tuple | None = None   # a record leaf's ENTRY FACTS, parsed so a rebuild carries an
    graph: tuple | None = None    # untouched sibling's facts verbatim, like its kuri. None = the item has
    #                               no such field (unknown) — never read as "no ancestors" / "no edges".


def _leaf_segment(label: str) -> str:
    return label.rstrip("/").rsplit("/", 1)[-1]


def read_folder(store: Any, folder_kuri: str) -> dict:
    """Load + parse a folder's `/ytypes/list/` yObj by its kuri. Raises `NotInTree` if the bytes are
    not a list yObj (e.g. a sealed leaf blob)."""
    raw = store.get(folder_kuri)  # ContentError if the store doesn't hold it (unsynced)
    try:
        yobj = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NotInTree(f"{folder_kuri} is not a folder yObj (not list JSON)") from exc
    if not isinstance(yobj, dict) or yobj.get("ytype") != LIST_YTYPE:
        raise NotInTree(f"{folder_kuri} is not a folder yObj (ytype {yobj.get('ytype')!r})")
    return yobj


def _item_facts(item: dict) -> tuple:
    """`(ytypes, graph)` of a FILE item, normalized as `cascade.Leaf` holds them; `(None, None)` for a
    folder item or an item without the fields.

    **A READ NEVER RAISES OVER A STORED FACT, AND A MALFORMED ONE IS UNKNOWN — NOT EMPTY.** The facts are a
    projection aid in plaintext another writer may have produced, and every reader (a listing,
    `TreeBook.load`, the delta's carried siblings, `diff_trees`) goes through here. Each field is taken
    whole or not at all: an ancestry with an empty or non-string member, or whose head is not the entry's
    own `ytype`, reads as None; a `graph` with ANY item that is not a well-formed hashed edge reads as None
    rather than as the well-formed remainder — `()` would assert "no edges", and the next cascade would
    write that claim into the tree as `graph: []`."""
    if item.get("ytype") == LIST_YTYPE:
        return None, None
    ytypes = graph = None
    raw_t, raw_g = item.get("ytypes"), item.get("graph")
    if (isinstance(raw_t, list) and raw_t and all(isinstance(t, str) and t for t in raw_t)
            and raw_t[0] == item.get("ytype")):         # the head IS the entry's ytype, or it is not ours
        try:
            ytypes = norm_ytypes(raw_t)
        except (TypeError, ValueError):
            ytypes = None
    if isinstance(raw_g, list) and all(
            isinstance(e, dict) and isinstance(e.get("predicate"), str) and e.get("predicate")
            and isinstance(e.get("target"), str) for e in raw_g):
        try:
            graph = norm_graph(raw_g)
        except (KeyError, TypeError, ValueError):
            graph = None
    return ytypes, graph


def children(store: Any, folder_kuri: str) -> list[Child]:
    """The direct children of a folder (one `store.get`)."""
    items = read_folder(store, folder_kuri).get("items", [])
    return [
        Child(
            name=item["yobj_name"],
            label=item.get("yobj_label", item["yobj_name"]),
            ytype=item["ytype"],
            kuri=item.get("kuri"),
            is_folder=item["ytype"] == LIST_YTYPE,
            size=item.get("size", 0),
            leaf_count=item.get("leaf_count"),
            has_size=("size" in item) or item["ytype"] == LIST_YTYPE,
            ytypes=facts[0],
            graph=facts[1],
        )
        for item in items
        for facts in (_item_facts(item),)
    ]


def resolve(store: Any, root_kuri: str, path: str = "/") -> str:
    """Resolve a logical path to the kuri of the folder/file at it, walking the tree one level at a
    time (O(depth) gets). `"/"` returns `root_kuri`. Raises `NotInTree` if a segment is absent."""
    kuri = root_kuri
    walked: list[str] = []
    for seg in [s for s in path.strip("/").split("/") if s]:
        match = next((c for c in children(store, kuri) if _leaf_segment(c.label) == seg), None)
        if match is None or match.kuri is None:
            raise NotInTree(f"no '{seg}' under /{'/'.join(walked)}")
        kuri = match.kuri
        walked.append(seg)
    return kuri


# ---- the leaf-to-content rule ------------------------------------------------------------------------
# ONE rule for "which bytes does this tree leaf stand for", because it had five copies that had drifted:
# `TreeBook._content_kuri`, `KilaiLocal._content_kuri`, `replicate._native_content_kuri`,
# `treediff.content_kuri` and `fixity._native_blob_kuris` each parsed `source.ypath` themselves.
# `leaf_source` is the parse; `content_kuri_of` is the READ policy over it. The replication and fixity
# walks keep their own policy (a shortcut is "not this book's bytes", not an error) over the same parse.

def leaf_source(leaf: Any, *, field: str = "source") -> "tuple[str, str] | None":
    """`(book_uuid, content_kuri)` that a leaf's `source.ypath` names, or None when the leaf carries no
    such edge — it IS its own (sealed) content.

    `field` names a different by-address edge of the same shape — a record's `thumbnail.ypath` — so
    every reader of a `{"ypath": …}` edge parses it here (`KilaiLocal.restage_record` reads both).

    `leaf` is the leaf's stored bytes, or its already-parsed yObj (a dict), or None. Bytes that are not a
    UTF-8 JSON object (a sealed blob), an object with no `source`, a `source` that is not an object, and an
    empty `ypath` all mean "no edge". A `ypath` that IS present but is not a self-contained
    `/<book>/files/…` ypath raises `ValueError` — the leaf claims to point somewhere and says nowhere, and
    reading it as its own content would unseal cleartext JSON into a misleading `DecryptionError`."""
    if leaf is None:
        return None
    obj = leaf
    if not isinstance(leaf, dict):
        try:
            obj = json.loads(bytes(leaf).decode("utf-8"))
        except ValueError:                  # UnicodeDecodeError and JSONDecodeError are both ValueErrors
            return None
    if not isinstance(obj, dict):
        return None
    source = obj.get(field)
    if not isinstance(source, dict):
        return None
    ypath = source.get("ypath")
    if not ypath:
        return None
    if not isinstance(ypath, str):
        raise ValueError(f"{field}.ypath is not a string: {ypath!r}")
    return parse_ypath(ypath)


def content_kuri_of(store: Any, leaf_kuri: str, raw: Any = None, *, book_uuid: str) -> str:
    """The kuri of the sealed bytes behind a tree leaf, for a READER of `book_uuid`.

    A `Stack.commit` / `ingest()` leaf is a CLEARTEXT source-bearing leaf yObj whose `source.ypath` names
    the sealed content; a kilai `stage` / legacy `file()` leaf IS the sealed content, so its own kuri is
    the answer. `raw` is the leaf's bytes when the caller already holds them (one store read per leaf, not
    one here and another for the same kuri a line later); otherwise the leaf is read from `store`.

    A `source.ypath` naming ANOTHER book is a cross-book shortcut: `NotInTree`, because those bytes are
    not this book's to unseal (the gateway serves them through the content book's own store)."""
    src = leaf_source(store.get(leaf_kuri) if raw is None else raw)
    if src is None:
        return leaf_kuri
    book, content_kuri = src
    if book != book_uuid:
        raise NotInTree(f"leaf {leaf_kuri} is a cross-book shortcut (its source.ypath names book {book}, "
                        f"not {book_uuid}); retrieve via the content book {book}")
    return content_kuri


def classify(store: Any, root_kuri: str, path: str, *, cache: dict | None = None) -> tuple[str, Any, str]:
    """Classify `path` against the tree under `root_kuri`, reading each folder yObj AT MOST ONCE (shared
    across calls via `cache`, a folder-kuri→children dict). Returns `(kind, kuri, hit_path)`:

    - ``"folder"``    — `path` is a folder; `kuri` = its list-yObj kuri, `hit_path` = `path`.
    - ``"leaf"``      — `path` is a file leaf; `kuri` = its content kuri, `hit_path` = `path`.
    - ``"under_leaf"``— a STRICT ANCESTOR of `path` is a file leaf (so `path` can't exist as written);
                        `kuri` = that ancestor leaf's kuri, `hit_path` = that ancestor's logical path.
    - ``"absent"``    — no such path (a segment is missing); `kuri` = None, `hit_path` = `path`.

    Unlike `resolve`, it NEVER descends INTO a leaf (which would `store.get` a sealed blob → `ContentError`
    or a misread) — it detects a leaf ancestor and stops. This is the O(distinct-touched-folders) read a
    delta replay uses in place of a full in-memory leaf map (`content.action_log.replay_delta`)."""
    cache = cache if cache is not None else {}

    def _kids(folder_kuri: str) -> list[Child]:
        if folder_kuri not in cache:
            cache[folder_kuri] = children(store, folder_kuri)
        return cache[folder_kuri]

    p = "/" + path.strip("/")
    segs = [s for s in p.strip("/").split("/") if s]
    if not segs:
        return ("folder", root_kuri, "/")
    cur = root_kuri
    walked: list[str] = []
    for i, seg in enumerate(segs):
        match = next((c for c in _kids(cur) if _leaf_segment(c.label) == seg), None)
        if match is None or match.kuri is None:
            return ("absent", None, p)
        walked.append(seg)
        here = "/" + "/".join(walked)
        last = i == len(segs) - 1
        if match.is_folder:
            if last:
                return ("folder", match.kuri, here)
            cur = match.kuri
        else:                                       # a file leaf
            if last:
                return ("leaf", match.kuri, here)
            return ("under_leaf", match.kuri, here)  # an ancestor of `path` is a leaf → path can't exist
    return ("absent", None, p)                       # unreachable (loop returns on the last segment)


def list_folder(store: Any, root_kuri: str, path: str = "/") -> list[Child]:
    """The direct children of the folder at `path` — the listing surface (O(folder))."""
    return children(store, resolve(store, root_kuri, path))


def _facts(c: Child) -> dict:
    """A child's entry facts as the kwargs `cascade.Leaf` takes (`{}` when it carries none)."""
    out: dict = {}
    if c.ytypes is not None:
        out["ytypes"] = c.ytypes
    if c.graph is not None:
        out["graph"] = c.graph
    return out


def walk_leaf_entries(store: Any, root_kuri: str, *,
                      facts: bool = False) -> Iterator[tuple]:
    """Yield `(logical_path, kuri, ytype, size)` for every file leaf reachable from `root_kuri`
    (depth-first). The ytype + size come from the leaf's parent-folder list item, so a book can be
    reconstructed leaf-for-leaf — and a re-cascade of those leaves reproduces the SAME `root_kuri`.

    `facts=True` appends a fifth element, the leaf's entry facts as `Leaf` kwargs (`{}` when it has
    none). A caller that REBUILDS a tree from the walk needs it — without it the re-cascade drops every
    entry's `ytypes`/`graph` and the root moves — so the reconstructing callers ask for it."""

    def _walk(folder_kuri: str) -> Iterator[tuple]:
        for c in children(store, folder_kuri):
            if c.is_folder:
                if c.kuri:
                    yield from _walk(c.kuri)
            elif c.kuri:
                yield (c.label, c.kuri, c.ytype, c.size, _facts(c)) if facts else \
                    (c.label, c.kuri, c.ytype, c.size)

    yield from _walk(root_kuri)


def walk_leaves(store: Any, root_kuri: str) -> Iterator[tuple[str, str]]:
    """Yield `(logical_path, kuri)` for every file leaf reachable from `root_kuri` (depth-first).
    Reconstructs the cascade's input set from the root alone — the tree is the durable truth."""
    for path, kuri, _ytype, _size in walk_leaf_entries(store, root_kuri):
        yield path, kuri


def walk_subtree_leaves(store: Any, root_kuri: str, folder: str) -> Iterator[tuple[str, str]]:
    """`walk_leaves`, but rooted at `folder` instead of `/` — every leaf UNDER one subtree.

    The whole point is the round-trips it does NOT make. A ledger reader that wants
    `/book_registrations/**` was calling `walk_leaves(store, root)` and filtering the results by prefix,
    which visits every folder in the book — `app_roles/`, `members/`, `projects/`, `services/`, `.ytypes/`
    — to find leaves whose parent it already knew. Each node is a store round-trip, so on a live ledger that
    was tens of seconds of listing for a folder holding a handful of records.

    `resolve` walks O(depth) to the subtree, then the walk covers only what is under it. An absent folder
    yields nothing rather than raising — a reader asking for records that do not exist yet wants an empty
    list, not an error."""
    try:
        folder_kuri = resolve(store, root_kuri, folder)
    except NotInTree:
        return
    for path, kuri, _ytype, _size in _walk_leaf_entries_from(store, folder_kuri):
        yield path, kuri


def _walk_leaf_entries_from(store: Any, folder_kuri: str) -> Iterator[tuple[str, str, str, int]]:
    """`walk_leaf_entries`'s recursion, entered at an arbitrary folder rather than the root."""
    for c in children(store, folder_kuri):
        if c.is_folder:
            if c.kuri:
                yield from _walk_leaf_entries_from(store, c.kuri)
        elif c.kuri:
            yield c.label, c.kuri, c.ytype, c.size


DEFAULT_WORKERS = 8


def pmap(fn: Any, items: Any, *, workers: int = DEFAULT_WORKERS) -> list:
    """`[fn(i) for i in items]`, evaluated concurrently, RESULTS IN INPUT ORDER.

    Every read here is a store round-trip against a remote index, so the wall clock of a listing is
    round-trips × latency and the round-trips are independent of each other. Ordering is preserved so a
    parallel read is substitutable for the serial one it replaces — a caller can never tell which it got,
    which is what makes `workers=1` (used by the tests, and by any store that dislikes concurrency) an
    exact equivalence rather than a different code path.

    Reads only. The store contract this leans on is `get(kuri) -> bytes` being a pure fetch — content
    addressing means there is no cursor, no session state, and no write to interleave with.
    """
    items = list(items)
    if workers <= 1 or len(items) <= 1:
        return [fn(i) for i in items]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(workers, len(items))) as pool:
        return list(pool.map(fn, items))


def _prefetch(store: Any, kuris) -> int:
    """`store.prefetch(kuris)` when the store offers it. Reads are correct without it — it only decides
    whether a gateway-backed store authorizes a batch once or each object separately."""
    pre = getattr(store, "prefetch", None)
    try:
        return pre(kuris) if pre is not None else 0
    except Exception:  # noqa: BLE001 — an optimization must never be the thing that fails a read
        return 0


def subtree_leaf_entries(store: Any, root_kuri: str, folder: str = "/", *,
                         workers: int = DEFAULT_WORKERS) -> list[tuple[str, str, str, int]]:
    """Every `(logical_path, kuri, ytype, size)` leaf under `folder`, listing each LEVEL of the subtree
    concurrently — the breadth-first twin of `walk_subtree_leaves`.

    `walk_subtree_leaves` descends depth-first, so its round-trips are strictly serial: 46 folder `get`s
    at ~0.4s each is 18s of listing no matter how independent they are. A sharded folder is the shape that
    punishes this hardest — `/<folder>/<aa>/<bb>/<uuid>.yobj` spends two whole levels on directories that
    exist only to spread uuids, and every folder at one level is knowable before any of them is read.
    Reading a level as one batch turns depth×breadth serial gets into depth batches.

    Returns a LIST, not an iterator: a level is only parallelisable if the caller has committed to the
    whole level, and a lazy generator would silently serialise it again. An absent `folder` returns `[]`
    (a reader asking for records that do not exist yet wants an empty list, not an error). Order is
    depth-then-listing-order — stable across runs, but callers that care sort explicitly.
    """
    try:
        level = [resolve(store, root_kuri, folder)]
    except NotInTree:
        return []
    out: list[tuple[str, str, str, int]] = []
    while level:
        nxt: list[str] = []
        # The whole level is known before any of it is read, which is exactly what a batch authorization
        # wants. On a gateway-backed store this turns one round trip per folder into one per LEVEL.
        _prefetch(store, level)
        for kids in pmap(lambda k: children(store, k), level, workers=workers):
            for c in kids:
                if not c.kuri:
                    continue
                if c.is_folder:
                    nxt.append(c.kuri)
                else:
                    out.append((c.label, c.kuri, c.ytype, c.size))
        level = nxt
    return out


def subtree_leaves(store: Any, root_kuri: str, folder: str = "/", *,
                   workers: int = DEFAULT_WORKERS) -> list[tuple[str, str]]:
    """`subtree_leaf_entries` reduced to `(path, kuri)` — the `walk_subtree_leaves` result set, level-parallel."""
    return [(path, kuri) for path, kuri, _ytype, _size in
            subtree_leaf_entries(store, root_kuri, folder, workers=workers)]


#: Where a book records the subtrees it GRAFTED in by kuri (`TreeBook.mount_folder`). It lives IN the
#: tree, at a known path, so ANY walker can discover a tree's mounts by reading the tree — which is the
#: only reason walking stayed a one-argument operation after grafting existed.
MOUNTS_PATH = "/.mounts.json"


def mounted_paths(store: Any, root_kuri: str) -> set:
    """The folder paths under `root_kuri` that are GRAFTED — mounted by kuri rather than owned.

    A walker must stop at these. A mounted folder is deliberately indistinguishable from an owned one in
    its parent's entry, so nothing in the walk itself says "do not descend": the subtree below belongs to
    another book, its yObjs record their ORIGIN paths, and its bytes may live in a store this walker
    cannot read. Descending yields paths that do not exist in this book — and `index_refresh` would then
    write them into the book's projection as though they did.

    Discovered from the tree rather than passed in, because every caller that walks a tree needs this and
    none of them should have to know grafting exists. A book with no mounts has no such leaf and pays one
    resolve; anything unreadable is left to the caller's own error handling rather than swallowed here.

    FAILS CLOSED. An ABSENT leaf is "no mounts" — every book written before grafting has none, and that is
    the same observation. A PRESENT BUT CORRUPT one is not: `set()` is the one answer there that is
    certainly wrong, because the leaf exists precisely to say "there are grafts here", and an empty prune
    sends the walk INTO them — the corruption this record exists to prevent, written into the master index
    by a projection writer, silently, with every invented path resolving. Swallowing it also made this
    function DISAGREE with `TreeBook._load_mounts`, which never guarded `json.loads` and raises on the same
    bytes: half the estate would read a mangled mounts leaf as a book with no grafts and half as an error.
    Raised as a `ContentError` so it classifies with the store's other unreadable-tree conditions
    (`index_refresh` turns it into a `RefreshIntegrityError` alarm and leaves the book at its last good
    root) instead of escaping as a bare `JSONDecodeError` nothing catches."""
    try:
        leaf = resolve(store, root_kuri, MOUNTS_PATH)
    except NotInTree:
        return set()                     # no grafts — the overwhelmingly common case
    try:
        doc = json.loads(bytes(store.get(leaf)).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContentError(
            f"the mount record {MOUNTS_PATH} of tree {root_kuri} is present but unreadable ({exc}); "
            f"refusing to read that as 'no grafts' — a walk with an empty prune descends into every "
            f"mounted subtree and records another book's paths as this one's") from exc
    got = doc.get("mounts") if isinstance(doc, dict) else None
    return set(map(str, got)) if isinstance(got, dict) else set()


def walk_tree_entries(store: Any, root_kuri: str, *,
                      prune: Any = None, facts: bool = False) -> Iterator[tuple]:
    """Yield `(kind, logical_path, kuri, ytype, size)` for the root and EVERY node reachable from it
    (depth-first), where `kind` is ``"folder"`` or ``"leaf"``. Folder kuris are read VERBATIM from the
    parent's list item (no rehash — the stored tree is authoritative); the root is yielded as
    ``("folder", "/", root_kuri, …)``. Lets a caller recover the full path→kuri map (folders AND
    leaves) from an existing tree in ONE walk instead of re-cascading it.

    GRAFTED subtrees are emitted as folders and NOT descended — see `mounted_paths`, which this discovers
    from the tree when `prune` is None. Pass an explicit set to skip that lookup (a caller that already
    read the mount set), or an empty set to walk everything regardless.

    `facts=True` appends a sixth element to every row, as `tree_entries` does: a leaf's entry facts as
    `Leaf` kwargs (`{}` for a folder or a leaf without them) — the index projection's type ancestry."""
    pruned = mounted_paths(store, root_kuri) if prune is None else {str(p) for p in prune}
    yield ("folder", "/", root_kuri, LIST_YTYPE, 0, {}) if facts else ("folder", "/", root_kuri, LIST_YTYPE, 0)

    def _walk(folder_kuri: str) -> Iterator[tuple]:
        for c in children(store, folder_kuri):
            if not c.kuri:
                continue
            if c.is_folder:
                yield ("folder", c.label, c.kuri, c.ytype, c.size) + (({},) if facts else ())
                if c.label not in pruned:
                    yield from _walk(c.kuri)
            else:
                yield ("leaf", c.label, c.kuri, c.ytype, c.size) + ((_facts(c),) if facts else ())

    yield from _walk(root_kuri)


def tree_entries(store: Any, root_kuri: str, *, workers: int = DEFAULT_WORKERS,
                 prune: Any = None, facts: bool = False) -> list:
    """Every node under `root_kuri` as `(kind, path, kuri, ytype, size)` — `walk_tree_entries`' result set,
    read BREADTH-FIRST with each level batched and pre-authorized.

    `load()` used to make two separate depth-first passes over the same tree — `walk_leaf_entries` for the
    leaf map, then `walk_folder_kuris` for the folder kuris — so every folder yObj was fetched twice, in
    series, with an authorization round trip each. Measured on a live ledger through the media gateway:
    almost every object fetched to open one book was individually authorized, and the open took minutes.

    One pass serves both, and because a level is known in full before any of it is read, the whole level is
    authorized in one call (`_prefetch`) instead of one per folder. The root is yielded as
    `("folder", "/", root_kuri, …)`, exactly as `walk_tree_entries` does, so callers are interchangeable.

    Order is depth-then-listing-order rather than depth-first. Both existing callers build a dict keyed by
    path, so neither can tell — but a caller that wants a stable pre-order should keep using
    `walk_tree_entries`.

    `prune`: folder paths to emit but NOT descend into — the GRAFTED subtrees (`cascade.Mount`). Two
    reasons, and the second one is a correctness bug rather than a cost:

      * A graft exists so a subtree is never read. Walking into one on every `load()` gives back exactly
        the O(everything) this design removes — for a public feed, every post ever published.
      * A folder yObj records its children's ORIGIN paths, so the entries under a mount describe where
        those bytes were built, not where they now hang. Descending would record leaves at paths that do
        not exist in this book, and the next cascade would then write them there.

    A caller that does not know its mounts must not walk a tree that has any; `TreeBook.load` reads the
    mount set from the book itself before walking, which is why that set is a leaf and not a side table.

    `facts=True` appends a sixth element to every row: a leaf's entry facts as `Leaf` kwargs (`{}` for a
    folder or a leaf without them) — see `walk_leaf_entries`. `TreeBook.load` asks for it, because the
    next full cascade rebuilds every folder from the loaded leaf set.
    """
    pruned = mounted_paths(store, root_kuri) if prune is None else {str(p) for p in prune}
    out: list = [("folder", "/", root_kuri, LIST_YTYPE, 0, {}) if facts
                 else ("folder", "/", root_kuri, LIST_YTYPE, 0)]
    level = [root_kuri]
    while level:
        _prefetch(store, level)
        nxt: list = []
        for kids in pmap(lambda k: children(store, k), level, workers=workers):
            for c in kids:
                if not c.kuri:
                    continue
                row = ("folder" if c.is_folder else "leaf", c.label, c.kuri, c.ytype, c.size)
                out.append(row + (_facts(c),) if facts else row)
                if c.is_folder and c.label not in pruned:
                    nxt.append(c.kuri)
        level = nxt
    return out


def walk_folder_kuris(store: Any, root_kuri: str) -> dict[str, str]:
    """The folder→kuri map (logical folder path → its `/ytypes/list/` yObj kuri) for the tree under
    `root_kuri`, read verbatim from stored yObjs. Reproduces `cascade().folder_kuris` byte-for-byte,
    so `load()` can repopulate `_folder_kuris` from a walked/synced root WITHOUT a full re-cascade."""
    return {path: kuri for kind, path, kuri, _yt, _sz in walk_tree_entries(store, root_kuri)
            if kind == "folder"}
