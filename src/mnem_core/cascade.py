"""The cascade: assemble a content tree from leaf paths→kuris and roll it up to a `root_kuri`.

Given the leaves of a book — each a logical path plus its content address (the sealed-blob kuri from
the archiver) — this derives the implied folder hierarchy, builds a `/ytypes/list/` yObj for every
folder bottom-up (each embedding its children's kuris), stores each folder yObj content-addressed in
the `ContentStore`, and returns the root folder's kuri = the `root_kuri` (the whole-book version).

Because a folder yObj embeds its children's kuris, its hash is a pure function of its subtree:
- change a leaf → its folder's kuri moves → every ancestor up to the root moves (Merkle);
- a sibling subtree that didn't change keeps its exact kuri (Merkle locality).

This is the DURABLE-TRUTH computation: folder yObjs live in the content store (cleartext canonical
JSON), leaves stay sealed, and the root_kuri is the single thing later slices anchor on-chain. The
fast lookup-path index (a `Repository` projection) and the async chain writer build ON this — the
index is a cache of `folder_kuris`/`root_kuri`, rebuildable by walking from the root_kuri.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .store import ContentStore
from .tree import (Entry, LIST_YTYPE, build_list_yobj, canonical_json, norm_graph, norm_ytypes,  # noqa: F401
                   yobj_kuri)

DEFAULT_LEAF_YTYPE = "/ytypes/document/"


def normalize_path(path: str) -> str:
    """Absolute, no trailing slash. ``"x"`` → ``"/x"``; ``"/a/b/"`` → ``"/a/b"``; ``""``/``"/"`` → ``"/"``."""
    return "/" + path.strip("/")


_norm = normalize_path  # internal alias


def _parent(path: str) -> str:
    """The folder containing `path`. ``"/a/b.txt"`` → ``"/a"``; ``"/x.txt"`` → ``"/"``; ``"/"`` → ``"/"``."""
    head = path.rsplit("/", 1)[0]
    return head or "/"


def _segment(path: str) -> str:
    """The last path segment. ``"/a/b"`` → ``"b"``; ``"/"`` → ``""``."""
    return path.rstrip("/").rsplit("/", 1)[-1]


def _depth(path: str) -> int:
    return 0 if path == "/" else path.strip("/").count("/") + 1


def folder_yobj_path(folder: str) -> str:
    """The logical `yobj` reference for a folder's listing yObj."""
    return "/.list.yobj" if folder == "/" else folder.rstrip("/") + "/.list.yobj"


def mount_leaf_count(store, kuri: str) -> int | None:
    """Read a subtree root's own `leaf_count` — for a caller ABOUT to graft it, to fill `Mount.leaf_count`.

    ONE `store.get` of the root itself, never a walk and never anything under it, because the root's
    count already stands for its whole subtree (the same property that makes a folder kuri stand for its
    subtree). So a graft stays O(1) in the size of what is grafted.

    This is deliberately NOT called by the cascade. Two reasons, and the second is the load-bearing one:

      · a kuri is global but the content store is namespaced per book (see `Mount`), so for a cross-book
        graft these bytes are simply not here. A read whose failure is ROUTINE does not belong on a write
        path, where the only way to absorb it is a blanket `except` that would also swallow a real fault;
      · `cascade` and `cascade_delta` must derive the SAME entry for the same graft, and
        `test_cascade_delta_mount_READS_ONLY_THE_MOUNTS_OWN_PATH` pins the delta's read count absolutely.
        One source for the number — the `Mount` the caller hands in — is what keeps them identical.

    Returns None if the root predates `/ytypes/list/` 2.1.0 (present, but unaccounted). RAISES if the
    bytes are unreachable or are not a folder yObj: whoever performs the graft knows which book's store
    holds them and what an absence means there, so that decision stays with them. A `Mount` left with
    `leaf_count=None` grafts fine and leaves every folder above it reading unknown."""
    from . import navigate
    return navigate.read_folder(store, kuri).get("leaf_count")


def _folder_entry(path: str, kuri: str, leaf_count: int | None = None) -> "Entry":
    """The child entry a folder emits for a SUBFOLDER — whether this cascade built that subfolder itself
    or GRAFTED it in by kuri (`Mount`).

    ONE definition, called by `cascade`, by `cascade_delta`, and by both of their mount paths, because a
    graft's entire claim is that a mounted child is INDISTINGUISHABLE from an owned one. Two constructions
    of this entry would be two chances for them to drift by one field — and the drift would not show up as
    an error, it would show up as two cascades deriving different roots from the same tree.

    `leaf_count` is that field's newest member, and the reason this function is the only construction: an
    owned subfolder's count comes from the rebuild that just computed it, a mounted one's from the graft's
    root, and both must land in the same key or the two would stop being byte-identical."""
    return Entry(name=_segment(path), ytype=LIST_YTYPE, yobj=folder_yobj_path(path), kuri=kuri, label=path,
                 leaf_count=leaf_count)


def graph_json(graph) -> list:
    """The normalized edge tuple back to its JSON form, ``[{"predicate": ..., "yobj": ...}]``."""
    return [{"predicate": p, "target": t} for p, t in graph]


def facts_json(obj) -> dict:
    """`obj`'s entry facts (a `Leaf`, an `Entry`, a navigate `Child`, an action) as the JSON-able mapping
    an action row / add tuple carries — only the KNOWN fields, so a leaf without facts is `{}`."""
    out: dict = {}
    ytypes, graph = getattr(obj, "ytypes", None), getattr(obj, "graph", None)
    if ytypes is not None:
        out["ytypes"] = list(ytypes)
    if graph is not None:
        out["graph"] = graph_json(graph)
    return out


def record_facts(record: dict, load=None, content_key: "bytes | None" = None) -> dict:
    """The entry facts of a record the caller has just VALIDATED against `load` (the same resolver):
    ``{"ytypes": <its ytype and every ancestor>, "graph": <its edges, targets keyed-hashed>}``. The one
    computation every writer uses, so the folder entry says the same thing whichever lane placed it.

    `ytypes[0]` is the record's ytype in REF form (``/ytypes/<name>/``), and a writer passing these facts
    files the leaf under that same ref (`Leaf` refuses a mismatch), so the entry's `ytype` and the head of
    its ancestry are one spelling. `graph` needs the BOOK's content key — the targets are hashed under a
    key derived from it (`predicates.edge_target_hash`) — and a writer without the key gets NO `graph` at
    all: an entry that says nothing about edges, never one that says them in plaintext."""
    from .predicates import graph_edges
    from .schema import ancestry
    out = {"ytypes": ancestry(record["ytype"], load)}
    if content_key:
        out["graph"] = graph_edges(record, content_key)
    return out


@dataclass(frozen=True)
class Leaf:
    """A content leaf: a logical path and its content address (``blake3://<hash>`` of the sealed blob).

    `ytypes` and `graph` are the ENTRY FACTS: what the leaf's parent folder entry states about the
    record in plaintext, so the keyless index can read a sealed record's type ancestry and edges from the
    tree alone. Only a writer that VALIDATED the record knows them (it resolved the chain), so both are
    optional and None means UNKNOWN — the entry then omits the field, exactly the bytes a leaf had before
    the fields existed. A media blob, a raw leaf and a folder never carry them. Either form is accepted
    (lists / JSON edge dicts) and normalized here, so equal facts are equal leaves."""

    path: str
    kuri: str
    ytype: str = DEFAULT_LEAF_YTYPE
    size: int = 0   # the leaf's logical (plaintext) byte size; rolled into the folder yObj so the
    #                 book's total size is a pure function of the tree (summable, recoverable on load).
    ytypes: "tuple | None" = None   # the leaf's ytype then every ancestor, nearest first (None = unknown)
    graph: "tuple | None" = None    # sorted ((predicate, hmac target), …) of its edges (None = unknown)

    def __post_init__(self):
        object.__setattr__(self, "ytypes", norm_ytypes(self.ytypes))
        object.__setattr__(self, "graph", norm_graph(self.graph))
        if self.ytypes is not None and (not self.ytypes or self.ytypes[0] != self.ytype):
            # ONE spelling: an index filtering on an ancestor must find the leaf under the same string
            # its own `ytype` projects as. A writer files a fact-bearing leaf under `ytypes[0]`.
            raise ValueError(f"leaf {self.path!r}: ancestry {list(self.ytypes)} does not start with the "
                             f"leaf's own ytype {self.ytype!r}")


def leaf_of(add) -> Leaf:
    """A `Leaf` from an ADD tuple — ``(path, kuri, ytype, size)``, or ``(…, facts)`` where `facts` is the
    `facts_json` mapping. The one reader of the tuple, so the 4-tuple every older producer emits and the
    5-tuple a fact-bearing add emits land identically for the fields they share."""
    path, kuri, ytype, size = add[:4]
    facts = add[4] if len(add) > 4 and add[4] else {}
    return Leaf(path=path, kuri=kuri, ytype=ytype, size=size,
                ytypes=facts.get("ytypes"), graph=facts.get("graph"))


def _leaf_entry(path: str, leaf) -> Entry:
    """The entry a folder emits for a FILE leaf — ONE construction for the full cascade, the delta's
    changed leaves and the delta's carried siblings alike, so the facts cannot ride one and miss another
    (the same reason `_folder_entry` is the only folder construction)."""
    return Entry(name=_segment(path), ytype=leaf.ytype, yobj=path, kuri=leaf.kuri, label=path,
                 size=leaf.size, ytypes=getattr(leaf, "ytypes", None), graph=getattr(leaf, "graph", None))


@dataclass(frozen=True)
class Mount:
    """A whole SUBTREE grafted in by its folder kuri — a folder child this book does not own the inside of.

    A folder yObj embeds its children's kuris, so a folder's kuri IS its subtree (cascade's own header:
    "its hash is a pure function of its subtree"). That makes a subtree a value one string long, and
    attaching one to a tree an O(1) act: emit a `LIST_YTYPE` child entry carrying that kuri, exactly the
    entry `cascade` already emits for a folder it built itself — the difference is only where the kuri came
    from. Nothing under the mount is read, rebuilt, re-sealed, or copied.

    This is what makes a post publishable by reference: the member's book already holds the reel's subtree,
    so the public feed adds ONE entry naming it and cascades. Two trees then reach the same bytes, and they
    are PROVABLY the same bytes, because they are the same content address.

    `book_uuid` NAMES THE ORIGIN BOOK, and it is not optional bookkeeping. A kuri is a global content
    address, but the content STORE is namespaced per book (`<prefix><book_uuid>/` — see the deployment's
    backend factory), so the bytes under a mounted kuri live in the store of the book that wrote them. A
    mount that did not record which book that is would name bytes the mounting book cannot fetch: the tree
    resolves, every kuri is valid, and every read 404s. That is the same cross-book fact a shortcut leaf
    records as `source.ypath`, and it is recorded here for the same reason. Empty means the same book.

    A mount carries NO size. An owned folder entry carries none either (`Entry.size` is None on folders),
    and the two must serialize identically or the graft stops being invisible — which is the property the
    whole design rests on. The containing book therefore cannot state its own byte total without walking
    what it deliberately does not walk; that is the honest cost of grafting, not something to paper over
    with a number the cascade cannot verify.

    A mount DOES carry `leaf_count`, and the size argument above inverts here rather than extending —
    which is worth stating, because the two look alike and point opposite ways. An owned folder entry
    carries no size, so a mount carrying one would be DISTINGUISHABLE from an owned child; an owned
    folder entry does carry `leaf_count` (`/ytypes/list/` 2.1.0), so a mount WITHOUT one is what would
    be distinguishable. Carrying it is required BY the invisibility property, not in tension with it.
    And unlike a size, the cascade can verify it: the number is the mounted ROOT's own `leaf_count`,
    read from bytes a `ContentStore` re-hashes against the kuri that names them.

    The number comes from HERE and nowhere else — the cascade never reads the mounted root to find it,
    because for a cross-book graft those bytes are not in this store at all, and because `cascade` and
    `cascade_delta` must build a byte-identical entry from the same input. Fill it with
    `mount_leaf_count(store, kuri)` against a store that can actually reach the root. Left None, the
    graft is UNACCOUNTED and every folder above it reads unknown: safe in the direction that matters —
    a graft can make a total unknown, never silently wrong."""

    path: str
    kuri: str
    leaf_count: int | None = None   # the mounted subtree's own leaf total; see the note above


@dataclass
class CascadeResult:
    """The outcome of a cascade: the whole-book `root_kuri` and every folder's computed kuri. The
    folder yObjs themselves are stored in the ContentStore (addressed by these kuris) as a side effect."""

    root_kuri: str
    folder_kuris: dict[str, str] = field(default_factory=dict)
    size_delta: int = 0   # net change to the book's total logical bytes (Σ new − Σ old over the touched
    #                       set only). Lets a commit carry the PRIOR total over and add this — never sum
    #                       every leaf. 0 from a full `cascade` (which recomputes the absolute total, not a
    #                       delta); populated only by `cascade_delta`.
    prior_folder_kuris: dict[str, str | None] = field(default_factory=dict)   # each TOUCHED folder's kuri
    #                       in the BASE tree (None = the folder didn't exist yet) — the `previous_kuri`
    #                       side of a commit's `changed` diff, read for free from the walk `cascade_delta`
    #                       already does. Empty from a full `cascade`.
    pruned: set = field(default_factory=set)   # touched folders that EXISTED in the base tree and emptied
    #                       out (dropped from the new tree) — a commit's removed-folder set. Empty from a
    #                       full `cascade`.


def cascade(leaves: Iterable[Leaf], store: ContentStore,
            *, prev: dict[str, str] | None = None,
            mounts: Iterable[Mount] = (), shared: bool = False) -> CascadeResult:
    """Build the folder tree from `leaves`, compute + store each folder yObj bottom-up, return the
    `root_kuri`. Deterministic: subfolders then files, each sorted by path, so the same leaves always
    produce the same root_kuri.

    `mounts` (optional): subtrees grafted in BY KURI — see `Mount`. Each becomes a `LIST_YTYPE` child
    entry of its parent folder, in the same shape as a folder this cascade built itself, so a reader
    resolving through it needs to know nothing about the graft. A mount is OPAQUE — nothing under it is
    listed, hashed, or stored here — so the cost of grafting a subtree is one entry regardless of how much
    is under it.

    A graft is NOT byte-identical to owning the same files, and cannot be: a folder yObj records its own
    `label` and its children's absolute `yobj` paths, so a subtree's kuri depends on where it was built.
    A mounted subtree therefore keeps its ORIGIN paths inside. Resolution is unaffected — `navigate` walks
    by child NAME, not by label — but a tool that reads a mounted folder's labels is reading where those
    bytes came from, not where they now hang. That is a true statement about the record and is left
    visible rather than rewritten away, which would mean re-hashing the whole subtree and giving up the
    O(1) that is the entire point.

    A mount and a leaf at the same path is a programming error (the same name cannot be both a folder and
    a file) and raises, rather than silently letting one win: the two would produce different trees
    depending on iteration order, and the resulting root would be irreproducible.

    `prev` (optional, incremental cascade): the folder→kuri map from the book's PRIOR tree.
    When a folder's freshly-built yObj hashes to the same kuri it had before (an unchanged subtree —
    Merkle locality), its bytes are already store-resident, so the redundant `store.put` (canonical
    JSON encode + backend write/stat) is skipped. Purely an I/O optimization: the reused kuri is the
    yObj's own content address (`yobj_kuri`), so `root_kuri`/`folder_kuris` are byte-identical to a
    full build. `prev=None` reproduces the original full-cascade behaviour exactly.

    `shared` (optional): write the folder yObjs into the deployment-wide public namespace rather than the
    book's own. A folder yObj is ALREADY cleartext canonical JSON, so this changes nothing about what it
    reveals — only where it lives, and therefore who can reach it. It exists because a leaf can be
    published to the shared namespace and a folder could not: a book grafting another book's subtree
    (`TreeBook.mount_folder`) reads the mounted folder yObj from ITS OWN store, so a public book whose
    folders sat per-book produced a tree that resolved everywhere except at the graft. Publishing the
    LEAVES without the folders that reach them publishes nothing. Kuris are unchanged either way (the
    content address is a pure function of the bytes), so a shared cascade and a per-book cascade over the
    same leaves produce the identical `root_kuri`."""
    files_by_folder: dict[str, list[Leaf]] = {}
    folders: set[str] = {"/"}

    def _register_ancestors(folder: str) -> None:
        while folder != "/":
            folders.add(folder)
            folder = _parent(folder)

    for raw in leaves:
        leaf = Leaf(path=_norm(raw.path), kuri=raw.kuri, ytype=raw.ytype, size=raw.size,
                    ytypes=getattr(raw, "ytypes", None), graph=getattr(raw, "graph", None))
        parent = _parent(leaf.path)
        files_by_folder.setdefault(parent, []).append(leaf)
        _register_ancestors(parent)

    # MOUNTS: the ancestors ABOVE a mount are folders this cascade owns and must build; the mount itself is
    # NOT added to `folders`, because nothing under it belongs to this tree — its kuri already stands for
    # all of it. That single omission is the whole difference between grafting and copying.
    mounts_by_parent: dict[str, list[Mount]] = {}
    for raw_m in mounts:
        m = Mount(path=_norm(raw_m.path), kuri=raw_m.kuri, leaf_count=raw_m.leaf_count)
        if m.path == "/":
            raise ValueError("cannot mount at '/': the root IS the tree — use the mounted kuri as the root")
        mounts_by_parent.setdefault(_parent(m.path), []).append(m)
        _register_ancestors(_parent(m.path))

    if mounts_by_parent:
        mounted = {m.path for ms in mounts_by_parent.values() for m in ms}
        clash = mounted & {l.path for ls in files_by_folder.values() for l in ls}
        if clash:
            raise ValueError(f"mounted subtree and leaf at the same path: {sorted(clash)}")
        inside = sorted(p for p in folders
                        if p in mounted or any(p.startswith(m + "/") for m in mounted))
        if inside:
            raise ValueError(f"leaves placed INSIDE a mounted subtree, which this tree does not own: "
                             f"{inside}")

    subfolders_of: dict[str, set[str]] = {f: set() for f in folders}
    for f in folders:
        if f != "/":
            subfolders_of[_parent(f)].add(f)

    folder_kuris: dict[str, str] = {}
    folder_counts: dict[str, int | None] = {}     # each folder's computed leaf total (None = unknown),
    #                                               available to its parent because this pass is bottom-up
    for folder in sorted(folders, key=lambda p: (-_depth(p), p)):  # deepest first → children before parents
        entries: list[Entry] = []
        # Owned subfolders and MOUNTED ones emit the same shape and sort together by path, so the ordering
        # (and therefore the folder's kuri) depends only on the set of children — never on which of them
        # this tree happens to own. A mounted subtree that is later ingested for real produces the exact
        # same parent yObj.
        subs = [(sub, folder_kuris[sub], folder_counts.get(sub)) for sub in subfolders_of[folder]]
        subs += [(m.path, m.kuri, m.leaf_count) for m in mounts_by_parent.get(folder, [])]
        for sub, sub_kuri, sub_leaves in sorted(subs):
            entries.append(_folder_entry(sub, sub_kuri, sub_leaves))
        for leaf in sorted(files_by_folder.get(folder, []), key=lambda l: l.path):
            entries.append(_leaf_entry(leaf.path, leaf))
        yobj = build_list_yobj(folder, entries)
        # store.put returns blake3://<hex> of the cleartext canonical JSON == the folder's kuri (== yobj_kuri).
        # Incremental: if this folder's yObj is byte-identical to its prior version, its kuri is
        # unchanged and its bytes are already stored — reuse the kuri, skip the redundant put. `yobj_kuri`
        # is the same content address `store.put` would return, so the result is byte-identical either way.
        folder_counts[folder] = yobj.get("leaf_count")   # absent → unknown, and it propagates upward
        new_kuri = yobj_kuri(yobj)
        if prev is not None and prev.get(folder) == new_kuri:
            folder_kuris[folder] = new_kuri
        else:
            folder_kuris[folder] = store.put(canonical_json(yobj).encode("utf-8"), shared=shared)

    return CascadeResult(root_kuri=folder_kuris["/"], folder_kuris=folder_kuris)


class LegacyTreeError(ValueError):
    """A folder the delta must rebuild was written before `size` existed (see `cascade_delta`).

    A `ValueError` on purpose: `anchor_actions_delta` already answers one by taking the full
    `anchor_actions`, which is the right path for a legacy tree and the one the old whole-book
    `Stack._delta_safe` walk routed it to."""


def cascade_delta(root_kuri: str, store: ContentStore, *, changed: Iterable[Leaf] = (),
                  removed: Iterable[str] = (), mounts: Iterable[Mount] = (),
                  shared: bool = False, folder_cache: dict | None = None) -> CascadeResult:
    """Recompute `root_kuri` after applying `changed` (Leaf placements/replaces) + `removed` (paths),
    reading ONLY the folders ALONG the touched paths — NOT the whole tree. The O(commit) alternative to
    `cascade`'s O(book): a check-in touching one leaf at depth d reads ~d folder yObjs, not every leaf.

    HOW (and why it can't orphan): a folder yObj is a manifest of `{child → kuri}`, so reading it hands
    back every sibling's kuri for free. We (1) mark the touched folders — each changed/removed path's
    parent + its ancestors to `/`; (2) read each touched folder's CURRENT list yObj (walking down from
    `root_kuri`; a not-yet-existing folder — e.g. a fresh shard — starts empty); (3) rebuild them BOTTOM-UP
    (deepest first, so a child's new kuri exists before its parent lists it): each rebuilt folder re-emits
    ALL its current children VERBATIM — untouched siblings keep their exact existing kuris — swapping only
    the changed leaf(s) and pointing touched SUBFOLDER children at their freshly-computed kuris. Untouched
    subtrees are never read and never rebuilt; their kuris ride along inside the carried-over entries, so
    the new tree still references them (no orphan). Byte-identical `root_kuri` to a full `cascade` over the
    resulting leaf set (same entries → same folder yObjs → same Merkle root) — that equivalence is the
    correctness contract (`tests/test_cascade.py`).

    STATS ride the same carry-over: `CascadeResult.size_delta` is Σ(new bytes) − Σ(old bytes) over the
    touched leaves ONLY (old bytes read for free from the folder manifests we already walk). A commit
    carries the PRIOR total over and adds this delta — `new_total = prev_total + size_delta` — so the
    book's total size stays a pure function of the tree without ever summing the unchanged leaves. Matches
    the absolute total a full `cascade` + `sum(leaf.size)` would report (the second half of the contract).

    EDGE SEMANTICS (pinned by `tests/test_cascade.py`):
    - a path in BOTH `changed` and `removed` → removed wins (the equivalence oracle's leaf set drops it);
    - duplicate `changed` leaves at one path → last wins (path-keyed, like `TreeBook._leaves`);
    - removing a path that isn't in the tree → a no-op (converged with a concurrent delete);
    - removing a path that currently holds a FOLDER → raises `ValueError` (remove is leaf-oriented, the
      same contract as `TreeBook.apply_leaves`; expand the folder into its leaf paths first);
    - a changed/removed path THROUGH or AT an existing structure of the other kind (a leaf under a path
      that currently holds a FILE, or a leaf AT a path that currently holds a folder) → raises
      `ValueError`. A full `cascade` would silently emit a duplicate-label corrupt folder here; the delta
      refuses the malformed changeset instead (`content.action_log.replay` guards the same conflicts
      upstream with `MergeConflict`).

    `mounts` (optional): subtrees GRAFTED in by kuri, on the delta path — see `Mount` and `cascade`'s own
    `mounts`. A mount rides the same carry-over walk as a leaf: only the folders ALONG the mount's path are
    read and rebuilt, untouched siblings are carried verbatim, and the mount itself becomes the SAME
    `LIST_YTYPE` child entry `cascade` emits (`_mount_entry`, the one definition both call — so a mount can
    never mean two different things depending on which cascade ran). The mount PATH is never added to
    `touched`: nothing under it is read, listed, hashed or stored, which is the whole point of grafting.
    So a publish costs ~depth folder reads regardless of what is under the mount OR anywhere else in the
    book. Pinned by an equivalence test: `cascade` and `cascade_delta` given the same mounts derive the
    same root.

    MOUNT EDGE SEMANTICS (the delta path's, stated rather than assumed to compose):
    - duplicate mounts at one path → last wins (path-keyed, like `changed`);
    - mounting at `/` → raises (the root IS the tree — the same refusal `cascade` makes);
    - a `changed` leaf at a mount's path, or a changed/removed path strictly INSIDE a mounted subtree →
      raises `ValueError`, the delta twin of `cascade`'s two mount/leaf refusals. Inside a mount this tree
      owns nothing, so a changeset that writes there is malformed however it arrived;
    - a `removed` path AT a mount's path is ALLOWED and means the FILE currently there is retired and the
      graft takes the freed path — the same legitimate remove-then-place a plain delta already permits;
    - the path currently holds a FILE and this changeset does NOT remove it → raises (mount-vs-leaf);
    - the path currently holds a FOLDER → the mount REPLACES that entry, and THE DELTA CANNOT TELL an
      owned subtree from an already-grafted one, because a mounted child and an owned child are
      byte-identical entries by design. Re-mounting is therefore idempotent (`mount_folder`'s contract),
      and mounting over a subtree this book actually owns silently unlinks it. The caller owns that
      distinction — `TreeBook` owns it by keeping `_leaves` and `_mounts` apart, and `action_log.replay`
      refuses the collision against the book's leaf set before it ever reaches here.

    Mounts change NOTHING about the ordering, pruning or error semantics above them: a mount entry sorts
    among the subfolder entries by label exactly as an owned folder does, and a folder holding a mount is
    never empty, so it is never pruned. `size_delta` ignores mounts entirely — a mount carries no size
    (`Mount` has no size field, and an owned folder entry carries none either), so a book that grafts
    cannot state its own byte total without walking what it deliberately does not walk. That is the honest
    cost of grafting, and it is the same statement the full `cascade` makes.

    `shared` writes the rebuilt folder yObjs into the deployment-wide public namespace — the delta twin of
    `cascade`'s flag, and it must be passed on the same books, or a public book's O(commit) writes would
    land the touched folders somewhere the readers of its published tree do not look.

    `folder_cache` (optional): a `folder-kuri → list[Child]` dict, THE SAME SHAPE `navigate.classify`
    fills. A window's conflict/OCC pass (`delta_anchor.replay_delta`) already reads every folder along
    the touched paths through that cache; without somewhere to hand it, this walk fetched each of those
    folders a SECOND time, which at N=1000 was roughly half the window's object ops. Sharing the dict is
    safe unconditionally, and not by convention: the key is a KURI — a content address — so an entry is
    the bytes it names. That premise is ENFORCED, not assumed: `ContentStore.get` re-hashes what it
    read and raises if it does not match the kuri (`store.py:250-252`). It is therefore a property of
    `ContentStore`, NOT of the `store` duck type this function accepts — a wrapper that skips that
    verification would void the argument, and must not be passed here. There is no root, rebase or
    write that can make a cached entry stale, because a different tree means different kuris and
    therefore different keys. Omitting it reads from the store
    every time, exactly as before."""
    from . import navigate

    def _children(folder_kuri: str) -> list:
        if folder_cache is None:
            kids = navigate.children(store, folder_kuri)
        else:
            kids = folder_cache.get(folder_kuri)
            if kids is None:
                kids = folder_cache[folder_kuri] = navigate.children(store, folder_kuri)
        # **THE LEGACY-TREE CHECK LIVES HERE, ON THE FOLDERS THE DELTA READS — AND IT IS DELIBERATELY
        # CONSERVATIVE.** What a touched pre-`size` manifest can actually get wrong is narrow: its
        # carried siblings are re-emitted with `size: 0`, exactly as a full cascade writes them, so the
        # ROOT agrees; what can drift is the book's size TOTAL, when a legacy leaf is replaced or removed
        # and its old bytes are subtracted as 0. This refuses any touched legacy folder instead —
        # including an add-only write that would have come out identical — because the full path it
        # falls back to rewrites the whole tree in one commit, which also repairs it, and a precise rule
        # would be a second place to reason about a format no live book carries.
        #
        # It replaces `Stack._delta_safe`, which walked EVERY folder in the book before every commit to
        # answer the same question in advance: measured on a live app's book at hundreds of
        # gateway round trips and most of the commit's time, O(book) and growing with every record filed.
        # Untouched folders are never read and never rebuilt; their kuris ride along verbatim.
        #
        # A `ValueError`, so every caller's existing "the delta refused this changeset" fallback
        # (`anchor_actions_delta` → the full `anchor_actions`) takes a legacy tree to the full path
        # exactly as the old gate did — at the cost of the reads the delta was doing anyway.
        for c in kids:
            if not c.has_size:
                raise LegacyTreeError(
                    f"folder {folder_kuri} lists {c.label!r} with no `size` — a pre-size manifest the "
                    f"delta cannot carry without diverging from a full cascade; take the full path")
        return kids

    chg = [Leaf(path=_norm(l.path), kuri=l.kuri, ytype=l.ytype, size=l.size,
                ytypes=getattr(l, "ytypes", None), graph=getattr(l, "graph", None)) for l in changed]
    rem = [_norm(p) for p in removed]
    mnt: dict[str, str] = {}                                   # mount path → kuri; last wins, like `chg`
    mnt_leaves: dict[str, int | None] = {}                     # …and its leaf total (None = unaccounted)
    for raw_m in mounts:
        mp = _norm(raw_m.path)
        if mp == "/":
            raise ValueError("cannot mount at '/': the root IS the tree — use the mounted kuri as the root")
        mnt[mp] = raw_m.kuri
        mnt_leaves[mp] = raw_m.leaf_count
    if mnt:
        clash = sorted(set(mnt) & {l.path for l in chg})
        if clash:
            raise ValueError(f"mounted subtree and leaf at the same path: {clash}")
        inside = sorted({p for p in [l.path for l in chg] + rem
                         if any(p.startswith(m + "/") for m in mnt)})
        if inside:
            raise ValueError(f"changed/removed paths INSIDE a mounted subtree, which this tree does not "
                             f"own: {inside}")
    touched: set[str] = {"/"}
    leaf_changes: dict[str, dict[str, Leaf | None]] = {}   # folder → {leaf path → Leaf | None(remove)}

    def _mark(path: str) -> str:
        folder = _parent(path)
        f = folder
        while True:
            touched.add(f)
            if f == "/":
                break
            f = _parent(f)
        return folder

    for lf in chg:
        leaf_changes.setdefault(_mark(lf.path), {})[lf.path] = lf
    for p in rem:
        leaf_changes.setdefault(_mark(p), {})[p] = None
    for mp in mnt:
        _mark(mp)          # the ancestors ABOVE a mount are this tree's to rebuild; the mount path itself
    #                        is NEVER touched, because its kuri already stands for everything under it

    # the CURRENT children of each touched folder — ONE walk down from the root, shallowest first, so
    # each touched folder's list yObj is read exactly once via its parent's already-read child list
    # (O(touched folders) gets, not a per-folder re-descent from the root). A folder absent from its
    # parent's listing (a fresh shard) starts empty; a touched path whose parent lists it as a FILE is a
    # path collision — refused, where a blind resolve would crash (`ContentError`, absent blob) or
    # silently shadow the leaf with a duplicate-label folder (blob resident).
    current: dict[str, list] = {}
    prior_kuris: dict[str, str | None] = {}
    for folder in sorted(touched, key=lambda p: (_depth(p), p)):   # shallowest first → parent before child
        if folder == "/":
            if root_kuri is None:
                # an UNBORN book (nothing anchored yet): the root is a fresh empty folder, exactly like a
                # not-yet-existing shard below. The full `cascade` builds a first tree from nothing; this
                # twin must too — a first push through the O(commit) lane (a shallow worktree on a book the
                # custodian just created) otherwise reached `store.get(None)` and crashed.
                prior_kuris[folder] = None
                current[folder] = []
                continue
            folder_kuri = root_kuri
        else:
            entry = next((c for c in current[_parent(folder)] if c.label == folder), None)
            if entry is None:
                prior_kuris[folder] = None
                current[folder] = []           # not-yet-existing folder (e.g. a fresh shard) starts empty
                continue
            if not entry.is_folder:
                parent_changes = leaf_changes.get(_parent(folder), {})
                if folder in parent_changes and parent_changes[folder] is None:
                    prior_kuris[folder] = None   # the blocking FILE is removed by THIS changeset — the
                    current[folder] = []         # freed path starts as a fresh empty folder (remove+add
                    continue                     # beneath, one writer's legitimate replace)
                raise ValueError(f"path collision at {folder!r}: the tree holds a FILE leaf there, but "
                                 f"this changeset places content beneath it without removing it — a "
                                 f"malformed changeset (or a merge conflict for the caller to reconcile)")
            folder_kuri = entry.kuri
        prior_kuris[folder] = folder_kuri
        current[folder] = _children(folder_kuri)

    new_kuris: dict[str, str] = {}
    new_counts: dict[str, int | None] = {}     # each REBUILT folder's leaf total (None = unknown). Read by
    #                                            its parent on this same deepest-first pass; an UNTOUCHED
    #                                            sibling's count is never here — it rides in its existing
    #                                            entry via `Child.leaf_count`, exactly like its kuri.
    size_delta = 0                                                  # Σ new − Σ old, accumulated over the touched
    #                                                                 leaves only — the untouched are never summed
    for folder in sorted(touched, key=lambda p: (-_depth(p), p)):   # deepest first → children before parents
        changes = leaf_changes.get(folder, {})
        mounts_here = {p: k for p, k in mnt.items() if _parent(p) == folder}
        placed_mounts: set[str] = set()
        subfolders: list[Entry] = []
        files: list[Entry] = []
        applied: set[str] = set()
        have_subfolders: set[str] = set()
        for c in current[folder]:
            cpath = c.label                                         # the child's full logical path
            if c.is_folder:
                have_subfolders.add(cpath)
                if cpath in changes and changes[cpath] is None:
                    raise ValueError(f"removing a folder path is unsupported: {cpath!r} currently "
                                     f"holds a FOLDER — expand it into its leaf paths first (remove "
                                     f"is leaf-oriented, like TreeBook.apply_leaves)")
                if cpath in mounts_here:
                    # the graft REPLACES this folder entry. Nothing here can tell an owned subtree from
                    # one grafted earlier — they are byte-identical entries, which is the property the
                    # whole design rests on — so this is idempotent re-mounting AND, if the caller aimed
                    # a mount at a subtree it actually owns, a silent unlink. `TreeBook`/`replay` keep
                    # leaves and mounts apart so the caller never has to guess; the primitive cannot.
                    placed_mounts.add(cpath)
                    subfolders.append(_folder_entry(cpath, mounts_here[cpath], mnt_leaves.get(cpath)))
                    continue
                nk = new_kuris.get(cpath, c.kuri)                   # touched → new kuri; untouched → carry
                nc = new_counts.get(cpath, c.leaf_count)            # …and its leaf total, the same way.
                #                                                     `.get` with a default is load-bearing:
                #                                                     a touched folder legitimately maps to
                #                                                     None (unknown), and only an ABSENT key
                #                                                     means "untouched, carry the old one".
                if nk is None:                                      # a touched subfolder PRUNED (emptied) —
                    continue                                        # a changed leaf AT the freed path (if
                #                                                     any) lands via the net-new loop below
                if cpath in changes:                                # a changed LEAF at a SURVIVING folder
                    raise ValueError(f"path collision at {cpath!r}: the tree holds a FOLDER there, but "
                                     f"this changeset places a leaf AT it — a malformed changeset (or a "
                                     f"merge conflict for the caller to reconcile)")
                subfolders.append(_folder_entry(cpath, nk, nc))
            elif cpath in mounts_here:
                if cpath in changes and changes[cpath] is None:
                    size_delta -= (c.size or 0)     # the blocking FILE is retired by THIS changeset and
                    applied.add(cpath)              # the graft takes the freed path — the mount-flavoured
                    continue                        # twin of the remove-then-place a plain delta allows
                raise ValueError(f"mounted subtree and leaf at the same path: {cpath!r} currently holds "
                                 f"a FILE and this changeset does not remove it — a path is a file or a "
                                 f"folder, never both")
            elif cpath in changes:
                applied.add(cpath)
                ch = changes[cpath]
                size_delta -= (c.size or 0)                         # this leaf's OLD bytes leave the total
                if ch is not None:                                  # None = removed → drop the entry
                    size_delta += ch.size                           # …a replace adds the NEW bytes back
                    files.append(_leaf_entry(cpath, ch))
            else:
                files.append(_leaf_entry(cpath, c))                 # untouched sibling — carried VERBATIM,
                #                                                     its entry facts with it (`Child`)
        for lp, ch in changes.items():                             # brand-new leaves (not already present)
            if ch is not None and lp not in applied:
                size_delta += ch.size                               # a NET-NEW leaf adds its bytes (no old to remove)
                files.append(_leaf_entry(lp, ch))
        for sub in touched:                                        # brand-new subfolders (a fresh shard)
            if sub != "/" and _parent(sub) == folder and sub not in have_subfolders:
                if new_kuris.get(sub) is not None:                 # skip a fresh subfolder that ended up empty
                    subfolders.append(_folder_entry(sub, new_kuris[sub], new_counts.get(sub)))
        for mp, mk in mounts_here.items():                         # net-new grafts (nothing was there, or
            if mp not in placed_mounts:                            # the FILE that was is retired above)
                subfolders.append(_folder_entry(mp, mk, mnt_leaves.get(mp)))
        entries = sorted(subfolders, key=lambda e: e.label) + sorted(files, key=lambda e: e.yobj)
        if not entries and folder != "/":
            new_kuris[folder] = None            # PRUNE an emptied folder — its parent won't list it (full-cascade
            continue                            # omits empty folders; the removal propagates up on this deepest-first pass)
        yobj = build_list_yobj(folder, entries)
        new_counts[folder] = yobj.get("leaf_count")   # absent → unknown; the parent above reads it next
        new_kuris[folder] = store.put(canonical_json(yobj).encode("utf-8"),   # == yobj_kuri; content-addressed
                                      shared=shared)

    return CascadeResult(root_kuri=new_kuris["/"],
                         folder_kuris={f: k for f, k in new_kuris.items() if k is not None},
                         size_delta=size_delta,
                         prior_folder_kuris=prior_kuris,
                         pruned={f for f, k in new_kuris.items()
                                 if k is None and prior_kuris.get(f) is not None})
