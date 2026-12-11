"""Incremental index refresh — bring a book's lookup-path projection from one root to another in O(delta).

The index projection is a **derived cache** of a `root_kuri`: `{logical path → kuri}` for every FOLDER
(including `/` → root) and every LEAF (`navigate.walk_tree_entries`). It is rebuildable in full by walking
a root (`full_projection`), which is what `Repository.put_book` stores wholesale. That full walk is O(book)
— fine for a first projection, wasteful when a single leaf changed in a 100k-leaf book.

`project_delta(from_root, to_root)` computes the CHANGE SET between two projections the same way
`treediff` computes a leaf diff — a Merkle-pruned dual walk that never reads an unchanged subtree — but it
emits FOLDER path changes too (a changed leaf moves every ancestor folder's kuri), because the projection
keys on folders as well as leaves. Applying that delta to `full_projection(from_root)` yields exactly
`full_projection(to_root)` — the property the tests pin.

EVERY *CLIENT-SIDE* WRITER OF A WHOLE-BOOK PROJECTION NOW COMES THROUGH HERE — `full_projection_entries`
is the one answer (paths + the carried ytype/size facts): the custodian's post-anchor push
(the custodian's tooling), the post-push sync after a landed kilai push
(`KilaiLocal.projection`, driven by `ops/kilai.py`), and the break-glass backfill
(`ops/sync-index-projection.py`). They each computed their own `dict(book.walk())` — a leaf-only,
graft-descending, facts-less answer — so a book could have two projections written by two writers, both
valid-looking, disagreeing.

TWO WRITERS ARE DELIBERATELY NOT THROUGH HERE, and the distinction matters:
  * `TreeBook._write_through` (`treebook.py`) computes its projection independently BY DESIGN — it projects
    the folders the cascade just built plus the leaves this book owns, which is a different question from
    what a tree WALK reaches. Its answer AGREES on mounts (pinned by `test_cascade_mount.py`); it is not a
    second answer, it is the same answer reached without a walk.
  * `services/index/index/projection_cascade.py` — the App-Engine Cloud-Tasks lane, and the one that
    usually lands. It used to write PATHS ONLY, which blanked every `ytype`/`size` a facts-carrying write
    had put there. Wired by `index/runtime.py` with `delta_rows` / `full_rows` / `landed_steps`, it
    now carries every fact the walk holds, plus the commit stamps. Its paths-only branch remains for a
    caller that injects only `project_delta` / `full_projection` (the tests' fakes), and there the erasure
    class still applies.

GRAFTED subtrees (`cascade.Mount`) stop both walks in the same places. A mounted folder's own path IS
projected — that entry is in this book's own folder yObj and `navigate.resolve` answers it — and nothing
below it ever is: those yObjs belong to another book and record ITS paths, so projecting them would give
this book index entries for paths it does not own, which resolve, and therefore never surface. The mount
set is discovered from the tree (`navigate.mounted_paths`), so no caller has to know grafting exists.

`refresh_tree(store, repository, book_uuid, to_root)` is the server-side entry point the chain watcher
calls on every `root_kuri` advance: it diffs from the index's CURRENT root to the newly-anchored root and
applies the delta via `Repository.refresh_paths`, falling back to a wholesale `put_book` when the base is
unknown (cold index) or unreadable (the diff can't resolve an old subtree). Keyless — logical paths + kuris
only, no unseal — so it runs on the master with the content store, no content key.

THE PUBLIC-FEED PROJECTION RIDES THIS SAME REFRESH (`content.public_feed`). The paths a delta changed are
exactly the posts that could have appeared, changed visibility, or gone, so the feed rows are derived here
from the `(upserts, removals)` already in hand — same watcher tick, no second pipeline to keep in step. It
stays keyless: a public post is one whose anchored bytes are readable WITHOUT a key, which is the gate,
not an accident. Strictly additive — a repository without the feed surface is left alone.
"""
from __future__ import annotations

from typing import Any, Iterable

from .navigate import children, mounted_paths, walk_tree_entries
from .public_feed import derive_public_posts, feeds_this, write_public_posts
from .store import ContentError
from .tree import LIST_YTYPE

_UNSET = object()


class RefreshIntegrityError(ContentError):
    """The anchored tree at `root_kuri` references content ABSENT from the store — a DETERMINISTIC
    refresh failure (data-loss risk), never a transient one: retrying without restoring the bytes (or
    anchoring a good root) fails identically, so callers must ALARM, not just retry. Two kinds:

    - ``missing_leaf``: the tree walked cleanly but `verify_leaves` found leaf kuris with no blob
      behind them (`missing` lists them) — the partially-stranded upload that would otherwise project
      cleanly and only 404 at read time.
    - ``unreadable_tree``: a FOLDER blob of the target tree itself is absent/corrupt, so the
      projection cannot even be computed (`missing` is empty — the walk died before naming kuris).

    Raised BEFORE the repository is touched, so the book's projection stays at its last good root:
    the next anchor/sweep re-diffs from that same base and re-detects (or, once the bytes are back,
    clears) the condition deterministically."""

    def __init__(self, message: str, *, root_kuri: str, missing: list = (), kind: str = "missing_leaf"):
        super().__init__(message)
        self.root_kuri = root_kuri
        self.missing = list(missing)
        self.kind = kind


def supports_delta(repository: Any) -> bool:
    """Whether an incremental `refresh_paths` on `repository` REACHES EVERYTHING THAT WRITE MUST REACH.

    Not `hasattr(repository, "refresh_paths")`. A repository can be a WRAPPER over several backends
    (`index_sync.TeeRepository`: a local index plus one or more push mirrors), and a wrapper defines the
    method because it can route it — which says nothing about whether every backend behind it can take a
    delta. `RemoteIndexRepository` declares `refresh_paths` and raises from it: there is no incremental
    endpoint over HTTP. The tee routes mirror failures to a log by design, so a delta through that pair
    lands locally, is swallowed for the mirror, and returns SUCCESS — leaving the master index frozen at
    whatever projection it last received, silently, from the first write onward.

    So capability is DECLARED, not sniffed: a backend that cannot take a delta sets
    `supports_incremental_refresh = False`, and a wrapper answers for its whole fan-out (all of them, or
    none). Absent a declaration the old duck-check stands, so a third-party repository with a real
    `refresh_paths` and no wrapper keeps working unchanged. Callers must still catch
    `NotImplementedError` — a declaration is a promise, and the wholesale write is what makes a broken
    promise recoverable rather than silent.

    A declaration of True does not conjure the method, so it is CONFIRMED rather than trusted. Without
    that, a repository declaring support it does not implement raises `AttributeError` from the write
    path — and callers guard themselves against `NotImplementedError` (the refusal a declaration might
    honestly be wrong about), not against a missing attribute. So this fails CLOSED: an unbacked
    declaration reads as no support, which is the wholesale write, which every repository can do."""
    declared = getattr(repository, "supports_incremental_refresh", None)
    if declared is not None and not (declared() if callable(declared) else declared):
        return False
    return hasattr(repository, "refresh_paths")


def full_projection(store: Any, root_kuri: str) -> dict:
    """The complete `{path → kuri}` projection for a tree — every folder (incl `/` → root) and leaf. The
    same key space `TreeBook._write_through` / `Repository.put_book` use; O(book)."""
    return {path: kuri for _kind, path, kuri, _yt, _sz in walk_tree_entries(store, root_kuri)}


def full_projection_entries(store: Any, root_kuri: str) -> tuple[dict, dict, dict]:
    """`full_projection` PLUS the two carried facts a `put_book` must send: `(paths, ytypes, sizes)`.

    THE FACTS ARE PART OF THE PROJECTION, not decoration. `ytype` is what lets the index answer "which of
    this book's entries are posts" rather than only "what is at this path", and `size` is what a listing
    reports without opening a leaf. A writer that sends `paths` alone does not merely omit them — it
    OVERWRITES the rows the anchor-side refresh wrote WITH the facts, blanking them, because `put_book` is
    a wholesale replace. So every caller that computes a whole-book projection takes all three from here.

    One walk, and the SAME walk `full_projection` uses, so a book has exactly one answer: folders (incl
    `/`) get the list ytype and no size (a folder's bytes are its children's, and a sum is not a fact of
    the tree); leaves get their own ytype and size. GRAFTED subtrees stop the walk — the mount's own path
    is projected, nothing below it — because `walk_tree_entries` discovers the mount set from the tree."""
    return _projection_of(list(walk_tree_entries(store, root_kuri)))


def _projection_of(entries: list) -> tuple[dict, dict, dict]:
    """`(paths, ytypes, sizes)` from an already-walked entry list — shared by `full_projection_entries`
    and the wholesale rebuild so the two cannot drift into different answers for one tree."""
    paths = {path: kuri for _kind, path, kuri, _yt, _sz in entries}
    ytypes = {path: yt for _kind, path, _kuri, yt, _sz in entries}
    sizes = {path: sz for kind, path, _kuri, _yt, sz in entries if kind == "leaf"}
    return paths, ytypes, sizes


def _segment(label: str) -> str:
    """A child's last path segment — the key children are matched on within a folder (same key
    `navigate.resolve` / `treediff` match on; never the lossy yobj_name slug)."""
    return label.rstrip("/").rsplit("/", 1)[-1]


def _note(facts: Any, c: Any) -> None:
    """Record a child's PROJECTABLE FACTS — the ones its parent folder's yObj already stated, so this
    costs no read and needs no key: its ytype, and (leaves only) its plaintext size. A folder carries no
    size; its bytes are its children's, and a sum is not a fact of the tree."""
    if facts is not None:
        facts[c.label] = {"ytype": c.ytype, "size": None if c.is_folder else c.size,
                          # IX1a's entry `ytypes` (None = the entry does not state them); IX1b projects it
                          "ytypes": None if c.is_folder else c.ytypes}


def _emit_subtree(store: Any, c: Any, upserts: dict, leaves: Any = None, facts: Any = None,
                  mounts: Any = (), added: bool = True) -> None:
    """Upsert `c`'s path→kuri and, if a folder, every descendant folder/leaf — a whole added subtree.
    A GRAFTED folder is emitted and NOT descended: its own path is this book's, everything below it is
    another book's (`mounts` = the target tree's mount set).

    `added` marks the emitted path as one the base tree did not project (IX1b: only an ADDED path's
    unknown `created_*` is filled from the commit). Every descendant is added; the top is too, except
    for an un-mounted folder, whose own path was already projected as the mount."""
    if c.kuri is None:  # a pre-cascade entry carries no kuri — nothing addressable to project
        return
    upserts[c.label] = c.kuri
    _note(facts, c)
    if facts is not None and added:
        facts[c.label]["added"] = True
    if c.is_folder:
        if c.label in mounts:
            return
        for gc in children(store, c.kuri):
            _emit_subtree(store, gc, upserts, leaves, facts, mounts)
    elif leaves is not None:
        leaves.add(c.kuri)


def _collect_subtree(store: Any, c: Any, removals: list, mounts: Any = ()) -> None:
    """Record `c`'s path and, if a folder, every descendant path for removal — a whole dropped subtree.
    A GRAFTED folder stops the descent exactly as it stopped the emit: nothing below it was ever in the
    projection, so removing it would name paths this book never held — and reading it would pay the
    O(subtree) the graft exists to avoid."""
    if c.kuri is None:
        return
    removals.append(c.label)
    if c.is_folder and c.label not in mounts:
        for gc in children(store, c.kuri):
            _collect_subtree(store, gc, removals, mounts)


def _walk(store: Any, a_kuri: str, b_kuri: str, upserts: dict, removals: list,
          leaves: Any = None, facts: Any = None, a_mounts: Any = (), b_mounts: Any = ()) -> None:
    if a_kuri == b_kuri:  # Merkle prune: identical subtree — no folder or leaf below it changed
        return
    a_index = {_segment(c.label): c for c in children(store, a_kuri)}
    b_index = {_segment(c.label): c for c in children(store, b_kuri)}
    for seg in sorted(a_index.keys() | b_index.keys()):
        ca, cb = a_index.get(seg), b_index.get(seg)
        if ca is not None and cb is not None:
            # The mount status is part of the prune's premise, not just the kuri. A folder can keep its
            # exact kuri and change from OWNED to GRAFTED (or back): the parent's entry is byte-identical
            # either way — that indistinguishability is the design — and only the tree's mount record
            # moved. Pruning on the kuri alone skips the one node whose PROJECTION changed completely:
            # everything below it either leaves the projection or arrives in it.
            #
            # This is REACHABLE through ordinary TreeBook verbs, not defensive hardening. `cascade`
            # refuses a leaf inside a graft by testing `folders` — the paths registered as ANCESTORS OF
            # LEAVES — so unfile the leaves first and nothing registers the path, and `mount_folder` over
            # it is accepted. Reproduced with file×3 / unfile×2 / mount_folder: without this guard the
            # watcher's delta strands `/m/x.txt` and `/m/deep/*` in the index forever. The intermediate
            # unanchored root is the DEFAULT, because an anchor window batches writes; and converting an
            # owned subtree into a graft of the identical bytes is the publish-by-reference move this
            # machinery exists for.
            if ca.kuri == cb.kuri and (ca.label in a_mounts) == (cb.label in b_mounts):
                continue                                   # Merkle prune (leaf or whole subtree)
            _note(facts, cb)
            if ca.is_folder and cb.is_folder:
                upserts[cb.label] = cb.kuri                # folder kuri changed — its path is an upsert
                if cb.label in b_mounts:
                    # GRAFTED in the target: the path itself is projected (the entry is this book's own),
                    # nothing below it is. If it was OWNED in the base, everything the book held under it
                    # leaves the projection — removals are applied before upserts, so the mount path is
                    # dropped and re-set in the right order.
                    if ca.label not in a_mounts:
                        _collect_subtree(store, ca, removals, a_mounts)
                    continue
                if ca.label in a_mounts:
                    # UN-mounted: nothing under it was ever projected, so the now-owned subtree arrives
                    # whole rather than as a diff against a base the projection never contained.
                    _emit_subtree(store, cb, upserts, leaves, facts, b_mounts, added=False)
                    continue
                _walk(store, ca.kuri, cb.kuri, upserts, removals, leaves, facts, a_mounts, b_mounts)
            elif not ca.is_folder and not cb.is_folder:
                upserts[cb.label] = cb.kuri                # leaf modified
                if leaves is not None:
                    leaves.add(cb.kuri)
            else:                                          # folder↔leaf swap: drop old subtree, add new
                _collect_subtree(store, ca, removals, a_mounts)
                _emit_subtree(store, cb, upserts, leaves, facts, b_mounts)
        elif ca is not None:
            _collect_subtree(store, ca, removals, a_mounts)     # present only in from → removed
        else:
            _emit_subtree(store, cb, upserts, leaves, facts, b_mounts)   # present only in to → added


def project_delta(store: Any, from_root: str, to_root: str, *,
                  collect_leaves: Any = None, collect_facts: Any = None) -> tuple[dict, list]:
    """The projection change set from `from_root` to `to_root`: `(upserts: {path→kuri}, removals: [path])`.
    Applying it to `full_projection(from_root)` (remove `removals`, then apply `upserts`) reproduces
    `full_projection(to_root)` exactly. O(changed) via Merkle pruning. `upserts` and `removals` may share
    the swap path (a path that flipped folder↔leaf); callers MUST apply removals BEFORE upserts.

    `collect_leaves` (a set, optional) receives the kuri of every upserted LEAF — the ones the walk never
    reads (folders are read to recurse, so an absent folder blob raises; a leaf's bytes are never touched).
    That set is exactly what an integrity verify must HEAD-check: it is the O(delta) blind spot.

    `collect_facts` (a dict, optional) receives `{path: {ytype, size, ytypes}}` for every upserted path
    (`ytypes` = the leaf entry's type ancestry, None when the entry states none) — read off
    the same folder entries the walk already holds, so carrying it costs no extra read and, crucially, no
    key. It is a SIDE channel rather than a third return value because every existing caller unpacks a
    2-tuple."""
    upserts: dict = {}
    removals: list = []
    if from_root == to_root:
        return upserts, removals
    upserts["/"] = to_root                                 # the root's own projection entry always moves
    if collect_facts is not None:
        collect_facts["/"] = {"ytype": LIST_YTYPE, "size": None,  # the root is a folder, like any other
                              "ytypes": None}
    # The mount set of EACH root, discovered from the tree itself — one O(depth) resolve per side, which
    # for a book with no grafts is a single `store.get` of the root folder (the probe finds no such leaf
    # and stops). Both sides are needed because a graft can appear, move, or be replaced by owned content
    # between two roots, and the projection of each side stops in its own places.
    _walk(store, from_root, to_root, upserts, removals, collect_leaves, collect_facts,
          mounted_paths(store, from_root), mounted_paths(store, to_root))
    return upserts, removals


def _verify_leaves_present(store: Any, to_root: str, leaf_kuris: Iterable) -> None:
    """HEAD-check every kuri (`store.has` — metadata only, never a byte read) and raise
    `RefreshIntegrityError(kind='missing_leaf')` naming ALL the absent ones. The walk already proved the
    FOLDER blobs (it read them to recurse); leaves are its blind spot — a partially-stranded upload
    (folders landed, leaf bytes lost) projects cleanly and only 404s at read time without this."""
    missing = sorted({k for k in leaf_kuris if not store.has(k)})
    if missing:
        raise RefreshIntegrityError(
            f"anchored tree {to_root} references {len(missing)} leaf blob(s) absent from the store "
            f"(first: {missing[0]})", root_kuri=to_root, missing=missing, kind="missing_leaf")


def projects_row_facts(repository: Any) -> bool:
    """Whether `repository` takes the IX1b ROW FACTS (`ancestry` / `commit` on `put_book` and
    `refresh_paths`). DECLARED (`projects_row_facts = True`), like `supports_incremental_refresh`, never
    sniffed: every repository double and push mirror in the estate has the old keyword set, and passing it
    new keywords is a TypeError on the write path. Undeclared → the old write, facts dropped."""
    declared = getattr(repository, "projects_row_facts", None)
    return bool(declared() if callable(declared) else declared)


def row_fact_kwargs(repository: Any, ancestry: Any, commit: Any, **extra: Any) -> dict:
    """THE keyword expansion every projection writer spreads into `put_book` / `refresh_paths`: the IX1b
    row facts it knows (`ancestry`, `commit`, and `fill_absent` for a `refresh_paths` that upserts a FULL
    set rather than a delta), sent only to a repository declaring `projects_row_facts`. Writers go through
    this (or pass `ancestry=`/`commit=` by name) — `tests/test_projection_writers_row_facts.py` parses the
    tree and fails on a writer that does neither."""
    if not projects_row_facts(repository):
        return {}
    return {"ancestry": ancestry, "commit": commit, **extra}


def _write_kwargs(repository: Any, ytypes: dict, sizes: dict, ancestry: dict, commit: Any,
                  **extra: Any) -> dict:
    """The keyword facts a projection write carries — the IX1b ones only to a repository declaring them."""
    return {"ytypes": ytypes, "sizes": sizes, **row_fact_kwargs(repository, ancestry, commit, **extra)}


def supports_stamp(repository: Any) -> bool:
    """Whether `repository` STAMPS ROWS IN PLACE (`stamp_rows`: fill an unknown commit stamp on rows
    still at a given kuri, never overwriting one) — the write `TreeBook.record_commit` makes for the rows
    its pre-anchor write-through projected. DECLARED (`stamps_rows = True`) and CONFIRMED (the method
    exists), like `supports_delta`, never sniffed: a wrapper answers for its fan-out (`TeeRepository`: its
    local, authoritative index), and a mirror that cannot stamp (a `RemoteIndexRepository` against an
    index older than the stamp route) is a WARNING on the mirror, never a failure of the local write.
    Undeclared → no stamp pass: the rows stay for the backfill."""
    declared = getattr(repository, "stamps_rows", None)
    return bool(declared() if callable(declared) else declared) and hasattr(repository, "stamp_rows")


def local_writer(repository: Any) -> Any:
    """The repository a LOAD's write-through writes to: `repository.local_writer` when it declares one (a
    `TeeRepository`: its local, authoritative index — mirrors skipped), else `repository` itself.

    A load projects a root the chain ALREADY anchored, written by another lane (or this one, earlier).
    That lane — or the master's own adopt/watcher — is responsible for the master's projection of it,
    with the commit that landed it. A load knows no commit: its wholesale write, forwarded to the master,
    re-filed rows with `changed_*` unknown, set the master's root, and the adopt that followed answered
    `current` — those rows stayed unstamped for good (IX1b gate round 4). So a load reaches the LOCAL
    index only: the process's own reads and resume stay fresh, and the master learns the root from the
    lane that committed it."""
    local = getattr(repository, "local_writer", None)
    return repository if local is None else local


def writes_root_last(repository: Any) -> bool:
    """Can `refresh_tree` write rows WITHOUT moving the root and then advance it once, last? A repository
    declaring the row facts (whose `put_book`/`refresh_paths` take `root_kuri=None`), taking a delta, and
    with `set_root`. Otherwise each write carries its root, as before (a single step, so nothing is lost)."""
    return projects_row_facts(repository) and supports_delta(repository) and hasattr(repository, "set_root")


def _ancestry_of(facts: dict) -> dict:
    """`{path: [ytype, ancestor, …]}` for the leaves whose entries state their ancestry."""
    return {p: list(f["ytypes"]) for p, f in facts.items() if f.get("ytypes") is not None}


def delta_rows(store: Any, from_root: str, to_root: str, *, collect_leaves: Any = None) -> dict:
    """`project_delta` with every carried fact, as one dict: `{upserts, removals, ytypes, sizes,
    ancestry}` — what a delta write sends. The facts come off the folder entries the walk already holds
    (no leaf read, no key)."""
    facts: dict = {}
    upserts, removals = project_delta(store, from_root, to_root, collect_facts=facts,
                                      collect_leaves=collect_leaves)
    return {"upserts": upserts, "removals": removals,
            "ytypes": {p: f["ytype"] for p, f in facts.items()},
            "sizes": {p: f["size"] for p, f in facts.items() if f["size"] is not None},
            "ancestry": _ancestry_of(facts),
            # the upserts the base tree did not project — the only ones whose unknown `created_*` a delta
            # fills (`index.repository.row_facts`)
            "added": sorted(p for p, f in facts.items() if f.get("added"))}


def full_rows(store: Any, to_root: str) -> dict:
    """`full_projection_entries` with the type ancestry too, as `delta_rows`' shape (`removals` empty) —
    what a wholesale write sends. One walk."""
    entries = list(walk_tree_entries(store, to_root, facts=True))
    paths, ytypes, sizes = _projection_of([e[:5] for e in entries])
    ancestry = {e[1]: list(e[5]["ytypes"]) for e in entries if e[0] == "leaf" and "ytypes" in e[5]}
    return {"upserts": paths, "removals": [], "ytypes": ytypes, "sizes": sizes, "ancestry": ancestry,
            "leaves": [e[2] for e in entries if e[0] == "leaf"]}


# ---- the landed commits ---------------------------------------------------------------------------
#
# A projected row carries the commit that CREATED it and the one that last CHANGED it. A folder cannot name
# the commit that contains it (the commit names the root), so the stamp comes from the landed commit yObj —
# cleartext, beside the tree in the same store, so reading it needs no key. A refresh that is handed the
# commit HEAD replays every commit between the index's base and that head, one delta each, so a coalesced
# refresh (N anchors landed while the watcher was busy) stamps each path with the commit that actually
# changed it, and a live projection equals a replay of the chain — which is what the backfill writes.

#: How many commits a refresh will walk back from the head to find the index's base. A coalesced watcher
#: window is a handful; past this the refresh stamps the whole delta with the head (the honest bound: every
#: path in it changed at or before the head) and the backfill restores exact history.
REPLAY_LIMIT = 64

#: How far the walk may PASS OVER commits newer than `to_root` to LOCATE the commit that landed it — a full
#: commit history, bounded ONLY so a `to_root` that is not on the head's chain at all (a divergence the
#: caller did not pre-classify) ends the walk instead of running to genesis on every anchor. This is
#: DELIBERATELY NOT `REPLAY_LIMIT`: locating `to_root` and replaying `base → to_root` are two different
#: budgets, and conflating them stranded every projected row unstamped whenever the anchored commit head
#: ran more than `REPLAY_LIMIT` commits ahead of the root the watcher refreshed to (a checkpointing channel
#: whose on-chain head leads a lagging/coalesced `to_root` by a pending tail longer than the replay bound).
#: A row with no `changed_at` has no entry in IX2's index, so it vanished from `/recent` — the app-timeline
#: gap that needed a manual backfill after every write.
SEARCH_LIMIT = 5000


def read_commit(store: Any, commit_kuri: str) -> Any:
    """The commit yObj at `commit_kuri`, or None when it is absent or unreadable (best-effort: a stamp is a
    projection aid, and a refresh never fails over one)."""
    import json
    try:
        c = json.loads(bytes(store.get(commit_kuri)).decode("utf-8"))
    except Exception:  # noqa: BLE001 — absent/corrupt/remote: no stamp, never a failed refresh
        return None
    return c if isinstance(c, dict) else None


#: The longest `committed_at` a stamp carries. An ISO-8601 instant is ~35 bytes; the bound only has to
#: keep a writer-controlled string well under what a Datastore INDEXED property accepts (1500 bytes).
MAX_COMMITTED_AT = 64


def valid_committed_at(value: Any) -> Any:
    """`value` as ONE canonical instant — UTC, seconds precision, `YYYY-MM-DDTHH:MM:SSZ` — when it is a
    usable commit time, else None (UNKNOWN).

    Usable: a string of at most `MAX_COMMITTED_AT` bytes that parses as ISO-8601 WITH a time and a zone.
    A date-only or naive value is unknown — its zone would be a guess. A non-UTC offset is converted, and a
    fraction is dropped, so every stamp has one spelling and LEXICAL order is TIME order: IX2 sorts
    `changed_at` as a string, and `…:00.5Z` would otherwise sort before `…:00Z`, `+08:00` apart from `Z`.
    (Rows written in the same second tie; IX2 breaks ties by path.)

    The bound exists because commit bytes are writer-controlled: an indexed property Datastore refuses (or
    a value sqlite cannot bind) would fail the projection write on every retry of the same step, and one
    malformed commit would wedge the book's refresh forever."""
    from datetime import datetime, timezone
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > MAX_COMMITTED_AT:
        return None
    if "T" not in value and " " not in value:
        return None                                     # date-only: no time of day to order by
    try:
        at = datetime.fromisoformat(value)
    except ValueError:
        return None
    if at.tzinfo is None or at.utcoffset() is None:
        return None                                     # naive: the zone would be a guess
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def commit_stamp(commit_kuri: str, commit: Any) -> dict:
    """The stamp a row carries for a commit: `{kuri, committed_at}` — `committed_at` None when the commit
    does not record a VALID one (`valid_committed_at`)."""
    return {"kuri": commit_kuri, "committed_at": valid_committed_at((commit or {}).get("committed_at"))}


def is_split_intermediate(commit: dict) -> bool:
    """A split's no-op attestation commit HOLDS the root (`root_kuri == from_root_kuri`) — it changes no
    path, so it stamps none (`commit_root.stable_commit_head` skips the same ones)."""
    return commit.get("from_root_kuri") is not None and commit.get("root_kuri") == commit.get("from_root_kuri")


def landed_steps(store: Any, base: Any, to_root: str, head_commit_kuri: Any, *,
                 limit: Any = REPLAY_LIMIT) -> list:
    """The refresh from `base` to `to_root` as `[(from_root, to_root, stamp)]`, oldest first — one step per
    landed commit between them.

    Walks back from `head_commit_kuri` along `previous_commit_kuri` (split intermediates skipped). The HEAD
    MAY BE AHEAD OF `to_root` — both lanes read the head after the root, and a commit can land in between —
    so the walk first PASSES OVER every commit newer than the one that LANDED `to_root`, and that commit
    becomes the effective head. From there it REPLAYS back, collecting commits until the one that left
    `base` (`from_root_kuri == base`), or one whose root IS `base`.

    TWO INDEPENDENT BUDGETS. The pass-over that LOCATES `to_root`'s landing commit is bounded by
    `SEARCH_LIMIT` (a full history); the REPLAY back to `base` is bounded by `limit` (`REPLAY_LIMIT`). They
    are NOT one budget: a head that leads `to_root` by more than `limit` commits (a checkpointing channel
    whose on-chain head runs ahead of a lagging/coalesced `to_root`, the pending tail between them longer
    than the replay bound) must still find `to_root` — sharing the budget let the pass-over consume it,
    `head_stamp` stayed None, and every projected row was written with `changed_*`/`created_*` unknown,
    invisible to `/recent` until a manual backfill (the app-timeline bug this closes).

    Falls back to ONE step when the chain cannot say more: stamped with the effective head when the base is
    not within `limit` (or a commit is unreadable) — every path in the delta changed at or before it, the
    honest bound — and with `None` (unknown) only when no commit on the walk landed `to_root` (the head is
    BEHIND it or on a divergent branch), or none was given. A COLD base (None) is always one step (see the
    note in the body)."""
    if not head_commit_kuri:
        return [(base, to_root, None)]
    walked: list = []                                  # newest first: (to_root, stamp)
    kuri = head_commit_kuri
    seen: set = set()
    head_stamp = None
    replay = 0                                          # REPLAY steps collected (base → to_root), bounded
    #                                                    separately from the pass-over that LOCATES to_root
    while kuri and kuri not in seen:
        if head_stamp is None:
            if len(seen) >= SEARCH_LIMIT:              # searched a whole history, never saw to_root: unknown
                break
        elif limit is not None and replay >= limit:   # base past the replay bound → collapse to the head
            break
        seen.add(kuri)
        c = read_commit(store, kuri)
        if c is None:
            break
        if not is_split_intermediate(c):
            if head_stamp is None:
                if c.get("root_kuri") == to_root:
                    head_stamp = commit_stamp(kuri, c)     # the commit that LANDED to_root
                    if base is None:
                        # A COLD base is one wholesale step, never a replay from genesis: replaying writes
                        # every intermediate root in turn, and on a book the index already held (a
                        # divergence rebuild passes `from_root=None`) readers would watch it regress to the
                        # first commit. Exact history for a cold book is the backfill's (`index.backfill`).
                        return [(None, to_root, head_stamp)]
                elif base is not None and c.get("root_kuri") == base:
                    break                                  # reached the base, never saw to_root: unknown
            if head_stamp is not None:
                if base is not None and c.get("root_kuri") == base:
                    return _oldest_first(walked, base)     # the index already holds this one
                walked.append((c.get("root_kuri"), commit_stamp(kuri, c)))
                replay += 1
                if c.get("from_root_kuri") == base:        # the commit that left the base
                    return _oldest_first(walked, base)
        kuri = c.get("previous_commit_kuri")
    return [(base, to_root, head_stamp)]


def stamp_for_root(store: Any, head_commit_kuri: Any, root_kuri: str, *, limit: Any = REPLAY_LIMIT) -> Any:
    """The stamp of the commit that landed `root_kuri`, found by walking back from `head_commit_kuri` (the
    same walk `landed_steps` makes), or None. What a WHOLE-BOOK writer (the W2 push, `sync-index-projection`)
    stamps its projection with."""
    return landed_steps(store, None, root_kuri, head_commit_kuri, limit=limit)[0][2]


def projection_rows(store: Any, root_kuri: str, *, head_commit_kuri: Any = None) -> dict:
    """What a WHOLE-BOOK projection writer sends for `root_kuri`: `full_rows` (paths, ytypes, sizes, the
    type ancestry) plus `commit` — the stamp of the commit that landed `root_kuri`, resolved from
    `head_commit_kuri` (None when not given or not found). Every client-side whole-book pusher takes this,
    so no writer projects rows without the facts it could have known."""
    rows = full_rows(store, root_kuri)
    rows["commit"] = stamp_for_root(store, head_commit_kuri, root_kuri) if head_commit_kuri else None
    return rows


def _oldest_first(walked: list, base: Any) -> list:
    steps, frm = [], base
    for to, stamp in reversed(walked):
        steps.append((frm, to, stamp))
        frm = to
    return steps


def _wholesale(store: Any, to_root: str) -> dict:
    """The full O(book) walk of `to_root` for a wholesale step (cold index / unreadable base / no
    incremental support): `full_rows`, with an unreadable target classified as `RefreshIntegrityError`
    (`unreadable_tree`). Reads only; `refresh_tree` writes."""
    try:
        return full_rows(store, to_root)
    except ContentError as e:
        raise RefreshIntegrityError(
            f"anchored tree {to_root} is unreadable from the store ({e})",
            root_kuri=to_root, kind="unreadable_tree") from e


def _plan_step(store: Any, repository: Any, base: Any, to_root: str, stamp: Any) -> Any:
    """ONE step's rows, READ ONLY: `("delta"|"wholesale", to_root, rows, stamp)`, or None when there is
    nothing to do. A delta whose base cannot be read falls back to the wholesale walk of `to_root`."""
    if base == to_root:
        return None
    if not base or not supports_delta(repository):
        return ("wholesale", to_root, _wholesale(store, to_root), stamp)
    leaves: set = set()
    try:
        rows = delta_rows(store, base, to_root, collect_leaves=leaves)
    except ContentError:
        # the base tree isn't fully readable (blobs pruned/absent) — fall back to a wholesale rebuild of
        # to_root, which only needs the new tree's blobs. (A missing blob in the TARGET tree lands here
        # too; the wholesale walk then classifies it as a RefreshIntegrityError instead of succeeding.)
        # A transient base read (a degraded socket) escalates a should-be-O(delta) refresh into a full
        # O(book) walk + HEAD-all here — `stats["path"] == "wholesale"` on a book whose delta was tiny is
        # the burst-latency smell the watcher's metrics surface.
        return ("wholesale", to_root, _wholesale(store, to_root), stamp)
    rows["leaves"] = sorted(leaves)
    return ("delta", to_root, rows, stamp)


def _net(plan: list) -> tuple:
    """What the planned steps do IN SUM: `(paths, removed, sizes, leaves, wholesale)` — every path written
    and its FINAL kuri, the paths removed and not written again, their sizes, the leaf kuris the steps
    upsert that are STILL PROJECTED at the end, and whether any step replaces the book wholesale."""
    paths: dict = {}
    removed: set = set()
    sizes: dict = {}
    leaf_kuris: set = set()
    whole = False
    for kind, _to, rows, _stamp in plan:
        if kind == "wholesale":
            paths, removed, sizes, whole = {}, set(), {}, True
        for p in rows["removals"]:
            paths.pop(p, None)
            sizes.pop(p, None)
            removed.add(p)
        for p, k in rows["upserts"].items():
            paths[p] = k
            removed.discard(p)
            if p in rows["sizes"]:
                sizes[p] = rows["sizes"][p]
            else:
                sizes.pop(p, None)
        leaf_kuris.update(rows.get("leaves") or ())
    live = set(paths.values())
    return paths, removed, sizes, sorted(k for k in leaf_kuris if k in live), whole


def refresh_tree(store: Any, repository: Any, book_uuid: str, to_root: str, *, from_root: Any = _UNSET,
                 verify_leaves: bool = False, stats: Any = None, commit: Any = None) -> int:
    """Refresh `book_uuid`'s projection in `repository` to `to_root`, INCREMENTALLY where possible. This is
    the server-side call the chain watcher makes on a `root_kuri` advance (it runs on the master, against
    the master's index repo + content store — keyless).

    `from_root` defaults to the repository's CURRENT root for the book (the base its stored projection
    corresponds to), so the delta is applied to the right base. A FULL wholesale rebuild is used instead
    when: the base is unknown (cold index — nothing to diff from), the repository has no `refresh_paths`
    (an older impl), or the incremental diff can't read an old subtree (a pruned/absent base tree). Returns
    the number of path changes applied (0 when already at `to_root`). Idempotent: refreshing to the root the
    index already holds is a no-op.

    `commit` names the landed commit(s) the rows are stamped with — `created_*` on a path this
    refresh adds, `changed_*` on one whose kuri it moves (`index.repository.row_facts`):
      * a COMMIT KURI (the channel's commit head, which the watcher reads beside the root): the refresh
        walks back from it to the base (`landed_steps`) and replays ONE DELTA PER COMMIT, oldest first, each
        stamped with its own commit — so N anchors coalesced into one refresh stamp exactly what a refresh
        per anchor would have, and the live projection equals a replay of the chain;
      * a STAMP `{kuri, committed_at}`: one step, every change stamped with it;
      * None: no stamp — a re-filed path keeps `created_*` and its `changed_*` becomes unknown.
    Passed to the repository only when it declares `projects_row_facts`.

    READ EVERYTHING, THEN WRITE. Every step's rows are computed first (folder reads only), then — before
    the repository is touched — the leaves are verified and the public-feed verdict is derived over what the
    steps do IN SUM, and only then are the steps written, oldest first. So `verify_leaves=True` HEAD-checks
    every leaf ANY step upserts that is still projected at `to_root` (`store.has` — metadata only), and
    raises `RefreshIntegrityError` BEFORE any write when one is absent: a leaf an intermediate commit added
    is checked exactly as if the refresh had been one delta. An unreadable target tree (a missing FOLDER
    blob) raises the same error as `kind='unreadable_tree'`. An unreadable INTERMEDIATE tree is not an
    alarm — it is a root nobody serves — so the remaining steps collapse into one step to `to_root`
    stamped with the head (an upper bound on when those paths changed). Both alarms are DETERMINISTIC
    data-loss signals, not transients: the projection stays at its last good root, so the next anchor/sweep
    re-diffs from the same base and re-detects (or clears, once the bytes are restored) the condition.

    `stats` (an optional dict) is filled with `{"path": "delta"|"wholesale", "upserts", "removals",
    "leaf_heads", "steps"}` — the observability hook the watcher threads through to log per-anchor refresh
    cost (delta vs the O(book) wholesale escalation, and the number of leaf HEADs), summed over the steps.
    Purely diagnostic: absent or present, the refresh behaves identically."""
    if not to_root:
        return 0
    base = repository.root_kuri(book_uuid) if from_root is _UNSET else from_root
    if base == to_root:
        return 0
    steps = landed_steps(store, base, to_root, commit) if isinstance(commit, str) else [(base, to_root, commit)]
    plan: list = []
    i = 0
    while i < len(steps):
        frm, to, stamp = steps[i]
        try:
            step = _plan_step(store, repository, frm, to, stamp)
        except RefreshIntegrityError:
            if i == len(steps) - 1:
                raise
            steps = steps[:i] + [(frm, to_root, steps[-1][2])]   # collapse past an unreadable intermediate
            continue
        if step is not None:
            plan.append(step)
        i += 1
    if not plan:
        return 0
    paths, removed, sizes, leaves, whole = _net(plan)
    if verify_leaves:
        _verify_leaves_present(store, to_root, leaves)
    # DERIVE THE FEED FIRST, then write. The paths the steps changed are exactly the posts that could have
    # appeared, changed visibility, or gone, so the feed rides this same refresh — same watcher tick, no
    # second pipeline. But the derivation READS leaf bytes, and a read can fail, so it happens BEFORE the
    # repository is touched: `PublicFeedUnavailable` then leaves the book at its last good root and the
    # next anchor/sweep re-derives from the same base. Deriving afterwards would advance the root first,
    # making every retry an empty delta — a post de-listed by one transient error would never return.
    # Derived over the NET change and written once, after the last step: a path write clears its feed
    # stamp, and a wholesale step clears the book's, so the one write after them all restores exactly the
    # final verdict.
    feed = (derive_public_posts(store, book_uuid, paths, sorted(removed), sizes)
            if feeds_this(repository) else None)
    # ROOT LAST (projection-writers-root-last). Every step's rows are written with its OWN commit's facts
    # and WITHOUT moving the root, then the feed over the net change, then the root — once, to `to_root`,
    # as the final write. A failure anywhere (a transient repository error on step 2) leaves the root at
    # the base, so the retry re-plans the WHOLE range: a public post an earlier step wrote (which cleared
    # its feed stamp) is back in the net change and gets its stamp. Writing each step with its
    # intermediate root instead made the retry plan only the rest, and the post left the feed for good.
    # Nothing reads an intermediate root: none is ever recorded.
    root_last = writes_root_last(repository)
    total = 0
    for kind, to, rows, stamp in plan:
        write_root = None if root_last else to
        if kind == "wholesale":
            kw = _write_kwargs(repository, rows["ytypes"], rows["sizes"], rows["ancestry"], stamp)
            repository.put_book(book_uuid, root_kuri=write_root, paths=rows["upserts"], **kw)
            total += len(rows["upserts"])
        else:
            kw = _write_kwargs(repository, rows["ytypes"], rows["sizes"], rows["ancestry"], stamp,
                               added=rows.get("added") or [])
            repository.refresh_paths(book_uuid, root_kuri=write_root, upserts=rows["upserts"],
                                     removals=rows["removals"], **kw)
            total += len(rows["upserts"]) + len(rows["removals"])
    if feed is not None:
        write_public_posts(repository, book_uuid, *feed)
    if root_last:
        repository.set_root(book_uuid, to_root)             # THE ROOT LAST — the refresh's final write
    if stats is not None:
        stats.update(path="wholesale" if whole else "delta",
                     upserts=sum(len(r["upserts"]) for _k, _t, r, _s in plan),
                     removals=sum(len(r["removals"]) for _k, _t, r, _s in plan),
                     leaf_heads=len(leaves) if verify_leaves else 0, steps=len(plan))
    return total
