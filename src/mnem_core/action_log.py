"""The action-log: a write is an immutable log of recorded intent,
replayed deterministically onto whatever base the chain CAS demands.

Today `anchor_with_rebase` re-runs an opaque caller `refile()` closure on conflict — correct, but
nothing constrains what a retry does. The action-log replaces the closure with **pure replay of
recorded intent** (persistable's discipline): each `add`/`delete`/`mount` is recorded ONCE, with every
nondeterministic input pinned at record time — the bytes are sealed + stored and the rich leaf yObj is
built + stored AT RECORD (`TreeBook.stage_media_leaf`), so the action carries the finished kuris. A
replay is then pure tree surgery (`apply_leaves`, one cascade): same actions ⇒ same leaves ⇒ same root,
on the same base — and on a MOVED base it composes with a concurrent writer's changes instead of
clobbering them, within the merge-safety condition below.

**Merge-safety, enforced here:** replay merges cleanly iff the writers' actions touch disjoint
subtrees whose ancestor chains still exist. Outside that condition the replay must surface a
`MergeConflict`, never silently pick a winner:
  - a TYPE conflict — adding a leaf at a path that is now a folder, or beneath a path that is now a
    leaf — raises (the cascade itself would silently tolerate the collision, so the check lives here);
  - re-adding at an existing leaf path is the **same-leaf rule**: last-writer-wins, allowed;
  - deleting an already-absent path converged with the other writer's delete — the intent is
    satisfied, a no-op, not a conflict.

The log is JSON-serializable (`to_json`/`from_json`): the serialized form carries only pinned kuris and
paths (never bytes — those are content-addressed in the store), so a crashed writer re-drives the same
log until its anchor lands (the optimistic-ACK durability constraint).
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Optional

from .cascade import normalize_path

ADD, DELETE, MOUNT = "add", "delete", "mount"


class MergeConflict(RuntimeError):
    """A replay landed outside the merge-safety condition (a type conflict on the rebased base).
    The caller surfaces it — retrying cannot help; a human (or a pull_request flow) must reconcile."""


@dataclass(frozen=True)
class Action:
    """One recorded intent. For `add`, everything a placement needs is PINNED: the sealed bytes'
    `content_kuri` (the arikuri), the built leaf yObj's `leaf_kuri`, its `ytype` and logical `size` —
    minted once at record time, so a replay can never re-mint a timestamp/uuid/nonce into the bytes
    (same bytes ⇒ same address ⇒ a re-push is a no-op). For `delete`, `leaf_kuri` pins the leaf the
    writer SAW when recording — replay deletes only that exact leaf (a concurrently-modified leaf is
    a MergeConflict, never a silent delete-wins; empty = unconditional, the discouraged escape hatch)."""

    kind: str                       # ADD | DELETE | MOUNT
    path: str                       # normalized logical path
    leaf_kuri: str = ""             # add: the tree-leaf yObj kuri | delete: the leaf EXPECTED at path
    ytype: str = ""                 # add: the leaf's ytype
    size: int = 0                   # add: logical (plaintext) byte size
    content_kuri: str = ""          # add: the sealed bytes' kuri == the arikuri to file
    recorded_at: str = ""           # pinned ISO-8601 timestamp (audit; determinism lives in the kuris)
    base_kuri: str = ""             # add (OPTIMISTIC-CONCURRENCY UPDATE): the leaf this update was
                                    # computed FROM. Empty = an unconditioned add/replace (the §8
                                    # same-leaf last-writer-wins rule, unchanged). Set = a compare-and-
                                    # swap: replay applies it only if the path STILL holds `base_kuri` on
                                    # the rebased base; if a concurrent write moved it, the update is STALE
                                    # → dropped (first-writer-wins), never clobbering. See `replay`.
    # add (SOURCE-BEARING record): the store-only blobs this leaf POINTS AT — the media bytes and the
    # thumbnail a record's `source.ypath` / `thumbnail.ypath` name by kuri. They are not tree leaves (the
    # preservation model: the folder holds the yObj, the bytes live in the store by address), so nothing
    # else would ever file their arikuris; listed here they are attested by the SAME anchor as the record.
    # Empty for a raw-bytes leaf, whose content IS the leaf.
    derivative_kuris: tuple = ()
    folder_kuri: str = ""           # mount: the GRAFTED subtree's folder kuri — the whole of the recorded
                                    # intent, because a folder kuri IS its subtree (see `cascade.Mount`).
                                    # Nothing is staged for a mount: the bytes were written by the ORIGIN
                                    # book and are already content-addressed, so the pin a record-time
                                    # stage exists to provide is the kuri itself. On a DELETE it is the
                                    # OPTIONAL pin of the mount the writer SAW — the graft twin of
                                    # `leaf_kuri`'s delete-vs-modify guard (empty = unconditional).
    # add: the record's ENTRY FACTS — its ytype + every ancestor, and its edges — pinned at record
    # time by the writer that validated it, and written into the leaf's folder entry on replay. None =
    # unknown (a raw/media leaf, or an action recorded before the fields existed): the entry omits them,
    # exactly as before. Normalized like `cascade.Leaf` holds them (tuples), so the action hashes.
    ytypes: Optional[tuple] = None
    graph: Optional[tuple] = None

    def __post_init__(self):
        from .tree import norm_graph, norm_ytypes
        object.__setattr__(self, "ytypes", norm_ytypes(self.ytypes))
        object.__setattr__(self, "graph", norm_graph(self.graph))

    def add_tuple(self, path: str) -> tuple:
        """This ADD as the tuple `apply_leaves` / `apply_delta` take: `(path, kuri, ytype, size)`, plus the
        entry facts as a fifth element ONLY when the action carries some — so a fact-less add is the very
        4-tuple it always was, and every existing consumer of the plan sees no change."""
        from .cascade import facts_json
        base = (path, self.leaf_kuri, self.ytype, self.size)
        facts = facts_json(self)
        return base + (facts,) if facts else base


@dataclass
class ActionLog:
    """The immutable-append session log. Record with an `ActionSession` (which stages bytes as it
    records) or `record_*` directly when the kuris are already staged."""

    actions: list = field(default_factory=list)

    def record_add(self, path: str, *, leaf_kuri: str, ytype: str, size: int,
                   content_kuri: str, recorded_at: str, base_kuri: str = "",
                   derivative_kuris: Iterable[str] = (), facts: Optional[dict] = None) -> Action:
        """`facts`: the record's entry facts (`cascade.record_facts`), when the caller validated it."""
        facts = facts or {}
        a = Action(kind=ADD, path=normalize_path(path), leaf_kuri=leaf_kuri, ytype=ytype,
                   size=int(size), content_kuri=content_kuri, recorded_at=recorded_at, base_kuri=base_kuri,
                   derivative_kuris=tuple(k for k in derivative_kuris if k),
                   ytypes=facts.get("ytypes"), graph=facts.get("graph"))
        self.actions.append(a)
        return a

    def record_delete(self, path: str, *, recorded_at: str, expected_leaf_kuri: str = "") -> Action:
        a = Action(kind=DELETE, path=normalize_path(path), leaf_kuri=expected_leaf_kuri,
                   recorded_at=recorded_at)
        self.actions.append(a)
        return a

    def record_mount(self, path: str, *, folder_kuri: str, recorded_at: str) -> "Action":
        """Record a GRAFT — attach the subtree addressed by `folder_kuri` at `path`, an O(1) publish.

        Nothing is staged, and nothing needs to be: a mount's only nondeterministic input is which subtree
        was published, and that is `folder_kuri` — pinned here, by value, for every replay. So a publish
        becomes an action a session window sweeps like any other, and N publishes in one window coalesce
        into ONE `apply_mounts` (see `replay`)."""
        a = Action(kind=MOUNT, path=normalize_path(path), folder_kuri=folder_kuri,
                   recorded_at=recorded_at)
        self.actions.append(a)
        return a

    def record_unmount(self, path: str, *, recorded_at: str, expected_folder_kuri: str = "") -> "Action":
        """Record a RETRACTION — un-link the graft at `path`. A DELETE, deliberately the same kind a leaf
        retirement records: replay reads the base to see whether the path holds a leaf or a mount, so an
        add-then-delete and a mount-then-delete coalesce by the one path-keyed rule (`_final_intent`)
        instead of by two that could disagree. `expected_folder_kuri` pins the mount the writer saw."""
        a = Action(kind=DELETE, path=normalize_path(path), folder_kuri=expected_folder_kuri,
                   recorded_at=recorded_at)
        self.actions.append(a)
        return a

    def content_kuris(self) -> list:
        """The arikuris this log's NET adds introduce — stable across any rebase (bytes were pinned
        at record time), so the anchor files them ONCE, outside the retry loop. Coalesced: an add a
        later action in the same log deletes never lands in the tree, so its arikuri is not filed.

        A MOUNT contributes NOTHING here, and that is the point of grafting rather than copying: the
        mounted bytes were written and attested by the ORIGIN book. Filing them again would claim this
        book wrote content it deliberately never stored."""
        out: list = []
        for a in _final_intent(self.actions).values():
            if a.kind == ADD and a.content_kuri:
                out.append(a.content_kuri)
                # the blobs a source-bearing record points at ride the same anchor — a record whose media
                # was never attested would be a pointer to bytes the chain never vouched for
                out.extend(k for k in a.derivative_kuris if k not in out)
        return out

    def to_json(self) -> str:
        return json.dumps([action_row(a) for a in self.actions], sort_keys=True)

    @classmethod
    def from_json(cls, payload: str) -> "ActionLog":
        return cls(actions=[action_from_row(row) for row in json.loads(payload)])


def action_row(action: Action) -> dict:
    """An `Action` as its JSON row — the inverse of `action_from_row`, and THE one place a row is written
    (a pending log's `to_json`, a session window's action record).

    The entry facts are written ONLY when known, and the edges in their folder-entry form
    (`[{"predicate", "yobj"}]`). An action without facts therefore serializes to the byte-identical row it
    did before the fields existed — a persisted log or window record written by this code and read by an
    older reader (or hashed) is unchanged for every raw/media leaf. An app that writes session records
    itself (e.g. the drive service) must use this rather than a bare `asdict`, which would add
    `"graph": null, "ytypes": null` — readable here, but no longer the bytes an older reader accepts."""
    row = asdict(action)
    row.pop("ytypes", None)
    row.pop("graph", None)
    from .cascade import facts_json
    row.update(facts_json(action))
    return row


def action_from_row(row: dict) -> Action:
    """An `Action` from its JSON row — THE one place a stored row becomes a dataclass.

    JSON has no tuple, so `derivative_kuris` comes back as a list (or is absent, for a row written
    before the field existed). `Action` is frozen and hashes by value, and a list makes it unhashable
    and unequal to the action it was serialised from. Two readers used to rebuild rows — `from_json`
    coerced, the session store's `collect_actions` did not — so the same action was a tuple on one path
    and a list on the other, and nothing noticed until derivatives went through the store."""
    # `ytypes` / `graph` are OPTIONAL: a row written before the entry facts existed has neither, and
    # loads as an action without them (None → the entry omits them) — `Action.__post_init__` normalizes
    # the JSON forms back to tuples when present.
    return Action(**{**row, "derivative_kuris": tuple(row.get("derivative_kuris") or ())})


class ActionSession:
    """Record intent against a book: `add()` stages the bytes NOW (seal + store + build the leaf yObj —
    `TreeBook.stage_media_leaf`, chain-free) and appends the pinned action; `delete()` records the
    retirement. Nothing touches the tree or the chain until the anchor replays the log (§6: the session
    is pure and unlocked; bytes stream to the store as they are recorded)."""

    def __init__(self, book: Any, *, key: bytes):
        self._book = book
        self._key = key
        self.log = ActionLog()

    def add(self, path: str, data: bytes, *, recorded_at: str, mime_type: Optional[str] = None,
            native_path: Optional[str] = None, source_medium: Optional[str] = None) -> Action:
        """Stage + record one file. `recorded_at` is caller-pinned (the repo's pure-function
        discipline — no wall clock in here); mime defaults from the path, deterministically."""
        if mime_type is None:
            import mimetypes
            mime_type = mimetypes.guess_type(path)[0] or "application/octet-stream"
        content_kuri, leaf = self._book.stage_media_leaf(
            {"path": path, "data": data, "mime_type": mime_type,
             "native_path": native_path, "source_medium": source_medium},
            key=self._key)
        return self.log.record_add(path, leaf_kuri=leaf.kuri, ytype=leaf.ytype, size=leaf.size,
                                   content_kuri=content_kuri, recorded_at=recorded_at)

    def mount(self, path: str, folder_kuri: str, *, recorded_at: str) -> Action:
        """Record a GRAFT at `path`. Stages nothing — the origin book already wrote and attested those
        bytes, and `folder_kuri` is the whole pin (see `ActionLog.record_mount`)."""
        return self.log.record_mount(path, folder_kuri=folder_kuri, recorded_at=recorded_at)

    def delete(self, path: str, *, recorded_at: str) -> Action:
        """Record a retirement, PINNING the leaf currently at `path` — replay then deletes only that
        exact leaf (a concurrent modification is a MergeConflict, never a silent delete-wins).
        Deleting a path this session itself added retires the pending add; deleting a path absent
        from both the base and the session is an error at record time (nothing to delete).

        A path holding a GRAFT records an un-mount pinned to the grafted kuri — the same act, told apart
        by what the base holds rather than by which method the caller reached for."""
        p = normalize_path(path)
        pending = _final_intent(self.log.actions).get(p)
        if pending is not None and pending.kind == ADD:
            return self.log.record_delete(p, recorded_at=recorded_at,
                                          expected_leaf_kuri=pending.leaf_kuri)
        if pending is not None and pending.kind == MOUNT:
            return self.log.record_unmount(p, recorded_at=recorded_at,
                                           expected_folder_kuri=pending.folder_kuri)
        base_mount = (getattr(self._book, "mounts", None) or {}).get(p)
        if base_mount is not None:
            return self.log.record_unmount(p, recorded_at=recorded_at,
                                           expected_folder_kuri=base_mount.kuri)
        from .navigate import NotInTree
        try:
            expected = self._book.resolve(p)
        except NotInTree:
            raise ValueError(f"nothing to delete at {p!r} — the path is in neither the base tree "
                             f"nor this session") from None
        return self.log.record_delete(p, recorded_at=recorded_at, expected_leaf_kuri=expected)


def _final_intent(actions: Iterable[Action]) -> dict:
    """Coalesce ONE writer's ordered log to its net effect per path (an add then delete of the same
    path is a delete; delete then add is the add) — the replay applies net state in one cascade.

    MOUNTS coalesce by the SAME rule and in the same dict, because a path is a file or a folder or a
    graft, never two of them: mount-then-delete is the delete (the graft never happens), delete-then-mount
    is the mount, mount-then-mount is the last mount, and a mount then an add at the same path is the add.
    One rule over one keyspace, so no ordering between the kinds can produce a state the tree cannot hold."""
    final: dict[str, Action] = {}
    for a in actions:
        final[a.path] = a
    return final


def _ancestors(path: str):
    """Every strict ancestor folder path of `path`, nearest first, excluding the root `/` (which is
    always a folder and can never hold a leaf) — derived via `cascade._parent`, the SAME parent
    function the cascade that materializes the tree uses, so replay's notion of the hierarchy can
    never drift from the tree's."""
    from .cascade import _parent
    seg = _parent(path)
    while seg != "/":
        yield seg
        seg = _parent(seg)


def replay(log: ActionLog, book: Any, *, rejected: Optional[list] = None) -> list:
    """Replay the log onto the book's CURRENT tree (possibly rebased to another writer's root) — the
    `refile` for `anchor_with_rebase`, but pure: conflict-checked, coalesced, ONE `apply_leaves` AND ONE
    `apply_mounts`, whatever the window's action count.
    Returns the commit `documents` changelog (`[{path, kuri, change}]`) for this base. Idempotent:
    replaying onto a tree that already holds the log's leaves reproduces the same root.

    MOUNTS (grafts — `MOUNT` actions, and the `DELETE`s that retire them) are folded by the SAME rules, so
    a publish is an action a session window sweeps rather than a call that has to stand outside the
    pipeline. N publishes in one window cost ONE `apply_mounts` — the economy that call exists for — and a
    mixed window costs one of each, never one per action.

    Leaves are applied BEFORE mounts, and the order is load-bearing. A window that empties a folder of
    its leaves and grafts a published subtree AT that path is one legitimate write — the checks below run
    against the EFFECTIVE base (current minus this log's removes), so it is admitted — but only if the
    retirements land first. Applied the other way the book momentarily holds a graft with leaves inside
    it, which the cascade refuses outright. Nothing needs the reverse order.

    MOUNT-vs-LEAF COLLISIONS ARE REFUSED HERE, at the same boundary as every other type conflict, rather
    than being left to raise `ValueError` mid-apply out of `apply_mounts` — half a batch applied and a
    non-`MergeConflict` exception reaching a caller that catches `MergeConflict`. Refused: a graft at a
    path the base holds a LEAF at; a graft at a path the base holds leaves BENEATH (the base owns that
    subtree, and grafting over it would silently unlink every one of them); a graft beneath a leaf; a
    graft beneath another graft; and a leaf at or beneath a graft. Re-grafting the SAME kuri at the same
    path is converged — a no-op, like re-adding an identical leaf — so a redelivered publish task moves
    nothing.

    ONE PATH NEVER CARRIES TWO KINDS, because `_final_intent` keeps one action per path. So the collisions
    above are always between this log and the BASE, never within the log: a mount and an add at one path
    coalesce to whichever was recorded last. MOUNT-THEN-DELETE is likewise a DELETE, exactly as
    add-then-delete is — the graft never happens; on a base holding no such graft that is a converged
    no-op, on a base that does it un-links it. A delete does not say WHICH kind it retires — replay reads
    the base to find out — so a writer need not know whether a path was filed or grafted. The cost is that
    there is no single action meaning "retire the leaf here and graft over it": converting a filed path
    into a grafted one is two windows, and deliberately so, since for a graft that overwrite would swallow
    a whole subtree rather than replace one leaf.

    A MOUNT's changelog entry carries NO `kuri`, deliberately. `documents[].kuri` is a promise: every
    non-removed one must be anchored as an arikuri on the channel (`verify_book`, and the rescue path's
    `carry_arikuris`). A grafted subtree's kuri was attested by the ORIGIN book and this book files
    nothing for it, so recording it there would make this commit promise an attestation that will never
    exist. `/ytypes/commit/` types `change` as a closed enum of added/modified/removed, so a graft is
    recorded in the vocabulary the schema has, with the kuri omitted rather than misstated.

    Raises `MergeConflict` on (a) a TYPE conflict — the add's path became a folder / an ancestor
    became a leaf on the rebased base — and (b) a DELETE-vs-MODIFY race: the leaf at the recorded
    path no longer matches the leaf the writer pinned when recording the delete (deleting someone
    else's concurrent edit would silently pick a winner). Converged intents (delete of already-
    deleted; add of the identical leaf) are no-ops omitted from the changelog. Type-conflict checks
    run against the EFFECTIVE base — the current tree minus this log's own removes — so a log that
    deletes a leaf and adds beneath the freed path is one legitimate write, not a self-conflict.

    OPTIMISTIC-CONCURRENCY UPDATES (opt-in per action via `Action.base_kuri`): an add that carries
    `base_kuri` is a compare-and-swap — it applies only if the path STILL holds `base_kuri` on the
    rebased base. If a concurrent writer moved that leaf first (or removed it), the update is STALE:
    first-writer-wins, so the action is DROPPED rather than clobbering. Dropped actions are appended to
    the caller's `rejected` list (which it reports — an optimistically-ACK'd write that lost the race);
    if `rejected` is None the stale-base collision RAISES `MergeConflict` instead (a caller that didn't
    opt into drop-and-continue). An add WITHOUT `base_kuri` keeps the unconditioned last-writer-wins
    behavior, so every existing caller is unchanged."""
    # the base's leaf map (path → kuri) — the book's in-memory leaf set (maintained by load()/
    # apply_leaves — no store I/O; a rebase repopulates it before replay runs). Read via the public
    # `leaf_map()` surface, not `book._leaves` (the delta twin `replay_delta` reads per-path instead).
    current = book.leaf_map()
    # the base's MOUNT set (path → grafted folder kuri). A book with no grafts has none, and a duck-typed
    # stand-in that predates grafting has no attribute — both mean the same thing here, so both read as {}.
    grafts: dict = {p: m.kuri for p, m in (getattr(book, "mounts", None) or {}).items()}

    intent = _final_intent(log.actions)
    mount_paths = {p for p, a in intent.items() if a.kind == MOUNT}
    removes: list = []
    mount_removes: list = []
    documents: list = []
    for path, a in sorted(intent.items()):
        if a.kind != DELETE:
            continue
        if path in current:
            if a.leaf_kuri and current[path] != a.leaf_kuri:
                raise MergeConflict(f"delete-vs-modify conflict at {path!r}: the leaf changed on the "
                                    f"rebased base since the delete was recorded — reconcile by hand "
                                    f"(or via a pull_request); a replay never silently picks a winner")
            removes.append(path)
            documents.append({"path": path, "kuri": current[path], "change": "removed"})
        elif path in grafts:
            # the path holds a GRAFT, so the retirement is an un-link. Same delete-vs-modify guard: if the
            # graft was re-pointed at another subtree since the writer recorded, retiring it would silently
            # retract someone else's publish.
            if a.folder_kuri and grafts[path] != a.folder_kuri:
                raise MergeConflict(f"delete-vs-remount conflict at {path!r}: the grafted subtree changed "
                                    f"on the rebased base since the retraction was recorded — reconcile "
                                    f"by hand; a replay never silently picks a winner")
            mount_removes.append(path)
            documents.append({"path": path, "change": "removed"})   # no kuri: see the docstring
        # else: converged — both writers retired it (or it was never there)

    # the EFFECTIVE base for type-conflict checks: what the tree looks like after this log's removes
    effective = {p: k for p, k in current.items() if p not in set(removes)}
    effective_grafts = {p: k for p, k in grafts.items() if p not in set(mount_removes)}
    folders: set = set()
    for p in effective:
        folders.update(_ancestors(p))

    adds: list = []
    for path, a in sorted(intent.items()):
        if a.kind != ADD:
            continue
        # `path in mount_paths` is NOT checked here: `_final_intent` keeps one action per path, so a mount
        # and an add at the same path in one log coalesce to the later one and never both survive.
        if path in effective_grafts:
            raise MergeConflict(f"type conflict replaying add at {path!r}: the path holds a GRAFTED "
                                f"subtree — a path is a file or a folder, never both; reconcile by hand "
                                f"(or via a pull_request)")
        for ancestor in _ancestors(path):
            if ancestor in effective_grafts or ancestor in mount_paths:
                raise MergeConflict(f"type conflict replaying add at {path!r}: ancestor {ancestor!r} is a "
                                    f"GRAFTED subtree, whose inside this book does not own — reconcile by "
                                    f"hand (or via a pull_request)")
        if path in folders:
            raise MergeConflict(f"type conflict replaying add at {path!r}: the path is now a FOLDER "
                                f"on the rebased base — reconcile by hand (or via a pull_request); "
                                f"a replay never silently picks a winner")
        for ancestor in _ancestors(path):
            if ancestor in effective:
                raise MergeConflict(f"type conflict replaying add at {path!r}: ancestor {ancestor!r} "
                                    f"is now a LEAF on the rebased base — reconcile by hand (or via "
                                    f"a pull_request); a replay never silently picks a winner")
        if effective.get(path) == a.leaf_kuri:
            continue                                              # converged: identical leaf already there
        if a.base_kuri and effective.get(path) != a.base_kuri:
            # OCC compare-and-swap: this update was computed from `base_kuri`, but the leaf at `path`
            # moved on the rebased base (a concurrent write landed first, or the entity was removed) →
            # the update is STALE. First-writer-wins: drop it, keep the rest of the batch.
            if rejected is None:
                raise MergeConflict(
                    f"stale-base update at {path!r}: expected base {a.base_kuri}, found "
                    f"{effective.get(path)!r} on the rebased base — a concurrent write landed first")
            rejected.append(a)
            continue
        adds.append(a.add_tuple(path))
        documents.append({"path": path, "kuri": a.content_kuri or a.leaf_kuri,
                          "change": "modified" if path in effective else "added"})

    mount_adds: list = []
    for path, a in sorted(intent.items()):
        if a.kind != MOUNT:
            continue
        if path in effective:
            raise MergeConflict(f"type conflict replaying mount at {path!r}: the rebased base holds a "
                                f"LEAF there — a path is a file or a folder, never both; reconcile by "
                                f"hand (or via a pull_request)")
        if path in folders:
            raise MergeConflict(f"type conflict replaying mount at {path!r}: the rebased base owns leaves "
                                f"BENEATH that path, and grafting over it would unlink every one of them "
                                f"— reconcile by hand (or via a pull_request)")
        for ancestor in _ancestors(path):
            if ancestor in effective:
                raise MergeConflict(f"type conflict replaying mount at {path!r}: ancestor {ancestor!r} is "
                                    f"now a LEAF on the rebased base — reconcile by hand (or via a "
                                    f"pull_request)")
            if ancestor in effective_grafts or ancestor in mount_paths:
                raise MergeConflict(f"type conflict replaying mount at {path!r}: ancestor {ancestor!r} is "
                                    f"a GRAFTED subtree, whose inside this book does not own — reconcile "
                                    f"by hand (or via a pull_request)")
        if effective_grafts.get(path) == a.folder_kuri:
            continue                                              # converged: the same graft already there
        mount_adds.append((path, a.folder_kuri))
        documents.append({"path": path,                           # no kuri: see the docstring
                          "change": "modified" if path in effective_grafts else "added"})

    # LEAVES FIRST: `apply_mounts` refuses a path this book holds a leaf at, so a retirement that frees a
    # path for a graft has to have landed. Each is called AT MOST ONCE — the whole window in one cascade
    # apiece, never one per action.
    if adds or removes:
        book.apply_leaves(add=adds, remove=removes)
    if mount_adds or mount_removes:
        book.apply_mounts(add=mount_adds, remove=mount_removes)
    return documents
