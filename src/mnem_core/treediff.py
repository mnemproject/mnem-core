"""Merkle tree diff (kilai): compute the change set between any two tree roots — O(changed), never O(book).

Like git, mnem stores SNAPSHOTS: every root kuri is a complete tree, and a diff is always a pure
function of two roots, computed on demand and never stored as truth.
The walk compares two folders' children keyed on the label's LAST SEGMENT (the same key
``navigate.resolve`` matches on — never the lossy ``yobj_name`` slug) and PRUNES on equal child
kuri: an unchanged subtree's folder yObj is never even read. That Merkle short-circuit is what
makes diffing two 100k-leaf trees that differ in one file cost a handful of ``store.get``s.

The emitted vocabulary is the commit schema's own (``added|modified|removed``); ``renamed`` exists
only in the REPORT, as a post-pass pairing a removed and an added leaf whose CONTENT kuri matches
(the ``source.ypath`` bytes for an ingested leaf, the leaf kuri itself for a raw one) — renames are
computed, never stored, per git. Reads only — duck-typed store ``.get``; no chain, no keys.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from .navigate import Child, children, leaf_source
from .store import ContentError

ADDED = "added"
MODIFIED = "modified"
REMOVED = "removed"
RENAMED = "renamed"  # report-only: the stored vocabulary stays added|modified|removed


@dataclass(frozen=True)
class TreeChange:
    """One leaf's difference between two trees. ``path`` is the leaf's logical path in the ``to``
    tree (the ``from`` tree for a removal); ``from_path`` is set only on a ``renamed`` report."""

    path: str
    change: str                # added | modified | removed | renamed
    from_kuri: str | None      # leaf kuri in the from-tree; None on added
    to_kuri: str | None        # leaf kuri in the to-tree; None on removed
    ytype: str                 # the surviving side's ytype (from-side on removed)
    size: int                  # the surviving side's logical size (from-side on removed)
    size_delta: int
    from_path: str | None = None
    ytypes: tuple | None = None   # the surviving side's entry facts, so a merge that takes this
    graph: tuple | None = None    # change re-places the leaf WITH them; None = the entry carries none


def _segment(label: str) -> str:
    return label.rstrip("/").rsplit("/", 1)[-1]


def content_kuri(store: Any, leaf_kuri: str) -> str:
    """The identity of the bytes behind a tree leaf: the ``source.ypath`` kuri if the leaf is a
    source-bearing yObj (an ingested document/media leaf), else the leaf kuri itself (a raw sealed
    leaf, whose stored bytes don't parse as JSON). Identity only — nothing is unsealed, and any book's
    ypath counts (a shortcut's identity is its target). The parse is `navigate.leaf_source`."""
    try:
        src = leaf_source(store.get(leaf_kuri))
    except (ContentError, ValueError):
        return leaf_kuri
    return leaf_kuri if src is None else src[1]


def diff_trees(store: Any, from_root: str, to_root: str, *, detect_renames: bool = True) -> list[TreeChange]:
    """The change set from ``from_root`` to ``to_root`` — any two roots: book roots, branch vtree
    roots, a commit's tree and its parent's. Deterministic order (path-sorted within each folder,
    depth-first). ``detect_renames=False`` skips the content-pairing post-pass (merge uses the raw
    added/removed vocabulary)."""
    changes: list[TreeChange] = []
    _walk(store, from_root, to_root, changes)
    return _pair_renames(store, changes) if detect_renames else changes


def _walk(store: Any, a_kuri: str, b_kuri: str, out: list[TreeChange]) -> None:
    if a_kuri == b_kuri:  # Merkle prune: identical subtree, nothing below can differ
        return
    a_index = {_segment(c.label): c for c in children(store, a_kuri)}
    b_index = {_segment(c.label): c for c in children(store, b_kuri)}
    for seg in sorted(a_index.keys() | b_index.keys()):
        ca, cb = a_index.get(seg), b_index.get(seg)
        if ca is not None and cb is not None:
            if ca.kuri == cb.kuri:
                continue                           # Merkle prune (leaf or whole subtree)
            if ca.is_folder and cb.is_folder:
                _walk(store, ca.kuri, cb.kuri, out)
            elif not ca.is_folder and not cb.is_folder:
                out.append(TreeChange(path=cb.label, change=MODIFIED, from_kuri=ca.kuri,
                                      to_kuri=cb.kuri, ytype=cb.ytype, size=cb.size,
                                      size_delta=cb.size - ca.size, ytypes=cb.ytypes, graph=cb.graph))
            else:                                  # folder↔leaf swap: full remove + full add
                _emit_side(store, ca, out, removed=True)
                _emit_side(store, cb, out, removed=False)
        elif ca is not None:
            _emit_side(store, ca, out, removed=True)
        else:
            _emit_side(store, cb, out, removed=False)


def _emit_side(store: Any, c: Child, out: list[TreeChange], *, removed: bool) -> None:
    """Emit every leaf under a child present on only one side (the whole subtree for a folder)."""
    if c.kuri is None:  # a pre-cascade entry carries no kuri — nothing addressable to diff
        return
    if c.is_folder:
        from .navigate import walk_leaf_entries  # local: avoid importing the walker on leaf-only diffs
        for path, kuri, ytype, size, facts in walk_leaf_entries(store, c.kuri, facts=True):
            out.append(_one_side(path, kuri, ytype, size, removed, **facts))
    else:
        out.append(_one_side(c.label, c.kuri, c.ytype, c.size, removed, ytypes=c.ytypes, graph=c.graph))


def _one_side(path: str, kuri: str, ytype: str, size: int, removed: bool, *,
              ytypes: tuple | None = None, graph: tuple | None = None) -> TreeChange:
    if removed:
        return TreeChange(path=path, change=REMOVED, from_kuri=kuri, to_kuri=None,
                          ytype=ytype, size=size, size_delta=-size, ytypes=ytypes, graph=graph)
    return TreeChange(path=path, change=ADDED, from_kuri=None, to_kuri=kuri,
                      ytype=ytype, size=size, size_delta=size, ytypes=ytypes, graph=graph)


def _pair_renames(store: Any, changes: list[TreeChange]) -> list[TreeChange]:
    """Pair each added leaf with a removed leaf of identical CONTENT kuri into one ``renamed``
    report entry. First match in path order (stable, deterministic); unpaired entries pass through
    unchanged. Similarity-based detection is deliberately absent — leaves are sealed."""
    removed = [c for c in changes if c.change == REMOVED]
    if not removed or not any(c.change == ADDED for c in changes):
        return changes
    by_content: dict[str, list[TreeChange]] = {}
    for r in removed:
        by_content.setdefault(content_kuri(store, r.from_kuri), []).append(r)
    consumed: set[int] = set()      # id()s of removed entries absorbed into a rename
    renamed: dict[int, TreeChange] = {}  # id() of the added entry -> its rename report
    for a in (c for c in changes if c.change == ADDED):
        pool = by_content.get(content_kuri(store, a.to_kuri))
        if pool:
            r = pool.pop(0)
            consumed.add(id(r))
            renamed[id(a)] = replace(a, change=RENAMED, from_kuri=r.from_kuri,
                                     size_delta=a.size - r.size, from_path=r.path)
    return [renamed.get(id(c), c) for c in changes if id(c) not in consumed]
