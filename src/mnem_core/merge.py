"""Merge machinery (kilai): merge base over a parents[] commit DAG + three-way tree merge.

The two primitives git's merge reduces to, over mnem primitives:

- ``merge_base`` — ALL best common ancestors of two commits, by git's paint-down-to-common walk
  over ``parents[]``, pruned by each commit's ``generation`` (1 + max parent generation) so the
  walk is O(frontier), not O(history). More than one result is a criss-cross — the caller surfaces
  it to the operator; the deterministic pick is the FIRST entry (highest generation, then
  lexicographic kuri), recorded with ``base_ambiguous: true`` so any verifier can recompute it.
- ``merge_trees`` — read-tree's trivial rules on KURIS over (base, ours, theirs): computed as the
  two Merkle-pruned diffs from the base, so only touched paths are examined. One side changed a
  path → take it; both made the identical change → converged; both diverged (including
  delete-vs-modify) → a conflict TRIPLE, never an auto-merge — leaves are sealed bytes, so
  content-level resolution is the operator's (or a porcelain's) act, not this layer's.

The result is REPORT-FIRST: ``merge_trees`` writes nothing — it returns the cascade-ready merged
leaf set (conflicted paths keep ours' version) plus the conflict triples; the caller cascades and
anchors only a fully resolved tree. Pure functions over a duck-typed store; no chain, no keys.
"""
from __future__ import annotations

import heapq
import json
from dataclasses import dataclass, field
from typing import Any

from .cascade import Leaf
from .navigate import walk_leaf_entries
from .treediff import REMOVED, TreeChange, diff_trees

_OURS, _THEIRS, _STALE = 1, 2, 4


def read_commit(store: Any, kuri: str) -> dict:
    """Load a commit yObj (a ``parents[]``-bearing dict) from the content store by its kuri."""
    return json.loads(bytes(store.get(kuri)).decode("utf-8"))


def is_ancestor(store: Any, ancestor_kuri: str, head_kuri: str) -> bool:
    """Whether ``ancestor_kuri`` is reachable from ``head_kuri`` via ``parents[]`` (a commit is its
    own ancestor). Generation-pruned: a frontier commit at or below the target's generation cannot
    lead to it, so deep history is never walked. This is the fast-forward test and the non-FF
    lease guard (a ref advance must have the current head as an ancestor)."""
    if ancestor_kuri == head_kuri:
        return True
    target_gen = read_commit(store, ancestor_kuri).get("generation")
    seen: set[str] = set()
    stack = [head_kuri]
    while stack:
        kuri = stack.pop()
        if kuri == ancestor_kuri:
            return True
        if kuri in seen:
            continue
        seen.add(kuri)
        commit = read_commit(store, kuri)
        gen = commit.get("generation")
        if gen is not None and target_gen is not None and gen <= target_gen:
            continue  # every ancestor of this commit sits strictly below the target's generation
        stack.extend(commit.get("parents", []))
    return False


def merge_base(store: Any, a_kuri: str, b_kuri: str) -> list[str]:
    """ALL best common ancestors of two commits — git's paint-down-to-common: walk both histories
    highest-generation-first, painting each commit with the side(s) that reached it; a commit
    painted by both is a candidate, and everything it reaches is STALE (an ancestor of a candidate
    is never itself best). Returns candidates in deterministic order (generation desc, kuri asc) —
    ``[0]`` is the protocol's deterministic pick; ``len(...) > 1`` is a criss-cross to surface.
    Empty only when the commits share no history (e.g. unrelated root commits)."""
    if a_kuri == b_kuri:
        return [a_kuri]
    commits: dict[str, dict] = {}

    def _load(kuri: str) -> dict:
        if kuri not in commits:
            commits[kuri] = read_commit(store, kuri)
        return commits[kuri]

    flags: dict[str, int] = {}
    heap: list[tuple[int, str]] = []
    # The loop must run while ANY heap entry references a currently-non-stale commit. The original
    # `not all(flags[k] & _STALE for _, k in heap)` rescanned the whole heap every iteration (O(F) each →
    # O(F^2) with duplicate entries). Track that condition incrementally instead: `queued[k]` = live heap
    # entries for k, `nonstale` = entries whose kuri currently lacks _STALE. _STALE is applied LATE (a
    # commit can be pushed non-stale then upgraded), so the count is maintained across BOTH transitions —
    # a push that newly marks a kuri stale, and a pop that turns a candidate stale. Pop order and the
    # results list are byte-identical to the original; only the termination test changes.
    queued: dict[str, int] = {}
    nonstale = 0

    def _push(kuri: str, new_flags: int) -> None:
        nonlocal nonstale
        have = flags.get(kuri, 0)
        if have | new_flags == have:
            return  # nothing new to propagate
        merged = have | new_flags
        flags[kuri] = merged
        heapq.heappush(heap, (-_load(kuri).get("generation", 0), kuri))
        queued[kuri] = queued.get(kuri, 0) + 1
        if not (merged & _STALE):
            nonstale += 1                          # a new non-stale heap entry
        elif not (have & _STALE):                  # this push NEWLY marked kuri stale
            nonstale -= queued[kuri] - 1           # its other queued entries flip stale (the new one is stale)

    _push(a_kuri, _OURS)
    _push(b_kuri, _THEIRS)
    results: list[str] = []
    while heap and nonstale > 0:
        _, kuri = heapq.heappop(heap)
        queued[kuri] -= 1
        if not (flags[kuri] & _STALE):
            nonstale -= 1                          # this popped entry was counted as non-stale
        f = flags[kuri]
        if f & _OURS and f & _THEIRS and not f & _STALE:
            results.append(kuri)
            flags[kuri] = f = f | _STALE           # its whole ancestry is now stale
            nonstale -= queued[kuri]               # its remaining queued entries flip stale
        for parent in _load(kuri).get("parents", []):
            _push(parent, f)
    return results


@dataclass(frozen=True)
class Conflict:
    """Git's index stage-1/2/3 triple for one path: how the base, ours, and theirs each see it
    (``None`` = absent on that side). The replicable unit a ``vcs_merge_state`` yObj records."""

    path: str
    base_kuri: str | None
    ours_kuri: str | None
    theirs_kuri: str | None


@dataclass
class MergeResult:
    """The outcome of a three-way tree merge: the cascade-ready merged leaf set (conflicted paths
    carry ours' version) and the conflict triples. ``clean`` gates recording the merge."""

    leaves: list[Leaf] = field(default_factory=list)
    conflicts: list[Conflict] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not self.conflicts


def merge_trees(store: Any, base_root: str, ours_root: str, theirs_root: str) -> MergeResult:
    """Three-way merge of two trees against their base, on kuris only (trivial rules). Both diffs
    are Merkle-pruned, so cost tracks the changed frontier; the merged leaf set is assembled from
    ours' tree (one walk) plus theirs' non-conflicting changes, ready for one ``cascade()``."""
    ours_changes = {c.path: c for c in diff_trees(store, base_root, ours_root, detect_renames=False)}
    theirs_changes = {c.path: c for c in diff_trees(store, base_root, theirs_root, detect_renames=False)}

    conflicts: list[Conflict] = []
    for path in sorted(ours_changes.keys() & theirs_changes.keys()):
        o, t = ours_changes[path], theirs_changes[path]
        if o.to_kuri == t.to_kuri:
            continue  # identical change on both sides (including both-removed) — converged
        conflicts.append(Conflict(path=path, base_kuri=o.from_kuri,
                                  ours_kuri=o.to_kuri, theirs_kuri=t.to_kuri))
    conflicted = {c.path for c in conflicts}

    merged: dict[str, Leaf] = {        # entry facts ride too: the merged tree is RE-cascaded from these
        path: Leaf(path=path, kuri=kuri, ytype=ytype, size=size, **facts)
        for path, kuri, ytype, size, facts in walk_leaf_entries(store, ours_root, facts=True)
    }
    for path, t in theirs_changes.items():
        if path in conflicted or path in ours_changes:
            continue  # conflicts keep ours' version; identical changes are already in ours' tree
        if t.change == REMOVED:
            merged.pop(path, None)
        else:
            merged[path] = _leaf_of(t)
    return MergeResult(leaves=sorted(merged.values(), key=lambda l: l.path), conflicts=conflicts)


def _leaf_of(change: TreeChange) -> Leaf:
    return Leaf(path=change.path, kuri=change.to_kuri, ytype=change.ytype, size=change.size,
                ytypes=change.ytypes, graph=change.graph)
