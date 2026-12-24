"""kilai porcelain — git operations over a TreeBook.

A `GitBook` wraps a repo book (one book = one repo = one channel) and composes the shipped
primitives into git verbs: `init`, `commit`, `branch`/`delete_branch`, `read` (checkout by path),
`diff`, `merge` (FF or three-way with report-first conflicts), `tag`, `log`. Everything it writes
is a CLEARTEXT structural leaf (`store.put` + `apply_leaves` — never sealed, so closure/fixity stay
keyless and commit identity is a pure function of content); everything it reads resolves through
the book's anchored root, so `TreeBook.load(root_kuri)` reconstructs the whole repo — refs, DAG,
worktrees — from the chain anchor alone.

The vtree convention (§ spec 6): a branch's tree is the EXISTING `cascade()` over the branch's
leaves keyed by branch-relative paths, store-resident (not filed at lookup paths), reachable via
`vcs_commit.tree_kuri` — so identical content at the same relative path hashes identically across
branches, and diff/merge prune on kuri equality between any two branch trees. Branches listed in
`repo.yobj.materialize` (plus the default branch, always; ALL branches while the field is absent)
are MATERIALIZED under `/worktrees/<branch>/` (content lands there via the book's ordinary
`file`/`ingest`/`unfile` with worktree paths; `commit` snapshots it); a non-materialized branch is
the ref leaf alone — reads go ref → `tree_kuri` → navigate, commits take an explicit leaf set.

Every root flip the porcelain makes passes through the §3 coherence invariant (`validate_coherence`
— a build-time self-check here, and the pure function external verifiers run over anchored roots):
a flip that advances a ref must contain the vcs_commit leaf the ref points at, tree resolvable.

Each verb changes the book root exactly once beyond the caller's own content writes — the chain
ANCHOR of that flip (lock + arikuris + CAS, operator-approved) is the bootstrap Stack's act, not
this module's: GitBook is pure content-layer, chain-free, key-needing only where the book-local
type resolver reads sealed `.ytype` leaves. Timestamps are passed in (pure, like `build_commit`).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping, Optional
from uuid import UUID

from .cascade import DEFAULT_LEAF_YTYPE, Leaf, cascade
from .kilai_types import (BRANCH_NAME_RE, REFS_HEADS_PREFIX, REFS_PREFIX, REPO_META_PATH,
                          RESOLUTION_CHOICES, VCS_COMMIT_YTYPE, VCS_MERGE_STATE_YTYPE,
                          VCS_REF_YTYPE, VCS_REPO_YTYPE, VCS_TAG_YTYPE, build_repo_meta,
                          build_vcs_commit, build_vcs_merge_state, build_vcs_ref, build_vcs_tag,
                          check_commit_graph, commit_path, ensure_kilai_types, head_path, merge_state_path, tag_path,
                          worktree_prefix)
from .book_local_types import book_local_resolver
from .merge import Conflict, is_ancestor, merge_base, merge_trees, read_commit
from .navigate import NotInTree, walk_leaf_entries
from .navigate import resolve as tree_resolve
from .store import ContentError
from .tree import canonical_json, yobj_kuri
from .treediff import TreeChange, diff_trees


class GitBookError(ValueError):
    """A kilai porcelain rule was violated (unknown branch, empty commit, tag re-file, …)."""


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_refish(refish: str) -> str:
    """A bare 64-hex oid (the URL-safe rendering of a commit kuri in a `/vcs/` permalink) → its
    `blake3://` kuri; anything else passes through."""
    return f"blake3://{refish}" if _HEX64_RE.match(refish) else refish


def _read_clear_leaf(store: Any, root_kuri: str, path: str) -> dict:
    """A cleartext structural leaf (ref/tag) read through an anchored root — pure and keyless."""
    return json.loads(bytes(store.get(tree_resolve(store, root_kuri, path))).decode("utf-8"))


def resolve_tree(store: Any, root_kuri: str, refish: str) -> str:
    """Anything with a tree — a branch name, `tags/<name>`, or a commit kuri (bare hex tolerated) —
    to its vtree root, reading ONLY cleartext leaves through `root_kuri`. Pure and keyless, so the
    serving layer resolves refs with no `GitBook` (and no book-local type key) at all."""
    refish = normalize_refish(refish)
    if refish.startswith("blake3://"):
        return read_commit(store, refish)["tree_kuri"]
    if refish.startswith("tags/"):
        try:
            tag = _read_clear_leaf(store, root_kuri, tag_path(refish[len("tags/"):]))
        except NotInTree:
            raise GitBookError(f"unknown tag {refish!r}") from None
        return read_commit(store, tag["object_kuri"])["tree_kuri"]
    try:
        ref = _read_clear_leaf(store, root_kuri, head_path(refish))
    except NotInTree:
        raise GitBookError(f"unknown branch {refish!r}") from None
    return read_commit(store, ref["commit_kuri"])["tree_kuri"]


class VcsIndex:
    """The serving-side vcs resolver (an optional media route): resolves
    `(book_uuid, refish, path)` → the leaf kuri at a BRANCH-RELATIVE path inside the ref's vtree.
    Holds the live `book_uuid → TreeBook` mapping by reference (like `TreeIndex`), and is entirely
    keyless — refs, tags, commits, and vtree folders are all cleartext structural yObjs. This is
    what `ContentServer.serve_vcs` duck-types as its `VcsResolver`: a branch head serves the
    branch's current state, a tag or commit kuri serves a snapshot FOREVER (the historical
    permalink), all through the same anchored root."""

    def __init__(self, books: Mapping[str, Any]):
        self._books = books

    def tree_for(self, book_uuid: str, refish: str) -> Optional[str]:
        """The ref's vtree root, or None (unknown book/ref — the serving layer's 404)."""
        book = self._books.get(book_uuid)
        if book is None or book.root_kuri is None:
            return None
        try:
            return resolve_tree(book.store, book.root_kuri, refish)
        except (GitBookError, NotInTree, ContentError, KeyError):
            return None

    def kuri_for(self, book_uuid: str, refish: str, path: str) -> Optional[str]:
        tree = self.tree_for(book_uuid, refish)
        if tree is None:
            return None
        try:
            return tree_resolve(self._books[book_uuid].store, tree, path)
        except NotInTree:
            return None


class NonFastForward(GitBookError):
    """A ref advance whose current head is NOT an ancestor of the proposed one — the lease guard.
    Refused: history rewrite does not exist; make new history (commit/merge) instead."""


class CoherenceError(GitBookError):
    """A root flip violated the §3 coherence invariant (a ref advanced without its commit leaf,
    or to a commit whose tree does not resolve). The porcelain constructs flips that can't —
    this firing means a bug or a hand-rolled write; the chain reflog makes it attributable."""


@dataclass
class MergeOutcome:
    """What a merge did: `fast_forward` (ref moved, no new commit), `merged` (a two-parent commit),
    `up_to_date` (nothing to do), or `conflicts` (REPORT-FIRST by default: nothing was written; the
    triples say how base/ours/theirs each see every divergent path — rerun after resolving. With
    `defer=True` the triples were also FILED as a vcs_merge_state at `merge_state_path`)."""

    kind: str
    commit_kuri: Optional[str] = None
    tree_kuri: Optional[str] = None
    conflicts: list[Conflict] = field(default_factory=list)
    base_ambiguous: bool = False
    merge_state_path: Optional[str] = None


def validate_coherence(store: Any, from_root: Optional[str], to_root: str) -> list[str]:
    """The §3 coherence invariant, checkable by ANY verifier from two anchored roots alone (pure,
    keyless, Merkle-pruned): every ref under `/repo/refs/` that the `from_root` → `to_root` flip
    advanced must point at a vcs commit whose leaf `to_root` CONTAINS (filed in the same cascade
    or already there) and whose `tree_kuri` resolves in the store. Returns violation strings —
    empty means coherent. `from_root=None` audits every ref in `to_root` (the first flip)."""
    if from_root is None:
        advanced = [(path, kuri) for path, kuri, _, _ in walk_leaf_entries(store, to_root)
                    if path.startswith(REFS_PREFIX)]
    else:
        advanced = [(c.path, c.to_kuri)
                    for c in diff_trees(store, from_root, to_root, detect_renames=False)
                    if c.path.startswith(REFS_PREFIX) and c.to_kuri is not None]
    violations: list[str] = []
    for path, ref_kuri in advanced:
        try:
            ref = json.loads(bytes(store.get(ref_kuri)).decode("utf-8"))
        except (ContentError, UnicodeDecodeError, ValueError):
            violations.append(f"{path}: unreadable ref leaf {ref_kuri}")
            continue
        commit_kuri = ref.get("commit_kuri") or ref.get("object_kuri")   # head | tag
        if not commit_kuri:
            violations.append(f"{path}: ref leaf carries no commit_kuri/object_kuri")
            continue
        try:
            filed = tree_resolve(store, to_root, commit_path(commit_kuri))
        except NotInTree:
            violations.append(f"{path}: advanced to {commit_kuri} but its commit leaf "
                              f"is not filed at {commit_path(commit_kuri)}")
            continue
        if filed != commit_kuri:
            violations.append(f"{path}: the leaf at {commit_path(commit_kuri)} is {filed}, "
                              f"not the commit the ref points at")
            continue
        try:
            store.get(read_commit(store, commit_kuri)["tree_kuri"])
        except (ContentError, KeyError, UnicodeDecodeError, ValueError):
            violations.append(f"{path}: commit {commit_kuri} has no resolvable tree_kuri")
    return violations


def _conflict_entry(c: Conflict) -> dict:
    """A Conflict triple as a vcs_merge_state `conflicts[]` entry — absent sides OMITTED."""
    entry: dict = {"path": c.path}
    for side, kuri in (("base_kuri", c.base_kuri), ("ours_kuri", c.ours_kuri),
                       ("theirs_kuri", c.theirs_kuri)):
        if kuri is not None:
            entry[side] = kuri
    return entry


def _resolved_leaf(entry: dict, prior: Optional[Leaf], theirs_changes: dict) -> Optional[Leaf]:
    """One conflicted path's resolved leaf (None = the path is deleted). `prior` is ours' leaf as
    the recomputed merge carried it; a `theirs` choice reads ytype/size off the recomputed
    base→theirs diff; a `manual` choice is self-sufficient (kuri/ytype/size recorded in the
    state). Choosing a side that deleted the path IS choosing the deletion."""
    path, res = entry["path"], entry["resolution"]
    choice = res["choice"]
    if choice == "delete":
        return None
    if choice == "manual":
        return Leaf(path=path, kuri=res["kuri"], ytype=res["ytype"], size=res["size"])
    if entry.get(f"{choice}_kuri") is None:
        return None
    if choice == "ours":
        return prior                                         # ours' version — already walked
    t = theirs_changes[path]
    return Leaf(path=path, kuri=t.to_kuri, ytype=t.ytype, size=t.size, ytypes=t.ytypes, graph=t.graph)


class GitBook:
    """The git surface of one repo book. Pure content-layer: the caller anchors root flips."""

    def __init__(self, book: Any, *, key: bytes):
        self.book = book
        self.store = book.store
        self._load = book_local_resolver(book, key=key)

    # --- plumbing ---------------------------------------------------------------------

    def _read_clear(self, path: str) -> dict:
        """A cleartext structural leaf (ref/tag/commit/repo meta) at a lookup path."""
        return json.loads(bytes(self.store.get(self.book.resolve(path))).decode("utf-8"))

    def _graft(self, yobj: dict) -> tuple[str, int]:
        """Store a cleartext vcs yObj content-addressed; returns (kuri, logical size)."""
        data = canonical_json(yobj).encode("utf-8")
        return self.store.put(data), len(data)

    def _worktree_leaves(self, branch: str) -> list[Leaf]:
        """The branch's leaves, keyed BRANCH-RELATIVE (the vtree input). Walks ONLY the
        `/worktrees/<branch>/` subtree — O(worktree), never the whole book (all history +
        every other branch's worktree live in the same root). The walk still yields each leaf's
        full `/worktrees/<branch>/...` label, so the branch-relative re-key is unchanged."""
        prefix = worktree_prefix(branch)
        if self.book.root_kuri is None:
            return []
        try:
            folder_kuri = tree_resolve(self.store, self.book.root_kuri, prefix.rstrip("/"))
        except NotInTree:
            return []                                        # unborn/absent worktree folder
        return [Leaf(path=path[len(prefix) - 1:], kuri=kuri, ytype=ytype, size=size)
                for path, kuri, ytype, size in walk_leaf_entries(self.store, folder_kuri)]

    def _worktree_paths(self, branch: str) -> list[str]:
        """Full logical paths of every leaf under `/worktrees/<branch>/` — walks ONLY that subtree
        (O(worktree)), never the whole book (the delete/dematerialize removal set). Same subtree-scoped
        walk as `_worktree_leaves`, returning bare paths."""
        prefix = worktree_prefix(branch)
        if self.book.root_kuri is None:
            return []
        try:
            folder_kuri = tree_resolve(self.store, self.book.root_kuri, prefix.rstrip("/"))
        except NotInTree:
            return []
        return [path for path, _kuri, _ytype, _size in walk_leaf_entries(self.store, folder_kuri)]

    def _vtree(self, leaves: list[Leaf]) -> str:
        """Cascade a branch-relative leaf set into its store-resident vtree root."""
        if not leaves:
            raise GitBookError("nothing to snapshot (the branch worktree is empty)")
        return cascade(leaves, self.store).root_kuri

    def head(self, branch: str) -> Optional[dict]:
        """The branch's ref yObj, or None while the branch is unborn."""
        try:
            return self._read_clear(head_path(branch))
        except NotInTree:
            return None

    def repo_meta(self) -> dict:
        try:
            return self._read_clear(REPO_META_PATH)
        except NotInTree:
            raise GitBookError("not a kilai repo (no /repo/meta/repo.yobj — run init)") from None

    def resolve_tree(self, refish: str) -> str:
        """Anything with a tree: a branch name, `tags/<name>`, or a commit kuri → its vtree root
        (the module-level pure function, over this book's current root)."""
        if self.book.root_kuri is None:
            raise GitBookError(f"unknown branch {refish!r}")
        return resolve_tree(self.store, self.book.root_kuri, refish)

    def _ref_leaf(self, branch: str, commit_kuri: str, tree_kuri: str,
                  updated_at: Optional[str]) -> tuple:
        yobj = build_vcs_ref(self.book.book_uuid, load=self._load, ref=f"heads/{branch}",
                             commit_kuri=commit_kuri, tree_kuri=tree_kuri, updated_at=updated_at)
        kuri, size = self._graft(yobj)
        return (head_path(branch), kuri, VCS_REF_YTYPE, size)

    def _guard_advance(self, branch: str, new_commit_kuri: str) -> None:
        """The non-FF lease guard: the current head must be an ancestor of the proposed commit.
        History rewrite does not exist — protected or not, a non-FF move is refused here; new
        history (a merge) is the way forward."""
        current = self.head(branch)
        if current and not is_ancestor(self.store, current["commit_kuri"], new_commit_kuri):
            raise NonFastForward(f"refusing non-fast-forward move of heads/{branch}")

    def _apply(self, *, add: Any = (), remove: Any = ()) -> str:
        """Every porcelain write lands here: ONE cascade, then the §3 coherence invariant asserted
        over the root flip (the build-time check; external verifiers run `validate_coherence` over
        anchored roots independently). Returns the new root kuri."""
        before = self.book.root_kuri
        root = self.book.apply_leaves(add=add, remove=remove)
        violations = validate_coherence(self.store, before, root)
        if violations:
            raise CoherenceError("; ".join(violations))
        return root

    def is_materialized(self, branch: str) -> bool:
        """Whether the branch projects into `/worktrees/<branch>/`: the default branch
        always; otherwise per `repo.yobj.materialize` — an ABSENT list means every branch (v1),
        a present list (even empty) is the authoritative allowlist."""
        meta = self.repo_meta()
        if branch == meta["default_branch"]:
            return True
        listed = meta.get("materialize")
        return True if listed is None else branch in listed

    def branches(self) -> list[str]:
        """Every live branch name (the refs under /repo/refs/heads/), sorted."""
        try:
            heads = self.book.list(REFS_HEADS_PREFIX.rstrip("/"))
        except NotInTree:
            return []
        return sorted(c.label.rsplit("/", 1)[-1][:-len(".yobj")]
                      for c in heads if not c.is_folder)

    def _worktree_sync(self, branch: str, target_tree: str) -> tuple[list, list]:
        """(add, remove) leaf-surgery that makes `/worktrees/<branch>/` mirror `target_tree` —
        computed as the Merkle-pruned diff, so an FF touches only what changed."""
        prefix = worktree_prefix(branch)
        current = self._worktree_leaves(branch)
        current_tree = cascade(current, self.store).root_kuri if current else None
        add: list = []
        remove: list = []
        if current_tree is None:
            for path, kuri, ytype, size in walk_leaf_entries(self.store, target_tree):
                add.append((prefix[:-1] + path, kuri, ytype, size))
            return add, remove
        for c in diff_trees(self.store, current_tree, target_tree, detect_renames=False):
            if c.change == "removed":
                remove.append(prefix[:-1] + c.path)
            else:
                add.append((prefix[:-1] + c.path, c.to_kuri, c.ytype, c.size))
        return add, remove

    # --- verbs ------------------------------------------------------------------------

    def init(self, *, default_branch: str = "main", protected_branches: tuple = ("main",),
             materialize: Optional[Any] = None, key: bytes, signer: Any,
             file_arikuri: bool = True) -> dict:
        """Make the book a kilai repo: define the five types (idempotent) + graft the repo
        singleton. Like git, the default branch is unborn until its first commit. `materialize`
        omitted keeps every branch projected (v1); a list is the authoritative allowlist of
        `/worktrees/` projections, the default branch always implied. `file_arikuri=False` keeps
        init fully chain-free (the bootstrap `vcs_init` wrapper anchors the flip itself; the sealed
        `.ytype` kuris ride that ONE op commit's arikuri loop — spec §8 init's one-ANCHOR shape)."""
        ensure_kilai_types(self.book, key=key, signer=signer, file_arikuri=file_arikuri)
        try:
            return self._read_clear(REPO_META_PATH)          # already a repo — idempotent
        except NotInTree:
            pass
        meta = build_repo_meta(self.book.book_uuid, load=self._load,
                               default_branch=default_branch,
                               protected_branches=protected_branches, materialize=materialize)
        kuri, size = self._graft(meta)
        self._apply(add=[(REPO_META_PATH, kuri, VCS_REPO_YTYPE, size)])
        return meta

    def commit(self, branch: str, message: str, *, author: dict, committed_at: str,
               allow_empty: bool = False, leaves: Optional[list[Leaf]] = None,
               graph: Optional[list] = None) -> str:
        """Snapshot the branch worktree into a vcs commit and advance the ref — commit leaf + ref
        leaf land in ONE root flip (the caller's anchor is the reflog line). Returns the commit
        kuri (the oid). A NON-materialized branch has no worktree to snapshot: pass `leaves` (the
        full branch-relative leaf set — kuris already stored) explicitly; on a materialized branch
        the worktree is the truth and `leaves` is refused.

        `graph`: the commit's links, a list of base-type edges (`kilai_types.commit_link` builds one).
        They are stored UNENCRYPTED with the commit, readable without the book key. A bad edge is refused
        before anything is written. Links stay on THIS commit: a merge commit made over it has none."""
        graph = check_commit_graph(graph)                    # first: the snapshot below writes folders
        if not BRANCH_NAME_RE.match(branch):
            raise GitBookError(f"invalid branch name {branch!r}")
        if leaves is None:
            if not self.is_materialized(branch):
                raise GitBookError(
                    f"branch {branch!r} is not materialized — no worktree to snapshot; pass an "
                    f"explicit leaf set (leaves=...) or materialize({branch!r}) first")
            leaves = self._worktree_leaves(branch)
        elif self.is_materialized(branch):
            raise GitBookError(f"branch {branch!r} is materialized — its worktree is the truth; "
                               f"file content there instead of passing leaves")
        tree = self._vtree(list(leaves))
        ref = self.head(branch)
        if ref is None:
            parents: list = []
            generation = 1
        else:
            parent = read_commit(self.store, ref["commit_kuri"])
            if not allow_empty and parent["tree_kuri"] == tree:
                raise GitBookError(f"nothing to commit on {branch!r} (tree unchanged)")
            parents = [ref["commit_kuri"]]
            generation = parent["generation"] + 1
        commit = build_vcs_commit(self.book.book_uuid, load=self._load, tree_kuri=tree,
                                  parents=parents, generation=generation, author=author,
                                  message=message, committed_at=committed_at, graph=graph)
        kuri, size = self._graft(commit)
        assert kuri == yobj_kuri(commit)                     # the oid IS the grafted leaf's kuri
        self._apply(add=[
            (commit_path(kuri), kuri, VCS_COMMIT_YTYPE, size),
            self._ref_leaf(branch, kuri, tree, committed_at),
        ])
        return kuri

    def branch(self, name: str, from_branch: str, *, updated_at: Optional[str] = None) -> str:
        """Create a branch at another branch's head — one ref leaf, plus (if the branch is in the
        materialize set) worktree grafts of the SAME leaf yObjs (zero content copied; git's free
        branching). A non-materialized branch IS just the ref leaf — reads resolve through the
        tree (`resolve_tree`/`read`). Returns the head commit kuri."""
        if not BRANCH_NAME_RE.match(name):
            raise GitBookError(f"invalid branch name {name!r}")
        if self.head(name) is not None:
            raise GitBookError(f"branch {name!r} already exists")
        source = self.head(from_branch)
        if source is None:
            raise GitBookError(f"unknown branch {from_branch!r} (no pointerless refs)")
        tree = read_commit(self.store, source["commit_kuri"])["tree_kuri"]
        add, remove = self._worktree_sync(name, tree) if self.is_materialized(name) else ([], [])
        self._apply(
            add=[self._ref_leaf(name, source["commit_kuri"], tree, updated_at), *add],
            remove=remove)
        return source["commit_kuri"]

    def delete_branch(self, name: str) -> None:
        """Retire the ref leaf + worktree — a prune, not an erasure: its commits stay filed under
        /repo/commits/ forever and every past anchored root still holds the old ref."""
        meta = self.repo_meta()
        if name in meta.get("protected_branches", []) or name == meta["default_branch"]:
            raise GitBookError(f"refusing to delete protected branch {name!r}")
        if self.head(name) is None:
            raise GitBookError(f"unknown branch {name!r}")
        worktree = self._worktree_paths(name)
        self._apply(remove=[head_path(name), *worktree])

    def rescue_branch(self, name: str, commit_kuri: str, *, updated_at: Optional[str] = None) -> str:
        """B#3b (the spec's rescue section): file a ref at an ALREADY-BUILT commit — a stranded local
        head whose anchoring lost the from_root race — grafting, in the SAME flip, every ancestor
        commit leaf the current tree does not file (the coherence invariant: a ref never points at an
        unfiled commit; the stranded commits reference only vtrees, so they ride untouched). No
        worktree materialization — a rescue branch is a temporary vessel for an ordinary merge, not a
        checkout surface. Returns the head commit kuri."""
        if not BRANCH_NAME_RE.match(name):
            raise GitBookError(f"invalid branch name {name!r}")
        if self.head(name) is not None:
            raise GitBookError(f"branch {name!r} already exists")
        head_commit = read_commit(self.store, commit_kuri)
        add: list = []
        todo, seen = [commit_kuri], set()
        while todo:                                          # walk the stranded DAG segment
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            if self.book.has_path(commit_path(k)):           # already filed on this side — stop here
                continue
            add.append((commit_path(k), k, VCS_COMMIT_YTYPE, len(bytes(self.store.get(k)))))
            todo.extend(read_commit(self.store, k).get("parents", []))
        self._apply(add=[
            *add, self._ref_leaf(name, commit_kuri, head_commit["tree_kuri"], updated_at)])
        return commit_kuri

    def read(self, refish: str, path: str, *, key: bytes) -> bytes:
        """Checkout-by-path: ref → tree → leaf → sealed bytes → unseal. Zero chain writes; works
        for any branch, tag, or historical commit kuri."""
        from . import navigate
        from .treediff import content_kuri

        leaf_kuri = navigate.resolve(self.store, self.resolve_tree(refish), path)
        return self.book.archiver.retrieve(content_kuri(self.store, leaf_kuri),
                                           self.book.channel_id, key=key)

    def diff(self, from_refish: str, to_refish: str, **kw) -> list[TreeChange]:
        """The computed change set between any two refs/commits (Merkle-pruned, never stored)."""
        return diff_trees(self.store, self.resolve_tree(from_refish),
                          self.resolve_tree(to_refish), **kw)

    def status(self, branch: str) -> list[TreeChange]:
        """Uncommitted changes: the branch head's tree vs the worktree as it stands now."""
        if not self.is_materialized(branch):
            raise GitBookError(f"branch {branch!r} is not materialized (no worktree to diff)")
        leaves = self._worktree_leaves(branch)
        ref = self.head(branch)
        if ref is None:
            return [TreeChange(path=l.path, change="added", from_kuri=None, to_kuri=l.kuri,
                               ytype=l.ytype, size=l.size, size_delta=l.size) for l in leaves]
        head_tree = read_commit(self.store, ref["commit_kuri"])["tree_kuri"]
        if not leaves:
            return diff_trees(self.store, head_tree, cascade([], self.store).root_kuri)
        return diff_trees(self.store, head_tree, cascade(leaves, self.store).root_kuri)

    def merge(self, from_branch: str, into_branch: str, *, author: dict, committed_at: str,
              message: Optional[str] = None, defer: bool = False) -> MergeOutcome:
        """Merge one branch into another: fast-forward when possible (a pure ref+worktree move),
        else a three-way vtree merge — conflicts are REPORT-FIRST (nothing written, deterministic
        rerun) unless `defer=True`, which FILES the triples as an open `vcs_merge_state` (spec
        §4.5: conflicts are data — resolvable and finishable later, by any actant, via
        `resolve_merge`/`finish_merge`); a clean merge records a two-parent commit (first parent =
        `into_branch`) and lands commit + ref + worktree delta in ONE root flip."""
        ours = self.head(into_branch)
        theirs = self.head(from_branch)
        if ours is None or theirs is None:
            raise GitBookError(f"both branches must exist to merge "
                               f"({from_branch!r} -> {into_branch!r})")
        ours_k, theirs_k = ours["commit_kuri"], theirs["commit_kuri"]
        if is_ancestor(self.store, theirs_k, ours_k):
            return MergeOutcome(kind="up_to_date", commit_kuri=ours_k,
                                tree_kuri=read_commit(self.store, ours_k)["tree_kuri"])
        # read each parent commit ONCE (each read = blake3 re-hash + possible network round-trip); the
        # tree_kuri + generation below all come from these two dicts. (The up_to_date early-return above
        # keeps its single read — do not add work to that path.)
        ours_commit = read_commit(self.store, ours_k)
        theirs_commit = read_commit(self.store, theirs_k)
        theirs_tree = theirs_commit["tree_kuri"]
        materialized = self.is_materialized(into_branch)
        if is_ancestor(self.store, ours_k, theirs_k):        # fast-forward: pointer motion only
            add, remove = self._worktree_sync(into_branch, theirs_tree) if materialized else ([], [])
            self._apply(
                add=[self._ref_leaf(into_branch, theirs_k, theirs_tree, committed_at), *add],
                remove=remove)
            return MergeOutcome(kind="fast_forward", commit_kuri=theirs_k, tree_kuri=theirs_tree)

        bases = merge_base(self.store, ours_k, theirs_k)
        if not bases:
            raise GitBookError("refusing to merge unrelated histories (no common ancestor)")
        base_tree = read_commit(self.store, bases[0])["tree_kuri"]
        ours_tree = ours_commit["tree_kuri"]
        result = merge_trees(self.store, base_tree, ours_tree, theirs_tree)
        if not result.clean:
            outcome = MergeOutcome(kind="conflicts", conflicts=result.conflicts,
                                   base_ambiguous=len(bases) > 1)
            if defer:
                state = build_vcs_merge_state(
                    self.book.book_uuid, load=self._load, ours_ref=f"heads/{into_branch}",
                    ours_commit_kuri=ours_k, theirs_commit_kuri=theirs_k, status="open",
                    created_at=committed_at,
                    conflicts=[_conflict_entry(c) for c in result.conflicts],
                    base_commit_kuri=bases[0],
                    base_commit_kuris=list(bases) if len(bases) > 1 else None)
                kuri, size = self._graft(state)
                outcome.merge_state_path = merge_state_path(UUID(state["uuid"]).hex)
                self._apply(add=[(outcome.merge_state_path, kuri, VCS_MERGE_STATE_YTYPE, size)])
            return outcome
        merged_tree = cascade(result.leaves, self.store).root_kuri
        commit = build_vcs_commit(
            self.book.book_uuid, load=self._load, tree_kuri=merged_tree,
            parents=[ours_k, theirs_k],
            generation=1 + max(ours_commit["generation"], theirs_commit["generation"]),
            author=author, committed_at=committed_at,
            message=message or f"merge {from_branch} into {into_branch}",
            merge={"base_kuri": bases[0], "strategy": "three-way",
                   **({"base_ambiguous": True} if len(bases) > 1 else {})})
        kuri, size = self._graft(commit)
        self._guard_advance(into_branch, kuri)               # holds by construction; the lease habit
        add, remove = self._worktree_sync(into_branch, merged_tree) if materialized else ([], [])
        self._apply(add=[
            (commit_path(kuri), kuri, VCS_COMMIT_YTYPE, size),
            self._ref_leaf(into_branch, kuri, merged_tree, committed_at), *add,
        ], remove=remove)
        return MergeOutcome(kind="merged", commit_kuri=kuri, tree_kuri=merged_tree,
                            base_ambiguous=len(bases) > 1)

    def merge_state(self, state_path: str) -> dict:
        """The merge state filed at `state_path` — validated to BE one (a wrong path fails loudly,
        never a silent mis-read)."""
        state = self._read_clear(state_path)
        if state.get("ytype") != VCS_MERGE_STATE_YTYPE:
            raise GitBookError(f"{state_path} is not a vcs_merge_state leaf")
        return state

    def resolve_merge(self, state_path: str, resolutions: Mapping[str, Any]) -> dict:
        """Record per-path choices on an OPEN merge state — the state's uuid is deterministic per
        commit pair, so this RE-FILES it in place (one root flip; each re-file is a reflog line).
        `resolutions`: `{path: choice}` where choice is `"ours"`/`"theirs"`/`"delete"` or
        `{"choice": "manual", "kuri": ..., "ytype"?: ..., "size"?: ...}` (the kuri of an
        already-stored resolved leaf; ytype/size recorded so ANY actant can finish from the state
        alone — defaults: the raw-leaf ytype, the stored byte length). Partial is fine — resolve
        in as many rounds as it takes; `finish_merge` requires every triple resolved. Returns the
        updated state."""
        state = self.merge_state(state_path)
        if state["status"] != "open":
            raise GitBookError(f"merge state is {state['status']!r}, not open")
        by_path = {c["path"]: dict(c) for c in state["conflicts"]}
        for path, res in resolutions.items():
            if path not in by_path:
                raise GitBookError(f"no conflict at {path!r} in this merge state")
            by_path[path]["resolution"] = self._normalize_resolution(path, res)
        updated = build_vcs_merge_state(
            self.book.book_uuid, load=self._load, ours_ref=state["ours_ref"],
            ours_commit_kuri=state["ours_commit_kuri"],
            theirs_commit_kuri=state["theirs_commit_kuri"], status="open",
            created_at=state["created_at"],
            conflicts=[by_path[c["path"]] for c in state["conflicts"]],
            base_commit_kuri=state.get("base_commit_kuri"),
            base_commit_kuris=state.get("base_commit_kuris"))
        kuri, size = self._graft(updated)
        self._apply(add=[(state_path, kuri, VCS_MERGE_STATE_YTYPE, size)])
        return updated

    def _normalize_resolution(self, path: str, res: Any) -> dict:
        """One recorded choice: strictly validated, self-sufficient (a manual choice's kuri must
        already be stored; its ytype/size land IN the state so finishing needs no side channel)."""
        if isinstance(res, str):
            res = {"choice": res}
        choice = res.get("choice")
        if choice not in RESOLUTION_CHOICES:
            raise GitBookError(f"invalid resolution choice {choice!r} for {path!r}")
        if choice != "manual":
            if "kuri" in res:
                raise GitBookError(f"{choice!r} resolution for {path!r} carries no kuri")
            return {"choice": choice}
        kuri = res.get("kuri")
        if not kuri:
            raise GitBookError(f"manual resolution for {path!r} requires a kuri")
        stored = bytes(self.store.get(kuri))                 # must exist — refuse dangling kuris
        return {"choice": "manual", "kuri": kuri,
                "ytype": res.get("ytype", DEFAULT_LEAF_YTYPE),
                "size": int(res.get("size", len(stored)))}

    def finish_merge(self, state_path: str, *, author: dict, committed_at: str,
                     message: Optional[str] = None) -> MergeOutcome:
        """Complete a deferred merge from its state alone — finishable by a DIFFERENT actant after
        a reload-from-root: rerun the deterministic three-way merge, apply the recorded
        resolutions to the conflicted paths, cascade the resolved leaf set, record the two-parent
        commit, advance the ref (lease-guarded), and mark the state resolved — commit + ref +
        state + worktree delta in ONE root flip."""
        state = self.merge_state(state_path)
        if state["status"] != "open":
            raise GitBookError(f"merge state is {state['status']!r}, not open")
        unresolved = sorted(c["path"] for c in state["conflicts"] if "resolution" not in c)
        if unresolved:
            raise GitBookError(f"unresolved conflicts remain: {', '.join(unresolved)}")
        branch = state["ours_ref"].removeprefix("heads/")
        ours_k, theirs_k = state["ours_commit_kuri"], state["theirs_commit_kuri"]
        current = self.head(branch)
        if current is None or current["commit_kuri"] != ours_k:
            raise GitBookError(f"heads/{branch} moved since the merge state was filed — "
                               f"abandon this state and re-merge")
        base_tree = read_commit(self.store, state["base_commit_kuri"])["tree_kuri"]
        ours_commit = read_commit(self.store, ours_k)          # read each parent once; reused for gen below
        theirs_commit = read_commit(self.store, theirs_k)
        ours_tree = ours_commit["tree_kuri"]
        theirs_tree = theirs_commit["tree_kuri"]
        result = merge_trees(self.store, base_tree, ours_tree, theirs_tree)  # deterministic rerun
        if {c.path for c in result.conflicts} != {c["path"] for c in state["conflicts"]}:
            raise GitBookError("merge state does not match the recomputed conflict set")
        theirs_changes = {c.path: c for c in
                          diff_trees(self.store, base_tree, theirs_tree, detect_renames=False)}
        merged = {l.path: l for l in result.leaves}          # conflicted paths carry ours' leaf
        for entry in state["conflicts"]:
            prior = merged.pop(entry["path"], None)
            leaf = _resolved_leaf(entry, prior, theirs_changes)
            if leaf is not None:
                merged[entry["path"]] = leaf
        if not merged:
            raise GitBookError("the resolutions empty the tree (nothing to snapshot)")
        merged_tree = cascade(sorted(merged.values(), key=lambda l: l.path), self.store).root_kuri
        ambiguous = len(state.get("base_commit_kuris", [])) > 1
        commit = build_vcs_commit(
            self.book.book_uuid, load=self._load, tree_kuri=merged_tree,
            parents=[ours_k, theirs_k],
            generation=1 + max(ours_commit["generation"], theirs_commit["generation"]),
            author=author, committed_at=committed_at,
            message=message or f"merge into {branch} (deferred, resolved)",
            merge={"base_kuri": state["base_commit_kuri"], "strategy": "manual",
                   **({"base_kuris": state["base_commit_kuris"], "base_ambiguous": True}
                      if ambiguous else {})})
        kuri, size = self._graft(commit)
        self._guard_advance(branch, kuri)                    # holds by construction; the lease habit
        add, remove = (self._worktree_sync(branch, merged_tree)
                       if self.is_materialized(branch) else ([], []))
        resolved = build_vcs_merge_state(
            self.book.book_uuid, load=self._load, ours_ref=state["ours_ref"],
            ours_commit_kuri=ours_k, theirs_commit_kuri=theirs_k, status="resolved",
            created_at=state["created_at"], conflicts=state["conflicts"],
            base_commit_kuri=state.get("base_commit_kuri"),
            base_commit_kuris=state.get("base_commit_kuris"))
        skuri, ssize = self._graft(resolved)
        self._apply(add=[
            (commit_path(kuri), kuri, VCS_COMMIT_YTYPE, size),
            self._ref_leaf(branch, kuri, merged_tree, committed_at),
            (state_path, skuri, VCS_MERGE_STATE_YTYPE, ssize), *add,
        ], remove=remove)
        return MergeOutcome(kind="merged", commit_kuri=kuri, tree_kuri=merged_tree,
                            base_ambiguous=ambiguous, merge_state_path=state_path)

    def abandon_merge(self, state_path: str) -> dict:
        """Mark an OPEN merge state abandoned (in place, one flip) — the branch stays where it is;
        the state remains filed, attributable history like everything else."""
        state = self.merge_state(state_path)
        if state["status"] != "open":
            raise GitBookError(f"merge state is {state['status']!r}, not open")
        abandoned = build_vcs_merge_state(
            self.book.book_uuid, load=self._load, ours_ref=state["ours_ref"],
            ours_commit_kuri=state["ours_commit_kuri"],
            theirs_commit_kuri=state["theirs_commit_kuri"], status="abandoned",
            created_at=state["created_at"], conflicts=state["conflicts"],
            base_commit_kuri=state.get("base_commit_kuri"),
            base_commit_kuris=state.get("base_commit_kuris"))
        kuri, size = self._graft(abandoned)
        self._apply(add=[(state_path, kuri, VCS_MERGE_STATE_YTYPE, size)])
        return abandoned

    def tag(self, name: str, refish: str, *, tagger: Optional[dict] = None,
            message: Optional[str] = None) -> str:
        """An immutable tag at a branch head or commit. Re-filing an existing tag is REFUSED —
        the builder rule; any bypass would be permanently visible in the chain reflog."""
        try:
            self.book.resolve(tag_path(name))
            raise GitBookError(f"tag {name!r} already exists (tags are immutable)")
        except NotInTree:
            pass
        object_kuri = refish if refish.startswith("blake3://") else self.head(refish)["commit_kuri"]
        yobj = build_vcs_tag(self.book.book_uuid, load=self._load, name=name,
                             object_kuri=object_kuri,
                             tree_kuri=read_commit(self.store, object_kuri)["tree_kuri"],
                             tagger=tagger, message=message)
        kuri, size = self._graft(yobj)
        self._apply(add=[(tag_path(name), kuri, VCS_TAG_YTYPE, size)])
        return kuri

    def materialize(self, branch: str) -> str:
        """Project an existing non-materialized branch into `/worktrees/<branch>/` after the fact:
        the repo meta's materialize list gains the branch and the worktree grafts of its head tree
        land together — ONE apply_leaves (zero content copied, same leaf yObjs). Returns the new
        root kuri."""
        meta = self.repo_meta()
        ref = self.head(branch)
        if ref is None:
            raise GitBookError(f"unknown branch {branch!r}")
        if self.is_materialized(branch):
            raise GitBookError(f"branch {branch!r} is already materialized")
        # not materialized ⇒ the materialize list EXISTS and lacks the branch
        meta_yobj = build_repo_meta(
            self.book.book_uuid, load=self._load, default_branch=meta["default_branch"],
            protected_branches=tuple(meta.get("protected_branches", ())),
            materialize=(*meta["materialize"], branch))
        kuri, size = self._graft(meta_yobj)
        tree = read_commit(self.store, ref["commit_kuri"])["tree_kuri"]
        add, remove = self._worktree_sync(branch, tree)
        return self._apply(add=[(REPO_META_PATH, kuri, VCS_REPO_YTYPE, size), *add],
                           remove=remove)

    def dematerialize(self, branch: str) -> str:
        """Retire a branch's `/worktrees/<branch>/` projection, keeping the ref (reads keep working
        via ref → tree_kuri → navigate) — ONE apply_leaves. Refused for the default branch (always
        materialized) and while the worktree holds uncommitted changes (they'd silently drop out of
        the NEXT root; every past anchored root still reaches them). Dematerializing a repo whose
        materialize list is absent (v1: all projected) makes the list explicit — the surviving
        branches — so later branches default to non-materialized. Returns the new root kuri."""
        meta = self.repo_meta()
        if branch == meta["default_branch"]:
            raise GitBookError(f"the default branch {branch!r} is always materialized")
        if self.head(branch) is None:
            raise GitBookError(f"unknown branch {branch!r}")
        if not self.is_materialized(branch):
            raise GitBookError(f"branch {branch!r} is not materialized")
        if self.status(branch):
            raise GitBookError(f"branch {branch!r} has uncommitted worktree changes — "
                               f"commit them first")
        listed = meta.get("materialize")
        remaining = [b for b in (listed if listed is not None else self.branches())
                     if b != branch]
        meta_yobj = build_repo_meta(
            self.book.book_uuid, load=self._load, default_branch=meta["default_branch"],
            protected_branches=tuple(meta.get("protected_branches", ())), materialize=remaining)
        kuri, size = self._graft(meta_yobj)
        worktree = self._worktree_paths(branch)
        return self._apply(add=[(REPO_META_PATH, kuri, VCS_REPO_YTYPE, size)], remove=worktree)

    def log(self, branch: str, *, first_parent: bool = False) -> Iterator[tuple[str, dict]]:
        """(kuri, commit) newest → oldest from the branch head: the first-parent chain, or the
        full DAG in generation order (the merge-base walk's ordering)."""
        ref = self.head(branch)
        if ref is None:
            return
        if first_parent:
            kuri: Optional[str] = ref["commit_kuri"]
            while kuri:
                commit = read_commit(self.store, kuri)
                yield kuri, commit
                parents = commit.get("parents", [])
                kuri = parents[0] if parents else None
            return
        import heapq
        # carry the loaded commit dict on the heap so each commit is read (blake3 re-hash + parse) ONCE,
        # not once at push and again at pop. (-generation, kuri) always orders before the dict and kuri is
        # unique via `seen`, so the dict is never compared.
        seen = {ref["commit_kuri"]}
        root_commit = read_commit(self.store, ref["commit_kuri"])
        heap = [(-root_commit["generation"], ref["commit_kuri"], root_commit)]
        while heap:
            _, kuri, commit = heapq.heappop(heap)
            yield kuri, commit
            for parent in commit.get("parents", []):
                if parent not in seen:
                    seen.add(parent)
                    parent_commit = read_commit(self.store, parent)
                    heapq.heappush(heap, (-parent_commit["generation"], parent, parent_commit))
