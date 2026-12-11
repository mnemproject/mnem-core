"""The tree-backed book: a book is a tree of `/ytypes/list/` yObjs rolling up to a `root_kuri`.

This wires the tree model into the upload/retrieve flow, replacing the flat `BookIndex` as the
path→kuri surface (the operator's no-flat-index decision). `file()` seals + stores the content as a
leaf and files its arikuri (unchanged `Archiver.upload`), records it at its logical path, then
re-cascades to a fresh `root_kuri`. `resolve`/`list`/`retrieve` read through `navigate` — O(folder)
listing, O(depth) resolution — so the book never enumerates the channel.

The leaf set is held in memory but is NOT the source of truth: it is rebuildable from `root_kuri` via
`navigate.walk_leaves` (the durable truth is the content store + the on-chain root anchor). Persisting
it as a lookup-path `Repository` (sqlite is the default on any node, with Datastore an optional opt-in)
and anchoring `root_kuri` on-chain are the following slices.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Iterator, Mapping, Optional

import concurrent.futures as cf
import json
import os

from . import index_refresh, media_meta, navigate
from .acting import require_attributed
from .archiver import Archiver, _context
from .cascade import (CascadeResult, DEFAULT_LEAF_YTYPE, Leaf, Mount, cascade, leaf_of,
                      mount_leaf_count, normalize_path)
from .crypto import seal
from .files import ypath_for
from .kilai_types import REFS_HEADS_PREFIX, branch_projection_key
from .leaf import DOCUMENT_YTYPE, build_document_leaf, build_media_leaf
from .navigate import Child, NotInTree
from .tree import LIST_YTYPE, canonical_json


class TreeBook:
    """One book = one tree = one `root_kuri`. Stateful: holds its leaf set and the current root.

    An optional `repository` (duck-typed `index.Repository` — `put_book(book_uuid, *, root_kuri, paths)`)
    receives the book's path→kuri projection after every cascade, so the lookup-path index persists. The
    repository is a rebuildable cache, so a `TreeBook` with none is fully functional (reads walk the tree).

    `shared=True` makes this a PUBLIC book: it seals nothing and writes its WHOLE tree — leaves, folder
    yObjs, the mount record, every structural yObj — into the deployment-wide public namespace
    (`store.PUBLIC_NAMESPACE`). One address for everything, and the consequence being bought is that
    attaching any of its subtrees to any other book is free: every book's store falls back to that one
    namespace, so a feed, a repost or a follow book can `mount_folder` this book's root and resolve
    straight through to the bytes.

    IT IS A PROPERTY OF THE BOOK, not of each write, because publishing is not a per-call decision — a book
    is public or it is not — and because the failure mode of getting it per-call is silent. One write that
    forgot the flag leaves ONE folder yObj in the per-book namespace, and the resulting tree is valid,
    anchorable, 95% reachable, and refuses at exactly one folder for every reader but its own book. So the
    book-level setting is applied by OR, not as a default a caller can override downward: on a public book
    `public=False` / `shared=False` at a call site cannot make a private write. A private book is
    completely unaffected — it keeps the per-call flags it always had."""

    def __init__(self, archiver: Archiver, *, channel_id: int, book_uuid: str = "book",
                 repository: Any = None, shared: bool = False):
        self.archiver = archiver
        self.store = archiver.store
        self.channel_id = channel_id
        self.book_uuid = book_uuid
        self._shared = bool(shared)
        self._repository = repository
        self._projected_branch_trees: dict[str, str] = {}   # branch → last projected tree_kuri
        self._leaves: dict[str, Leaf] = {}
        # Subtrees GRAFTED in by kuri (`mount_folder`) — folder children this book does not own the inside
        # of. Held beside the leaves and replayed into EVERY cascade, because a cascade rebuilds the tree
        # from what it is given: a mount left out of one write silently disappears from the tree, and the
        # resulting root is still perfectly valid, so nothing would report it.
        self._mounts: dict[str, Mount] = {}
        self._root_kuri: str | None = None
        self._folder_kuris: dict[str, str] = {}   # last cascade's folder path → kuri (for the commit diff)
        self._projected_root: str | None = None    # last root written through to the repository (skip)
        # The projection last written through, and therefore the BASE the next write-through diffs
        # against (`_project`). Held rather than re-derived because the previous cascade's
        # `folder_kuris`/`_leaves` are overwritten in place by every write verb, so by the time the
        # projection is written the state it replaced is already gone. It costs one dict of the size of
        # the projection the object already holds as `_leaves` + `_folder_kuris` (~1 MB against a ~45 MB
        # book at 10k leaves); `None` means "no sound base" (a fresh process), which is a wholesale
        # rebuild and is the correct answer for a cold index.
        #
        # It holds a path's WHOLE ENTRY — `(kuri, ytype, size)` — not just its kuri, because the kuri is
        # not the entry. The same bytes can be recorded at a path under a different ytype or a different
        # stated size (`file(public=True)` re-filed as another type, `apply_leaves` placing a known kuri,
        # `graft_shortcuts` restating a size), and a diff on kuri alone calls that path unchanged and
        # ships nothing — leaving the index answering `entries_by_ytype` from the previous ytype, which
        # is the one query the carried facts exist to serve.
        self._projected_entries: dict[str, tuple] | None = None
        # IX1b: the paths this object projected WITHOUT a commit (a write-through runs before the anchor),
        # stamped by `record_commit` once the commit that carries them is known.
        self._unstamped: set = set()
        self._unstamped_added: set = set()         # …of which the ones it ADDED (fills `created_*` too)
        self._seq = 0                              # commit sequence
        self._last_commit_kuri: str | None = None  # head of the commit chain (previous_commit_kuri)
        # The folder-kuri snapshot at the last anchor — the base for the NEXT anchor's changed-folder diff.
        # A book anchored by an EXTERNAL committer (Stack.anchor_book, which holds a bare TreeBook, not a
        # Databook that owns this bookkeeping) needs a home for the diff base on the book itself; declaring
        # it here means the committer reads/advances a real attribute (`mark_anchored`) rather than
        # injecting a private one from outside.
        self._anchored_folders: dict[str, str] = {}

    @property
    def shared(self) -> bool:
        """Whether this is a PUBLIC book — nothing sealed, the whole tree in the shared namespace."""
        return self._shared

    def _put(self, data: bytes) -> str:
        """Store a STRUCTURAL yObj (a leaf yObj, the mount record) in this book's namespace — or, on a
        public book, in the shared one. Every direct `store.put` in this class goes through here, because
        the one that does not is the folder nobody can read."""
        return self.store.put(data, shared=self._shared)

    def _publish_flags(self, public: bool, shared: bool) -> tuple[bool, bool]:
        """The `(public, shared)` a leaf write actually gets. OR, never a default: a public book's setting
        is not something a call site can defeat by passing `public=False`, or by being written a year from
        now by someone who did not know the book had a setting."""
        if self._shared:
            return True, True
        return public, shared

    def _recascade(self) -> CascadeResult:
        """Rebuild the tree from the current leaf set + mounts and adopt the new root. THE ONLY place this
        class calls `cascade`, so a public book cannot acquire a per-book folder yObj by way of a write path
        that was added later and did not know to pass the flag.

        `prev` IS NOT USED ON A PUBLIC BOOK, and that is not a missed optimization. `prev` skips the `put`
        for a folder whose yObj hashes to what it hashed before, on the reasoning that its bytes are
        therefore already store-resident — which is true only while "the store" means ONE place. A public
        book writes to a different namespace from the one its earlier folders may have gone to (it was
        private then, or `load()` read those kuris off a tree built before the book was published), so the
        skip decides "already stored" about the WRONG namespace and leaves that folder readable from
        nowhere but this book.

        The result is the exact failure the shared cascade exists to prevent: a tree that resolves for its
        own book, resolves for a mount at the root, and 404s partway down for every other reader. A public
        book therefore re-puts its folder yObjs — small, content-addressed, write-once bytes — and the
        private path keeps the optimization untouched.

        THIS IS A FULL `cascade`, NOT `cascade_delta`, AND IT STAYS ONE. Now that `cascade_delta` carries
        `mounts=` too, nothing about the delta path is missing on the primitive; what is missing is here:

        1. `_recascade` IS NOT TOLD WHAT CHANGED. Every caller (`file`, `file_many`, `apply_leaves`,
           `apply_mounts`, `ingest_many`, `graft_shortcuts`, `_record_mounts`) mutates `_leaves`/`_mounts`
           in place and THEN calls this, so the delta the delta path needs is already gone by the time
           control arrives. Taking it means changing all seven write verbs, not this method.
        2. `cascade_delta` REFUSES changesets a full `cascade` tolerates — a leaf under a leaf, a leaf at
           a folder. Flipping this method would change the error semantics of every one of those verbs at
           once, silently turning trees that currently build (corruptly) into raises.
        3. `_write_through` projects the WHOLE book — `result.folder_kuris` must be complete — and
           `mark_anchored` snapshots the same map as the next commit's changed-folder diff base. The delta
           returns only touched folders, so this method would have to maintain the full map as an
           accumulator, and a wrong entry in it is silent: it feeds `prev` (skip a put) and the diff base.
        4. The FIRST cascade has no base root to walk from.

        THE O(commit) PATH ALREADY EXISTS AND DOES NOT RUN THROUGH HERE: a caller that wants it records an
        `ActionLog` and anchors through `Stack.anchor_window` → `anchor_actions_delta`, which builds a
        `content.delta_anchor.DeltaAnchorView` over the live root and calls `cascade_delta` directly —
        never a `TreeBook`. Grafts do NOT ride that path yet, and the reason is not the cascade: a mount is
        TWO facts, the folder entry and the `MOUNTS_PATH` record leaf that tells `load()` where to stop
        walking, and a `DeltaAnchorView` holds a root, not a mount set. `cascade_delta(mounts=)` is the
        primitive that unblocks it; wiring `replay_delta`/`apply_delta` is its own change."""
        result = cascade(self._leaves.values(), self.store,
                         prev=None if self._shared else self._folder_kuris,
                         mounts=self._mounts.values(), shared=self._shared)
        self._root_kuri = result.root_kuri
        self._folder_kuris = dict(result.folder_kuris)
        self._write_through(result)
        if self._repository is not None:     # PROVENANCE for the freshen: this root is OUR write
            from .commit_root import note_local_write
            note_local_write(self._repository, self.book_uuid, result.root_kuri)
        return result

    @property
    def root_kuri(self) -> str | None:
        """The whole-book version — None until the first `file()`."""
        return self._root_kuri

    @property
    def folder_kuris(self) -> dict[str, str]:
        """The last cascade's folder path → kuri (a snapshot; for the commit's changed-folder diff)."""
        return dict(self._folder_kuris)

    @property
    def seq(self) -> int:
        """The book's commit count (the next commit's seq)."""
        return self._seq

    @property
    def last_commit_kuri(self) -> str | None:
        """The head of the commit chain (the next commit's `previous_commit_kuri`)."""
        return self._last_commit_kuri

    @property
    def total_size(self) -> int:
        """The book's cumulative content size — sum of every leaf's logical bytes. A pure function of
        the tree (so a `load()`ed book reports the same total a fresh writer would), this is the global
        per-book size counter a commit records as `size_bytes`."""
        return sum(leaf.size for leaf in self._leaves.values())

    def has_path(self, path: str) -> bool:
        """Whether a leaf currently exists at `path` (added vs modified, for the commit)."""
        return normalize_path(path) in self._leaves

    def leaf_map(self) -> dict[str, str]:
        """The current `path → kuri` of every leaf — the in-memory leaf set (maintained by
        `load()`/`apply_leaves`, no store I/O). The public read `action_log.replay` uses for its O(N)
        full-replay base (`replay_delta` reads per-path via the tree instead — the O(commit) twin)."""
        return {p: leaf.kuri for p, leaf in self._leaves.items()}

    @property
    def anchored_folders(self) -> dict[str, str]:
        """The folder-kuri snapshot at the last anchor — the changed-folder diff base for the next anchor."""
        return dict(self._anchored_folders)

    def mark_anchored(self) -> None:
        """Record the current folder-kuri set as the anchored base (call right after a successful anchor)."""
        self._anchored_folders = dict(self._folder_kuris)

    def record_commit(self, commit_kuri: str, commit: Optional[dict] = None) -> None:
        """Advance the commit chain head + seq after a commit is anchored — and STAMP the projection rows
        this object wrote for it.

        `_write_through` runs on every write verb, BEFORE the anchor, so the rows it projects carry no
        commit; the index's root then already equals the anchored one, and a watcher refresh finds nothing
        to do. So here, with the commit known, the paths written since the last commit are STAMPED in
        place (`Repository.stamp_rows`, fill-if-absent: each row still at the kuri we projected takes the
        commit for an unknown `changed_*`, and for an unknown `created_*` when we added it, never
        overwriting a present one). `commit` is the commit yObj when the caller holds it (for
        `committed_at`); otherwise it is read from the store. Best-effort: the anchor has landed, so a
        projection failure here is logged, never raised."""
        self._last_commit_kuri = commit_kuri
        self._seq += 1
        self._stamp_projection(commit_kuri, commit)

    def _stamp_projection(self, commit_kuri: str, commit: Optional[dict]) -> None:
        # Gated on `supports_stamp`, NOT `supports_delta` (gate round 3): the production wiring is a
        # `TeeRepository(local, [RemoteIndexRepository])`, which has no delta (the mirror has no delta
        # endpoint) — so `_write_through` went out wholesale, with no commit, and set the root on both
        # indexes. A delta-gated stamp pass never ran there, the adopt answered `current`, and every row
        # stayed unstamped on the local and the master index alike. A stamp is not a delta: it is one
        # narrow in-place write the tee fans out (local first, then the master over its stamp route).
        if (self._repository is None or not self._unstamped or self._projected_entries is None
                or not index_refresh.projects_row_facts(self._repository)
                or not index_refresh.supports_stamp(self._repository)):
            return
        try:
            if not self._delta_base_is_live():
                return                                   # another writer moved the book: its stamps now
            if commit is None:
                commit = index_refresh.read_commit(self.store, commit_kuri)
            if (commit or {}).get("root_kuri") not in (None, self._projected_root):
                return                                   # this commit does not describe what we projected
            stamp = index_refresh.commit_stamp(commit_kuri, commit)
            entries = self._projected_entries
            rows = {p: entries[p][0] for p in self._unstamped if p in entries}
            self._repository.stamp_rows(self.book_uuid, rows, commit=stamp,
                                        added=sorted(self._unstamped_added & set(rows)))
            self._unstamped, self._unstamped_added = set(), set()
        except Exception as exc:  # noqa: BLE001 — the anchor landed; a stamp is a projection aid
            import logging
            logging.getLogger(__name__).warning("stamping %s's projection with %s failed: %s",
                                                self.book_uuid, commit_kuri, exc)

    def _ancestry_of(self, paths) -> dict:
        """`{path: [ytype, ancestor, …]}` for the leaves among `paths` whose entry facts state one."""
        return {p: list(self._leaves[p].ytypes) for p in paths
                if p in self._leaves and self._leaves[p].ytypes is not None}

    def file(self, path: str, data: bytes, *, key: bytes, signer: Any,
             ytype: str = DEFAULT_LEAF_YTYPE, file_arikuri: bool = True, public: bool = False,
             shared: bool = False, facts: Optional[dict] = None) -> str:
        """Seal + store the content as a leaf, record it at `path`, and re-cascade to a new `root_kuri`.
        Returns the leaf kuri. Re-filing a path replaces its leaf. By default files the leaf's arikuri on
        the channel synchronously; with `file_arikuri=False` the chain placement is DEFERRED (the async
        lazy-chain path queues it in the outbox), so this touches only the local store + projection.

        `public=True` stores the leaf's bytes PLAINTEXT (no book-key seal) — the folder tree is already
        cleartext, so this makes the leaf fully readable WITHOUT the content key. Use ONLY for a payload that
        is already sealed by other means (a keydelivery grants leaf sealed to a recipient's enc_key); read it
        RAW via the store, never via `retrieve` (which would try to unseal plaintext).

        `shared=True` (which requires `public=True`) puts the bytes in the deployment-wide namespace rather
        than this book's, so every book publishing those bytes writes one address. See `Archiver.archive`
        for why the two flags stay separate.

        On a PUBLIC book (`TreeBook(shared=True)`) both are forced on and neither can be turned off here.

        `facts` (optional): the record's ENTRY FACTS — `cascade.record_facts` of a record the caller just
        validated — written into its folder entry as `ytypes`/`graph`. Omitted, the entry is exactly the
        one this method always wrote."""
        require_attributed(signer)    # O18: a department machine signs only attributed records (content.acting)
        public, shared = self._publish_flags(public, shared)
        if file_arikuri:
            kuri = self.archiver.upload(data, self.channel_id, key=key, signer=signer, public=public,
                                        shared=shared)
        else:
            kuri = self.archiver.archive(data, self.channel_id, key=key, public=public, shared=shared)
        p = normalize_path(path)
        self._leaves[p] = Leaf(path=p, kuri=kuri, ytype=ytype, size=len(data), **(facts or {}))
        self._recascade()
        return kuri

    def file_many(self, items: Any, *, key: bytes, signer: Any = None,
                  ytype: str = DEFAULT_LEAF_YTYPE, file_arikuri: bool = False,
                  public: bool = False, shared: bool = False,
                  max_workers: Optional[int] = None) -> list[str]:
        """Seal + store MANY raw-bytes leaves and record them at their paths in ONE cascade — the bulk
        twin of :meth:`file`, and the STANDARD way to bring a directory of files into a book (the
        ONE-cascade rule). A `file()` loop is discontinued for bulk: each call re-cascades the whole
        growing tree → O(N²) hashing plus a fresh version of every ancestor folder per insert; this
        stages every leaf first, then cascades ONCE. Each `item` is `{"path": str, "data": bytes}`
        with optional per-item `"ytype"` / `"public"` / `"shared"`. Returns the leaf kuris in INPUT order.

        `shared` (per-item or for the batch) puts a leaf's bytes in the DEPLOYMENT-WIDE namespace instead
        of this book's, and requires `public` on the same leaf — see `Archiver.archive` for why the two are
        not one flag. On a PUBLIC book both are forced on for every item, per-item values included.

        SEALING is parallelized (ChaCha20-Poly1305 releases the GIL, so N blobs seal across cores);
        `store.put` is kept SERIAL. The original reason — the local backend published through a FIXED
        `<kuri>.tmp`, so two threads putting identical bytes raced on that one temp file — no longer holds:
        `LocalDirBackend.write` now uses a per-writer temp name, because the shared public namespace makes
        cross-BOOK identical writes ordinary and nothing serializes those. What remains is that a put is
        I/O against one backend and parallelising it buys little next to the sealing above, which is where
        the CPU actually goes. Then ONE `apply_leaves(add=[…])` rolls every new leaf up to a single new
        `root_kuri`.

        Like :meth:`file`, `file_arikuri=True` files each leaf's arikuri on the channel synchronously
        (needs `signer`); the default `False` DEFERS chain placement (the anchor ships commit+root and
        the tree already reaches every leaf — kilai's push path)."""
        require_attributed(signer)    # O18: a department machine signs only attributed records
        items = list(items)
        if not items:
            return []
        ctx = _context(self.channel_id)

        def _seal(item: dict) -> tuple:
            """(ytype, blob|None, reused_kuri|None, size, shared). `blob is None` means this path already
            holds exactly this content and its existing kuri is reused — nothing sealed, nothing put."""
            data = item["data"]
            it_public, it_shared = self._publish_flags(item.get("public", public),
                                                       item.get("shared", shared))
            if it_shared and not it_public:
                raise ValueError(f"file_many item {item['path']!r}: shared=True requires public=True — a "
                                 f"blob sealed to this book's content key publishes nothing in the shared "
                                 f"namespace")
            # UNCHANGED CONTENT KEEPS ITS KURI. `seal` uses a fresh random nonce per call by design, so
            # re-sealing identical plaintext yields different ciphertext and therefore a different kuri.
            # Re-staging a directory then rewrote every leaf: a 358-file import minted 358 new blobs to
            # change one file. Three costs, all of which were paid —
            #   * the book grew by a full copy per commit (thousands of objects for a tree of a few
            #     hundred), and a clone downloads every one of them;
            #   * the commit diff listed every file, so the history said nothing about what changed;
            #   * a push CONFLICTED on files nobody touched, because `merge_trees` compares kuris and both
            #     sides had freshly-sealed ones — a conflict on byte-identical content.
            # Size is checked first off the in-memory leaf map (no store I/O), so only a leaf that could
            # possibly match is read back.
            if not it_public:
                prev = self._leaves.get(normalize_path(item["path"]))
                if prev is not None and prev.size == len(data):
                    try:
                        # NOTE: only reachable when `not it_public`, so a reused leaf is never a shared one
                        # — `False` is the fact, not a dropped flag.
                        if self.retrieve(item["path"], key=key) == data:
                            return item.get("ytype", ytype), None, prev.kuri, len(data), False
                    except Exception:  # noqa: BLE001 — unreadable/foreign-keyed leaf ⇒ just re-seal it
                        pass
            blob = data if it_public else seal(data, key, context=ctx)
            return item.get("ytype", ytype), blob, None, len(data), it_shared

        workers = max_workers if max_workers is not None else (os.cpu_count() or 4)
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            sealed = list(ex.map(_seal, items))          # parallel SEAL — order preserved by ex.map

        kuris: list[str] = []
        add: list = []
        for item, (it_ytype, blob, reused, size, it_shared) in zip(items, sealed):
            # SERIAL put (see the docstring — the temp-name race it once guarded is fixed at the backend);
            # a reused leaf is already stored.
            kuri = reused if blob is None else self.store.put(blob, shared=it_shared)
            if file_arikuri:
                if signer is None:
                    raise ValueError("file_many(file_arikuri=True) needs a signer to file arikuris")
                # IDEMPOTENT because a reused kuri may ALREADY be on the channel. Before the reuse
                # branch above, a fresh nonce guaranteed a fresh kuri and the pallet's hard reject on
                # duplicates was unreachable; now it is reachable on any re-stage of unchanged bytes.
                self.archiver.mnembook.add_arikuri(kuri, self.channel_id, signer=signer,
                                                   idempotent=True)
            add.append((normalize_path(item["path"]), kuri, it_ytype, size))
            kuris.append(kuri)
        self.apply_leaves(add=add)                       # ONE cascade over the whole batch
        return kuris

    def unfile(self, path: str) -> str:
        """Remove the leaf at `path` from the tree and re-cascade — the commit schema's "removed"
        change kind's producer (kilai). Tree-membership retirement ONLY: the sealed bytes and every
        prior anchored root (each a complete snapshot still reaching the leaf) are untouched —
        deleting content is deaccession, a separate deliberate act. Returns the new root_kuri."""
        return self.apply_leaves(remove=(path,))

    def apply_leaves(self, *, add: Any = (), remove: Any = ()) -> str:
        """Batch leaf-set surgery with ONE cascade (kilai): retire the `remove` paths, then record
        the `add` leaves — `(path, kuri, ytype, size)` whose bytes/yObj are ALREADY in the store
        (nothing is re-stored or re-sealed; recording a known kuri at a new path is how a branch
        worktree materializes, a merge result lands, and several refs move atomically — all one
        root flip). Removes are checked first so a remove+add of the same path is a replace.
        Returns the new root_kuri."""
        for path in remove:
            p = normalize_path(path)
            if p not in self._leaves:
                raise NotInTree(f"no leaf at {p}")
            del self._leaves[p]
        for item in add:
            leaf = leaf_of(item)                   # a 4-tuple, or a 5-tuple carrying the entry facts
            p = normalize_path(leaf.path)
            self._leaves[p] = replace(leaf, path=p)
        self._recascade()
        return self._require_root()

    def ingest(self, path: str, data: bytes, *, key: bytes, signer: Any, mime_type: str,
               native_path: Optional[str] = None, source_medium: Optional[str] = None,
               file_arikuri: bool = True) -> str:
        """Ingest content (the preservation default): seal + content-address the bytes, then file a
        **`document` leaf yObj** at `path` whose `source.ypath` points at those bytes
        (`/<book>/files/blake3/…ydata`). Returns the **content kuri** (the sealed bytes' kuri, == the
        arikuri filed on the channel).

        Unlike `file()` (whose tree leaf *is* the raw sealed blob), the tree leaf here is a small
        `document` yObj — so the logical/virtual folder is decoupled from physical storage, and copying
        that yObj into another channel yields a cross-channel **shortcut** (its ypath still names this
        book). `retrieve()` follows `source.ypath` transparently for both kinds of leaf."""
        require_attributed(signer)    # O18: a department machine signs only attributed records
        root_kuri, content_kuris, _docs = self.ingest_many(
            [{"path": path, "data": data, "mime_type": mime_type,
              "native_path": native_path, "source_medium": source_medium}],
            key=key, signer=signer, file_arikuri=file_arikuri)
        return content_kuris[0]

    def stage_media_leaf(self, item: dict, *, key: bytes, signer: Any = None,
                         file_arikuri: bool = False) -> tuple:
        """Seal+store ONE file's bytes + build+store its rich media leaf yObj — WITHOUT touching the
        tree. Returns `(content_kuri, Leaf)` — everything a later tree placement (`apply_leaves`) needs,
        pinned: identical bytes at the same path always reproduce the same kuris, which is what makes an
        action-log replay deterministic (`content.action_log` stages here at RECORD time). `item`:
        {path, data, mime_type, native_path?, source_medium?, meta?}. `file_arikuri=True` additionally
        files the content arikuri on-chain synchronously (needs `signer`); False defers chain placement
        to the caller (the action-log anchor / the async outbox)."""
        require_attributed(signer)    # O18: a department machine signs only attributed records
        path, data, mime_type = item["path"], item["data"], item["mime_type"]
        # require-an-extractor: classify by mime + pull rich metadata (raises if a video/image can't be
        # extracted) so the leaf yObj alone describes the file. Images need a thumbnail (imedia requires it).
        pub, shr = self._publish_flags(False, False)
        if file_arikuri:
            content_kuri = self.archiver.upload(data, self.channel_id, key=key, signer=signer,
                                                public=pub, shared=shr)
        else:
            content_kuri = self.archiver.archive(data, self.channel_id, key=key, public=pub, shared=shr)
        # `meta` may be supplied by a caller that ALREADY probed THESE EXACT bytes (timeline's verbatim
        # path), avoiding a redundant ffprobe; absent it, probe here. A caller must only pass meta when the
        # ingested bytes are byte-identical to what it probed (else the leaf kuri would diverge).
        meta = item.get("meta") or media_meta.extract(data, mime_type)
        thumb_ypath = None
        if media_meta.classify(mime_type) == media_meta.IMAGE_YTYPE:
            thumb_kuri = self.archiver.archive(media_meta.make_thumbnail(data, mime_type),
                                               self.channel_id, key=key, public=pub, shared=shr)
            thumb_ypath = ypath_for(self.book_uuid, thumb_kuri)
        native = item.get("native_path")
        leaf_yobj = build_media_leaf(self.book_uuid, content_kuri, mime_type=mime_type, size=len(data),
                                     dimensions=meta.get("dimensions"), duration=meta.get("duration"),
                                     extracted_metadata=meta.get("extracted_metadata"), thumbnail=thumb_ypath,
                                     source_medium=item.get("source_medium"),
                                     # everything else `extract` found — the flat archivist facts (capture
                                     # time, camera, lens, exposure, GPS; codec/frame rate for a container)
                                     rich=meta,
                                     native_path=native if native is not None else path)
        leaf_kuri = self._put(canonical_json(leaf_yobj).encode("utf-8"))   # structural (in the closure)
        p = normalize_path(path)
        return content_kuri, Leaf(path=p, kuri=leaf_kuri, ytype=leaf_yobj["ytype"], size=len(data))

    def _stage_leaf(self, item: dict, *, key: bytes, signer: Any, file_arikuri: bool) -> tuple:
        """Stage one file (`stage_media_leaf`) AND record it in the tree — WITHOUT cascading (the batch
        primitive stages many, then cascades once). Returns `(content_kuri, change)`."""
        content_kuri, leaf = self.stage_media_leaf(item, key=key, signer=signer,
                                                   file_arikuri=file_arikuri)
        change = "modified" if leaf.path in self._leaves else "added"
        self._leaves[leaf.path] = leaf
        return content_kuri, change

    def ingest_many(self, items: Any, *, key: bytes, signer: Any, file_arikuri: bool = True) -> tuple:
        """Ingest MANY files, cascading ONCE — the batch primitive (N files, ONE root move; cf.
        `graft_shortcuts`). `items`: iterable of `{path, data, mime_type, native_path?, source_medium?}`.
        Stages each (seal+store its content arikuri + build the rich media leaf yObj), then cascades once.
        Returns `(root_kuri, content_kuris, documents)` — `documents = [{path, kuri(content), change}]` for
        the single batch commit's changelog. A file does NOT move the root; the batch does."""
        require_attributed(signer)    # O18: a department machine signs only attributed records
        content_kuris: list = []
        documents: list = []
        for it in items:
            ck, change = self._stage_leaf(it, key=key, signer=signer, file_arikuri=file_arikuri)
            content_kuris.append(ck)
            documents.append({"path": normalize_path(it["path"]), "kuri": ck, "change": change})
        result = self._recascade()
        return result.root_kuri, content_kuris, documents

    #: Where a book records the subtrees it GRAFTED (`mount_folder`). ONE definition, in `navigate`,
    #: because the walkers there discover a tree's mounts by reading it — a second copy of this string
    #: would let a writer and a walker disagree about where the mount set lives, and the walker would then
    #: descend into the mounts and record their ORIGIN paths as this book's own.
    MOUNTS_PATH = navigate.MOUNTS_PATH

    def _record_mounts(self) -> None:
        """Stage the mount set as `MOUNTS_PATH` — call before cascading a mount change.

        `mount_leaves` records each graft's `leaf_count` NEXT TO its kuri, and unlike the origin-book field
        that was tried and removed, this one is consumed: `_recascade` folds it into every folder above the
        mount, which is the only way a grafting book can state its own size. It can never go stale, either,
        because a mount is BY KURI — the subtree is immutable, so its leaf total is a property of the
        address itself. Omitted for a graft whose root predates 2.1.0, since absence is how unknown is
        spelled. Additive: `navigate.mounted_paths` reads only the `mounts` keys and does not see this."""
        counted = {p: m.leaf_count for p, m in sorted(self._mounts.items()) if m.leaf_count is not None}
        body = {"mounts": {p: m.kuri for p, m in sorted(self._mounts.items())}}
        if counted:
            body["mount_leaves"] = counted
        doc = canonical_json(body).encode("utf-8")
        kuri = self._put(doc)
        p = normalize_path(self.MOUNTS_PATH)
        self._leaves[p] = Leaf(path=p, kuri=kuri, ytype=DEFAULT_LEAF_YTYPE, size=len(doc))

    def _load_mounts(self, root_kuri: str) -> dict:
        """The mount set recorded under `root_kuri` — `{path: Mount}`, empty when the book has none.

        Read BEFORE the tree walk (one resolve, O(depth)), because what it says determines where the walk
        must stop. ABSENT is empty — every book written before grafting has no such leaf, and that is the
        same observation. An UNREADABLE one is NOT: a transient store error must not read as "no mounts",
        because that answer sends the walk into the mounts and produces exactly the corruption this leaf
        exists to prevent. So only a genuine absence is tolerated; anything else raises."""
        try:
            leaf = navigate.resolve(self.store, root_kuri, self.MOUNTS_PATH)
        except NotInTree:
            return {}                       # a book with no grafts — the overwhelmingly common case
        doc = json.loads(bytes(self.store.get(leaf)).decode("utf-8"))
        got = doc.get("mounts") if isinstance(doc, dict) else None
        if not isinstance(got, dict):
            return {}
        leaves = doc.get("mount_leaves")
        leaves = leaves if isinstance(leaves, dict) else {}
        return {str(k): Mount(path=str(k), kuri=str(v),
                              leaf_count=leaves.get(str(k)) if isinstance(leaves.get(str(k)), int) else None)
                for k, v in got.items()}

    def mount_folder(self, path: str, folder_kuri: str) -> str:
        """GRAFT a whole subtree in at `path` by its folder kuri, and cascade ONCE. Returns the new root.

        This is the O(1) publish. A folder yObj embeds its children's kuris, so one kuri addresses an
        entire subtree and its exact bytes; attaching it is one entry in one folder yObj. Nothing under it
        is read, sealed, stored or copied — a reel of four files and a reel of four hundred cost the same,
        and the mounted bytes exist once no matter how many trees reach them.

        THE SUBTREE MUST BE READABLE FROM THIS BOOK'S STORE, and that is checked here rather than assumed.
        A kuri is a global content address but a store need not be a global namespace — the estate
        namespaces sealed bytes per book (`<prefix><book_uuid>/`), so a kuri written by another book into
        its own namespace names bytes this one cannot fetch. Unchecked, that mount is the worst kind of
        wrong: the tree resolves, every kuri is valid, and every read 404s. Checked, it is a loud refusal
        at the moment of the mistake.

        Carrying the origin book on the mount instead was tried and removed. It made the fact recordable
        without making it usable: `navigate.resolve`/`children`/`tree_entries` each take ONE store, and a
        mount's indirection is at a FOLDER, so every yObj below it would have to switch stores mid-walk —
        which nothing does. A field written, read back, and consumed by nothing is not a design, and the
        honest shape is a precondition: mount what this book can read.

        Re-mounting the same path REPLACES what was there, so a graft is idempotent under a redelivered
        task, and re-grafting a subtree whose kuri has not moved re-derives the identical root."""
        return self.apply_mounts(add=((path, folder_kuri),))

    def apply_mounts(self, *, add: Any = (), remove: Any = ()) -> str:
        """Batch mount surgery with ONE cascade — the `apply_leaves` of grafting. Returns the new root.

        WHY THE BATCH FORM IS THE REAL ONE, and `mount_folder` is a one-item call into it: a cascade is
        the cheap part of a graft and the ANCHOR is not. A publisher that mounts N members one call at a
        time pays N cascades and, far worse, N chain anchors — at a ~6s block (`kilai.BLOCK_TIME_SECS`)
        that is ~6N seconds of pure waiting to move ONE root. Batched, N mounts cost one cascade and one
        anchor, so 5 publishes and 200 publishes take the same time and a sweep's batch size stops being a
        tuning problem. This is the economy `apply_leaves` already has for leaves; grafting never had it.

        EVERY PRECONDITION IS CHECKED BEFORE ANYTHING MUTATES. A batch that validated as it applied could
        refuse halfway and leave the book holding some of the mounts it was asked for — a partial publish
        no caller asked for and nothing reports. The whole batch is admitted or none of it is.

        `remove` retires a mount — the UN-LINK half of a retraction. The subtree's bytes are untouched and
        every prior anchored root still reaches them; removing reachability from THIS tree is the whole
        act, and it is the only kind of removal a deduped content-addressed store can honestly offer.
        Removes are applied before adds, so a remove+add of one path is a replace."""
        adds = [(normalize_path(pth), str(kuri)) for pth, kuri in add]
        removes = [normalize_path(pth) for pth in remove]
        for p, _kuri in adds:
            if p == "/":
                raise ValueError("cannot mount at '/': the root IS the tree")
            if p in self._leaves:
                raise ValueError(f"{p} is a leaf in this book; a path is a file or a folder, never both")
        leaves_of: dict[str, int | None] = {}
        for _p, kuri in adds:
            # ONE read that does BOTH jobs, and ONE definition of it. `mount_leaf_count` raises
            # unless this store can read the root — which is exactly the mount precondition — and returns
            # the graft's own `leaf_count` from that same read, so accounting a mount costs nothing extra.
            # None means the grafted root predates `/ytypes/list/` 2.1.0: unaccounted, and every folder
            # above it reads unknown.
            #
            # Called rather than inlined: this file used to repeat the `read_folder(...).get(...)` pair
            # itself, which left `mount_leaf_count` declared, documented at length, and reached by nothing
            # — two copies of one rule, and the drift between them would not have looked like an error.
            leaves_of[kuri] = mount_leaf_count(self.store, kuri)
        for p in removes:
            self._mounts.pop(p, None)
        for p, kuri in adds:
            self._mounts[p] = Mount(path=p, kuri=kuri, leaf_count=leaves_of[kuri])
        self._record_mounts()
        self._recascade()
        return self._require_root()

    @property
    def mounts(self) -> dict:
        """path → `Mount` for every grafted subtree — what this book reaches but does not own."""
        return dict(self._mounts)

    def graft_shortcuts(self, items: Any) -> str:
        """Record many pre-built leaf yObjs into this book and cascade ONCE. `items` is an iterable of
        `(path, leaf_yobj, size)`. Each yObj is stored content-addressed (identical bytes → identical
        kuri), so grafting a content channel's `document` yObjs here makes them **shortcuts** (their
        `source.ypath` still names the original content book). The catalog-building primitive
        (`index_channel.build_index`); no bulk bytes are stored in this channel. Returns the new root."""
        for path, leaf_yobj, size in items:
            leaf_kuri = self._put(canonical_json(leaf_yobj).encode("utf-8"))
            p = normalize_path(path)
            self._leaves[p] = Leaf(path=p, kuri=leaf_kuri,
                                   ytype=leaf_yobj.get("ytype", DOCUMENT_YTYPE), size=size)
        self._recascade()
        return self._require_root()

    def _content_kuri(self, leaf_kuri: str) -> str:
        """The kuri of the actual bytes behind a tree leaf: follow `source.ypath` if the leaf is a
        source-bearing yObj (an `ingest()`ed `document`), else the leaf kuri itself (a legacy `file()`
        raw-bytes leaf). Same-book only (in-process retrieve); cross-book shortcuts are served by the
        gateway via the per-book store (`serving.py`). The rule itself is `navigate.content_kuri_of`."""
        return navigate.content_kuri_of(self.store, leaf_kuri, book_uuid=self.book_uuid)

    def _write_through(self, result, *, loading: bool = False) -> None:
        """Project the tree into the lookup-path index: every path → its kuri (folder kuris from the
        cascade + leaf kuris) and its ytype, plus the `root_kuri`. A no-op when no repository is wired.

        The ytype and size are carried because this is one of the two places that HAS them — a `Leaf` is
        `(path, kuri, ytype, size)` — and without the ytype the index can only answer "what is at this
        path", never "which of this book's entries are posts". Folders take the list ytype, the same one
        the cascade writes into a folder's child entry, and no size (a folder's bytes are its children's,
        which is a sum the index must not pretend to hold)."""
        if self._repository is None:
            return
        # A byte-identical root implies a byte-identical projection (the projection is a pure function of
        # the tree), so skip the whole-book DELETE+re-INSERT put_book when the root is unchanged — a
        # follower's repeated load()/resume() of the same synced root, or an idempotent re-cascade, pays
        # nothing. Branch projections keep their own tip-unchanged guard, so refresh them regardless.
        if result.root_kuri == self._projected_root:
            self._project_branches()
            return
        paths = dict(result.folder_kuris)            # folder paths (incl. "/" → root_kuri)
        ytypes = {p: LIST_YTYPE for p in result.folder_kuris}
        sizes: dict = {}
        # GRAFTED folders too. `folder_kuris` leaves them out because it is the cascade's "folders I own
        # and must rebuild" map — a different question from "what paths does this book have". A mount's
        # own path IS one of this book's: the entry sits in this book's folder yObj, `navigate.resolve`
        # answers it, and a walk of the tree emits it. Projecting from `folder_kuris` alone made the index
        # deny a path the tree affirms, and put the writer at odds with the anchor-side refresh — one of
        # them adding the path and the other erasing it, per write. Nothing BELOW a mount is projected by
        # either: that subtree is another book's and records its own paths.
        for mount in self._mounts.values():
            paths[mount.path] = mount.kuri
            ytypes[mount.path] = LIST_YTYPE          # a folder, like any other; no size (see above)
        for leaf_path, leaf in self._leaves.items():
            paths[leaf_path] = leaf.kuri             # leaf paths → leaf kuris
            ytypes[leaf_path] = leaf.ytype
            sizes[leaf_path] = leaf.size
        ancestry = self._ancestry_of(paths)
        # The ancestry is part of an entry: the same bytes re-filed with their ancestry newly stated must
        # re-project, exactly like a changed ytype or size.
        entries = {p: (k, ytypes.get(p), sizes.get(p), tuple(ancestry.get(p) or ())) for p, k in paths.items()}
        prior = self._projected_entries
        self._project(result.root_kuri, paths, ytypes, sizes, entries, ancestry, loading=loading)
        if not loading:
            # the rows this write changed wait for their commit (`record_commit`); a LOAD projects a root
            # that is already anchored, and changed nothing
            self._unstamped |= {p for p, e in entries.items() if (prior or {}).get(p) != e}
            self._unstamped_added |= {p for p in entries if p not in (prior or {})}
        self._unstamped &= set(entries)
        self._unstamped_added &= set(entries)
        self._projected_root = result.root_kuri
        self._projected_entries = entries
        self._project_branches()

    def _delta_base_is_live(self) -> bool:
        """Whether the repository still holds the projection `self._projected_entries` describes — i.e.
        whether its stored root is the one this object last projected. A delta is only sound applied to
        the state it was diffed from; another writer (another process, another `TreeBook` over the same
        book) moving the book's root leaves this object's snapshot describing a projection that is no
        longer there, and a delta applied to it would leave that writer's paths behind on any path THIS
        pair of roots happens to agree on. Cheap to ask (one book-entity read): unconfirmed means
        wholesale, never a delta on a guess, and a repository that cannot answer (a push-only mirror whose
        reads raise) is treated as unconfirmed for the same reason.

        IT IS A PROXY, NOT A PROOF. Equal roots mean the repository is AT the root this object projected;
        they do not mean the PATH SET there is the one this object wrote. `index_refresh.refresh_tree`
        writes the same repository and derives its paths by WALKING the tree, and `project_delta` does
        not stop at a graft — so on a book with mounts it writes the MOUNTED subtree's origin paths into
        this book's projection, paths this book does not have. Those phantoms sit at a root equal to
        `_projected_root`, this method answers "live", and no later delta of ours scrubs them: our diff
        only speaks about paths WE know.

        THIS IS REACHABLE ON THE ORDINARY ROUTE, not only by some contrived rewind. `anchor_actions_delta`
        (`stack.py:2368` — the default commit route, and kilai's push route) calls `refresh_tree` with
        `from_root` passed EXPLICITLY, so the `base == to_root` short-circuit never consults the index's
        root and the walk runs even when the index already sits where this book just projected. One
        process, no race.

        The fix is not a second guess here, and not refusing the delta on grafted books: the wrong paths
        are written by `project_delta`, which is where they must stop being written (a later change prunes the
        graft there, matching `walk_tree_entries`). Until that lands with this, a node that anchors
        grafted books can hold phantom paths in its projection — a deployment ordering constraint, not a
        second condition for this method to test."""
        try:
            return self._repository.root_kuri(self.book_uuid) == self._projected_root
        except Exception:  # noqa: BLE001 — any unanswerable read is "cannot confirm" ⇒ wholesale
            return False

    def _project(self, root_kuri: str, paths: dict, ytypes: dict, sizes: dict,
                 entries: dict, ancestry: Optional[dict] = None, *, loading: bool = False) -> None:
        """Write the computed projection to the repository — as a DELTA against the projection this object
        last wrote, falling back to the wholesale `put_book` when there is no sound base to diff from.

        `put_book` is a whole-book DELETE-then-re-INSERT of every path, and `_write_through` runs on every
        write verb, so a book of M paths paid ~2M entity mutations (~16 index writes each on Datastore —
        6 indexed properties + 3 composite indexes) to record a one-file change, unbatched and inside ONE
        entity group. Past a certain M that is not merely slow: a single `delete_where` is an unchunked
        `delete_multi`, so it can exceed Datastore's per-commit mutation cap and fail outright.

        THE DELTA IS COMPUTED IN MEMORY, from the projection this method was handed against the one it
        wrote last, NOT by re-walking the tree (`index_refresh.project_delta`, which the chain watcher
        uses server-side). Two reasons, and both are about being the SAME projection rather than a
        similar one:

        * The write path must stay free of store reads. This runs inside every `file`/`apply_leaves`/
          `ingest_many`, often against a remote store; a tree diff would add folder fetches — and network
          round trips — to writes that today touch no blob at all.
        * A tree walk does not produce this path set. `_write_through` projects the folders the CASCADE
          built plus the leaves this book OWNS; a walk projects what the tree REACHES. On a book with
          grafts those differ (a mounted folder's own path is in the walk and not in `folder_kuris`), so
          routing this through the tree would quietly redefine what a book's projection contains. The
          in-memory diff cannot: its output is `put_book`'s input, decomposed.

        Wholesale still happens, and must: no snapshot (a fresh process — a cold index has nothing to diff
        from), a repository that does not SUPPORT a delta, or one whose stored root is no longer the one
        this snapshot describes. `put_book` is idempotent, so a refusal part-way through a delta is
        corrected by the fallback.

        Support is ASKED of the repository (`index_refresh.supports_delta`), never sniffed with
        `hasattr`. Production wires `TeeRepository(local, [RemoteIndexRepository])`, and the tee HAS a
        `refresh_paths` — it can route one — while the mirror behind it has no incremental endpoint and
        raises. The tee logs mirror failures by design, so a `hasattr` check passes, the raise is
        swallowed, this method sees success, and the master index silently stops receiving projections
        from the first write onward. The `NotImplementedError` catch below stays as the second line: a
        declaration is a promise, and the wholesale write is what makes a broken one recoverable."""
        # A LOAD writes to the LOCAL index only (`index_refresh.local_writer`; gate round 4). It projects
        # a root another lane anchored, and knows no commit: forwarded through the tee it re-filed the
        # master's rows with `changed_*` unknown, set the master's root, and the adopt that followed
        # answered `current` — unstamped for good. The lane that committed the root (or the master's own
        # adopt) projects it there, stamped. A WRITE still reaches every backend, and `record_commit`
        # stamps what it wrote.
        repo = index_refresh.local_writer(self._repository) if loading else self._repository
        if self._projected_entries is not None and index_refresh.supports_delta(repo) \
                and self._delta_base_is_live():
            base = self._projected_entries
            # An entry is CHANGED when any of (kuri, ytype, size) moved — not when its kuri moved. See
            # `_projected_entries`: the same bytes can be re-recorded under a different ytype or size.
            upserts = {p: e[0] for p, e in entries.items() if base.get(p) != e}
            removals = [p for p in base if p not in entries]
            try:
                repo.refresh_paths(
                    self.book_uuid, root_kuri=root_kuri, upserts=upserts, removals=removals,
                    ytypes={p: ytypes[p] for p in upserts if p in ytypes},
                    sizes={p: sizes[p] for p in upserts if p in sizes},
                    # the entry facts this book holds; no commit yet (pre-anchor — `record_commit` stamps)
                    **index_refresh.row_fact_kwargs(
                        repo, {p: v for p, v in (ancestry or {}).items() if p in upserts}, None))
                return
            except NotImplementedError:
                pass                                 # no delta endpoint — reconcile wholesale below
        repo.put_book(self.book_uuid, root_kuri=root_kuri, paths=paths, ytypes=ytypes, sizes=sizes,
                      **index_refresh.row_fact_kwargs(repo, ancestry or {}, None))

    def _project_branches(self) -> None:
        """The per-branch lookup-path projections: every ref leaf at
        `/repo/refs/heads/<branch>.yobj` projects its vtree into the SAME repository under the
        pseudo-book key `<book>@<branch>` — BRANCH-RELATIVE paths, root = the tip's `tree_kuri`.
        Derived HERE, in the projection refresh path, so it needs no vcs verb hook: a writer's
        cascade and a follower's `load()` of a synced root both rebuild it from the tree alone.
        Same contract as the main projection — a rebuildable cache, never a source of truth. A
        branch is re-walked only when its tip's tree moved; a deleted branch's key is removed
        (within this process — a persisted repository sheds pre-existing strays on rebuild,
        cache semantics)."""
        current: dict[str, str] = {}                 # branch → tree_kuri, per the refs now in-tree
        # A LOCAL read cache, so the LOCAL writer (gate round 4): a push mirror skips branch pseudo-books
        # anyway (`index_sync._BRANCH_SEP`), and a load must not reach a mirror at all.
        repo = index_refresh.local_writer(self._repository)
        for path, leaf in self._leaves.items():
            if path.startswith(REFS_HEADS_PREFIX) and path.endswith(".yobj"):
                ref = json.loads(bytes(self.store.get(leaf.kuri)).decode("utf-8"))
                current[path[len(REFS_HEADS_PREFIX):-len(".yobj")]] = ref["tree_kuri"]
        for branch in self._projected_branch_trees.keys() - current.keys():
            repo.remove_book(branch_projection_key(self.book_uuid, branch))
        for branch, tree_kuri in current.items():
            if self._projected_branch_trees.get(branch) == tree_kuri:
                continue                             # tip unchanged — the projection is current
            # folder + leaf path→kuri from ONE walk of the already-store-resident vtree — folder kuris
            # are read verbatim (no re-cascade / re-hash / re-store), reproducing the exact projection a
            # cascade of this leaf set would (incl. "/" → tree_kuri).
            entries = list(navigate.walk_tree_entries(self.store, tree_kuri, facts=True))
            paths = {path: kuri for _kind, path, kuri, _t, _s, _f in entries}
            ytypes = {path: ytype for _kind, path, _kuri, ytype, _s, _f in entries}
            sizes = {path: size for kind, path, _kuri, _t, size, _f in entries if kind == "leaf"}
            ancestry = {path: list(f["ytypes"]) for kind, path, _k, _t, _s, f in entries
                        if kind == "leaf" and "ytypes" in f}
            # a branch vtree is a git tree, not a landed commit of this book: no stamp to give
            repo.put_book(branch_projection_key(self.book_uuid, branch),
                          root_kuri=tree_kuri, paths=paths, ytypes=ytypes, sizes=sizes,
                          **index_refresh.row_fact_kwargs(repo, ancestry, None))
        self._projected_branch_trees = current

    def resolve(self, path: str) -> str:
        """The kuri of the folder/file at `path`. A LEAF resolves O(1) from the in-memory leaf map
        (`_leaves`, the tree's own index — kept current by `file`/`apply_leaves`/`load`, so it is the
        same kuri a store walk would find, without the O(depth) folder `get`s). A FOLDER path (or any
        path not in the leaf map) falls back to the O(depth) tree walk. Equivalent either way: `_leaves`
        is built from `walk_leaf_entries` on `load`, so its kuri IS the folder-child kuri `navigate.resolve`
        returns."""
        leaf = self._leaves.get(normalize_path(path))
        if leaf is not None:
            return leaf.kuri
        return navigate.resolve(self.store, self._require_root(), path)

    def list(self, path: str = "/") -> list[Child]:
        """The direct children of the folder at `path` (O(folder))."""
        return navigate.list_folder(self.store, self._require_root(), path)

    def retrieve(self, path: str, *, key: bytes) -> bytes:
        """Resolve `path` → leaf → the bytes' kuri → fetch + unseal (the Eval-1 'retrieve it', by path).
        Transparently follows an `ingest()`ed leaf's `source.ypath` to the sealed bytes; a legacy `file()`
        leaf resolves to the sealed bytes directly.

        A PUBLIC book's bytes were never sealed, so this fetches them RAW. `Archiver.retrieve` would
        otherwise hand plaintext to `unseal` and fail with a `DecryptionError` naming the channel context —
        an error that describes a key or channel mismatch for a book that has no key at all, which is the
        confusing failure this branch exists to avoid. `key` is accepted and UNUSED here on purpose: a
        public book may still be handed a key it never needs, and the keyring's refusal to invent one for an
        un-recorded book stays exactly as strict as it is (`key_for` still raises)."""
        return self.retrieve_leaf(self.resolve(path), key=key)

    def retrieve_leaf(self, leaf_kuri: str, *, key: bytes) -> bytes:
        """`retrieve`, for a caller that already holds the LEAF's kuri — the same rules (an `ingest()`ed
        leaf's `source.ypath` followed to its sealed bytes; a public book's bytes fetched raw) without
        resolving a path, and so without a loaded tree.

        **WHAT IT IS FOR:** the index projects every path's leaf kuri, so a reader that asks it where a
        record is no longer needs this book's tree in memory. Loading that tree was the whole cost of the
        first page read after any commit — an app's book re-walked through the gateway, tens of seconds. The
        leaf kuri is a content address, so it names these exact bytes whoever reported it."""
        kuri = self._content_kuri(leaf_kuri)
        if self._shared:
            return bytes(self.store.get(kuri))
        return self.archiver.retrieve(kuri, self.channel_id, key=key)

    def walk(self, folder: "str | None" = None) -> Iterator[tuple[str, str]]:
        """Every `(path, kuri)` leaf, read back from `root_kuri` — proves the tree is rebuildable.

        `folder` SCOPES the walk to one subtree. Every node is a store round-trip, so a reader that wants
        one folder's records must say so: walking the whole book and filtering by prefix visits every other
        folder to find leaves whose parent it already knew (30s on a live ledger holding four records)."""
        root = self._require_root()
        if folder:
            return navigate.walk_subtree_leaves(self.store, root, folder)
        return navigate.walk_leaves(self.store, root)

    def read_subtree(self, folder: str, *, key: bytes, match: "Any" = None,
                     workers: int = navigate.DEFAULT_WORKERS) -> list[tuple[str, bytes]]:
        """The leaves under `folder` that `match`, as `(logical_path, plaintext bytes)`, path-sorted — the
        whole read a sharded record folder needs, in two parallel passes instead of a serial
        walk-then-retrieve.

        This is the generic form of the read every sharded layout wants. `/<folder>/<aa>/<bb>/<uuid>.yobj`
        (and its `<project>/<book>` three-level cousin) spends most of its round-trips on directories that
        carry no information — they exist to spread uuids — and then one more per record. Both passes are
        embarrassingly parallel and neither was: listing went depth-first, and the retrieve loop went one
        leaf at a time. Level-parallel listing + a parallel fetch collapses `folders + leaves` serial
        round-trips into `depth + 1` batches.

        `match` is a `path -> bool` predicate applied to the LISTING, before anything is fetched — the
        placement is the point, not a convenience. A reader that wants `*.yobj` records is describing which
        leaves it is willing to open, and a leaf it never named must not cost a fetch, a decrypt, or an
        exception. A folder may hold a leaf this book's key cannot open — a note, a README, anything that
        was never a record and so was never sealed with this key — and fetching first, filtering after,
        turns one such stray leaf into a total read outage for the whole folder. Filtering first is also
        strictly cheaper. (It narrows the exposure rather than closing it: a `match` that admits a leaf
        which will not open still fails, deliberately — see below.)

        `workers=1` gives the exact serial read, same results in the same order.

        A MATCHED leaf that will not open is NOT swallowed — an unreadable record in a folder the custodian
        is listing is a real fault, and a reader that quietly drops it reports a short list as a complete
        one. An absent folder reads as `[]`, and a book with nothing filed yet is the degenerate case.
        """
        entries = [(p, k) for p, k in self.subtree_leaves(folder, workers=workers)
                   if match is None or match(p)]
        # The leaf kuris are known from the listing, so the fetch that follows can be authorized in one
        # round trip. `_content_kuri` may indirect through a `source.ypath` for an ingested leaf, so this
        # covers the common (direct) case and the indirect one falls back to a per-object mint.
        navigate._prefetch(self.store, [k for _p, k in entries])
        paths = [p for p, _k in entries]
        return list(zip(paths, self.retrieve_many(paths, key=key, workers=workers)))

    def subtree_leaves(self, folder: str = "/", *,
                       workers: int = navigate.DEFAULT_WORKERS) -> list[tuple[str, str]]:
        """`(path, kuri)` for every leaf under `folder`, path-sorted, listed LEVEL-PARALLEL.

        The listing half of `read_subtree`, public because the readers that page or filter want it alone:
        a leaf path in a date- or uuid-sharded folder carries its own sort key, so a cursor can prune whole
        shards by pure string compare and decrypt only the survivors. Those readers need the cheap listing
        and emphatically not the fetch. An absent folder — or a book with nothing filed — reads as `[]`.
        """
        try:
            root = self._require_root()
        except NotInTree:
            return []
        return sorted(navigate.subtree_leaves(self.store, root, folder, workers=workers))

    def retrieve_many(self, paths: "list[str]", *, key: bytes,
                      workers: int = navigate.DEFAULT_WORKERS) -> list[bytes]:
        """`[self.retrieve(p, key=key) for p in paths]`, fetched concurrently, RESULTS IN INPUT ORDER —
        so a caller may `zip` it back against `paths`. The fetch half of `read_subtree`."""
        return navigate.pmap(lambda p: self.retrieve(p, key=key), paths, workers=workers)

    def load(self, root_kuri: str) -> None:
        """Reconstruct the in-memory leaf set from a persisted `root_kuri` by walking the stored tree
        (each leaf's kuri AND ytype come from its parent folder's list item), so this book resumes
        WRITING without re-uploading. A subsequent cascade reproduces the same `root_kuri` exactly —
        the ytype round-trips, so the rebuilt folder yObjs are byte-identical."""
        # ONE traversal for BOTH maps. This used to be two separate depth-first passes over the same tree
        # — `walk_leaf_entries` then `walk_folder_kuris` — so every folder yObj was fetched twice, in
        # series. Through a media gateway that also meant an authorization round trip per fetch: measured
        # on a live ledger, opening one book authorized almost every object individually and took minutes.
        # `tree_entries` reads breadth-first and pre-authorizes each level in one call.
        # THE MOUNT SET FIRST, because it says where the walk must stop. A grafted folder is deliberately
        # indistinguishable from an owned one in its parent's entry, so a walk that does not know about it
        # descends in — paying the O(subtree) the graft exists to avoid, and recording the mounted folder's
        # ORIGIN paths as this book's leaves, since a folder yObj names its children absolutely.
        self._mounts = self._load_mounts(root_kuri)
        # `facts=True`: each leaf's entry facts (`ytypes`/`graph`) ride into `_leaves`, because the NEXT
        # write re-cascades every folder from this map — a load that dropped them would silently strip
        # them from the whole book (and move its root) on the first unrelated write.
        entries = navigate.tree_entries(self.store, root_kuri, prune=set(self._mounts), facts=True)
        self._leaves = {
            path: Leaf(path=path, kuri=kuri, ytype=ytype, size=size, **facts)
            for kind, path, kuri, ytype, size, facts in entries if kind == "leaf"
        }
        self._root_kuri = root_kuri
        if self._repository is not None:     # a loaded root is not our work (unless it is our own, resumed)
            from .commit_root import note_load
            note_load(self._repository, self.book_uuid, root_kuri)
        # folder_kuris so the next commit can diff — read VERBATIM from the stored tree (already
        # store-resident under this root), byte-identical to a full cascade's folder_kuris with no folder
        # yObj rebuilt or re-put.
        # A MOUNTED folder is not this book's to rebuild, so it must not enter `folder_kuris` — that map
        # is the cascade's "already have these bytes" hint, and the next cascade does not build the
        # mount's yObj at all.
        self._folder_kuris = {path: kuri for kind, path, kuri, _yt, _sz, _f in entries
                              if kind == "folder" and path not in self._mounts}
        # refresh the lookup-path index from the loaded tree (no-op without a repository) — so a FOLLOWER
        # that loads a synced root updates its projection, not just a writer resuming. Idempotent.
        self._write_through(CascadeResult(root_kuri=root_kuri, folder_kuris=self._folder_kuris), loading=True)

    def resume(self) -> bool:
        """Load this book's state from the wired repository's persisted `root_kuri`. Returns True if it
        resumed an existing book, False if there was nothing to resume (no repository, or unknown book)."""
        if self._repository is None:
            return False
        root_kuri = self._repository.root_kuri(self.book_uuid)
        if root_kuri is None:
            return False
        self.load(root_kuri)
        return True

    def _require_root(self) -> str:
        if self._root_kuri is None:
            raise NotInTree("book is empty (nothing filed yet)")
        return self._root_kuri


class TreeIndex:
    """A serving `PathIndex` (`kuri_for`) backed by the tree, not a flat map: resolves
    `(book_uuid, path)` → kuri by walking the book's `root_kuri`. Holds the live `book_uuid → TreeBook`
    mapping (by reference), so books added after construction are visible — this is what lets the
    `ContentServer` serve the canonical permalink off the tree."""

    def __init__(self, books: Mapping[str, TreeBook]):
        self._books = books

    def kuri_for(self, book_uuid: str, path: str) -> Optional[str]:
        book = self._books.get(book_uuid)
        if book is None or book.root_kuri is None:
            return None
        try:
            return navigate.resolve(book.store, book.root_kuri, path)
        except NotInTree:
            return None
