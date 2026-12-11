"""Serving / relay layer — the stable local permalink over the content store.

Serves the canonical permalink `http://localhost:8066/<bookUUID>/objects/<path>`. It resolves the
logical path → kuri (via an injected book **index**), then either returns the stored bytes
(**STORE mode** — the local media server *is* the store) or a **relay target** to redirect to when
the bytes live on a remote backend (**RELAY mode**). The permalink is STABLE regardless of where the
bytes physically live — data can migrate GCS → disk → locally-hosted and the URL never changes. This
one surface is what makes content retrieval, the physical inventory, and QR codes all resolve.

Both the index (`kuri_for`) and the optional relay (`locate`) are injected + duck-typed, so this
stays decoupled: the tree-backed `TreeIndex` (resolution via the book's `root_kuri`), or the physical
`PrincipalBook`, can each back it.
"""
from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable

from .files import is_files_path, kuri_from_files_path
from .native import is_native_files_path
from .store import is_kuri

DEFAULT_ORIGIN = "http://localhost:8066"
MNEM_SCHEME = "mnem"  # the canonical portable identity scheme: mnem://<chain>/<book>/objects/<path|kuri>


@runtime_checkable
class PathIndex(Protocol):
    """Maps a book's logical path to the content kuri (an LBFS/book index, or the inventory).

    A two-head index (the checkpointing `Repository`) also exposes `book_heads(book_uuid)` — the
    serving vs finalized (GRANDPA-anchored) roots — which `ContentServer.resolve(head="finalized")`
    uses to serve safe reads. An index without it (a tree-backed `TreeIndex`) has one head, so a
    finalized read transparently falls back to the serving projection (anchored == serving there)."""

    def kuri_for(self, book_uuid: str, path: str) -> Optional[str]: ...


@runtime_checkable
class ContentStoreR(Protocol):
    def get(self, kuri: str) -> bytes: ...
    def has(self, kuri: str) -> bool: ...


@runtime_checkable
class Relay(Protocol):
    """Locates a kuri on a remote backend (e.g. a signed cloud_object_store URL) to redirect to."""

    def locate(self, kuri: str) -> Optional[str]: ...


@runtime_checkable
class VcsResolver(Protocol):
    """Resolves a kilai ref (branch name, `tags/<name>`, or commit kuri — bare hex tolerated) plus
    a BRANCH-RELATIVE path to the leaf kuri inside that ref's vtree (`gitbook.VcsIndex`). None ⇒
    unknown book/ref/path — the vcs route's 404."""

    def kuri_for(self, book_uuid: str, refish: str, path: str) -> Optional[str]: ...


class NotFound(Exception):
    """The path is **not indexed** — there is no such content (a genuine 404)."""


class SourceOffline(NotFound):
    """**Indexed but offline**: the content resolves (we know its kuri from the tree/chain), but no host is
    currently serving it — the source(s) are unreachable. Distinct from `NotFound` (which means *no such
    content*); subclasses it so existing `except NotFound` handlers still catch it. Carries the `kuri` and
    the `hosts` that were known but unreachable, so a reader/intelligence can say *"exists on X, currently
    offline — connect it."* This is the deep-archive read result."""

    def __init__(self, kuri: str, hosts: Optional[list] = None):
        self.kuri = kuri
        self.hosts = hosts or []
        super().__init__(f"{kuri} is indexed but offline (no reachable host; tried {self.hosts or 'none'})")


class ContentServer:
    def __init__(self, store, index: PathIndex, *,
                 relay: Optional[Relay] = None, fetcher=None, origin: str = DEFAULT_ORIGIN,
                 native_reader=None, vcs: Optional[VcsResolver] = None):
        # `store` is either a single ContentStore (used for every book) or a callable `book_uuid -> store`
        # (PER-BOOK namespacing — each book's bytes live in their own store). Normalize to a factory.
        self._store_for = store if callable(store) else (lambda _book_uuid: store)
        self.index = index
        self.relay = relay
        # Optional R2 read-through cache (duck-typed `fetch(book_uuid, kuri) -> bytes`): on a local miss,
        # fetch the kuri from a reachable host, verify, cache. Shares the per-book store, so what it caches
        # is what subsequent serves read.
        self.fetcher = fetcher
        self.origin = origin.rstrip("/")
        # Optional read-as-is: a NativeReader, or a callable `book_uuid -> NativeReader`, that serves a
        # `files/native/<rel>` path by reading the medium IN PLACE (no CAS copy). Books with no native bytes
        # leave this None and only the `files/blake3` + `objects/` surfaces apply.
        self._native_reader_for = native_reader if callable(native_reader) else (lambda _b: native_reader)
        # Optional kilai vcs route: a `VcsResolver` (gitbook.VcsIndex) behind
        # `GET /<book>/vcs/<ref>/<path>`. Books that aren't repos leave this None.
        self.vcs = vcs

    def identity(self, book_uuid: str, path_or_kuri: str, *, chain_id: str) -> str:
        """The CANONICAL, network-portable identity (what a QR encodes):
        ``mnem://<chain-id>/<bookUUID>/objects/<path|kuri>``.

        - **chain-id = the chain's GENESIS HASH** (its permanent identity — deterministic, globally unique,
          and verifiable: a resolver confirms the chain by `get_block_hash(0)`). REQUIRED — a label-only
          permalink isn't globally resolvable and isn't collision-safe.
        - **bookUUID = the book's real UUID** (`content.book_id.book_uuid`), never the human label (labels
          collide across books/chains).
        So the same QR resolves anywhere: find the chain by genesis-hash → `bookUUID → channel` (the on-chain
        `BookUuidOf` map) → `path|kuri → bytes`. `path_or_kuri` is a logical path (latest) or a pinned kuri.
        (`permalink` is the local http rendering; this is the portable canonical.)

        NEW links use the chain permalink `https://<chain>.local/<channel>/<path>` (`content.permalink`);
        this form stays for links already minted and for callers that know no chain name."""
        return f"{MNEM_SCHEME}://{chain_id}/{book_uuid}/objects/{path_or_kuri.lstrip('/')}"

    def parse_identity(self, url: str) -> tuple[str, str, str]:
        """Inverse of `identity` → ``(chain_id, book_uuid, path_or_kuri)`` for the canonical
        ``mnem://<chain>/<book>/objects/<path>`` form."""
        if not url.startswith(MNEM_SCHEME + "://") or "/objects/" not in url:
            raise NotFound(f"not a canonical mnem:// identity: {url!r}")
        left, path = url.split("/objects/", 1)
        rest = left[len(MNEM_SCHEME) + 3:]                 # strip "mnem://"
        chain_id, _, book_uuid = rest.partition("/")
        if not chain_id or not book_uuid:
            raise NotFound(f"identity missing chain-id or bookUUID: {url!r}")
        return chain_id, book_uuid, path

    def permalink(self, book_uuid: str, path: str) -> str:
        """A local HTTP rendering of the identity (the always-on local gateway) — a fallback form for
        plain browsers; NOT the portable canonical (that's `identity`). Independent of kuri / backend."""
        return f"{self.origin}/{book_uuid}/objects/{path.lstrip('/')}"

    def parse_permalink(self, url: str) -> tuple[str, str]:
        """Inverse → (book_uuid, path), tolerant of BOTH the canonical `mnem://<book>/objects/…` and the
        local `http://<origin>/<book>/objects/…` renderings (the book is the segment before /objects/ in
        both)."""
        if "/objects/" not in url:
            raise NotFound(f"not a serving identity: {url!r}")
        left, path = url.split("/objects/", 1)
        book_uuid = left.rstrip("/").split("/")[-1]
        if not book_uuid:
            raise NotFound(f"no book uuid in {url!r}")
        return book_uuid, path

    def _two_head_anchored_root(self, book_uuid: str) -> "tuple[bool, Optional[str]]":
        """`(is_two_head, anchored_root_kuri)`. `is_two_head` is True iff the index exposes a two-head
        record (a `book_heads` method) — i.e. it tracks a distinct GRANDPA-finalized head separate from the
        serving head. On such an index the anchored root may STILL be None: a book whose serving head is set
        (ingested) but whose commit is not yet finalized — the normal pre-finality window, and the permanent
        state of a never-finalized book. A legacy/tree-backed index with no `book_heads` is single-head
        (anchored == serving) and returns `(False, None)`.

        The two None cases MUST NOT be conflated: on a single-head index a finalized read falls back to
        serving (correct — the heads are the same); on a two-head index with no anchored head there is NO
        finalized content, so a finalized read must fail rather than silently serve the revocable serving
        root as if it were finalized."""
        book_heads = getattr(self.index, "book_heads", None)
        if book_heads is None:
            return False, None
        return True, (book_heads(book_uuid) or {}).get("anchored_root_kuri")

    def resolve(self, book_uuid: str, path_or_kuri: str, *, head: str = "serving") -> str:
        """Resolve to a kuri. Three forms, in order:

        1. a literal **kuri** — passed through verbatim (the cross-gateway tree-walk primitive, arch §6.1:
           a fresh node fetches folder yObjs **by kuri** before it has any path projection);
        2. a **`files/…` byte path** (`files/blake3/<ab>/<cd>/<hash>.ydata`) — the kuri is *spelled out in
           the path*, so it's parsed directly with no index lookup (the direct serve-by-kuri route — the
           byte surface a leaf's `source.ypath` points at);
        3. a **logical `objects/` path** — resolved through the index to the leaf's kuri.

        `head` selects which chain head a logical path resolves at:
        - ``"serving"`` (default) — the freshest ingested projection (may include a pending, pre-finality
          tail); the hot read.
        - ``"finalized"`` — the GRANDPA-**finalized** anchored root: a SAFE read that never serves a commit
          the chain could still revoke. Resolved by walking the anchored tree (O(depth)); falls back to the
          serving projection when the index has no two-head record. Forms 1 & 2 (a pinned kuri / `files/`
          path) name their bytes directly, so they are head-independent.

        Raises NotFound only when a *logical path* has no mapping."""
        if is_kuri(path_or_kuri):
            return path_or_kuri
        if is_files_path(path_or_kuri):
            return kuri_from_files_path(path_or_kuri)   # the kuri is encoded in the path; no index needed
        if head == "finalized":
            is_two_head, anchored = self._two_head_anchored_root(book_uuid)
            if is_two_head:
                if not anchored:                         # two-head index, nothing finalized yet: a finalized
                    raise NotFound(                      # read must NOT fall back to the revocable serving root
                        f"no finalized content for {book_uuid}/objects/{path_or_kuri} yet "
                        f"(a serving head exists but its commit is not GRANDPA-finalized)")
                from . import navigate                    # walk the finalized tree
                try:
                    return navigate.resolve(self._store_for(book_uuid), anchored, path_or_kuri)
                except navigate.NotInTree:
                    raise NotFound(f"no content at {book_uuid}/objects/{path_or_kuri} (finalized head)")
            # single-head index (no two-head record) → anchored == serving; fall through to serving
        elif head != "serving":
            raise ValueError(f"unknown head {head!r} (expected 'serving' or 'finalized')")
        kuri = self.index.kuri_for(book_uuid, path_or_kuri)
        if not kuri:
            raise NotFound(f"no content at {book_uuid}/objects/{path_or_kuri}")
        return kuri

    def serve(self, book_uuid: str, path: str, *, head: str = "serving") -> bytes:
        """STORE mode: the bytes held by the content store (sealed if the content was sealed —
        decryption is the caller/read-boundary's job). On a local miss, fall through to the R2
        read-through cache (fetch from a reachable host → verify → cache) if one is wired.

        `head` picks the chain head (see `resolve`): ``"serving"`` (freshest) or ``"finalized"`` (the
        safe, GRANDPA-finalized root).

        A ``files/native/<rel>`` path is READ-AS-IS: the bytes are served straight off the medium via
        the book's NativeReader (no CAS, no copy). No reader wired / file absent → indexed-but-offline."""
        if is_native_files_path(path):
            reader = self._native_reader_for(book_uuid)
            if reader is not None and reader.has(path):
                return reader.read(path)
            raise SourceOffline(path)   # the medium isn't mounted / no reader wired → indexed-but-offline
        kuri = self.resolve(book_uuid, path, head=head)   # raises NotFound if the path isn't indexed
        return self._bytes_for(book_uuid, kuri)

    def _bytes_for(self, book_uuid: str, kuri: str) -> bytes:
        """The one byte fall-through every route shares: the book's own store, else the R2
        read-through cache, else indexed-but-offline."""
        store = self._store_for(book_uuid)     # the book's own (namespaced) store
        if store.has(kuri):
            return store.get(kuri)
        if self.fetcher is not None:
            return self.fetcher.fetch(book_uuid, kuri)   # read-through; raises SourceOffline if no host has it
        # indexed (it resolved) but not here and nothing to fetch from → indexed-but-offline
        raise SourceOffline(kuri)

    def vcs_permalink(self, book_uuid: str, refish: str, path: str) -> str:
        """The stable branch/snapshot URL: ``<origin>/<book>/vcs/<ref>/<path>``. A commit-kuri ref
        renders as its bare hex digest (URL-safe) — THE historical permalink: it serves the same
        snapshot forever, whatever the branch does next. A branch ref tracks the branch tip; a
        `tags/<name>` ref is immutable by the tag rule."""
        ref = refish.split("://", 1)[1] if is_kuri(refish) else refish
        return f"{self.origin}/{book_uuid}/vcs/{ref}/{path.lstrip('/')}"

    def parse_vcs_permalink(self, url: str) -> tuple[str, str, str]:
        """Inverse → ``(book_uuid, refish, path)``. The ref is ONE segment (a branch name or a
        bare-hex commit oid) except ``tags/<name>``, which is two."""
        if "/vcs/" not in url:
            raise NotFound(f"not a vcs permalink: {url!r}")
        left, rest = url.split("/vcs/", 1)
        book_uuid = left.rstrip("/").split("/")[-1]
        ref, _, path = rest.partition("/")
        if ref == "tags":
            name, _, path = path.partition("/")
            ref = f"tags/{name}"
        if not book_uuid or not ref or not path:
            raise NotFound(f"vcs permalink missing book, ref, or path: {url!r}")
        return book_uuid, ref, path

    def resolve_vcs(self, book_uuid: str, refish: str, path: str) -> str:
        """Resolve the vcs route to a leaf kuri: ref → vtree → branch-relative path (the injected
        `VcsResolver` walks the anchored tree, keylessly). NotFound when no resolver is wired or
        the book/ref/path doesn't resolve."""
        if self.vcs is None:
            raise NotFound(f"no vcs resolver wired (cannot serve {book_uuid}/vcs/{refish}/{path})")
        kuri = self.vcs.kuri_for(book_uuid, refish, path)
        if not kuri:
            raise NotFound(f"no content at {book_uuid}/vcs/{refish}/{path}")
        return kuri

    def serve_vcs(self, book_uuid: str, refish: str, path: str) -> bytes:
        """The vcs media route: ``GET /<book>/vcs/<ref>/<path>`` — the leaf's STORED
        bytes from the ref's vtree, exactly as the worktree route serves them: sealed stays sealed
        (decryption is the read boundary's job) and the same listener gate fronts both routes —
        this adds a resolver, not a new byte surface."""
        return self._bytes_for(book_uuid, self.resolve_vcs(book_uuid, refish, path))

    def relay_target(self, book_uuid: str, path: str, *, head: str = "serving") -> str:
        """RELAY mode: a remote URL to redirect to when the bytes aren't local. Same permalink in,
        backend URL out — the relay is a thin front over wherever the bytes actually live. `head`
        picks the chain head to resolve at (see `resolve`)."""
        kuri = self.resolve(book_uuid, path, head=head)
        url = self.relay.locate(kuri) if self.relay else None
        if not url:
            raise NotFound(f"no relay location for kuri {kuri}")
        return url
