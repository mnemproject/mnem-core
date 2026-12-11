"""Content-addressed store: bytes/file -> kuri -> backend, and get-by-kuri.

The **kuri** is self-describing: ``<hash-schema>://<hash>`` (e.g. ``blake3://<hex>``) — the *same*
canonical form the reference mnem app uses and the metarium pallet records as an **arikuri** on a channel (a
mnembook). The schema travels with the identifier so a stored kuri is never ambiguous. So this module is
the physical byte layer of the two evals' "file it" / "retrieve it"; attaching a kuri to a
channel and retrieving by listing a channel's arikuris are later slices (C3-C5).

Design (cloud-agnostic, content-addressed):
- The backend is a ``Protocol`` (a local directory now; ``cloud_object_store`` next), so the
  store is provider-agnostic.
- The hash function is injectable; production default is blake3 (the kuri the chain expects).
- Content-addressing makes writes idempotent (identical bytes -> identical kuri -> dedup) and
  lets ``get`` verify integrity by re-hashing, so a corrupted or substituted blob is rejected.
"""
from __future__ import annotations

import logging
import ntpath
import os
import re
import uuid
from pathlib import Path
from typing import Callable, Optional, Protocol, runtime_checkable


KURI_SCHEME = "blake3"

_log = logging.getLogger(__name__)


def blake3_kuri(data: bytes) -> str:
    """The canonical kuri for `data`: ``blake3://<hex>`` — self-describing (the hash schema is
    carried in the kuri itself, matching the reference mnem app's ``content_hash_to_kuri`` and the on-chain arikuri)."""
    import blake3  # lazy import: keep the dependency off non-hashing import paths

    return f"{KURI_SCHEME}://{blake3.blake3(data).hexdigest()}"


def kuri_parts(kuri: str) -> tuple[str, str]:
    """Split a ``<schema>://<hash>`` kuri into ``(schema, hash)``. Raises so a bare hex digest can
    never silently masquerade as a kuri."""
    schema, sep, digest = kuri.partition("://")
    if not sep or not schema or not digest:
        raise ContentError(f"malformed kuri (expected '<schema>://<hash>'): {kuri!r}")
    return schema, digest


def is_kuri(s: str) -> bool:
    """True iff `s` is a self-describing kuri (``<schema>://<hash>``) rather than a logical path — the
    test that lets the gateway serve a literal, pinned kuri directly (cross-gateway tree-walk) vs.
    resolving a path through the index. A logical book path carries no ``://`` so it never matches."""
    try:
        kuri_parts(s)
        return True
    except ContentError:
        return False


Hasher = Callable[[bytes], str]

# The deployment-wide namespace for world-readable bytes, a SIBLING of the per-book ones — so a public
# object's full key is `<prefix>public/<schema>/<ab>/<cd>/<hash>` and a per-book one is
# `<prefix><book_uuid>/<schema>/…`. Named here rather than spelled at each construction site because the
# CDN's public route has to resolve the same string the writer used; the two drifting is precisely the
# failure the shared namespace exists to end. A book can never collide with it: book_uuids are hex.
PUBLIC_NAMESPACE = "public"


@runtime_checkable
class Backend(Protocol):
    """A content-addressed blob store keyed by kuri. Implementations: LocalDirBackend now,
    a cloud_object_store-backed one later (same Protocol -> the store stays cloud-agnostic)."""

    def write(self, kuri: str, data: bytes) -> None: ...
    def read(self, kuri: str) -> bytes: ...
    def exists(self, kuri: str) -> bool: ...
    def delete(self, kuri: str) -> None: ...   # remove a blob (for safe migration); no-op if absent


class ContentError(Exception):
    """Raised for a missing kuri, a failed integrity check, or invalid input."""


class ContentMissing(ContentError):
    """GENUINE ABSENCE: the store holds no object under this kuri (a backend's `FileNotFoundError` /
    `KeyError`, which a GCS `NotFound` and a local missing file both become). The ONLY `ContentError` a
    copy may report as "the source does not have it" — an authorize refusal, a 421, a 5xx surfaced as a
    `ContentError` is a failure to READ, and treating it as absence lets a clone "succeed" without media."""


class ContentIntegrityError(ContentError):
    """The bytes read do not hash to the kuri that named them (a substituted or corrupt object). The store
    does not hold a VALID copy, so a copy may report it unavailable alongside `ContentMissing`."""


def _extended_length(root: str, os_name: Optional[str] = None) -> str:
    """`root` as a Windows EXTENDED-LENGTH path (``\\\\?\\C:\\…``, or ``\\\\?\\UNC\\server\\share\\…``)
    on Windows, unchanged everywhere else.

    **WHY.** Without LongPathsEnabled, Win32 file calls refuse any path over MAX_PATH (260) with a
    `FileNotFoundError`, and a room's cache root alone is ~160 characters before
    ``<schema>/<ab>/<cd>/<64-hex>`` is added (a request once could not be filed because a blob the
    room had just fetched could not be cached). The ``\\\\?\\`` prefix lifts the limit to ~32 767 without
    asking the person to change a system setting. It also switches off Win32's path normalisation, so the
    path is made absolute and normalised (``/`` → ``\\``, ``..`` folded) HERE, once, before the prefix.

    `os_name` is a parameter so the Windows branch is testable on any OS (``ntpath`` is pure)."""
    if (os.name if os_name is None else os_name) != "nt":
        return root
    if root.startswith(("\\\\?\\", "\\\\.\\")):
        return root   # already extended-length (or a device path): the caller meant it exactly
    # ALWAYS abspath: before Python 3.13 `ntpath.isabs` says True for a drive-less `\\data\\store`, and
    # prefixing that gives the invalid `\\\\?\\\\data`. abspath adds the current drive (GetFullPathNameW).
    p = ntpath.normpath(ntpath.abspath(root))
    if p.startswith("\\\\"):
        return "\\\\?\\UNC\\" + p[2:]
    return "\\\\?\\" + p


def _plain_path(path: str) -> str:
    """The inverse of `_extended_length` for a path that LEAVES this module (a subprocess argument): the
    ``\\\\?\\`` form is a Win32-API spelling, and a tool that appends ``/`` or parses the path itself may
    misread it."""
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


class LocalDirBackend:
    """Stores each blob at ``<root>/<schema>/<ab>/<cd>/<hash>`` — the schema is a directory and the
    fan-out shards on the first 4 hex chars of the *hash* (the kuri carries a ``://`` that can't sit
    in a filename, so we shard on the parsed hash, not the raw kuri). Write-once: a blob that already
    exists holds exactly these bytes (content-addressing), so re-writes are no-ops."""

    def __init__(self, root: str | Path):
        # Windows only: an extended-length root, so a deep blob path is not capped at MAX_PATH.
        self.root = Path(_extended_length(str(root)))

    def _path(self, kuri: str) -> Path:
        schema, digest = kuri_parts(kuri)
        return self.root / schema / digest[:2] / digest[2:4] / digest

    def write(self, kuri: str, data: bytes) -> None:
        p = self._path(kuri)
        if p.exists():
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        # A PER-WRITER temp name. A fixed `<name>.tmp` is shared by every writer of these bytes, so two
        # concurrent puts of identical content raced on it: both wrote the same path, the first `replace`
        # moved it, and the second raised `FileNotFoundError` out of an operation that had done nothing
        # wrong. Same-book concurrency was serialized by `file_many`, which is why it stayed rare — but the
        # shared namespace is DEFINED by different books writing identical bytes into one backend, and
        # nothing serializes across books. Uniquifying removes the race outright; `replace` is still the
        # atomic publish, and content-addressing still makes the loser's work a no-op.
        # SHORT, though: the temp name sits in the same directory as the blob, so it is the longest path
        # this backend ever touches. `<64-hex>.<pid>.<uuid32>.tmp` added ~45 characters to an already long
        # blob path and pushed a Windows room past MAX_PATH. 48 random bits per writer is
        # unique enough for a temp file that lives for one write.
        # EXCLUSIVE create ("xb"): a collision on the short name raises here and is retried with a fresh
        # name, BEFORE the `finally` below could unlink the other writer's temp.
        for _ in range(8):
            tmp = p.with_name(f".{uuid.uuid4().hex[:12]}.tmp")
            try:
                fh = open(tmp, "xb")
                break
            except FileExistsError:
                continue
        else:
            raise FileExistsError(f"could not create a unique temp file beside {p.name}")
        try:
            with fh:
                fh.write(data)
            try:
                tmp.replace(p)  # atomic publish
            except PermissionError:
                # **WINDOWS REFUSES TO REPLACE A FILE SOMEONE HAS OPEN** (`MoveFileEx` → ERROR_ACCESS_DENIED,
                # errno 13), and this is the normal case under concurrency, not an edge: two threads miss
                # the same kuri in a `CachingProxyBackend`, the first publishes it and READS it on its next
                # call, and the second's `replace` lands on that open file. POSIX replaces under an open
                # reader, which is why only the Windows CI run saw a request fail with "Access is denied"
                # (a client app's two-requests-on-one-lane test). Content addressing makes the right answer exact:
                # a file at `p` was published whole by a `replace` from a complete temp file, so it HOLDS
                # these bytes — the write already happened, by someone else. Anything else is raised.
                if not p.exists():
                    raise
        finally:
            tmp.unlink(missing_ok=True)   # nothing to remove on the success path; cleans up a failed write

    def read(self, kuri: str) -> bytes:
        return self._path(kuri).read_bytes()

    def exists(self, kuri: str) -> bool:
        return self._path(kuri).exists()

    def delete(self, kuri: str) -> None:
        self._path(kuri).unlink(missing_ok=True)  # idempotent: deleting an absent blob is fine


class CachingProxyBackend:
    """A `Backend` that serves reads from a fast LOCAL cache, falling through to an ORIGIN backend on a
    miss (write-through, so the blob is cached for next time), and writes THROUGH to origin FIRST, then
    the cache. This is the **shallow-worktree store**: an actant works a large book WITHOUT replicating it.

    Why the two halves are exactly right for a shallow clone:
    - **read = cache→origin**: resolving one path reads only the folder yObjs ALONG that path (O(depth));
      a 10 000-leaf book is never pulled to add one leaf. Each fetched folder is cached, so a re-read (or
      the next commit touching a nearby path) is free. Content-addressing makes the cache always valid — a
      kuri's bytes never change.
    - **write = origin-first**: a new leaf / folder / commit lands in the SHARED origin store-of-record
      BEFORE the root that references it is anchored, so the **push-before-anchor** orphan-safety invariant
      holds BY CONSTRUCTION — there is no separate "sync the closure up" step to forget. `verify-before-CAS`
      (`ContentStore.has`/`verify_stored`) then sees the blob in origin and lets the anchor proceed.

    `delete` is LOCAL-cache-only: a shallow worktree is not authoritative, and pruning a blob from the
    shared origin is a custodian/GC concern, never a remote actant's (mirrors `HttpGatewayBackend.delete`).

    **`cache_writes=False` FOR A WORKTREE WHOSE DISK IS RAM.** The write-through half is a read
    optimisation: it assumes the thing you just wrote is a thing you will read. For an OPERATOR on
    a laptop that is cheap and often true. For a container it is neither. The cache lives under a
    `mkdtemp` — tmpfs on Cloud Run — so every uploaded blob is duplicated into MEMORY and never
    freed for the life of the instance: at a 100 MB ceiling, ten uploads across one app is a
    gigabyte of RAM nothing reclaims, and the OOM that follows is a hard instance kill that takes
    in-flight requests with it, including a window mid-write.

    **WHY IT IS SAFE, and the first version of this paragraph argued it badly.** It said the writer
    "does not re-read its own sealed leaf", which the code disproves: rename pairing
    (`treediff.content_kuri`), public-feed derivation (`public_feed.public_post_record`) and
    `kilai.source_bytes_at` on a restage all read back a leaf written in the same operation. They
    are small yObjs rather than the media blob, and `read()` caches them — but the absolute was
    false, and it is the shape this estate keeps shipping.

    The real argument is structural and stronger. `write` goes to origin UNCONDITIONALLY AND FIRST,
    so every blob the flag declines to cache is provably in the store of record before anything can
    ask for it: a read-back resolves either way and costs a round trip, never a miss. And since
    `read` still writes through, **the set cached under `cache_writes=False` is a SUBSET of the set
    cached under True** — at most the same, usually less, never more. Not a STRICT subset: a
    workload that reads back every blob it writes caches exactly as much either way. The code
    supports the inclusion; claiming the stronger one would be this paragraph's own mistake again.

    It also said `verify-before-CAS` asks origin. Two things wrong with that: the gate in question
    is `Stack._verify_blobs_stored`, which is VERIFY-AFTER-WRITE (verify-before-CAS is the
    chain-side check inside the dispatch); and `exists` here is cache-then-origin, so under the
    DEFAULT a just-written blob's durability gate is answered by the local copy and never reaches
    origin at all. `cache_writes=False` makes that probe go past the local copy — it strengthens
    the gate rather than depending on it.

    **THE COST TO CHECK BEFORE SETTING IT, because it is the one thing that could be worse than the
    leak.** `_verify_blobs_stored` runs over a window's arikuris, which include a record's
    `derivative_kuris` — the media blob. It resolves through `exists`, and `HttpGatewayBackend` has
    no HEAD route: it probes with a full GET, answering from `_present` — which on THIS path holds
    only the writes that backend instance itself made, because `prefetch_presence` can also seed it
    and `CachingProxyBackend` forwards no such call (it forwards `read_batch` and nothing else). So a consumer that rebuilds the stack per request over a PERSISTED
    `dep_dir` turns a local `stat` into a 100 MB download to answer a boolean, on the anchor's
    critical path. A consumer whose stack is long-lived (its `_present` survives) or whose `dep_dir`
    is a fresh tempdir each time is unaffected. Know which one you are before passing False.

    The READ cache stays on either way, and that is the half worth having: it holds the folder
    yObjs along a touched path, which is O(depth), small, and re-read constantly.

    **`cache_max_bytes` FOR A SERVICE THAT STREAMS LARGE FILES THROUGH A RAM DISK.** `cache_writes=False`
    stops a WRITTEN blob being kept; it does nothing for a blob that is READ, and `read` writes through.
    A drive that serves a 15 GB file by ranged reads therefore keeps every 8 MiB chunk it passes on, in
    tmpfs, for the life of the instance — the same leak from the other side. With `cache_max_bytes` set, a
    blob LARGER than it is never kept by any path here (`write`, `read`, `read_batch`, `write_batch`,
    `write_levels`): it is still written to origin first and still read from origin, only never copied.
    The small objects the cache exists for (folder yObjs, records) are under any sensible ceiling.
    `remember` is not capped: it keeps exactly what its caller names. `None` (the default) is no ceiling,
    so every existing caller is unchanged."""

    def __init__(self, cache: Backend, origin: Backend, *, cache_writes: bool = True,
                 cache_max_bytes: Optional[int] = None):
        if cache_max_bytes is not None and int(cache_max_bytes) < 0:
            raise ValueError("cache_max_bytes is a size in bytes, or None for no ceiling")
        self.cache = cache
        self.origin = origin
        self.cache_writes = cache_writes
        self._cache_write_warned = False
        self.cache_max_bytes = None if cache_max_bytes is None else int(cache_max_bytes)

    def _keeps(self, data: bytes) -> bool:
        return self.cache_max_bytes is None or len(data) <= self.cache_max_bytes

    def _cache_write(self, kuri: str, data: bytes) -> None:
        """Put bytes that are ALREADY safe — read from origin, or acknowledged durable by it — into the
        local cache, and never let that fail the operation. The cache is an optimisation: a blob it cannot
        hold is a round trip next time, not an error. On Windows without long paths the cache
        write raised `FileNotFoundError` (MAX_PATH), it escaped `read`, and `ContentStore.get` reported a
        blob the room had JUST fetched as "unknown kuri". One WARNING per proxy, not one per blob."""
        try:
            self.cache.write(kuri, data)
        except OSError as e:
            if not self._cache_write_warned:
                self._cache_write_warned = True
                _log.warning("local cache write failed for %s (%s: %s); serving from origin without "
                             "caching (further cache-write failures on this store are not logged)",
                             kuri, type(e).__name__, e)

    def write(self, kuri: str, data: bytes) -> None:
        self.origin.write(kuri, data)   # durable in the shared store-of-record FIRST (push-before-anchor)
        if self.cache_writes and self._keeps(data):
            self._cache_write(kuri, data)   # then the local read cache (content-addressed → idempotent)

    def read(self, kuri: str) -> bytes:
        if self.cache.exists(kuri):
            return self.cache.read(kuri)
        data = self.origin.read(kuri)   # lazy fetch on a local miss — only the touched folders/leaves
        if self._keeps(data):
            self._cache_write(kuri, data)   # write-through so the next read is local; a failure only costs that
        return data

    def exists(self, kuri: str) -> bool:
        return self.cache.exists(kuri) or self.origin.exists(kuri)

    def read_batch(self, kuris) -> dict:
        """MANY reads in one origin round trip: cache hits answered locally, the misses handed to the
        origin's own `read_batch` (the gateway's book-grant batch) in ONE call and written through to the
        cache like `read` does. Absent keys are the caller's to `get` individually — the same contract as
        `ContentStore.read_batch`. Without this the shallow worktree had NO batch at all: `ContentStore`
        asked ITS backend (this proxy) for `read_batch`, found none, and every folder of thumbnails went
        one capability mint + one GET per object."""
        out: dict = {}
        misses: list = []
        seen: set = set()
        for k in kuris:
            if k in seen:
                continue
            seen.add(k)
            if self.cache.exists(k):
                out[k] = self.cache.read(k)
            else:
                misses.append(k)
        rb = getattr(self.origin, "read_batch", None)
        if misses and rb is not None:
            for k, data in (rb(misses) or {}).items():
                if self._keeps(data):
                    self._cache_write(k, data)   # write-through, exactly as a single `read` does
                out[k] = data
        return out

    def prefetch(self, kuris) -> int:
        """Forward a READ pre-authorization to origin — for only the kuris this cache does not already
        hold, since a local hit needs no authorization. Without this the proxy swallowed `prefetch` and
        every read through a shallow worktree paid its own `/authorize-request`."""
        forward = getattr(self.origin, "prefetch", None)
        if not callable(forward):
            return 0
        missing = [k for k in kuris if k and not self.cache.exists(k)]
        return forward(missing) if missing else 0

    def write_batch(self, items):
        """Forward a bulk write to ORIGIN (where writes go), then cache what it wrote — `write`'s order,
        durable first. `None` when origin has no bulk write: the caller writes one by one, as before."""
        forward = getattr(self.origin, "write_batch", None)
        if not callable(forward):
            return None
        items = list(items)
        unwritten = forward(items)
        if unwritten is not None and self.cache_writes:
            for kuri, data in items:
                if kuri not in unwritten and self._keeps(data):
                    self._cache_write(kuri, data)
        return unwritten

    def remember(self, items) -> None:
        """Put objects the caller has just WRITTEN — holding their bytes, verified (each kuri is its hash)
        and acknowledged durable by origin — into the local read cache, whatever `cache_writes` says.

        For the committer's own rebuilt folders and commit (`Stack.anchor_book_delta`): small yObjs that the
        next window's walk reads first. It used to find them here only because the durability read-back
        went through `read_batch`, which writes through; the write's acknowledgement now replaces that read
       , and this keeps what it had cached. Never for a caller's blobs — `cache_writes=False`
        exists for them, and nothing here widens it for anything but what a caller names."""
        for kuri, data in items:
            self._cache_write(kuri, bytes(data))

    def write_levels(self, levels):
        """Forward an ORDERED bulk write (every reference level, one request where the limits allow) to
        ORIGIN, then cache what it wrote — as `write_batch`. `None` when origin has no such route: the
        caller writes level by level, as before."""
        forward = getattr(self.origin, "write_levels", None)
        if not callable(forward):
            return None
        levels = [list(level) for level in levels]
        unwritten = forward(levels)
        if unwritten is not None and self.cache_writes:
            for level in levels:
                for kuri, data in level:
                    if kuri not in unwritten and self._keeps(data):
                        self._cache_write(kuri, data)
        return unwritten

    def prefetch_write(self, kuris, **kw) -> int:
        """Forward a write pre-authorization to ORIGIN, where writes go — as `read_batch` forwards reads.
        Without this a shallow worktree's `DeferredWrites.flush` could not reach the gateway's
        `/authorize-write-batch` through the proxy, and every write paid its own `/authorize-write`."""
        forward = getattr(self.origin, "prefetch_write", None)
        return forward(kuris, **kw) if callable(forward) else 0

    def delete(self, kuri: str) -> None:
        self.cache.delete(kuri)         # local cache only — never touch the shared origin (not authoritative)


_KURI_TOKEN = re.compile(rb"[a-z0-9]+://[0-9a-f]+")


def _reference_levels(pending: dict) -> list:
    """`pending` ({kuri: (bytes, shared)}) as write LEVELS: every object comes after every buffered object
    whose kuri appears in its bytes. Insertion order within a level, so a single-object-per-level buffer
    is written exactly in `put` order. Content addressing makes a cycle impossible; if one were ever
    handed in, the remainder is written in `put` order rather than looping.

    **LINEAR IN THE BYTES.** Each object's kuri tokens are pulled out ONCE and intersected with the
    buffered set; testing every buffered kuri against every object's bytes was O(N × bytes) — 29 s of
    single-threaded CPU for 3000 folders, on the commit's critical path. A buffered key
    that is not token-shaped keeps the old substring test, for that key only.

    **WHAT IS NOT SCANNED (SL6b gate).** One buffered object has no intra-batch order to derive, so it is
    ONE level without reading its bytes: a staging act (`KilaiLocal.staged_writes`) buffers a single sealed
    upload, and scanning a 100 MB ciphertext for kuri tokens cost 1.85 s on the upload's critical path for
    an answer that could only be "no dependencies". An object over `PUT_OBJECT_MAX_BYTES` in a MULTI-object
    buffer IS still scanned: it goes per object, but a big folder can name a buffered child, and writing it
    first would store a parent above a missing child (`test_a_BIG_object_at_level_k_…` pins that order)."""
    keys = list(pending)
    if len(keys) <= 1:
        return [keys] if keys else []
    keyset = set(keys)
    odd = [(k, k.encode("utf-8")) for k in keys if not _KURI_TOKEN.fullmatch(k.encode("utf-8"))]
    deps: dict = {}
    for k in keys:
        data = pending[k][0]
        found = {t.decode("ascii") for t in _KURI_TOKEN.findall(data)} & keyset
        found.update(j for j, needle in odd if needle in data)
        found.discard(k)
        deps[k] = found
    # Kahn's algorithm, one level at a time — each edge visited once, not every key rescanned per level.
    position = {k: i for i, k in enumerate(keys)}
    waiting = {k: len(deps[k]) for k in keys}
    named_by: dict = {k: [] for k in keys}
    for k in keys:
        for j in deps[k]:
            named_by[j].append(k)
    levels: list = []
    level = [k for k in keys if not waiting[k]]
    placed = 0
    while level:
        levels.append(level)
        placed += len(level)
        ready = []
        for k in level:
            for user in named_by[k]:
                waiting[user] -= 1
                if not waiting[user]:
                    ready.append(user)
        level = sorted(ready, key=position.__getitem__)
    if placed < len(keys):
        levels.append([k for k in keys if waiting[k]])     # a cycle: the rest in `put` order
    return levels


def _write_levels_first(backend, pending: dict, levels: list, written: Optional[set] = None) -> list:
    """THE ORDERED FLUSH: hand every level to the backend's `write_levels` — ONE
    request for a normal commit, where the per-level loop pays one per level — and return the levels still
    to write, for `DeferredWrites.flush`'s per-level loop, unchanged.

    Only the levels before the first one holding a `shared` object are offered: a shared object is written
    per object into the public namespace, and a later level must not land before it. What comes back
    unwritten resumes at the FIRST level holding any of it — that level narrowed to what it still owes,
    every later level whole — so a failure, a `skipped` frame or an object too big for the route goes
    through the existing path (its own bulk `put`, per-object fallback, latches and raise) in order.
    `None` from the backend (no such route, no write grant) is today's flush: every level, unchanged. A
    server without the route answers 404/405, so a new client never gets unordered writes from an old one.

    `written` (optional) receives every kuri the ordered write ACKNOWLEDGED — offered and not returned
    unwritten. **THAT ACKNOWLEDGEMENT IS A DURABILITY STATEMENT, BY CONTRACT** (`HttpGatewayBackend.
    write_levels`, forwarded unchanged by `CachingProxyBackend`): a media server answers a `put-levels`
    frame `ok`/`held` only once the object is fsynced into its durable root, and refuses the route
    outright on a node without one (W2b — which the route postdates, so no server offers
    `put-levels` without that refusal). A kuri written any other way here — `write_batch`, per object —
    is NOT added: those paths carry no such statement."""
    ordered = getattr(backend, "write_levels", None)
    if not callable(ordered):
        return levels
    offered = []
    for level in levels:
        if any(pending[k][1] for k in level):
            break
        offered.append(level)
    if not offered:
        return levels
    unwritten = ordered([[(k, pending[k][0]) for k in level] for level in offered])
    if unwritten is None:
        return levels
    if written is not None:
        written.update(k for level in offered for k in level if k not in unwritten)
    for i, level in enumerate(offered):
        if any(k in unwritten for k in level):
            return [[k for k in level if k in unwritten]] + levels[i + 1:]
    return levels[len(offered):]


class DeferredWrites:
    """A `ContentStore` facade whose `put`s are buffered, then authorized as ONE batch and written together.

    **FOR A WRITER THAT COMPUTES EVERY OBJECT BEFORE ANY MUST BE DURABLE** — the delta. `cascade_delta`
    rebuilds the touched folders bottom-up and put each one the moment it was computed, so there was never
    a moment when all of a commit's kuris were known before the first PUT: each paid its own
    `/authorize-write` and its own sequential round trip. Measured on a client app's lane, a two-action
    commit made a dozen of each.

    `put` returns the kuri at once (it is the hash of the bytes — nothing about it waits on a write) and
    keeps the bytes; `get` of a buffered kuri answers from memory, so a writer reading back what it just
    built sees it. `flush` hands every buffered kuri to the backend's `prefetch_write` (one round trip on a
    gateway; a no-op on a backend without one) and then writes them. **`flush` must complete before
    anything that references these objects is anchored** — push-before-anchor is the caller's to keep:
    `DeltaAnchorView.apply_delta` flushes before it returns, or with `flush=False` hands the buffer to its
    caller as `pending_writes` (`Stack.anchor_book_delta` flushes it, commit included, before the CAS).

    **THE WRITES ARE ORDERED BY WHAT THEY REFERENCE, AND THAT ORDER IS A PROPERTY OF THE TREE.** A first
    version wrote them from a thread pool, in no order, and a test gate showed what that costs: one
    failed write could leave a folder STORED whose child is not — and `replicate.sync_tree` and the
    replicator treat a present folder as proof its subtree is present. So an object is written only after
    every buffered object it NAMES has been written: a folder names its children's kuris, a commit its
    root. That is read straight off the bytes (a buffered kuri appearing in another buffered object's
    bytes is a reference), so it holds for any mix of folders and commits without the writer declaring
    anything. Objects with no reference between them — the siblings of one level — go CONCURRENTLY: the
    earlier measurement that concurrency bought nothing predates kept-alive connections, when every PUT paid
    its own handshake. A failure still leaves only complete subtrees stored, never a parent above a
    missing child.

    A write that fails raises out of `flush`, and nothing has been anchored. What landed before it is a
    set of complete subtrees — content-addressed and idempotent, so a retry re-writes them harmlessly."""

    def __init__(self, store: "ContentStore"):
        self._store = store
        self._pending: dict = {}             # kuri -> (bytes, shared) — insertion-ordered
        # A store that cannot name a kuri before writing cannot be deferred: `cascade_delta` accepts
        # duck-typed stores (a counting wrapper, a test double) that offer only put/get, and for those
        # every `put` passes straight through, exactly as it did before this existed.
        self._hasher = getattr(store, "hasher", None)
        self._flushed = False
        #: The kuris `flush` wrote through an ordered bulk write that ACKNOWLEDGED them durable — see
        #: `_write_levels_first`. A writer may take that acknowledgement as its proof of durability instead
        #: of reading the objects back (`Stack.anchor_book_delta`); everything else must still be read.
        self.durable: set = set()

    def put(self, data: bytes, *, shared: bool = False) -> str:
        # **A PUT AFTER THE FLUSH WOULD NEVER BE WRITTEN.** It would sit in a buffer nobody flushes again
        # while its kuri went back to the caller as if stored — a `staged_writes` book used after its
        # `with` (SL6b gate). Refused, loudly: one buffer, one flush. (A pass-through store writes at once,
        # so it has nothing to lose.)
        if self._hasher is None:
            return self._store.put(data, shared=shared)
        if self._flushed:
            raise ContentError("this DeferredWrites was already flushed; a put now would never be written — "
                               "buffer into a new DeferredWrites (or a new `staged_writes` block)")
        if not isinstance(data, (bytes, bytearray)):
            raise ContentError("content must be bytes")
        data = bytes(data)
        kuri = self._hasher(data)
        self._pending.setdefault(kuri, (data, bool(shared)))
        return kuri

    def get(self, kuri: str) -> bytes:
        held = self._pending.get(kuri)
        return held[0] if held is not None else self._store.get(kuri)

    def __getattr__(self, name: str):
        return getattr(self._store, name)    # everything else is the real store's

    @property
    def pending(self) -> int:
        return len(self._pending)

    def buffered(self) -> dict:
        """`{kuri: bytes}` of what is buffered and not yet written — sealed, content-addressed bytes, so a
        reader holding them needs nothing else to verify them (a pipelined lane builds on its predecessor's
        tree before that tree is flushed; see `bootstrap.session_commit.PipelineStage`)."""
        return {k: data for k, (data, _shared) in self._pending.items()}

    def flush(self, *, workers: int = 8) -> int:
        """Authorize every buffered object in one round trip, then write them — each only after everything
        it references (see the class docstring), each level's writes concurrently. Returns how many."""
        pending, self._pending = self._pending, {}
        self._flushed = True                 # even if a write below raises: the buffer is spent
        if not pending:
            return 0
        backend = getattr(self._store, "backend", None)
        prefetch = getattr(backend, "prefetch_write", None)
        # THE BULK WRITE FIRST, where the backend has one (the book write grant, W3): a level is ONE request
        # and nothing is pre-authorized per object. Whatever it does not write — an object too large, a
        # frame it refused — goes the per-object way, pre-authorized for that level only; and once the
        # route proves unusable (no grant, a media server predating it), everything left is pre-authorized
        # in one call and written per object, exactly as before this existed.
        bulk = getattr(backend, "write_batch", None)
        bulk = bulk if callable(bulk) else None
        rest_authorized = False
        levels = _write_levels_first(backend, pending, _reference_levels(pending), self.durable)
        for i, level in enumerate(levels):
            if bulk is not None:
                mine = [k for k in level if not pending[k][1]]
                unwritten = bulk([(k, pending[k][0]) for k in mine]) if mine else set()
                if unwritten is None:
                    bulk, unwritten = None, set(mine)
                level = [k for k in level if pending[k][1] or k in unwritten]
            if level and callable(prefetch):
                if bulk is None and not rest_authorized:
                    rest = [k for lv in [level] + levels[i + 1:] for k in lv if not pending[k][1]]
                    if rest:
                        prefetch(rest)       # best-effort: a refusal leaves per-object authorization
                    rest_authorized = True
                elif bulk is not None:
                    left = [k for k in level if not pending[k][1]]
                    if left:
                        prefetch(left)
            if not level:
                continue
            put = (lambda k: self._store.put(pending[k][0], shared=pending[k][1]))
            if len(level) == 1 or workers <= 1:
                for k in level:
                    put(k)
            else:
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(max_workers=min(workers, len(level))) as pool:
                    list(pool.map(put, level))       # a failed write raises here, before the next level
        return len(pending)


class ContentStore:
    """Content-addressed store: ``put(bytes) -> kuri`` and ``get(kuri) -> bytes``.

    Idempotent (dedup by kuri). ``get`` re-hashes the stored bytes and rejects them if they no
    longer match the kuri — integrity is enforced on read, not assumed.

    **Two namespaces, one store.** `backend` is this BOOK's own namespace (`<prefix><book_uuid>/…`) and
    holds everything by default. `shared` is the deployment-wide namespace (`<prefix>public/…`) that
    `put(shared=True)` writes to instead — the destination for bytes that are meant to be world-readable.
    The path IS the hash there, so two books publishing identical bytes write the same key with the same
    content: write-once, no collision, free dedup, and one address instead of a per-book one that has to be
    kept in step with the book (the drift that made a mirrored reel 404 twice).

    Reads do not have to know which namespace a blob landed in: `get`/`has` fall back to `shared` on a
    genuine miss, so a caller holding a kuri reads it wherever it is. `delete` deliberately does NOT —
    see its docstring."""

    def __init__(self, backend: Backend, hasher: Hasher = blake3_kuri, *, shared: Optional[Backend] = None):
        self.backend = backend
        self.hasher = hasher
        self.shared = shared

    def put(self, data: bytes, *, shared: bool = False) -> str:
        """Store `data` and return its kuri. `shared=True` writes it to the deployment-wide public
        namespace instead of this book's.

        A `shared=True` put with no shared backend configured RAISES rather than falling back to the
        per-book namespace. A silent fallback is the worse failure by far: the write succeeds, the caller
        believes it published, and the bytes sit at an address no public reader ever looks at — the same
        shape as a URL that resolves at every layer and 404s at the last.

        WHY THIS IS A FLAG AND `public_mirror` IS A GATE, since the two sit next to each other and say
        opposite things. `PublicMirrorWriter` re-reads the book's ANCHORED marking on every write and
        refuses when it is not provably public, on the rule that a plaintext write must never be authorized
        by an in-memory flag. That rule is right for what it guards — a mirror running AFTER the anchor,
        where the anchored truth exists to be read. It cannot be applied here, because this write happens at
        PUSH time, before anything is anchored: there is no anchored marking yet to consult, and requiring
        one would mean sealing every leaf and re-writing the whole subtree at publish, which is the O(files)
        cost the design exists to remove.

        So the authority is the push's own declaration, and that is a deliberate, operator-approved
        narrowing rather than an oversight: public-intent bytes are world-readable at an unguessable
        content address from the moment of the push. It binds ONLY when the push itself says public; the
        caller is responsible for that gate, and for the fact that `delete` cannot undo it."""
        if not isinstance(data, (bytes, bytearray)):
            raise ContentError("content must be bytes")
        data = bytes(data)
        kuri = self.hasher(data)
        if shared:
            if self.shared is None:
                raise ContentError("shared=True but this store has no shared namespace configured")
            self.shared.write(kuri, data)
        else:
            self.backend.write(kuri, data)
        return kuri

    def put_file(self, path: str | Path) -> str:
        return self.put(Path(path).read_bytes())

    def get(self, kuri: str) -> bytes:
        """Fetch + verify. READS ONCE: an `exists` probe before the read looks harmless on a local backend
        and is a second full network fetch on a remote one — `HttpGatewayBackend` has no HEAD route, so its
        `exists` is implemented as a GET. Every logical read over the operator gateway was therefore
        fetching the same blob TWICE, each fetch being two legs (media server, then a 302 to GCS). That
        was about half the wall clock of a book open.

        The probe bought nothing anyway: `read` on a missing kuri fails, and this method re-hashes what
        comes back, so absence and substitution are both caught below.

        ONLY GENUINE ABSENCE is translated. Everything else — a 403 from a caller without
        `storage.objects.get`, a TLS failure, a timeout — propagates VERBATIM. Flattening those into
        "unknown kuri" is how a permissions problem gets diagnosed for hours as a missing blob, which is
        the same masking `Archiver.retrieve` documents at length after it cost a live incident.

        THE SHARED FALLBACK KEEPS THAT PROPERTY. It is armed by genuine absence and by nothing else, so a
        403 or a timeout on the book's own namespace still propagates verbatim instead of being retried
        against `shared` and re-surfacing as whatever that namespace says. A caller holding a kuri does not
        have to know which namespace the bytes landed in — which is the point, since `public=True` is a
        property of one write and every reader downstream just has a kuri."""
        try:
            data = self.backend.read(kuri)
        except (FileNotFoundError, KeyError) as exc:      # the backends' "no such object"
            if self.shared is None:
                raise ContentMissing(f"unknown kuri {kuri}") from exc
            try:
                data = self.shared.read(kuri)
            except (FileNotFoundError, KeyError):
                raise ContentMissing(f"unknown kuri {kuri}") from exc
        actual = self.hasher(data)
        if actual != kuri:
            raise ContentIntegrityError(f"integrity check failed: stored bytes hash to {actual}, not {kuri}")
        return data

    def has(self, kuri: str) -> bool:
        return self.backend.exists(kuri) or (self.shared is not None and self.shared.exists(kuri))

    def prefetch(self, kuris) -> int:
        """Tell the backend which objects are about to be read, so it can authorize them in one round trip
        instead of one each. Returns how many it pre-authorized; 0 for any backend without a `prefetch`,
        which is every local one — they have nothing to authorize. Reads are correct either way; this only
        decides whether the gateway pays its per-book gate once or once per object."""
        pre = getattr(self.backend, "prefetch", None)
        return pre(kuris) if pre is not None else 0

    def prefetch_write(self, kuris, **kw) -> int:
        """The WRITE twin of `prefetch`: tell the backend which objects are about to be WRITTEN so it can
        authorize them in one round trip instead of one each. Returns how many it pre-authorized; 0 for any
        backend without the seam (every local one — they have nothing to authorize). Writes are correct
        either way; this only decides whether the gateway pays its per-book gate once or once per object.
        Keywords pass through to the backend (`skip_if_book_grant`)."""
        pre = getattr(self.backend, "prefetch_write", None)
        return pre(kuris, **kw) if pre is not None else 0

    def prefetch_presence(self, kuris) -> frozenset:
        """THE NEGOTIATION: ask the backend, in one call, which of `kuris` it ALREADY HOLDS, and return that
        subset. `frozenset()` for any backend without the seam — and for one whose bulk call failed, which
        is the same answer on purpose: "I could not find out", so the caller's `has()` probes per object as
        it always did. It is never "absent" (a re-upload of everything) and never "present" (a skipped blob
        under a root about to be anchored).

        On a remote backend this replaces a full object DOWNLOAD per kuri — `HttpGatewayBackend` has no HEAD
        route, so its `exists` is a GET — which is the dominant cost of pushing to a destination that
        already holds most of the closure."""
        pre = getattr(self.backend, "prefetch_presence", None)
        return frozenset(pre(kuris)) if pre is not None else frozenset()

    def clear_presence(self) -> None:
        """Drop any cached negotiation answer, so subsequent `has()` calls probe the store for real. Called
        when a transfer ends: a remembered "present" is the destination's ASSERTION, and the pre-anchor
        durability gate must not be served one in place of a probe."""
        clear = getattr(self.backend, "clear_presence", None)
        if clear is not None:
            clear()

    def read_batch(self, kuris) -> dict:
        """Fetch MANY objects in ONE backend round trip. `{kuri: bytes}` for what came back VERIFIED;
        every absent key is the caller's to fetch with `get`, which is where a real error belongs.

        Empty for any backend without a `read_batch` — every local one, which has no round trip to save.
        A caller must therefore treat a missing key as "read it yourself", never as "absent from the
        store": the two are indistinguishable here by design, and the fallback is correct for both.

        RE-VERIFIED HERE, with THIS store's hasher, even though the gateway backend already checks each
        frame against the kuri that named it. `get` re-hashes rather than trusting its backend, and this
        must not be the one read path that is weaker — a batch is a transport optimisation and cannot be a
        way to enter bytes that fail their own address. The hasher is the store's, not the backend's, so
        only checking it here checks the thing this store actually promises.

        A mismatch is DROPPED rather than raised, unlike `get`. The caller re-fetches that kuri through
        `get`, which re-reads it by its own path and raises there — so the error still surfaces, with the
        right exception, at the layer that owns it. What a raise here would cost is the whole batch: one
        bad frame would fail a clone that the per-object path completes.
        """
        rb = getattr(self.backend, "read_batch", None)
        if rb is None:
            return {}
        out: dict = {}
        for kuri, data in (rb(kuris) or {}).items():
            if self.hasher(data) == kuri:
                out[kuri] = data
        return out

    def verify_stored(self, kuri: str, *, rehash: bool = False) -> bool:
        """VERIFY-AFTER-WRITE: is this kuri's blob actually DURABLE in the backend? ``rehash=True``
        additionally re-reads + re-hashes (a full integrity pass, at the cost of a read). The anchor
        paths check this on every arikuri BEFORE attesting it on-chain, so a silently-dropped put
        (a cloud partial write) can never be referenced by an anchored root.

        Probes BOTH namespaces (`has`), because a `shared=True` leaf's kuri is filed as an arikuri like any
        other while its blob lives in `shared`. Checking only the book's own namespace would make every
        anchor of a published leaf refuse a blob that is durably stored — a gate failing closed on correct
        state, which reads as data loss and is not."""
        if not self.has(kuri):
            return False
        if rehash:
            try:
                self.get(kuri)
            except ContentError:
                return False
        return True

    def delete(self, kuri: str) -> None:
        """Remove a blob from THIS BOOK's namespace (used by safe migration AFTER the copy is verified
        elsewhere). Idempotent. Content-addressed, so callers must ensure the kuri isn't still needed by
        another book sharing it before deleting.

        NEVER touches `shared`, and that is a decision rather than an omission. An object in the shared
        namespace is there precisely because more than one book may reach the same bytes, so no single book
        can know whether deleting it is safe — and the reference count that would answer that does not
        exist. Retraction of published content is therefore UN-LINKING (drop the entry that reaches it),
        never deletion, and the terms promise exactly that: removal of reachability and effort, never
        erasure."""
        self.backend.delete(kuri)
