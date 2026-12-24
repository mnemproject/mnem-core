"""kilai — the LOCAL, THROWAWAY worktree of an origin book.

A ``KilaiLocal`` is git's clone/worktree over the treebook machinery: it knows its ORIGIN
(book_uuid + channel), clones the origin's content into a LOCAL store + projection (off chain),
buffers commits on the fork (pure ``GitBook`` — no chain), and PUSHES back — fast-forward when the
origin hasn't moved, RECONCILE-BY-MERGE when it has (kilai forbids history rewrite), with the anchor's
CAS base always PINNED to the root the push observed (the rule that a push never anchors over a root it did not
see) — so a concurrent
writer makes the push HALT + retry, never lose a
write. A push that cannot merge cleanly DEFERS a ``vcs_merge_state`` on the fork — the pull-request
handoff — and NEVER force-flips origin's root.

Nothing local is authoritative: delete the local deployment dir and re-clone at any time.

Layering: this module composes the content layer (``GitBook``/``TreeBook``/``sync_tree``/``merge``)
and takes the two chain-touching collaborators — the LOCAL deployment stack (holds the worktree book,
anchors) and the ORIGIN stack (the remote's store + chain reads, replicate) — as INJECTED, duck-typed
seams (the ``Follower`` discipline), so ``content/`` never imports ``bootstrap``. The used surface:
``_book``/``book_store``/``mnembook.channel_custodian_metadata``/``anchor_book``/``replicate_book``.

``fetch`` deliberately differs from the ``Follower``: a follower refreshes its projection to the
origin root (``load``), but a WORKTREE holds buffered local commits a ``load`` would discard — so
kilai's fetch syncs the STORE only (the origin's closure becomes locally resolvable) and records the
observed origin root as the fork base; the local tree moves only through commit/merge/push.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from collections.abc import Mapping
from typing import Any, Callable, Optional, Iterable

from . import index_refresh, navigate
from .action_log import ActionLog
from .archiver import Archiver
from .cascade import normalize_path
from .gitbook import GitBook, GitBookError, VcsIndex, _read_clear_leaf
from .http_pool import is_timeout
# The worktree's identity, its two BASES and the `kilai.json` shape live in `kilai_types` — kilai's
# dependency-free module — so the B6 freshness reader can ask a worktree where it stands without pulling
# `cryptography` in. Re-exported here: `content.kilai` is the interface callers use.
from .kilai_types import (KilaiOrigin, Lineage, WORKTREE_STATE_FILENAME, head_path,  # noqa: F401
                          lineage_from_state, origin_from_state, read_worktree_lineage,
                          read_worktree_state, state_of, worktree_prefix, worktree_state)
from .merge import is_ancestor
from .navigate import NotInTree
from .replicate import (SyncReport, concurrency_for_delta, copy_missing, sync_attested,
                        sync_tree)
from .rsync import rsync_book
from .schema import YObjValidationError, ytype_name
from .store import ContentError, ContentIntegrityError, ContentMissing
from .treediff import content_kuri, diff_trees

_log = logging.getLogger(__name__)

#: How many passes `_sync_out` makes when a pass TIMES OUT (each resumes at the frontier). Env
#: `MNEM_KILAI_SHIP_ATTEMPTS`; 1 disables the retry. Bounded so a dead origin still fails.
SHIP_ATTEMPTS_DEFAULT = 3


def ship_attempts() -> int:
    raw = os.environ.get("MNEM_KILAI_SHIP_ATTEMPTS")
    try:
        n = int(raw) if raw else SHIP_ATTEMPTS_DEFAULT
    except ValueError:
        return SHIP_ATTEMPTS_DEFAULT
    return n if 1 <= n <= 10 else SHIP_ATTEMPTS_DEFAULT

DEFAULT_LEAF_YTYPE = "/ytypes/document/"

#: "Read origin's live root" — the default of a `root=` pin where `None` already means "nothing anchored"
#: (`_local_type_resolver`, `KilaiWindow.record_many`). A sentinel, because both of the other values are real.
LIVE_ROOT: Any = object()

# The chain's approximate block time (matches MnembookClient's "~6s" — client.py). A push held off the
# commit-thread lock backs off ~one block between retries so the lock-holder can LAND its in-flight
# commit; the next loop then sees the moved root, merges, and re-anchors (rather than exhausting the
# retries inside the holder's single block and always filing a PR). NOT a correctness mechanism — the
# on-chain CAS is the wall; this is the "~1 block" politeness wait.
BLOCK_TIME_SECS = 6.0


def _is_lock_contention(exc: Exception) -> bool:
    """The commit-thread lock is held by ANOTHER writer (pallet `…CommitThreadAlreadyLocked`) — a bounded
    transient. Centralizes the classification of the anchor's ACQUIRE outcome off `str(exc)`; the pallet
    has no typed subclass, so this is the single is-contention predicate the anchor path keys on."""
    return "AlreadyLocked" in str(exc)


def _is_stale_base(exc: Exception) -> bool:
    """The CAS base MOVED under us (pallet `ChannelCustodianMetadataMismatch`) — a DIFFERENT race than
    contention: another writer LANDED, so we must merge their root + re-anchor, not wait out a lock."""
    return "Mismatch" in str(exc)


class CheckoutError(Exception):
    """A checkout could not produce a COMPLETE working copy — so it produced none at all.

    Every raise leaves NOTHING at the destination (the write goes to a staging dir that is destroyed on
    failure). That is the whole point of a distinct error: a half-materialized source tree is worse than a
    refusal, because `gcloud app deploy` will happily ship it and the missing half is invisible until the
    service 500s in production."""


@dataclass
class CheckoutReport:
    dest: str                            # the directory the working copy landed in
    branch: str                          # the ref that was checked out
    files: int                           # regular files written
    bytes_written: int
    paths: tuple = ()                    # branch-relative paths, sorted (the manifest of what shipped)


def _checkout_relpath(logical_path: str, *, book_uuid: str) -> str:
    """A vtree leaf's logical path → the relative path it lands at on disk, or a refusal.

    A tree is DATA, and the book it came from is not necessarily one this operator wrote. A leaf labelled
    `../…` would escape the checkout directory and let a codebook write anywhere the deploy process can
    reach — the classic archive-extraction traversal, and this checkout may run inside custodian automation.
    The paths a real `import-dir` produces are all plain relative segments, so refusing everything else
    costs nothing. A leaf with no path at all is refused for the same reason: it has nowhere to land.

    Deliberately NOT `posixpath.normpath` first: normalizing turns `../../etc/passwd` into `etc/passwd`,
    which is safe but silently RELOCATES a leaf and leaves the traversal check with nothing left to catch.
    The segments are inspected as written, and anything that is not an ordinary name is refused out loud."""
    parts = [p for p in (logical_path or "").split("/") if p]
    bad = [p for p in parts if p in ("..", ".") or "/" in p or "\\" in p or os.sep in p]
    if not parts or bad:
        raise CheckoutError(
            f"refusing to check out book {book_uuid!r}: leaf path {logical_path!r} does not name a file "
            f"INSIDE the checkout directory. A tree leaf is data, and a path that climbs out of the "
            f"destination writes wherever the deploy process can reach.")
    return os.path.join(*parts)


def checkout_tree(git: Any, refish: str, dest: str, *, store: Any, archiver: Any, book_uuid: str,
                  channel_id: int, key: bytes) -> CheckoutReport:
    """Materialize `refish`'s tree onto disk at `dest`, all-or-nothing. The implementation
    `KilaiLocal.checkout` delegates to, factored out so the MERGER can use it too.

    A reviewer agent has to run the proposal's suite, and the proposal lives in the TARGET book's store
    — not in any local worktree. `KilaiLocal.checkout` could only read the fork it belongs to, so the
    review step of the agent gate had no command at all: `kilai pr checkout`
    was dropped when the merger surface moved to the target side, leaving the design's own recipe naming
    a verb that did not exist. One implementation, two callers, rather than a second checkout that drifts.

    ALL-OR-NOTHING: everything is written into a sibling STAGING directory swapped into place only after
    the last leaf lands, and any failure destroys the staging dir and leaves `dest` untouched. A leaf that
    will not decrypt therefore refuses the WHOLE checkout — a partial source tree deploys, and the half
    that is missing does not announce itself until the service is live.

    AN EMPTY CHECKOUT IS A REFUSAL, not an empty directory: a ref that resolves to a leafless tree is
    precisely the silent state this refuses to hand a builder."""
    if not dest:
        raise CheckoutError("checkout needs a destination directory")
    try:
        tree = git.resolve_tree(refish)
    except GitBookError as e:
        raise CheckoutError(
            f"cannot check out {refish!r} from book {book_uuid!r}: {e}. A deploy builds a BRANCH of a "
            f"codebook; a book with no such ref was written without one.") from e

    leaves = sorted(navigate.walk_leaves(store, tree))
    if not leaves:
        raise CheckoutError(
            f"checkout of {refish!r} from book {book_uuid!r} would write NOTHING — the ref resolves but "
            f"its tree holds no leaves. An empty working copy is not a build context; refusing rather "
            f"than handing a builder an empty directory.")

    staging = os.path.join(os.path.dirname(os.path.abspath(dest)),
                           f".{os.path.basename(os.path.abspath(dest))}.checkout-staging")
    shutil.rmtree(staging, ignore_errors=True)
    written, total = [], 0
    try:
        for path, leaf_kuri in leaves:
            rel = _checkout_relpath(path, book_uuid=book_uuid)
            try:
                data = archiver.retrieve(content_kuri(store, leaf_kuri), channel_id, key=key)
            except Exception as e:  # noqa: BLE001 — ContentError (orphan) / DecryptionError (key) alike
                raise CheckoutError(
                    f"checkout of {refish!r} from book {book_uuid!r} ABORTED at {path!r}: "
                    f"{type(e).__name__}: {e}. Nothing was written. A leaf that cannot be opened means "
                    f"this caller does not hold the book's key (or the blob never replicated) — "
                    f"shipping the leaves that DID open would deploy a source tree with holes in it."
                ) from e
            target = os.path.join(staging, rel)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(data)
            written.append(rel)
            total += len(data)
        os.makedirs(os.path.dirname(os.path.abspath(dest)) or ".", exist_ok=True)
        shutil.rmtree(dest, ignore_errors=True)     # a re-driven deploy re-checks-out in place
        os.replace(staging, dest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return CheckoutReport(dest=dest, branch=refish, files=len(written), bytes_written=total,
                          paths=tuple(sorted(written)))


@dataclass
class FetchOutcome:
    root: Optional[str]                  # origin's live root after this fetch (None = unborn)
    synced: int                          # kuris copied into the local store (0 = already present)
    skipped: bool                        # True when origin hasn't moved since known_root
    media: Any = None                    # the record-media pass (`SyncReport`: unavailable / skipped)


@dataclass
class PushResult:
    kind: str                            # fast_forward | merged | up_to_date | conflicts | contended | halted_exhausted
    origin_root: Optional[str] = None    # origin's root after the push (== fork root on success)
    commit_kuri: Optional[str] = None    # the anchored op-commit kuri (None on no-op/failure)
    reconciled: bool = False             # True when a merge onto a moved base happened
    conflicts: list = field(default_factory=list)
    merge_state_path: Optional[str] = None   # set on kind="conflicts" with on_conflict="defer" (the PR handoff)
    attempts: int = 0
    # The PR the handoff actually produced, when a `pr_filer` was wired.
    # None means no PR was filed — either the push landed, or no filer was injected. A caller that wants a
    # `contended`/`conflicts` outcome to BE a pull request must check these, not infer one from `kind`.
    pr_number: Optional[int] = None
    pr_path: Optional[str] = None
    pr_error: Optional[str] = None       # the filer raised; `kind` still reports the push honestly


class ShallowReads(Mapping):
    """`path -> plaintext bytes` for every path a `read_shallow_many` was asked, in the order asked.

    **A PATH THAT FAILED RAISES WHEN IT IS READ**, with exactly the exception `read_shallow(path)` raises
    for it — `NotInTree` for a missing path or a cross-book shortcut, `DecryptionError` for a wrong key,
    `ContentError` for an object the store does not hold. Neither "raise on the first failure" nor "return
    what worked" fits a many-read: the first makes one absent type doc hide twenty-four present ones, and
    the second turns a wrong key into a short answer. So each path answers for itself, and a caller picks:
    `result[p]` is `read_shallow(p)`, per path; `dict(result)` is strict, raising the first failure in the
    order asked. `p in result` says only whether `p` was asked, never whether it read; `error(p)` says
    which failed without raising. A path that was never asked is a `KeyError`, like any mapping."""

    def __init__(self, order: list, values: dict, errors: dict):
        self._order, self._values, self._errors = order, values, errors

    def __getitem__(self, path: str) -> bytes:
        err = self._errors.get(path)
        if err is not None:
            raise err
        return self._values[path]

    def __contains__(self, path: object) -> bool:
        return path in self._values or path in self._errors

    def get(self, path: str, default: Any = None) -> Any:
        """`result[path]`, or `default` ONLY for a path that was never asked. `Mapping.get` catches
        `KeyError`, and a stored failure can itself be one (`navigate.children` raises it for a folder
        item with no `yobj_name`/`ytype`) — so the inherited `get` would answer a failed read with
        `default`, the short answer this mapping exists to refuse."""
        if path in self._errors:
            raise self._errors[path]
        return self._values.get(path, default)

    def __iter__(self):
        return iter(self._order)

    def __len__(self) -> int:
        return len(self._order)

    def error(self, path: str) -> Optional[BaseException]:
        """The exception reading `path` raises, or None when it read (or was never asked)."""
        return self._errors.get(path)



def record_media(store: Any, leaves, *, key: bytes, channel_id: int, book_uuid: str,
                 is_this_book: Optional[Callable[[str], bool]] = None,
                 declared: Optional[dict] = None) -> tuple:
    """`(media, skipped)`: the kuris the source-bearing RECORDS among `leaves` (`(path, leaf_kuri)` pairs)
    name by address in THIS book — each record's `source.ypath` / `thumbnail.ypath` — read from `store`
    and unsealed with the book key; and, for every record or edge NOT followed, a
    `"<path> (<kuri>): <why>"` line.

    Only `.yobj` leaves are opened (a record is staged at a `.yobj` path). **A RECORD-level oddity is
    caught** — bytes that are not JSON and do not open, a JSON array or string, a ypath `leaf_source`
    rejects, a kuri that is not a content address, a cross-book edge — and the record is SKIPPED and
    reported, never raised: any writer to a book can file an odd `.yobj`, and one must not fail every
    clone, fetch and push of it. Every edge kuri must be a well-formed content address
    (`replicate._valid_attested`) BEFORE it is returned — `parse_ypath` accepts `/<book>/files/../x/y/..`,
    whose kuri `..://..` would resolve outside the store root.

    **A STORE-level failure raises.** `leaves` were just synced into `store`, so a leaf it cannot produce
    (`ContentError`) means the tree sync was incomplete, and any other read failure (permissions, I/O) is
    the store's — reporting either as an odd record would turn a broken copy into a clean-looking one.

    An edge must name this book: `book_uuid`, or any name `is_this_book(name)` accepts (an app may address
    its book by NAME in its ypaths). An edge naming another book is not this book's to copy, and is
    reported as a skipped cross-book edge rather than dropped silently — at DEBUG per record (an index
    book of shortcuts is cross-book by design), with ONE count per call at WARNING. A chunked blob's
    chunks are not here: they are named inside its manifest (`copy_record_media` expands them).

    `declared`, when given, is filled with `{manifest_kuri: chunked.DeclaredLayout}` for every record whose
    `source` DECLARES a chunked layout, so callers expand exactly those and
    never open an object to find out what it is. A declaration this reader cannot honour skips the record
    and reports it, like any other record-level oddity."""
    from .replicate import _valid_attested

    archiver = Archiver(store, None)
    media: list = []
    skipped: list = []
    foreign: dict = {}                      # other book -> edges not followed

    def _skip(path, kuri, why, *, level=logging.WARNING):
        line = f"{path} ({kuri}): {why}"
        skipped.append(line)
        _log.log(level, "kilai: book %s: record media not followed — %s", book_uuid, line)

    for path, kuri in leaves:
        if not str(path).endswith(".yobj") or not kuri:
            continue
        try:
            data = store.get(kuri)                                  # a store failure RAISES (see above)
        except ContentError as e:
            raise ContentError(f"kilai: book {book_uuid}: the synced leaf {path} ({kuri}) is not in the "
                               f"local store — the tree sync was incomplete: {e}") from e
        try:
            obj = json.loads(bytes(data).decode("utf-8"))           # a cleartext record
        except ValueError:
            try:
                obj = json.loads(archiver.unseal(kuri, data, channel_id, key=key).decode("utf-8"))
            except Exception:  # noqa: BLE001 — not something this key opens
                # NOT SILENT: a record this key cannot open is either another book's or a WRONG KEY (a keyring
                # default standing in for a per-book key). A copier or checker must not read "no records" as
                # "no declared files", so it is reported — at DEBUG, since a clone meets it routinely.
                _skip(path, kuri, "does not open with this book's key", level=logging.DEBUG)
                continue
        if not isinstance(obj, dict):
            _skip(path, kuri, f"not a record (a JSON {type(obj).__name__})")
            continue
        bad_layout = False
        try:
            from . import chunked as _chunked
            layout = _chunked.declared_layout(obj)
        except Exception as e:  # noqa: BLE001 — ChunkedError: a declaration this reader cannot honour
            _skip(path, kuri, f"source layout: {e}")          # the SOURCE is not followed; a thumbnail still is
            layout, bad_layout = None, True
        for field_name in ("source", "thumbnail"):
            if field_name == "source" and bad_layout:
                continue
            try:
                edge = navigate.leaf_source(obj, field=field_name)
            except Exception as e:  # noqa: BLE001 — ONE odd record must never fail the clone/fetch/push
                _skip(path, kuri, f"{field_name}.ypath: {type(e).__name__}: {e}")
                continue
            if not edge:
                continue
            book, target = edge
            if book != book_uuid and not (is_this_book is not None and is_this_book(book)):
                foreign[book] = foreign.get(book, 0) + 1
                _skip(path, kuri, f"{field_name}.ypath names another book {book!r} (cross-book edge)",
                      level=logging.DEBUG)
                continue
            if not _valid_attested(target):
                _skip(path, kuri, f"{field_name}.ypath kuri {target!r} is not a content address")
                continue
            if target not in media:
                media.append(target)
            if field_name == "source" and layout is not None and declared is not None:
                declared[target] = layout
    if foreign:
        names = sorted(foreign)
        shown = ", ".join(repr(n) for n in names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        _log.warning("kilai: book %s: %d cross-book edge(s) not followed, naming %d other book(s): %s",
                     book_uuid, sum(foreign.values()), len(names), shown)
    return media, skipped


def copy_record_media(src: Any, dest: Any, leaves, *, key: bytes, channel_id: int, book_uuid: str,
                      is_this_book: Optional[Callable[[str], bool]] = None,
                      heal: bool = False) -> "SyncReport":
    """Copy into `dest` the media the records among `leaves` name by address (`record_media`), plus every
    CHUNK of a chunked blob — chunks before their manifest.

    **Every media kuri goes through ONE manifest-aware path.** It is never handed to the plain attested
    walk: that walk stores whatever it reads as an opaque blob, so a manifest it fetched would land
    WITHOUT its chunks — and, present, be skipped by every later pass. A first read that fails is only
    CLASSIFIED (absent → `unavailable`, anything else raises), never retried into a copy.

    **A blob `dest` already holds is not read at all** (the default). The writer stores a chunked blob's
    chunks before its manifest (`put_stream`) and this copies them in the same order, so a present
    manifest implies its chunks are present — the same present-implies-closure rule as a tree's root.
    `heal=True` drops that assumption for a replica an earlier build may have damaged: every present
    blob is read from `dest` (never from `src`) and, when it is a manifest, its missing chunks are copied.

    What is REPORTED, never raised: a record not followed (`record_media`) in `SyncReport.skipped`, and a
    blob the source does not hold (`ContentMissing`, `ContentIntegrityError`, HTTP 404/410) in
    `SyncReport.unavailable`. What RAISES: every other store failure, from either side — a 403, 5xx or
    timeout from origin, an authorize-request refusal (a plain `ContentError`), any
    `dest.has`/`dest.put` failure (disk full, permissions), a put that stores under another address.
    Swallowing those would let a clone or fetch "succeed" holding no media (`ContentStore.get`'s warning
    about a permissions failure later reading as a missing blob)."""
    from . import chunked
    from .crypto import DecryptionError
    from .replicate import _ABSENT_STATUS

    declared: dict = {}
    conflicts: list = []

    def _chunks_of(data: bytes, kuri: str) -> list:
        """The chunks a manifest lists. A DECLARED manifest must open as one and agree with its record, or
        this raises `chunked.ChunkedError` (reported as invalid); only an UNDECLARED source — a record written
        before declarations — is tried as a manifest, and failing that is an ordinary sealed blob."""
        layout = declared.get(kuri)
        if layout is not None:
            try:
                manifest = chunked.unseal_manifest(data, key, channel_id=channel_id)
                why = chunked.agrees(layout, manifest)
            except (DecryptionError, chunked.ChunkedError) as e:
                why = f"does not open as a chunked manifest ({type(e).__name__})"
                manifest = None
            if not why:
                return list(manifest.chunks)
            # A DECLARATION THAT DOES NOT HOLD NEVER STOPS THE BYTES BEING COPIED. Any writer to a shared book
            # can stage a record declaring someone else's object; content addressing makes copying the object
            # itself safe, so the conflict is reported and the object is handled as if undeclared.
            conflicts.append(f"{kuri}: a record declares it a chunked manifest, but {why}")
        try:                                             # an undeclared source (written before declarations), or a
            return list(chunked.unseal_manifest(data, key, channel_id=channel_id).chunks)   # failed declaration
        except (DecryptionError, chunked.ChunkedError):
            return []                                    # an ordinary sealed blob

    media, skipped = record_media(dest, leaves, key=key, channel_id=channel_id, book_uuid=book_uuid,
                                  is_this_book=is_this_book, declared=declared)
    total = SyncReport(0, 0, 0, 0, 0, skipped=tuple(skipped))
    for kuri in media:
        if dest.has(kuri):
            if heal:
                chunks = _chunks_of(dest.get(kuri), kuri)
                if chunks:                               # a present manifest: fetch whatever chunk it lacks
                    total = total.plus(sync_attested(src, dest, chunks, book=book_uuid))
            total = total.plus(SyncReport(0, 0, 0, 0, 1))       # present ⇒ its chunks are present: no read
            continue
        try:
            data = src.get(kuri)
        except Exception as e:  # noqa: BLE001 — CLASSIFIED, never retried into a copy (see the docstring)
            if (isinstance(e, (ContentMissing, ContentIntegrityError))
                    or getattr(e, "code", None) in _ABSENT_STATUS):   # absence; any OTHER ContentError raises
                _log.warning("kilai: book %s: record media %s unavailable at the source: %s",
                             book_uuid, kuri, e)
                total = total.plus(SyncReport(0, 0, 0, 0, 0, unavailable=(kuri,)))
                continue
            raise
        chunks = _chunks_of(data, kuri)
        if chunks:
            got = sync_attested(src, dest, chunks, book=book_uuid)
            total = total.plus(got)
            if got.unavailable or got.invalid:
                continue                                 # never land a manifest whose chunks are not here
        stored = dest.put(data)
        if stored != kuri:
            raise ContentError(f"kilai: book {book_uuid}: the destination stored media {kuri} as {stored}")
        total = total.plus(SyncReport(0, 0, 1, len(data), 0))
    if conflicts:
        for line in conflicts:
            _log.warning("kilai: book %s: %s", book_uuid, line)
        total = total.plus(SyncReport(0, 0, 0, 0, 0, skipped=tuple(conflicts)))
    return total


def _alias_check(origin_stack: Any, channel_id: Optional[int], aliases) -> Callable[[str], bool]:
    """`is_this_book(name)` for a worktree: a name it was told is its book (`book_aliases`), or one the
    chain binds to the same channel (`channel_for_book`, cached; any failure is "not known"). With no
    `channel_id` the chain is never asked — `None == None` would accept every cross-book edge."""
    known = {a for a in (aliases or ()) if a}
    cache: dict = {}

    def is_this_book(name: str) -> bool:
        if name in known:
            return True
        if channel_id is None:
            return False
        if name not in cache:
            try:
                bound = origin_stack.mnembook.channel_for_book(name)
                cache[name] = bound is not None and bound == channel_id
            except Exception:  # noqa: BLE001 — unknown is not an alias
                cache[name] = False
        return cache[name]
    return is_this_book


class KilaiLocal:
    """A local worktree/index over an origin book. Construct via :meth:`clone` (the normal path) or
    directly with an already-loaded local book (:meth:`attach`)."""

    def __init__(self, *, origin: KilaiOrigin, local_stack: Any, origin_stack: Any, key: bytes,
                 shallow: bool = False, book_aliases: Iterable[str] = ()):
        self.origin = origin
        # Other names this worktree's book goes by (an app addressing it by NAME in its ypaths). The uuid is
        # always one; the chain's `channel_for_book` is asked for the rest.
        self.book_aliases = frozenset(a for a in book_aliases if a)
        self.media_report: Any = None    # the clone's record-media pass (`SyncReport`)
        self.local_stack = local_stack
        self.origin_stack = origin_stack
        self.key = key
        self.shallow = shallow
        # SHALLOW: no local `TreeBook` — building one calls `_book`→`load`, an O(#folders) tree walk that
        # defeats the whole point. A shallow worktree holds only a buffered `ActionLog`; its content store
        # (the local stack's, wired as a `CachingProxyBackend` over origin) pulls touched folders on demand.
        # THE FORK'S PROJECTION IS ITS TRUTH. The local stack shares the origin's chain, book uuid and channel,
        # so an un-pinned `_book` would judge this worktree's unpushed commits against the ORIGIN's chain and
        # (a) need that chain to open at all, (b) risk replacing local work with the origin's root. Push/pull
        # are what sync a fork with origin; the freshen must not.
        pin = getattr(local_stack, "pin_projection", None)
        if callable(pin):
            pin(origin.book_uuid)
        self.book = None if shallow else local_stack._book(origin.book_uuid, origin.channel_id)
        self._log: ActionLog = ActionLog()          # shallow: buffered adds/deletes, pushed via anchor_actions_delta
        self._shallow_archiver: Optional[Archiver] = None
        self._git: Optional[GitBook] = None
        self._sleep = time.sleep     # injectable seam — tests stub it to assert the backoff without waiting

    # ---- construction --------------------------------------------------------------------------

    @classmethod
    def clone(cls, *, origin_book_uuid: str, origin_channel_id: int, origin_stack: Any,
              local_stack: Any, key: bytes, project_path: str, signer: Any,
              chain_id: Optional[str] = None, shallow: bool = False,
              book_aliases: Iterable[str] = ()) -> "KilaiLocal":
        """git clone: replicate the origin's content into the LOCAL store (PARALLEL, resumable,
        content-aware, and holding NO lock on the origin — see the transfer comment below), load the
        local tree at the origin's ANCHORED root, and idempotently `GitBook.init` (chain-free — a
        non-repo book becomes a local repo without touching the chain). Throwaway by construction:
        nothing here is authoritative; delete + re-clone freely.

        `project_path` is RETAINED AND UNUSED. It named the `ReplicationProject` JSON that
        `replicate_book` used as its resume/status file; `sync_tree` resumes for free (every copied node
        is one `has()` on the retry), so there is no project to write. Kept in the signature because
        callers pass it positionally by keyword and this fix has no business rippling into them —
        the same treatment `Stack.provision_book` already gives its own retained `project_path`.

        `shallow=True` is the O(1)-clone / O(depth)-write worktree for the "add one leaf to a 10 000-leaf
        book without pulling it" case: it copies NOTHING (no `replicate_book`, no `load` walk, no
        `GitBook.init`) — it only records the origin's live anchored root as the fork base. Reads and the
        delta commit then pull ONLY the folders along a touched path, on demand, through the local stack's
        `CachingProxyBackend` (the caller wires it — `ops/kilai.py --shallow`). A shallow worktree has NO
        branches/merge (`file`/`rm`/`push` operate directly on the book's main tree, git-append style); a
        conflicted push HALTS + rebases onto the moved root (delta-replayed), never a 3-way merge. Use the
        full clone when you need branches, merge, or offline history. Requires a delta-safe (post-`size`-
        field) tree — every live book qualifies; a restored legacy tree must be cloned fully."""
        known = origin_stack.mnembook.channel_custodian_metadata(origin_channel_id)
        if shallow:
            # No copy: pin the live root as the fork base and return. The local stack's store is a
            # CachingProxyBackend over origin (caller-wired), so subsequent reads/writes are lazy.
            # `tree_base_root=known`: a shallow worktree's writes are replayed against origin, so origin's
            # root at clone IS its base — even though it has no tree of its own to compare (see `Lineage`).
            return cls(origin=KilaiOrigin(origin_book_uuid, origin_channel_id, chain_id, known,
                                          known, [known] if known else []),
                       local_stack=local_stack, origin_stack=origin_stack, key=key, shallow=True)
        if known:  # an unborn origin has nothing to copy — the local repo starts empty
            local_store = local_stack.book_store(origin_book_uuid)
            # ONE-cascade rule (transfer half): a GCS origin clones with a single PARALLEL rsync DOWN
            # into the local store dir (byte-identical layout), then the tree loads LOCALLY — no
            # per-blob network fetch. A non-GCS origin (local dir / media gateway / tests) falls back to
            # `sync_tree`, THE SAME PRIMITIVE THE PUSH USES in the other direction. Either way `known` is
            # a content-addressed snapshot root, so its closure is complete + self-verifying on the
            # load's reads.
            #
            # It used to fall back to `replicate_book`, which takes the channel's COMMIT-THREAD LOCK for
            # the whole copy — it is built for a deliberate freeze. So cloning a codebook BLOCKED WRITES
            # to the book it was only reading, and `replicate_book`'s own docstring notes that a crash
            # mid-copy leaves a STUCK lock needing a SUDO force-release, which is exactly what a clone
            # that times out risks. Nothing was protected: the line above says why — a clone pins a ROOT
            # KURI, every object under a content address is immutable, and a concurrent writer produces
            # NEW objects under a NEW root that cannot alter this closure. A read has no business holding
            # a write lock. `sync_tree` is the same transfer without it (and the same one the push already
            # uses in the other direction), so this is a strict removal, not a new mechanism.
            #
            # WHAT THIS DOES NOT FIX, stated because an earlier version of this comment claimed it did.
            # A large clone crawled at a fraction of an object per second, and the cost is the AUTHORIZATION: on a
            # gateway-backed store every object read is separately authorized — `navigate.tree_entries`
            # records the measurement: almost every object fetched to open one
            # book was individually authorized. That is NOT what this changed. Two diagnoses were
            # ruled out by experiment and must not be re-derived from the shape of the code: the copy was
            # never serial (`ReplicationProject` already took `sync_tree`'s parallel default), and
            # parallelism was never missing (`_sync_tree_parallel` parallelizes the PUTs).
            #
            # A bulk pre-authorize of the closure was tried here and REMOVED. `tree_entries` returns
            # structural nodes and leaf yObjs; `sync_tree(home_book_uuid=…)` additionally follows each
            # leaf's `source.ypath` to its sealed content BLOB — "the bytes that are not Merkle children
            # and that a structure-only walk silently drops". Those blobs are most of the objects, and the
            # prefetch could not name them, so the per-object toll stayed LINEAR IN FILES while the code
            # claimed it had gone. The real fix is a book-scoped capability (one token for the whole book,
            # so the negotiation count stops depending on the object count) — a separate change, and the
            # honest state of this one is: the lock is gone, the transfer is unchanged.
            #
            # `concurrency=None` on purpose: let `resolve_concurrency` read the environment, so an
            # operator tunes a clone exactly as they tune a push.
            origin_store = origin_stack.book_store(origin_book_uuid)
            if not rsync_book(local_store, origin_store, direction="down"):
                sync_tree(origin_store, local_store, known, home_book_uuid=origin_book_uuid)
            # The published `channel_config` (functional_metadata → a public config blob) is an arikuri
            # that is NOT REACHABLE FROM `known`, so no tree walk ports it — and a replica that cannot
            # read it crashes on an absent blob at startup rather than degrading
            # (`physical.channel_config.read_channel_config`). `replicate_book` threaded it into its copy
            # set for exactly this reason; dropping that call silently dropped the config with it, which
            # is what `test_the_clone_reaches_the_relays_functional_metadata_endpoint` caught. Outside the
            # branch on purpose: one already-present kuri is a `has()` and a skip, so the rsync path pays
            # nothing for the guarantee instead of relying on the bulk copy having swept it up.
            config_kuri = origin_stack.mnembook.channel_functional_metadata(origin_channel_id)
            if config_kuri:
                copy_missing(origin_store, local_store, [config_kuri])
            # THE MEDIA A SEALED RECORD NAMES BY ADDRESS, which no tree walk reaches (the names sit inside
            # its ciphertext). Derived from the CURRENT tree's records with the worktree's own key — not
            # from the channel's arikuri set, which also lists every superseded root and commit and turned
            # a 200-file / 300-commit clone from 211 source reads into 1108. Only what is missing locally
            # is fetched; after an rsync every one is a `has()` and a skip.
            media_report = copy_record_media(
                origin_store, local_store, navigate.walk_leaves(local_store, known), key=key,
                channel_id=origin_channel_id, book_uuid=origin_book_uuid,
                is_this_book=_alias_check(origin_stack, origin_channel_id, book_aliases))
        else:
            media_report = None
        # At clone the local tree IS origin's tree, so origin's root is a TRUE lineage base — the one moment
        # `known_root` and `tree_base_root` legitimately coincide. They diverge on the first fetch.
        me = cls(origin=KilaiOrigin(origin_book_uuid, origin_channel_id, chain_id, known,
                                    known, [known] if known else []),
                 local_stack=local_stack, origin_stack=origin_stack, key=key, book_aliases=book_aliases)
        me.media_report = media_report
        if known:
            me.book.load(known)                    # the working copy = origin's anchored tree
        me._gitbook().init(key=key, signer=signer, file_arikuri=False)   # idempotent, chain-free
        return me

    @classmethod
    def attach(cls, *, origin: KilaiOrigin, local_stack: Any, origin_stack: Any,
               key: bytes, shallow: bool = False, book_aliases: Iterable[str] = ()) -> "KilaiLocal":
        """Re-open an existing local worktree (the stack's projection already holds the fork). For a
        shallow worktree the caller restores the buffered `ActionLog` via :attr:`log` before pushing."""
        return cls(origin=origin, local_stack=local_stack, origin_stack=origin_stack, key=key,
                   shallow=shallow, book_aliases=book_aliases)

    def _gitbook(self) -> GitBook:
        if self._git is None:
            self._git = GitBook(self.book, key=self.key)
        return self._git

    # ---- shallow worktree (O(1) clone, O(depth) delta append — no branches/merge) ----------------

    @property
    def pending_log(self) -> ActionLog:
        """The shallow worktree's buffered `ActionLog` (empty in full mode). Persist
        `pending_log.to_json()` between CLI invocations and restore it here — the staged blobs are
        already durable in origin. NOT named `log`: that is the git-log VERB (`log(branch)`) below, and
        a second `log` binding would silently shadow one of them (the property lost to the method — the
        shallow CLI then crashed on `save_pending_log(kl.log)` / silently dropped the restored buffer)."""
        return self._log

    @pending_log.setter
    def pending_log(self, value: ActionLog) -> None:
        self._log = value

    def _proxy_store(self) -> Any:
        """The shallow worktree's content store — the local stack's `book_store`, which the caller wired
        as a `CachingProxyBackend` over origin (reads pull touched folders on demand + cache; writes go
        through to origin, so push-before-anchor holds)."""
        return self.local_stack.book_store(self.origin.book_uuid)

    def _archiver(self) -> Archiver:
        if self._shallow_archiver is None:
            self._shallow_archiver = Archiver(self._proxy_store(), self.local_stack.mnembook)
        return self._shallow_archiver

    @contextmanager
    def staged_writes(self):
        """The book a staging act seals into, its writes going to origin as ONE bulk write on the book
        write grant when the act completes — the commit flush's own mechanism (`DeferredWrites.flush`:
        `write_levels` → `put-levels`, then `write_batch` → `put`, then per object only where the route
        or the grant is unavailable), so staging and the commit share one write lane.

        **WHY.** Every `archive` here used to go `ContentStore.put` → `CachingProxyBackend.write` →
        `HttpGatewayBackend.write`, whose durable seam is the per-object `put`: one `POST
        /authorize-write` (an IAM-signed URL) plus one PUT per object. A client app's store seals a record,
        its timeline entry and its facet, so it paid three of each before its commit even started —
        measured at a fraction of a second per authorization. The commit's flush stopped
        paying that in W3; staging never did.

        Yields the same three-attribute `book` `session_book` does (`archiver`, `channel_id`,
        `book_uuid`), so `BatchedWriter.seal` / `seal_add_action` stage into it unchanged; `get` of a
        blob sealed inside the block answers from the buffer. **DURABILITY IS UNCHANGED: every blob is
        written at origin before the block exits** (push-before-anchor) — the caller records the actions
        only after the `with`, and a write that fails raises out of it with nothing recorded. A block
        that raises writes NOTHING: a burst refused halfway leaves no sealed orphans behind."""
        from types import SimpleNamespace
        from .store import DeferredWrites

        deferred = DeferredWrites(self._proxy_store())
        yield SimpleNamespace(archiver=Archiver(deferred, self.local_stack.mnembook),
                              channel_id=self.origin.channel_id, book_uuid=self.origin.book_uuid)
        deferred.flush()

    def _local_type_resolver(self, caller_load: Optional[Callable[[str], dict]] = None, *,
                             root: Any = LIVE_ROOT):
        """The shallow worktree's `load` (ytype name -> type doc), LOCAL-FIRST like
        `book_local_types.book_local_resolver`: a type staged in THIS pending log (`/.ytypes/<name>.ytype`
        not yet pushed), then the book's anchored `/.ytypes/<name>.ytype`, then `caller_load` if the caller
        brought its own doc for the type, then the global yettagam bundle. `FileNotFoundError` when none has
        it — `validate_yobj` turns that into its "no schema for ytype" refusal.

        MEMOISED per resolver, and origin's root read ONCE. `validate_yobj` calls `load` six to eight times
        for one record (`_resolvable`, the leaf doc, then `_chain` + `_resolve` per ancestor), and each
        anchored lookup goes through `read_shallow` → `_origin_root()` → a chain/relay RPC. Unmemoised, a
        single `.yobj` stage cost eight remote round-trips where a raw stage costs none, which turns the
        per-record loops (`ops/migrate-flat-records.py`, `ops/file-request-kilai.py` over a remote relay)
        into thousands of reads and makes staging fail whenever the transport hiccups mid-probe.

        `caller_load` is how a caller that resolves a type OUT OF BAND keeps working: `ops/file-request-kilai.py`
        validates a request leaf against `physical.requests.REQUEST_LOCAL_TYPE` precisely so the filing does
        not depend on the shallow clone having fetched the book's `/.ytypes/`, and the gate must not refuse
        the very record that lane already validated. It is consulted AFTER the book, so a book's own copy of
        a type always wins over a caller's idea of it.

        **`root` PINS THE TREE THE BOOK'S COPIES ARE READ FROM** — as `read_shallow(root=)` does, and for
        the same reason: the live root is a chain read. A caller that already read it for the operation
        (e.g. a client app's store that read it once for its type check) passes it, and the gate then reads no
        root at all.
        Unlike `read_shallow`, `None` here IS a pin — "nothing anchored", so the book holds no type — and
        the default `LIVE_ROOT` is today's behaviour: origin's live root, read lazily, at most once."""
        from .book_local_types import local_type_path
        from .schema import _load

        memo: dict = {}
        # a one-slot cache: origin's root, read at most once — or the caller's pin, read never
        root_probed: list = [] if root is LIVE_ROOT else [root]

        def anchored(tpath: str) -> Optional[dict]:
            """The book's anchored type doc, or None when the book simply has no such path. A CROSS-BOOK
            graft (`navigate.content_kuri_of` raising for a shortcut whose `source.ypath` names another book) is NOT
            "absent" — falling back there would validate the record against the GLOBAL doc of the same
            name, the silent wrong-schema pass `require_schema=True` exists to prevent — so it propagates."""
            if not root_probed:
                root_probed.append(self._origin_root())
            if not root_probed[0]:
                return None                     # nothing anchored yet: the book cannot hold a type
            store = self._proxy_store()
            try:
                leaf_kuri = navigate.resolve(store, root_probed[0], tpath)
            except NotInTree:
                return None
            # the shallow read's own core (per object): a cross-book graft raises NotInTree HERE, below the
            # resolve, so it propagates rather than reading as "absent"
            return json.loads(self._read_leaves({tpath: leaf_kuri}, root=None, batch=False)[tpath])

        def load(name: str) -> dict:
            name = ytype_name(name)
            if name in memo:
                return memo[name]
            tpath = local_type_path(name)
            doc = None
            for action in self._log.actions:
                if action.path != tpath:
                    continue
                # a type staged for DELETION in this same log is being retired by this very push, so it
                # must not gate the records the push also carries
                if action.kind == "add" and action.content_kuri:
                    doc = json.loads(self._archiver().retrieve(action.content_kuri, self.origin.channel_id,
                                                               key=self.key))
                break
            if doc is None:
                doc = anchored(tpath)
            if doc is None and caller_load is not None:
                try:
                    doc = caller_load(name)
                except (FileNotFoundError, KeyError, ValueError):
                    doc = None
            if doc is None:
                doc = _load(name)               # global fallback; FileNotFoundError if nobody has it
            memo[name] = doc
            return doc

        return load

    def _validated_record(self, path: str, data: bytes, ytype: str,
                          load: Optional[Callable[[str], dict]] = None) -> tuple[bytes, str]:
        """`_validated_record_facts` without the entry facts — the gate's `(bytes, ytype)`."""
        data, ytype, _facts = self._validated_record_facts(path, data, ytype, load)
        return data, ytype

    def _validated_record_facts(self, path: str, data: bytes, ytype: str,
                                load: Optional[Callable[[str], dict]] = None, *,
                                resolver: Optional[Callable[[str], dict]] = None) -> tuple:
        """THE GATE for a record leaf staged through kilai. A `.yobj` MUST be JSON that validates against
        its declared ytype — resolved book-local first — with the schema REQUIRED (an unknown type is a
        refusal, never a silent pass). The tree leaf's ytype becomes the record's OWN ytype (a `.yobj` is
        never a `/ytypes/document/` leaf), and a `.ytype` definition under `/.ytypes/` is typed
        `/ytypes/ytype/`. Everything else stages as the raw leaf it is.

        The caller's BYTES SURVIVE unless the gate actually changed the record. `validate_yobj` stamps
        `ytype_version` / `ytype_uri` in place, and those stamps have to reach the store — but
        re-serialising unconditionally would silently rewrite every already-canonical `.yobj` a caller
        pushed, and `ops/kilai.py file --shallow` is the generic CODE-BOOK lane, where a `.yobj` in the
        source tree must land byte-for-byte as written or the book stops round-tripping to its source.

        `strict=False` is deliberate and is WEAKER than `Databook.file_record`'s `strict=True`: a leaf's top
        level is intentionally open (`content/leaf.py`'s own rule) so a record may carry descriptive extras
        the type never declared. The consequence is honest — a typo'd top-level field is sealed rather than
        refused — and it is the same posture the direct media-leaf writer takes.

        A `.yobj` under `/worktrees/` is SOURCE, not a record: that subtree is a gitbook's materialized
        branch (`kilai_types.WORKTREES_PREFIX`), so a `.yobj` there is a file in someone's repository — a
        schema fixture, a deliberately-invalid test case — and refusing it would make a code book
        unpushable. `KilaiLocal.file`/`file_many`, the non-shallow twin of this lane, are ungated for the
        same reason; the gate covers RECORD writes, which is where every caller in `ops/` that stages a
        `.yobj` lives.

        Returns `(bytes, ytype, facts)`. `facts` is the record's ENTRY FACTS (`cascade.record_facts`: its
        ytype + every ancestor, and its edges), computed from the SAME memoised resolver the gate just
        walked — no type doc is read twice — so the staged add can write them into the record's folder
        entry. None for anything the gate did not validate as a record (a raw leaf, a type doc, a
        worktree source file), and None when the leaf's ytype is a caller override that is not the
        record's own: the ancestry would then describe a different type than the entry names. With facts,
        the returned ytype is `facts["ytypes"][0]` — the record's type in ref form — so the entry's `ytype`
        and its ancestry's head are one spelling. The edges' targets are keyed hashes under the book key
        (`predicates.edge_target_hash`), so nothing an edge points at is readable in the plaintext tree.

        `resolver` is a `_local_type_resolver` the caller already built — ONE for a burst (`record_many`),
        so its memo and its one root read are shared by every leaf rather than paid per leaf (three chain
        reads for a three-leaf journal Store, SL7b). `load` is ignored when it is given: the resolver was
        built over it."""
        from .cascade import record_facts
        from .kilai_types import WORKTREES_PREFIX
        from .schema import validate_yobj, ytype_ref
        from .tree import canonical_json

        if path.endswith(".yobj") and not path.startswith(WORKTREES_PREFIX):
            try:
                yobj = json.loads(data)
            except ValueError as e:
                raise YObjValidationError(f"{path}: a .yobj must be JSON ({e})") from e
            if not isinstance(yobj, dict):
                raise YObjValidationError(f"{path}: a .yobj must be a JSON object")
            before = json.loads(data)                     # a pristine copy: validate_yobj mutates `yobj`
            resolver = resolver or self._local_type_resolver(load)
            validate_yobj(yobj, require_schema=True, strict=False, load=resolver)
            out = data if yobj == before else canonical_json(yobj).encode("utf-8")
            leaf_ytype = yobj["ytype"] if ytype == DEFAULT_LEAF_YTYPE else ytype
            if ytype_ref(leaf_ytype) != ytype_ref(yobj["ytype"]):
                return out, leaf_ytype, None      # a caller OVERRIDE naming another type: no facts
            # Edge targets are keyed-hashed under THIS book's key (`self.key`), never written in the clear.
            facts = record_facts(yobj, resolver, self.key)
            return out, facts["ytypes"][0], facts   # the entry's ytype IS the ancestry's head: one spelling
        if path.startswith("/.ytypes/") and path.endswith(".ytype") and ytype == DEFAULT_LEAF_YTYPE:
            return data, "/ytypes/ytype/", None
        return data, ytype, None

    def stage(self, path: str, data: bytes, *, recorded_at: str,
              ytype: str = DEFAULT_LEAF_YTYPE,
              load: Optional[Callable[[str], dict]] = None) -> str:
        """Shallow: seal + store one leaf's bytes (write-through to origin — durable BEFORE any anchor)
        and RECORD an add at the book-real `path` (no worktree prefix). Buffered in the `ActionLog`;
        land it with :meth:`push`. Re-staging a path replaces its pending add. Returns the content kuri.

        A `.yobj` is VALIDATED here against its ytype (book-local types first, then yettagam) before a
        single byte is sealed — see :meth:`_validated_record`; `YObjValidationError` refuses it. `load`
        offers the caller's own type docs to that resolution, for a lane that legitimately holds a type doc
        the book's `/.ytypes/` has not been fetched for."""
        from .book_write import seal_add_action

        p = normalize_path(path)
        data, ytype, facts = self._validated_record_facts(p, data, ytype, load)
        # a raw-bytes leaf: the tree leaf IS the sealed blob, so leaf_kuri == content_kuri (as TreeBook.file).
        # Staged via the ONE shared leaf-staging primitive both write modes use; IMMEDIATE
        # then buffers the action into the worktree log (last write per path wins).
        with self.staged_writes() as book:         # durable at origin, on the book write grant, on exit
            kuri, action = seal_add_action(book.archiver, book.channel_id, path, data,
                                           key=self.key, ytype=ytype, recorded_at=recorded_at, facts=facts)
        self._log.actions = [a for a in self._log.actions if a.path != p]             # last write per path wins
        self._log.actions.append(action)
        return kuri

    def session_book(self) -> Any:
        """This worktree as the `book` a `content.book_write.BatchedWriter` stages into — the three
        attributes that rail reads (`archiver`, `channel_id`, `book_uuid`).

        It is what lets the WINDOW rail write through a kilai worktree without a second staging path: the
        batched writer seals a leaf with this archiver exactly as :meth:`stage` does (write-through to
        origin, durable before any anchor), so an immediate write and a windowed one put the same bytes in
        the same place and differ only in WHEN the anchor happens. See `bootstrap.kilai_window`."""
        from types import SimpleNamespace
        return SimpleNamespace(archiver=self._archiver(), channel_id=self.origin.channel_id,
                               book_uuid=self.origin.book_uuid)

    def put_blob(self, data: bytes) -> str:
        """Seal + store bytes BY CONTENT ADDRESS, with no tree path and no action — write-through to origin,
        durable before any anchor. This is the preservation model's byte half: a record's `source.ypath`
        (`content.files.ypath_for(book, kuri)`) names what this returns. The blob is attested by the anchor
        only when a record staged with :meth:`stage_record` lists it among its `derivative_kuris`; a blob
        put and never pointed at is unreferenced store content, which is the caller's to avoid."""
        with self.staged_writes() as book:         # the book write grant, as every staging write
            return book.archiver.archive(data, book.channel_id, key=self.key)

    def put_stream(self, fileobj, *, observe: Optional[Callable[[bytes], None]] = None,
                   chunk_size: Optional[int] = None, size_hint: Optional[int] = None,
                   in_flight: int = 1, bounded: bool = True, resume: Optional[Any] = None,
                   checkpoint: Optional[Callable[[Any], None]] = None,
                   checkpoint_every: Optional[int] = None) -> dict:
        """Seal + store a file of ANY size as a chunked blob (`content.chunked`), reading it once with
        bounded memory — the large-file twin of `put_blob`. Returns::

            {"kuri": <manifest kuri — the file's address, what a record's source.ypath names>,
             "derivative_kuris": [every chunk kuri ..., the manifest kuri],
             "size": <plaintext bytes>, "blake3": <plaintext blake3 hex>,
             "chunks": <how many chunks — what a record's chunked declaration states>,
             "held_kuris": <the same list as derivative_kuris: every object the record holds>,
             "attest_kuris": [<the manifest kuri>] — what a DECLARED record needs on chain}

        **`attest_kuris` IS FOR A RECORD THAT DECLARES ITS LAYOUT**.
        A record built with `chunked=` names the manifest and how many chunks it lists, so the manifest is
        the file's one address on chain and every copier expands it with the book key
        (`content.completeness`). Pass `attest_kuris` to :meth:`stage_record` with
        `attest_manifest_only=True`, which refuses a record that does not declare the layout. A 15 GB file's
        commit then carries ~2 addresses instead of ~1,800.

        **A RECORD THAT DOES NOT DECLARE ITS LAYOUT MUST FILE EVERY KURI IN `derivative_kuris`** (`stage_record`'s
        `derivative_kuris`), so the anchor attests the chunks as well as the manifest — for such a record the
        chain's list is the only place its chunks are named. Passing only `kuri` would leave them on no list
        a copier reads. A record that DOES declare it files `attest_kuris` instead (above).

        **ONE CHUNK PER `staged_writes` BLOCK, EACH DURABLE AT ORIGIN BEFORE THE NEXT IS READ.** A full chunk
        (8 MiB sealed) is over the gateway's bulk-write size, so it goes as its own signed PUT whatever the
        batching — batching bought nothing, and cost a reference scan of every batch's ciphertext for kuri
        tokens it cannot contain (0.5 s per 32 MiB; a test gate). A one-object block is never scanned,
        and memory holds one chunk. The manifest goes last, so a failure part-way leaves only
        unreferenced chunks (content-addressed, harmless), never a manifest naming a chunk that is not
        there.

        **THE LOCAL CACHE KEEPS A COPY of each chunk** (the proxy store's `cache_writes`, on by default),
        so the window lane's verify-after-write finds them without a download (the delta anchor does not
        verify derivatives at all). A worktree whose disk is RAM
        should be built with `cache_writes=False`, at the price of that verification reading back.

        `size_hint` (bytes, when the caller knows them — a GCS object's size, a downloaded file's) picks a
        chunk size that keeps the count within `chunked.MAX_CHUNKS`; without one, a file that outgrows it
        is refused rather than split across commits. `observe(plaintext_chunk)` sees each chunk in order —
        the caller's hook for a checksum of its own (e.g. a CRC32C against the GCS-reported one), computed
        in the same single pass.

        **`in_flight` > 1: SEVERAL CHUNKS SEALED AND WRITTEN AT ONCE.** One chunk at a time leaves a large
        file waiting on a round trip per chunk (measured: well under the machine's capacity, with the CPUs
        mostly idle). With
        `in_flight=n` the file is still READ once, in order, on the calling thread (so `observe` and the
        blake3 see it in order); each chunk is then sealed and written in its own staged-write block on one
        of `n` workers, and the reader never runs more than `n` chunks ahead of the oldest unfinished one —
        memory holds about `n + 2` plaintext chunks and `2n` sealed ones at the peak (~112 MiB for n=4 at
        8 MiB). Chunk kuris are kept in chunk order whatever order the writes finish in, and the manifest
        is still written LAST, after every chunk is durable at origin. A failed write is noticed before
        the next chunk is handed out (or when it is the oldest), the reading stops, the writes already
        running finish, the rest are cancelled and it raises: as above, only unreferenced chunks can be
        left. Each staged-write block builds its own store and backend (`Stack.book_store` makes a new
        one per call), which is why the workers share nothing mutable but locked grant memory and pools. `1` (the default) is
        the loop below, unchanged.

        **`bounded=False`: NO CHUNK CEILING**. Only for a caller whose
        record DECLARES its layout and files `attest_kuris` with `stage_record(attest_manifest_only=True)` —
        the commit then carries the manifest, not the chunks, so `chunked.MAX_CHUNKS` does not apply and the
        chunks stay `CHUNK_SIZE` at every size (a 1 TB file is ~120,000 of them). A caller that files
        `derivative_kuris` must leave it `True`.

        **A LONG SEAL CAN RESUME.** `checkpoint(chunked.SealProgress)` is called every `checkpoint_every`
        chunks (`chunked.CHECKPOINT_EVERY` by default) with the chunks durable at origin so far, in order —
        the caller keeps it somewhere that outlives the process. Hand it back as `resume=` with the SAME
        file: the first `len(progress.kuris)` chunks are read again only for `observe` and the blake3 (nothing
        is sealed or written twice), the last of them is checked to be at origin, and sealing continues at
        the next index under the same file id. Progress whose chunk size differs from this call's, or a file
        shorter than it, is refused (`ChunkedError`) — the caller drops it and seals from the start."""
        import blake3 as _blake3

        from . import chunked

        size_each = int(chunk_size or chunked.chunk_size_for(size_hint, bounded=bounded))
        every = int(checkpoint_every or chunked.CHECKPOINT_EVERY)
        h = _blake3.blake3()
        pieces = chunked.iter_chunks(fileobj, size_each)
        kuris: list = []
        total = 0
        if resume is not None:
            file_id, kuris, total = _resume_prefix(self, resume, pieces, size_each, h, observe)
            started_at = resume.started_at
        else:
            file_id, started_at = chunked.new_file_id(), int(time.time())

        def ceiling(count: int) -> None:
            if bounded and count >= chunked.MAX_CHUNKS:
                raise chunked.ChunkedError(
                    f"this file needs more than {chunked.MAX_CHUNKS} chunks of {size_each} bytes — pass "
                    f"size_hint so put_stream can choose larger chunks")

        def landed(done: list, full: bool = True) -> None:
            # never after a SHORT chunk: it is the file's last, and progress ending in it could not resume
            if checkpoint is not None and full and done and len(done) % every == 0:
                checkpoint(chunked.SealProgress(file_id=file_id, chunk_size=size_each, kuris=tuple(done),
                                                started_at=started_at))
        if int(in_flight) > 1:
            kuris, total = _put_chunks_in_flight(self, pieces, size_each, file_id, h, observe, int(in_flight),
                                                 kuris=kuris, total=total, ceiling=ceiling, landed=landed)
        for piece in (pieces if int(in_flight) <= 1 else ()):
            ceiling(len(kuris))
            if observe is not None:
                observe(piece)
            h.update(piece)
            index = len(kuris)
            kuris.append(_put_sealed(self, lambda book, piece=piece, index=index: chunked.seal_chunk(
                piece, self.key, channel_id=book.channel_id, file_id=file_id, index=index)))
            total += len(piece)
            landed(kuris, len(piece) == size_each)
        manifest = chunked.Manifest(file_id=file_id, size=total, blake3=h.hexdigest(),
                                    chunks=tuple(kuris), chunk_size=size_each)
        kuri = _put_sealed(self, lambda book: chunked.seal_manifest(manifest, self.key, channel_id=book.channel_id))
        return {"kuri": kuri, "derivative_kuris": [*kuris, kuri], "size": total,
                "blake3": manifest.blake3, "chunks": len(kuris),
                "held_kuris": [*kuris, kuri], "attest_kuris": [kuri]}

    def stage_record(self, path: str, data: bytes, *, recorded_at: str,
                     derivative_kuris: Iterable[str] = (), derivative_bytes: int = 0,
                     load: Optional[Callable[[str], dict]] = None,
                     attest_manifest_only: bool = False) -> str:
        """Stage a SOURCE-BEARING record: a `.yobj` whose `source.ypath` / `thumbnail.ypath` point at blobs
        already put with :meth:`put_blob`. The record is the ONLY tree leaf (validated like any `.yobj`);
        the blobs it names ride the add as `derivative_kuris`, so the push files their arikuris with the
        record's and the anchor vouches for the whole object. The folder therefore holds one yObj per
        picture, not a picture, a thumbnail and a companion — the model `Stack.commit`/`ingest()` and the
        drive service are built on, reachable from a shallow worktree.

        `derivative_bytes` is the plaintext byte total of the blobs named — the SOURCE STATISTICS. The leaf's
        `size` (the folder item's `size`, and through the cascade every ancestor's total and the commit's
        `size_bytes` / `size_delta_bytes`) is the bytes this entry ACCOUNTS FOR: the record plus what it
        holds by address. Without it a 4 MB picture read as a 2 KB folder entry and a 2 KB commit — the
        statistics of a preservation-model book said nothing about the bytes it preserved.

        **`attest_manifest_only=True`: THE CHUNKS ARE HELD, NOT ATTESTED**. `derivative_kuris` is then
        `put_stream`'s `attest_kuris` (plus any single-object blob such as
        a thumbnail), and the record MUST declare its chunked source, naming a manifest that is in that list:
        the declaration is what tells every copier to expand the manifest with the book key. A record that
        does not declare it is REFUSED here, before it seals — otherwise its chunks would be on no list any
        copier reads, and a copy would be called complete while holding none of them."""
        from dataclasses import replace as _replace
        from .book_write import seal_add_action
        p = normalize_path(path)
        if not p.endswith(".yobj"):
            raise ValueError(f"a source-bearing record is staged at a `.yobj` path, got {path!r}")
        derivative_kuris = [k for k in derivative_kuris if k]    # iterated twice below: never a spent generator
        if attest_manifest_only:
            self._require_declared_manifest(p, data, derivative_kuris)
        data, ytype, facts = self._validated_record_facts(p, data, DEFAULT_LEAF_YTYPE, load)
        with self.staged_writes() as book:
            kuri, action = seal_add_action(book.archiver, book.channel_id, path, data,
                                           key=self.key, ytype=ytype, recorded_at=recorded_at, facts=facts)
        self._log.actions = [a for a in self._log.actions if a.path != p]
        self._log.actions.append(_replace(action, derivative_kuris=tuple(k for k in derivative_kuris if k),
                                          size=int(action.size) + max(0, int(derivative_bytes or 0))))
        return kuri

    def source_bytes_at(self, path: str) -> int:
        """The bytes the leaf at `path` holds BY ADDRESS beyond its own record — its source statistics —
        derived as (the leaf's item size − its record bytes), never re-read from the blobs: a pending add
        at `path` answers from the log, otherwise the live tree's folder item. 0 for a plain leaf, a folder,
        or a path that is nowhere. This is what an edit must CARRY (see :meth:`restage_record`)."""
        from .action_log import ADD
        from .store import ContentError
        p = normalize_path(path)
        for a in reversed(self._log.actions):
            if a.path == p:
                if a.kind != ADD or not a.content_kuri:
                    return 0
                rec = self._archiver().retrieve(a.content_kuri, self.origin.channel_id, key=self.key)
                return max(0, int(a.size or 0) - len(rec))
        root = self._origin_root()
        if not root:
            return 0
        store = self._proxy_store()
        parent = p.rsplit("/", 1)[0] or "/"
        try:
            folder_kuri = root if parent == "/" else navigate.resolve(store, root, parent)
            child = next((c for c in navigate.children(store, folder_kuri) if c.label == p), None)
            if child is None or child.is_folder:
                return 0
            # PINNED to the root the folder item came from. Unpinned, this re-read the LIVE root — a
            # second chain read per call, and the two could describe different trees: a commit landing
            # between them subtracted the NEW record's bytes from the OLD item's size, and `restage_record`
            # carried that into the committed leaf as `derivative_bytes`. (Found by a test gate.)
            return max(0, int(child.size or 0) - len(self.read_shallow(p, root=root)))
        except (NotInTree, ContentError):
            return 0

    def leaf_kuri_at(self, path: str) -> str:
        """The ANCHORED leaf kuri at `path`, or `""` — what an optimistic update compares against.

        **THIS IS THE `base_kuri` HALF OF `Action`'S COMPARE-AND-SWAP, AND WITHOUT IT AN UPDATE IS
        LAST-WRITER-WINS.** `action_log.replay` treats an add as a CAS only when the action carries a
        `base_kuri`; an add without one applies unconditionally. So two people editing the same record
        do not conflict — the second simply overwrites the first, with nothing dropped, nothing
        reported, and no trace that two edits existed. An app that reads a record, shows it in a form
        and files the result needs this to say WHICH version it was editing.

        Deliberately the ANCHORED tree and not the pending log, which is the opposite of
        `source_bytes_at`'s first branch and is the point: the base of a compare-and-swap is what
        everyone else can see. Comparing against one's own un-anchored write would make the swap
        succeed precisely when it should not — the window would validate against itself.

        `""` for a path that is nowhere, which `replay` reads as an unconditioned add: a record being
        created for the first time has no base to be stale against."""
        from .store import ContentError
        p = normalize_path(path)
        root = self._origin_root()
        if not root:
            return ""
        store = self._proxy_store()
        parent = p.rsplit("/", 1)[0] or "/"
        try:
            folder_kuri = root if parent == "/" else navigate.resolve(store, root, parent)
            child = next((c for c in navigate.children(store, folder_kuri) if c.label == p), None)
        except (NotInTree, ContentError):
            return ""
        if child is None or child.is_folder:
            return ""
        return str(child.kuri or "")

    def _require_declared_manifest(self, path: str, data: bytes, derivative_kuris: list) -> None:
        """Refuse a manifest-only attestation the record does not fully back (phase 5's guard): the record
        must declare its chunked source IN THIS BOOK, the declared manifest must be attested and must agree
        with the declaration (chunk count, size), and a thumbnail it names must be attested too. Each is a
        case where copiers would otherwise call a copy complete while it lacked bytes."""
        import json as _json

        from . import chunked
        try:
            record = _json.loads(bytes(data))
        except (TypeError, ValueError) as e:
            raise ValueError(f"{path}: attest_manifest_only needs a JSON record to read its declaration: {e}") from None
        try:
            declared = chunked.declared_layout(record)
        except chunked.ChunkedError as e:
            raise ValueError(f"{path}: attest_manifest_only refused: {e}") from None
        if declared is None:
            raise ValueError(f"{path}: attest_manifest_only refused: the record does not declare its source as "
                             f"{chunked.LAYOUT!r}, so no copier would know its chunks exist. Build it with "
                             f"`chunked=` (leaf.build_media_leaf / build_document_leaf) or attest every chunk.")
        attested = set(derivative_kuris)
        if declared.manifest_kuri not in attested:
            raise ValueError(f"{path}: attest_manifest_only refused: the declared manifest "
                             f"{declared.manifest_kuri} is not among the kuris this record attests")
        home = self.origin.book_uuid
        if declared.book_uuid != home:
            raise ValueError(f"{path}: attest_manifest_only refused: the declaration names book "
                             f"{declared.book_uuid!r}, not this book {home!r}; copiers skip another book's "
                             f"declared chunks, so they would be copied by nobody")
        try:
            manifest = chunked.unseal_manifest(self._proxy_store().get(declared.manifest_kuri), self.key,
                                               channel_id=self.origin.channel_id)
        except Exception as e:  # noqa: BLE001 — absent, foreign key, wrong context: all a refusal
            raise ValueError(f"{path}: attest_manifest_only refused: the declared manifest does not open "
                             f"in this book: {e}") from None
        why = chunked.agrees(declared, manifest)
        if why:
            raise ValueError(f"{path}: attest_manifest_only refused: {why}")
        try:
            thumb = navigate.leaf_source(data, field="thumbnail")
        except ValueError:
            thumb = None
        if thumb and thumb[1] not in attested:
            raise ValueError(f"{path}: attest_manifest_only refused: the thumbnail {thumb[1]} is not attested; "
                             f"only a chunked source is expanded by copiers, a single object must be listed")

    def restage_record(self, path: str, data: bytes, *, recorded_at: str,
                       load: Optional[Callable[[str], dict]] = None) -> str:
        """An EDIT of a `.yobj` at the SAME path — the universal way to re-stage a record. Carries what the
        leaf it replaces held: the source statistics (:meth:`source_bytes_at`) and the derivative kuris
        named by the record's own `source.ypath` / `thumbnail.ypath` (re-filing an arikuri is idempotent).
        A plain `stage` of the edited bytes made a renamed 4 MB picture read as 2 KB in the folder, the
        folder stats and the commit — the record shrank to its yObj the moment anyone touched its label."""
        self._keep_declaration(path, data)
        held = self.source_bytes_at(path)
        kuris: list = []
        # the ONE parse of a by-address edge (`navigate.leaf_source`): bytes that are not a JSON object,
        # a `source` that is a string or a list, and an empty ypath all name no blob — and the gate below
        # refuses what is not a record
        for key in ("source", "thumbnail"):
            try:
                edge = navigate.leaf_source(data, field=key)
            except ValueError:
                continue              # a tree-path source (the pre-preservation model) names no blob
            if edge:
                kuris.append(edge[1])
        return self.stage_record(path, data, recorded_at=recorded_at, derivative_kuris=kuris,
                                 derivative_bytes=held, load=load)

    def _keep_declaration(self, path: str, data: bytes) -> None:
        """An edit must not DROP a chunked declaration while keeping the same source. The declaration is how
        copiers find chunks that may be on no chain list (phase 5); an edited record that names the same
        manifest without it would make every copy look complete with none of its chunks. Same source,
        declaration gone → refused. A different source is a different file and stages as one."""
        import json as _json

        from . import chunked
        before = self._current_record(path)
        if before is None:
            return
        try:
            was = chunked.declared_layout(before)
        except chunked.ChunkedError:
            return
        if was is None:
            return
        try:
            after = _json.loads(bytes(data))
            now = chunked.declared_layout(after)
        except (TypeError, ValueError, chunked.ChunkedError):
            after, now = None, None
        same_source = isinstance(after, dict) and isinstance(after.get("source"), dict) and \
            after["source"].get("ypath") == (before.get("source") or {}).get("ypath")
        if same_source and (now is None or (now.chunks, now.size) != (was.chunks, was.size)):
            raise ValueError(f"{path}: an edit must keep the record's chunked declaration "
                             f"(source.layout/chunks/size) — send the source back as it was read")

    def _current_record(self, path: str) -> Optional[dict]:
        """The record at `path` as it stands for this worktree — a pending add, else the live tree's leaf —
        parsed, or None when there is none or it is not a JSON object."""
        import json as _json

        from .action_log import ADD
        p = normalize_path(path)
        raw = None
        try:
            for a in reversed(self._log.actions):
                if a.path == p:
                    if a.kind != ADD or not a.content_kuri:
                        return None
                    raw = self._archiver().retrieve(a.content_kuri, self.origin.channel_id, key=self.key)
                    break
            else:
                root = self._origin_root()
                if not root:
                    return None
                raw = self.read_shallow(p, root=root)
        except Exception:  # noqa: BLE001 — not in the tree / not readable: nothing to keep
            return None
        try:
            obj = _json.loads(bytes(raw))
        except (TypeError, ValueError):
            return None
        return obj if isinstance(obj, dict) else None

    def stage_delete(self, path: str, *, recorded_at: str, expected_leaf_kuri: str = "") -> None:
        """Shallow: RECORD a retirement of the leaf at the book-real `path` (the delete twin of
        :meth:`stage`). Buffered in the `ActionLog`; `replay_delta` pins it to the live leaf at push time
        (a concurrent modification is a `MergeConflict`, never a silent delete-wins).

        `expected_leaf_kuri` pins it EARLIER, to the leaf the caller read and judged: a delete authorised by
        what one record said must not retire a different record that replaced it before the push. Empty keeps
        the push-time pin."""
        p = normalize_path(path)
        self._log.actions = [a for a in self._log.actions if a.path != p]
        self._log.record_delete(p, recorded_at=recorded_at, expected_leaf_kuri=expected_leaf_kuri)

    def push_shallow(self, *, signer: Any, committed_at: str, max_attempts: int = 5,
                     message: Optional[str] = None) -> PushResult:
        """Land the buffered `ActionLog` on origin's main tree via the O(commit) delta anchor
        (`Stack.anchor_actions_delta`): file the adds' arikuris once, then a bounded REBASE loop that
        reattaches the live root (O(1)), replays the log against it (per-path reads through the proxy —
        only touched folders), advances the root with `cascade_delta`, and anchors CAS-pinned to that live
        root. Push-before-anchor holds by construction (writes went through to origin). Clears the log on
        success. `up_to_date` when nothing is buffered; `conflicts` on a delete-vs-modify / type collision
        the caller must reconcile; `halted_exhausted` if the base kept moving under the retries.

        `message` is the author's commit message, carried onto the signed commit yObj as its `summary` —
        the same field the non-shallow `commit` records and the single-file delta commit already passes.
        Without it a shallow push landed an unattributed delta: the compliance record said WHAT paths moved
        and nothing said WHY, so the book's history was readable only by diffing trees. A shallow worktree
        is the lane an operator pushes a code book from, which makes it the lane that most needs the note."""
        if not self._log.actions:
            return PushResult("up_to_date", origin_root=self._origin_root(), attempts=0)
        from .action_log import ADD, MergeConflict, _final_intent
        # The codebook COMPLIANCE RECORD: audit the leaf paths this push WRITES — the net non-delete
        # intent of the buffered log (a re-add-then-delete nets to nothing, so `_final_intent` is the right
        # set) — and embed the report in the SIGNED commit summary. `checked_at` is the commit's timestamp,
        # so the audit stays deterministic (no wall clock). Advisory Check B (source scan) is not available
        # here (we hold paths, not the source tree) — the hard signal is Check A over these paths.
        # LIMITATIONS (the audit never gates the write; a wrong verdict only records an inexact note):
        # shallow staging has no MODIFY kind, so a modify reads as an ADD (a re-write of ≥2 pre-existing
        # bounded leaves in one flat folder can stamp a spurious flat-growing violation); and the per-push
        # view (no origin tree) can miss a folder grown one leaf per push (a false negative).
        from .shard_audit import build_report
        written = sorted(a.path for a in _final_intent(self._log.actions).values() if a.kind == ADD)
        audit = build_report(paths=written, checked_at=committed_at) if written else None
        from .kilai_types import commit_summary_from_message
        try:
            res = self.local_stack.anchor_actions_delta(
                self.origin.book_uuid, self.origin.channel_id, self._log,
                signer=signer, committed_at=committed_at, max_attempts=max_attempts, audit=audit,
                summary=commit_summary_from_message(message))
        except MergeConflict as e:
            return PushResult("conflicts", origin_root=self._origin_root(),
                              conflicts=[str(e)], attempts=max_attempts)
        if res.landed and res.root_kuri is not None:
            self.origin.known_root = res.root_kuri
            self.origin.rebase_tree(res.root_kuri)   # the delta landed: origin's new root is our base
            self._log = ActionLog()
            return PushResult("fast_forward", origin_root=res.root_kuri,
                              commit_kuri=res.commit_kuri, attempts=1)
        return PushResult("halted_exhausted",
                          origin_root=getattr(res, "chain_root", None) or self._origin_root(),
                          attempts=max_attempts)

    def read_shallow(self, path: str, *, root: Optional[str] = None) -> bytes:
        """Shallow read: resolve `path` against origin's LIVE root and unseal — pulls only the folders
        along the path (O(depth)) through the proxy, never the whole book.

        `root` PINS the tree to read against, and exists because the live root is a CHAIN read. Asked
        per call, a caller reading N paths pays N round trips to the node for one answer that did not
        change between them: measured on a client app's lane, a store checking its book-local
        types made one `chain_getHead` + `state_getStorageAt` pair per type inside one operation, every one of
        them for the same root. A caller that wants N reads to describe ONE tree reads the root once
        (`root_kuri`) and passes it — which is also the more correct thing to ask for, since N separate
        live reads can straddle a commit and describe two trees. Omitted, this behaves exactly as
        before: the live root, read now.

        **`None` MEANS "NO PIN", SO AN UNBORN BOOK CANNOT BE PINNED.** `root_kuri` is `None` before the
        first anchor, and passing that back makes each call read the live root again. A caller pinning
        for an unborn book should skip its reads instead: an empty book has nothing at any path.

        ONE IMPLEMENTATION with `read_shallow_many`: this is its core with batching OFF, so its cost is
        what it always was — the resolve's O(depth) reads, then one `get` per distinct object (the leaf,
        and the content it points at when that lives elsewhere). A kilai-staged leaf, which IS its sealed
        content, is now read once rather than twice: the unseal uses the bytes the source-bearing check
        already read, where `retrieve` used to fetch the same kuri again (a proxy-cache hit, not a round
        trip). A one-object batch buys nothing over a `get`, and costs a failed POST where the route is
        down, which is why batching is the many-read's and not this one's."""
        return self._read_leaves([path], root=root, batch=False)[path]

    def read_shallow_many(self, paths_or_leaves: "Iterable[str] | Mapping[str, Optional[str]]", *,
                          root: Optional[str] = None) -> ShallowReads:
        """`read_shallow` for many paths, byte-for-byte, in at most TWO batch round trips.

        `paths_or_leaves` is either tree PATHS — each resolved against `root`, or origin's live root read
        ONCE for the call (see `read_shallow` on pinning) — or a `{path: leaf_kuri}` mapping a caller
        already holds from a listing, which reads no root and resolves nothing. A falsy leaf kuri in the
        mapping means "I have no kuri for this one": that path alone is resolved, the old way.

        The read: ONE `read_batch` of the leaves → each leaf's content kuri by the one rule
        (`navigate.content_kuri_of`: a kilai-staged leaf IS its sealed content, a stack-filed leaf is a
        cleartext yObj whose `source.ypath` names it) → ONE more `read_batch` for the content that lives
        elsewhere and is not already held → unseal each (`Archiver.unseal`, so a wrong key is the same
        loud `DecryptionError`).

        **THROUGH `ContentStore.read_batch`, NEVER A BACKEND'S.** The store re-hashes every frame against
        the kuri that named it and drops a mismatch, so a batch cannot enter bytes that fail their own
        address — a pointer leaf swapped in transit would otherwise redirect a path to another's content.
        A kuri the batch did not return (no batch route — every local backend answers `{}` — a dropped
        frame, an absent object) is read ONCE with `get`, which is also where a real error belongs; what is
        held is never asked for again, by the second batch or by the unseal.

        Errors are PER PATH (`ShallowReads`): reading a path raises what `read_shallow(path)` raises for
        it — a missing path or a cross-book shortcut `NotInTree`, a wrong key `DecryptionError` — and the
        other paths still read. Resolving PATHS walks each one's folders with `get` (cached by the proxy);
        a caller that has the listing passes the mapping and pays for no walk at all."""
        return self._read_leaves(paths_or_leaves, root=root, batch=True)

    def _read_leaves(self, paths_or_leaves: Any, *, root: Optional[str], batch: bool) -> ShallowReads:
        """The one shallow read. `batch=False` is `read_shallow`'s per-object path (see there)."""
        if isinstance(paths_or_leaves, Mapping):
            wanted = dict(paths_or_leaves)
        elif isinstance(paths_or_leaves, (str, bytes)):
            raise TypeError("read_shallow_many takes an iterable of paths or a {path: leaf_kuri} mapping, "
                            "not one path — that is read_shallow")
        else:
            wanted = dict.fromkeys(paths_or_leaves)
        store = self._proxy_store()
        errors: dict = {}
        leaves: dict = {}
        unresolved = [p for p, k in wanted.items() if not k]
        if unresolved and root is None:
            root = self._origin_root()               # ONCE for the call, and only when a path needs it
        for path, leaf in wanted.items():
            if leaf:
                leaves[path] = leaf
                continue
            try:
                if not root:
                    raise NotInTree("origin book is empty (nothing anchored yet)")
                leaves[path] = navigate.resolve(store, root, path)
            except Exception as e:  # noqa: BLE001 — kept for that path; raised when it is read
                errors[path] = e

        held: dict = {}
        # the STORE's `read_batch` (VERIFIED frames only: see the docstring); a duck-typed store without
        # one is a store with no batch route, which reads per object like any other
        read_batch = getattr(store, "read_batch", None) if batch else None

        def fetch(kuris) -> None:
            need = [k for k in dict.fromkeys(kuris) if k not in held]
            if need and callable(read_batch):
                held.update(read_batch(need) or {})

        def get(kuri: str) -> bytes:
            if kuri not in held:
                held[kuri] = store.get(kuri)         # once: kept, so nothing reads it again
            return held[kuri]

        fetch(leaves.values())
        content: dict = {}
        for path, leaf in leaves.items():
            try:
                content[path] = navigate.content_kuri_of(store, leaf, get(leaf),
                                                         book_uuid=self.origin.book_uuid)
            except Exception as e:  # noqa: BLE001
                errors[path] = e
        fetch(content.values())
        archiver = self._archiver()
        values: dict = {}
        for path, kuri in content.items():
            try:
                values[path] = archiver.unseal(kuri, get(kuri), self.origin.channel_id, key=self.key)
            except Exception as e:  # noqa: BLE001
                errors[path] = e
        return ShallowReads(list(wanted), values, errors)

    def _content_kuri(self, store: Any, leaf_kuri: str, raw: Optional[bytes] = None) -> str:
        """The kuri of the bytes behind a tree leaf — `navigate.content_kuri_of` for this book. KEPT as a
        name because a client app's batched type reader calls it; `read_shallow_many` replaces that caller."""
        return navigate.content_kuri_of(store, leaf_kuri, raw, book_uuid=self.origin.book_uuid)

    def read_kuri(self, kuri: str) -> bytes:
        """Shallow read of a leaf BY CONTENT ADDRESS — `read_shallow`'s retrieve + unseal without the
        tree resolve. For the media a record points at: a yObj's `source.ypath` of the form
        `<book>/files/blake3/hh/hh/<hash>.ydata` names the store object by its kuri, not a tree
        path (`NotInTree` if resolved), so a reader that already holds the kuri fetches it here."""
        return self._archiver().retrieve(kuri, self.origin.channel_id, key=self.key)

    # ---- reads (local, chain-free) ---------------------------------------------------------------

    @property
    def root_kuri(self) -> Optional[str]:
        # SHALLOW has no local tree — its "root" is origin's live anchored root (reads resolve against it).
        # NOTE for freshness readers: this is therefore NOT "the local root" in shallow mode. Ask
        # :meth:`lineage` instead, which returns `local_root_kuri=None` rather than origin's root.
        return self._origin_root() if self.shallow else self.book.root_kuri

    def projection(self, root_kuri: str) -> tuple[dict, dict, dict]:
        """The `(paths, ytypes, sizes)` an index write must carry for `root_kuri` — what `ops/kilai.py`
        pushes to the master index after a LANDED push, so a reader resolves paths against the anchored
        root (the one-master-index invariant).

        `index_refresh.full_projection_entries`, i.e. the SAME walk the anchor-side refresh uses, because
        two writers of one book's projection must not have two answers. What this replaced —
        `dict(kl.book.walk())` — had three: it descended into GRAFTED subtrees and pushed the mounted
        book's origin paths as this book's; it yielded leaves only, so `/` and every folder was missing;
        and it carried no ytype/size, which a wholesale `put_book` then blanks.

        Keyless and tree-only (logical paths + kuris), read from the LOCAL store — which is also why it
        works in a SHALLOW worktree, where `self.book` is None and the old expression raised
        `AttributeError` into the caller's best-effort `except` on every shallow push."""
        store = self.local_stack.book_store(self.origin.book_uuid)
        return index_refresh.full_projection_entries(store, root_kuri)

    def projection_rows(self, root_kuri: str, *, commit_kuri: Any = None) -> dict:
        """`projection` with the IX1b row facts: `index_refresh.projection_rows` — the type ancestry, and
        the stamp of the commit that landed `root_kuri` (walked back from `commit_kuri`, the push's own
        landed commit, when it is in the local store). What `ops/kilai.py` pushes to the master."""
        store = self.local_stack.book_store(self.origin.book_uuid)
        return index_refresh.projection_rows(store, root_kuri, head_commit_kuri=commit_kuri)

    def lineage(self) -> Lineage:
        """This worktree's local clock as the public :class:`Lineage` interface — the ONE thing an outside
        reader (the B6 commit tracker) should ask for. Chain-free: no `_origin_root()` call, so it is safe
        on an offline box.

        Shallow mode reports `local_root_kuri=None` (there is no local tree; `root_kuri` would hand back
        ORIGIN's root) plus the count of buffered-but-unpushed actions, so a reader can see that real work
        exists without being told a chain root is a local one."""
        return Lineage(
            book_uuid=self.origin.book_uuid,
            channel_id=self.origin.channel_id,
            local_root_kuri=None if self.shallow else (self.book.root_kuri if self.book else None),
            base_root_kuri=self.origin.tree_base_root,
            observed_roots=tuple(self.origin.observed_roots),
            shallow=self.shallow,
            pending_actions=len(self._log.actions) if self.shallow else 0,
        )

    @property
    def refs(self) -> dict:
        """{branch: ref-yObj} for every local branch — the fork's heads."""
        git = self._gitbook()
        return {b: git.head(b) for b in git.branches()}

    def branches(self) -> list[str]:
        return self._gitbook().branches()

    def head(self, branch: str) -> Optional[dict]:
        return self._gitbook().head(branch)

    def log(self, branch: str, **kw):
        return self._gitbook().log(branch, **kw)

    def diff(self, from_refish: str, to_refish: str, **kw):
        return self._gitbook().diff(from_refish, to_refish, **kw)

    def status(self, branch: str):
        return self._gitbook().status(branch)

    def read(self, refish: str, path: str) -> bytes:
        return self._gitbook().read(refish, path, key=self.key)

    def resolve_tree(self, refish: str) -> str:
        return self._gitbook().resolve_tree(refish)

    # ---- checkout: the book as a DIRECTORY -------------------------------------------------------

    def checkout(self, refish: str, dest: str) -> CheckoutReport:
        """Materialize `refish`'s tree onto disk at `dest` — the working copy `clone` deliberately does
        not write, and the ONLY thing that turns a codebook into a directory a builder can consume.

        `clone` replicates sealed blobs into the local STORE and loads a `TreeBook` over them; nothing in
        it, or anywhere else, ever wrote a byte of source to the filesystem. So a deploy handed a fresh
        worktree as its build context staged an empty directory and shipped nothing — and, worse,
        the refusal it eventually hit blamed the WRITE side ("this book has no deployable branch") for a
        book whose `main` branch was present, committed, and readable through :meth:`read`.

        THE INVERSE OF `ops/kilai.py import-dir`, exactly. That import files `{"path": <relative>,
        "data": <bytes>}` for every regular file under a directory, at the branch-relative path verbatim —
        no `.yobj` suffix, no wrapper. So a leaf maps back to a path + bytes with no new convention
        invented here: the vtree's logical path IS the relative path, and the bytes are
        `archiver.retrieve(content_kuri(leaf))` — the same two steps :meth:`read` takes for one file
        (`content_kuri` is what tolerates BOTH leaf shapes: a raw sealed blob, and an `ingest`ed yObj
        whose `source.ypath` points at the bytes). import-dir → push → checkout round-trips byte for byte.

        ALL-OR-NOTHING, by construction. Everything is written into a sibling STAGING directory which is
        swapped into place only after the last leaf lands; any failure destroys the staging dir and leaves
        `dest` untouched. A leaf that will not decrypt therefore REFUSES the whole checkout rather than
        writing a partial tree — a partial source tree deploys, and the half that is missing does not
        announce itself until the service is live.

        AN EMPTY CHECKOUT IS A REFUSAL, not an empty directory. `dest` holding no files is precisely the
        silent state this guard is about, and the only honest thing to do with it is name the book and stop.

        SHALLOW IS REFUSED. A shallow worktree has no `GitBook` and no branches at all (`__init__` sets
        `book = None`; `clone(shallow=True)` returns before `GitBook.init`), so there is no ref to check
        out — and its content lives at origin, reachable only by pulling folders on demand. Materializing
        one would mean forcing exactly the whole-book fetch the caller opted OUT of, under a method that
        looks local and cheap. Refuse and say which clone to take instead.
        """
        if self.shallow:
            raise CheckoutError(
                f"refusing to check out book {self.origin.book_uuid!r}: this is a SHALLOW worktree. A "
                f"shallow clone copies nothing and has no branches — its leaves live at origin and are "
                f"pulled per touched path — so there is no ref to materialize and no local working copy "
                f"to write. Materializing it would force the whole-book fetch that shallow exists to "
                f"avoid. Take a FULL clone (`KilaiLocal.clone(..., shallow=False)`) to check a tree out.")
        return checkout_tree(self._gitbook(), refish, dest,
                             store=self.local_stack.book_store(self.origin.book_uuid),
                             archiver=self.book.archiver, book_uuid=self.origin.book_uuid,
                             channel_id=self.origin.channel_id, key=self.key)

    def vcs_index(self) -> VcsIndex:
        """The serving-side resolver for the local read surface (`/vcs/<ref>/<path>`)."""
        return VcsIndex({self.origin.book_uuid: self.book})

    # ---- local writes (buffered on the fork — NO chain) -------------------------------------------

    def file(self, branch: str, path: str, data: bytes, *, ytype: str = DEFAULT_LEAF_YTYPE) -> str:
        """Edit the working copy: seal + file into `/worktrees/<branch>/<path>`, LOCAL only
        (`file_arikuri=False` — no chain write). Snapshot with :meth:`commit`."""
        wt = worktree_prefix(branch) + path.lstrip("/")
        return self.book.file(wt, data, key=self.key, signer=None, ytype=ytype, file_arikuri=False)

    def file_many(self, branch: str, items: Any, *, ytype: str = DEFAULT_LEAF_YTYPE,
                  max_workers: Optional[int] = None) -> list[str]:
        """Bring MANY files into the working copy in ONE cascade — the bulk twin of :meth:`file`, and
        the standard way to import a whole directory (never a `file()` loop, which re-cascades the
        whole growing tree per call). Each `item` is `{"path": str, "data": bytes}` (branch-relative
        path) with an optional per-item `"ytype"`; the bytes are sealed in PARALLEL and staged
        LOCAL-only (`file_arikuri=False` — no chain write), then a single `TreeBook.apply_leaves`
        flips the fork root. Snapshot with :meth:`commit`, ship with :meth:`push`. Returns the leaf
        kuris in input order."""
        prefix = worktree_prefix(branch)
        prefixed = [{**it, "path": prefix + it["path"].lstrip("/")} for it in items]
        return self.book.file_many(prefixed, key=self.key, signer=None, ytype=ytype,
                                   file_arikuri=False, max_workers=max_workers)

    def unfile(self, branch: str, path: str) -> str:
        """Edit the working copy: REMOVE the leaf at `/worktrees/<branch>/<path>`, LOCAL only — the
        delete twin of :meth:`file` (`git rm`). Tree-membership retirement ONLY: the sealed bytes and
        every prior anchored root (each a complete snapshot still reaching the leaf) are untouched —
        deleting *content* is deaccession, a separate deliberate act. Snapshot with :meth:`commit`
        (the changelog records it as `removed`). Raises `NotInTree` if nothing is filed at `path` —
        a typo'd delete must fail loud, never silently no-op. Returns the fork's new root_kuri."""
        wt = worktree_prefix(branch) + path.lstrip("/")
        return self.book.unfile(wt)

    def unfile_many(self, branch: str, paths: Iterable[str]) -> Optional[str]:
        """The bulk twin of :meth:`unfile`: retire MANY branch-relative leaves in ONE cascade. Every path
        must be filed (a typo'd delete fails loud, as `unfile`); an empty list is a no-op (None)."""
        prefix = worktree_prefix(branch)
        return self._remove_all([prefix + p.lstrip("/") for p in paths])

    def _remove_all(self, full: list) -> Optional[str]:
        if not full:
            return None
        for p in full:
            if not self.book.has_path(p):
                raise NotInTree(p)
        return self.book.apply_leaves(remove=tuple(full))

    # ---- book-real paths beside the repo (the git remote's history lives here) --------------------

    #: the porcelain's own territory — a book-real write may never land inside it
    _PORCELAIN_PREFIXES = ("/worktrees/", "/repo/")

    def _book_real(self, path: str) -> str:
        p = normalize_path("/" + path.lstrip("/"))
        if any(p.startswith(pre) or p == pre.rstrip("/") for pre in self._PORCELAIN_PREFIXES):
            raise GitBookError(f"{p!r} is inside the kilai porcelain ({', '.join(self._PORCELAIN_PREFIXES)}); "
                               f"book-real writes go beside it")
        return p

    def file_at(self, items: Any, *, max_workers: Optional[int] = None) -> list[str]:
        """Seal + file MANY leaves at BOOK-REAL paths outside `/worktrees/` and `/repo/`, in ONE cascade,
        LOCAL only. They belong to no branch: no commit snapshots them, and they ride the next
        :meth:`push_fast_forward`, which anchors the whole fork root. `git-remote-mnem` keeps a codebook's
        git refs and bundles here (`/git/`), beside the source tree, so a checkout of `main` never carries
        the history. Each item is `{"path": str, "data": bytes}`."""
        prefixed = [{**it, "path": self._book_real(it["path"])} for it in items]
        if not prefixed:
            return []
        return self.book.file_many(prefixed, key=self.key, signer=None, file_arikuri=False,
                                   max_workers=max_workers)

    def unfile_at(self, paths: Iterable[str]) -> Optional[str]:
        """Retire book-real leaves (the delete twin of :meth:`file_at`) in ONE cascade, LOCAL only."""
        return self._remove_all([self._book_real(p) for p in paths])

    def read_at(self, path: str) -> Optional[bytes]:
        """A book-real leaf's bytes in the fork's current tree, or None when nothing is filed there."""
        p = self._book_real(path)
        if not self.book.has_path(p):
            return None
        return bytes(self.book.retrieve(p, key=self.key))

    def list_at(self, folder: str) -> list[str]:
        """Every leaf path under a book-real folder, recursively (sorted); [] when the folder is absent."""
        prefix = self._book_real(folder).rstrip("/") + "/"
        return sorted(p for p in self.book.leaf_map() if p.startswith(prefix))

    def commit(self, branch: str, message: str, *, author: dict, committed_at: str,
               allow_empty: bool = False, graph: Optional[list] = None) -> str:
        """Snapshot the branch worktree into a vcs commit + advance the ref — pure `GitBook.commit`,
        buffered on the fork until :meth:`push`. Returns the commit oid. `graph` is the commit's links
        (`kilai_types.commit_link`), stored UNENCRYPTED: see `GitBook.commit`."""
        return self._gitbook().commit(branch, message, author=author, committed_at=committed_at,
                                      allow_empty=allow_empty, graph=graph)

    # ---- origin state ----------------------------------------------------------------------------

    def _origin_root(self) -> Optional[str]:
        return self.origin_stack.mnembook.channel_custodian_metadata(self.origin.channel_id)

    def _remote_head(self, branch: str, remote_root: Optional[str]) -> Optional[str]:
        """Origin's `heads/<branch>` commit at `remote_root`, read KEYLESSLY off the local store
        (fetch made the closure resolvable). None when origin is unborn / has no such ref."""
        if not remote_root:
            return None
        store = self.local_stack.book_store(self.origin.book_uuid)
        try:
            return _read_clear_leaf(store, remote_root, head_path(branch))["commit_kuri"]
        except (NotInTree, KeyError):
            return None

    def fetch(self) -> FetchOutcome:
        """git fetch: pull origin's live closure into the LOCAL STORE and record the observed root as
        the fork base — WITHOUT moving any local ref or the local tree (a worktree's buffered commits
        must survive a fetch; only commit/merge/push move the tree). Delta-synced (Merkle-pruned)."""
        current = self._origin_root()
        if not current:
            return FetchOutcome(root=None, synced=0, skipped=True)
        if current == self.origin.known_root:
            self.origin.note_observed_root(current)   # idempotent; heals a state written before lineage
            return FetchOutcome(root=current, synced=0, skipped=True)
        local_store = self.local_stack.book_store(self.origin.book_uuid)
        # The IN transfer asks for concurrency the way the push's OUT transfer always did — src here is
        # origin's store, which for a node-less operator is the media GATEWAY, so one blob at a time is a
        # crawl. `concurrency_for_delta` picks: we already hold the root we last observed => an incremental
        # fetch, take the serial walk and its subtree short-circuit; we hold nothing to prune against =>
        # the parallel default (see replicate.concurrency_for_delta for why that asymmetry is real).
        origin_store = self.origin_stack.book_store(self.origin.book_uuid)
        report = sync_tree(origin_store, local_store, current, home_book_uuid=self.origin.book_uuid,
                           concurrency=concurrency_for_delta(local_store, self.origin.known_root))
        # The media the fetched records name by address (sealed, so the tree walk cannot see it): only the
        # records this fetch ADDED or CHANGED, found by an O(delta) diff of two roots now both local.
        # A SHALLOW worktree reads through to origin, so it holds no media to fetch — and its store's
        # `exists` falls through to origin, so asking would DOWNLOAD every changed record's media.
        media = None
        if not self.shallow:
            prior = self.origin.known_root
            if prior and local_store.has(prior):
                changed = [(c.path, c.to_kuri) for c in diff_trees(local_store, prior, current,
                                                                     detect_renames=False)
                           if c.to_kuri and c.change in ("added", "modified")]
            else:
                changed = navigate.walk_leaves(local_store, current)
            media = copy_record_media(origin_store, local_store, changed, key=self.key,
                                      channel_id=self.origin.channel_id, book_uuid=self.origin.book_uuid,
                                      is_this_book=_alias_check(self.origin_stack, self.origin.channel_id,
                                                                self.book_aliases))
            report = report.plus(media)
        self.origin.known_root = current
        # The CAS base advanced; the LINEAGE base did NOT — a fetch moves no local ref (see the docstring).
        # Recording the observation keeps the origin roots ORDERED, which is what lets a later comparison
        # tell "origin advanced past our base" from "the index is lagging behind our base".
        self.origin.note_observed_root(current)
        return FetchOutcome(root=current, synced=report.copied, skipped=False, media=media)

    # ---- push ------------------------------------------------------------------------------------

    def push(self, branch: str, *, signer: Any, author: dict, committed_at: str,
             max_retries: int = 3, on_conflict: str = "defer", on_contention: str = "pr",
             contention_backoff: float = BLOCK_TIME_SECS,
             transfer_concurrency: Optional[int] = None,
             pr_filer: Optional[Callable[..., tuple]] = None) -> PushResult:
        """Push the fork's `branch` back to origin.

        The control flow (the pinned-base discipline throughout — never anchor from a base read at
        anchor time):

          1. read origin's LIVE root; fetch if it moved (store-only — the fork base advances);
          2. FF fast-path: origin at/ahead of us → `up_to_date`; us ahead → anchor;
          3. divergent → RECONCILE BY MERGE (never rebase): materialize origin's tip as a throwaway
             local ref (`rescue_branch` grafts any unfiled ancestors), `GitBook.merge` it INTO our
             branch (two-parent commit, first parent ours — both histories survive), drop the ref;
             conflicts → step 5;
          4. sync our closure OUT to origin's store (a reader must never resolve an attested kuri to
             nothing — verify-after-write in spirit) — a GCS origin via one parallel rsync, a non-GCS
             origin via the bounded-concurrent `sync_tree` (`transfer_concurrency`, else that function's
             resolved default) so a gateway push isn't one blob at a time — then `anchor_book`
             with `from_root` PINNED to the root read in step 1. Landed → done; else loop, bounded;
          5. conflicts: `on_conflict="defer"` FILES a `vcs_merge_state` on the fork and returns its
             path — the pull-request handoff; `"report"` returns the conflict triples with nothing
             written; `"raise"` raises. Push NEVER force-flips origin's root. When a `pr_filer` is
             wired, the deferred lane SYNCS THE CLOSURE OUT and then files the PR (see below) —
             without that sync the merger would hold a tip and a merge state that exist only on this
             fork, which is the one thing a PR must never be.
          6. THE LOCK-OWNERSHIP RULE (the anchor's atomic ACQUIRE outcome IS the decision — there is
             no lock-holder pre-read; a read-then-act would be a TOCTOU). anchor_book's acquire yields:
             free → acquire + anchor (self-merge); already ours → anchor; held by ANOTHER → the pallet
             rejects with `AlreadyLocked` (a bounded transient — the holder needs ~1 block to land) →
             mark `contended`, SLEEP `contention_backoff` (~one block, so the holder can land + release —
             skipped on the final attempt), then retry: the next loop sees the holder's now-moved root
             and reconciles by merge, landing the push directly instead of filing a PR. This
             backoff is what makes the retry able to land under real cross-process contention — a tight
             spin would burn all the retries inside the holder's single block and never wait it out.
             A moved base is a DIFFERENT outcome: `Mismatch` (or `res.halted`) → clear `contended`,
             loop IMMEDIATELY (no backoff — the holder already landed) to merge + re-anchor.
             After the retries exhaust: if we were STILL being held off the lock by another writer and
             `on_contention="pr"` (the default), hand off as a `pull_request` rather than keep
             contending — you never jump another writer's in-flight commit; `on_contention="retry"`
             instead reports `halted_exhausted`. `contention_backoff=0` disables the wait (tests / a
             single-writer channel where contention can only be a stuck lock).

        `halted_exhausted` = the base kept moving under us; `contended` = another writer held the lock
        — both mean "not landed; a merger takes it from here".

        **`pr_filer` is what makes that handoff real**. Until it
        existed, `on_contention="pr"` was a parameter named for an act that this function did not
        perform: the `"pr"` branch returned the string `"contended"` and nothing anywhere filed a
        `pull_request`, while three skills and this very docstring described the filing as automatic.
        A caller that wants the handoff to produce a governance record passes:

            pr_filer(target_book=str, params=dict, created_at=str) -> (pr_number: int, pr_path: str)

        It is a SEAM, not an import, and deliberately: `physical.requests.build_request` and
        `PrincipalBook.file_request` are the request-book half, and `content` is the LOWER layer —
        importing physical here would invert the dependency for real (the one lazy exception,
        `endpoint_resolver`, is an optional-dependency degrade, which a governance filing is not).
        So this function assembles the VCS facts it alone knows (lane, tip, base, merge state) and the
        caller's filer turns them into the record. `ops/kilai.py` wires the real one.

        THE INVARIANT THE SEAM MUST NOT BREAK: file-after-push. A PR names a tip by kuri, so the tip's
        closure must be durable in ORIGIN's store before the record exists, or the merger resolves an
        attested pointer to nothing and cannot tell that from corruption. The contended lane already
        satisfies this (the sync-out at step 4 ran before the anchor was refused); the conflicts lane
        does NOT, because it returns from step 3 before ever reaching step 4 — so filing there syncs
        first, explicitly. No filer wired ⇒ no sync and no record: the outcome strings behave exactly
        as they did before."""
        if on_conflict not in ("defer", "report", "raise"):
            raise ValueError(f"on_conflict must be defer|report|raise, not {on_conflict!r}")
        if on_contention not in ("pr", "retry"):
            raise ValueError(f"on_contention must be pr|retry, not {on_contention!r}")
        if contention_backoff < 0:
            raise ValueError(f"contention_backoff must be >= 0, not {contention_backoff!r}")
        git = self._gitbook()
        if git.head(branch) is None:
            raise GitBookError(f"unknown local branch {branch!r} — nothing to push")
        store = self.local_stack.book_store(self.origin.book_uuid)
        reconciled = False
        contended = False
        attempts = 0
        while attempts < max_retries:
            attempts += 1
            remote_root = self._origin_root()
            if remote_root and remote_root != self.origin.known_root:
                self.fetch()                                       # the fork base advances
            local_commit = git.head(branch)["commit_kuri"]
            remote_commit = self._remote_head(branch, remote_root)

            if remote_commit == local_commit or (
                    remote_commit and is_ancestor(store, local_commit, remote_commit)):
                self.origin.known_root = remote_root               # origin already contains our work
                if remote_commit == local_commit:
                    # Origin's tree is EXACTLY ours: a true lineage base. When origin is strictly AHEAD
                    # (our commit is a proper ancestor) the local TREE has not moved, so the lineage base
                    # stays put and the ordered observation alone records that origin advanced.
                    self.origin.rebase_tree(remote_root)
                else:
                    self.origin.note_observed_root(remote_root)
                return PushResult("up_to_date", origin_root=remote_root, attempts=attempts)

            if remote_commit and not is_ancestor(store, remote_commit, local_commit):
                outcome = self._merge_origin(branch, remote_commit, author=author,
                                             committed_at=committed_at,
                                             defer=(on_conflict == "defer"))
                if outcome.kind == "conflicts":
                    if on_conflict == "raise":
                        raise GitBookError(f"push of {branch!r} conflicts with origin "
                                           f"({len(outcome.conflicts)} path(s))")
                    res = PushResult("conflicts", origin_root=remote_root,
                                     conflicts=outcome.conflicts,
                                     merge_state_path=outcome.merge_state_path, attempts=attempts)
                    if pr_filer is not None:
                        # file-after-push: this lane never reached the sync-out below, so the tip AND
                        # the deferred merge state live only on this fork. Ship the closure FIRST —
                        # a PR naming a kuri the merger cannot resolve is worse than no PR.
                        #
                        # GUARDED for the same reason the filing itself is: the conflict report is the
                        # honest outcome and already complete, so a store that refuses the transfer must
                        # not turn "conflicted, here is the merge state" into a traceback. That would hit
                        # the no-write-grant contributor hardest — the persona this lane exists for.
                        try:
                            self._sync_out(transfer_concurrency)
                        except Exception as e:  # noqa: BLE001 — never lose the conflict report
                            res.pr_error = (f"closure sync to origin failed, so no PR was filed "
                                            f"({type(e).__name__}: {e})")
                            return res
                        self._file_pr(res, pr_filer, branch=branch,
                                      reason="conflicted", base_commit_kuri=remote_commit,
                                      committed_at=committed_at)
                    return res
                reconciled = True                                  # both histories now under our root
                # A merge MOVED the local tree onto origin's tip: our tree now genuinely descends from
                # `remote_root`, so the lineage base advances here (unlike after a bare fetch).
                self.origin.rebase_tree(remote_root)

            # our branch now descends from origin's tip: ship the closure OUT, then anchor PINNED to
            # the base. ONE-cascade rule (transfer half): a GCS origin gets a single PARALLEL rsync UP
            # of the local store dir (layout is byte-identical); a non-GCS origin (local / gateway /
            # tests) falls back to the delta-synced DFS — now BOUNDED-CONCURRENT (`transfer_concurrency`),
            # so a node-less operator (tier-2) pushing over the media gateway transfers blobs through a
            # worker pool instead of one authorize-write + PUT at a time (the unborn-origin first push is
            # the full copy). Either way this happens BEFORE the anchor, so a failed transfer aborts the
            # push and never anchors a root whose closure isn't durable.
            self._sync_out(transfer_concurrency)
            try:
                res = self.local_stack.anchor_book(self.origin.book_uuid, self.origin.channel_id,
                                                   signer=signer, committed_at=committed_at,
                                                   documents=self._documents(remote_root),
                                                   from_root=remote_root or "")
            except Exception as e:  # noqa: BLE001 — the anchor's ACQUIRE/CAS surfaces two DISTINCT races
                if _is_lock_contention(e):      # another writer HOLDS the lock — bounded transient (~1 block)
                    contended = True
                    if attempts < max_retries and contention_backoff:
                        self._sleep(contention_backoff)  # ride out the holder's block so the next loop can land
                    continue
                if _is_stale_base(e):           # the CAS base MOVED under us — merge + re-anchor next loop
                    contended = False
                    continue                    # no backoff: the holder already landed, reconcile immediately
                raise
            if res.landed:
                # THE COMMIT OBJECT MUST REACH ORIGIN TOO. `_sync_out` shipped the TREE closure before the
                # anchor; `anchor_book` then wrote the book-commit yObj into the LOCAL stack's store and
                # attested its kuri on chain as the channel's commit head — so origin held a chain head it
                # could not read. Without this, every full-clone push to a gateway origin raised
                # the index's `policy-head_linkage` integrity alarm ("head commit unreadable in the store")
                # and the book could not prove its own history. Shipped AFTER the anchor by
                # necessity (the object does not exist before it) and content-addressed, so a re-push is a
                # no-op; a failed write surfaces — an anchored head nobody can read is the worse outcome.
                self._ship_commit(res.commit_kuri)
                self.origin.known_root = self.book.root_kuri
                # Our root IS origin's root now — a true lineage base, and the NEWEST origin root we know.
                # A subsequent index observation of an EARLIER root is therefore a lagging index (→ we are
                # ahead), which is only decidable because the observation order is recorded.
                self.origin.rebase_tree(res.root_kuri or self.book.root_kuri)
                return PushResult("merged" if reconciled else "fast_forward",
                                  origin_root=res.root_kuri or self.book.root_kuri,
                                  commit_kuri=res.commit_kuri, reconciled=reconciled,
                                  attempts=attempts)
            contended = False                    # res.halted = the base moved (no exception), not contention
            # halted: another writer landed inside our window — loop (fetch → merge → re-anchor)
        # retries exhausted. Held off the lock by another writer → file a PR rather than keep contending.
        if contended and on_contention == "pr":
            res = PushResult("contended", origin_root=self._origin_root(),
                             commit_kuri=git.head(branch)["commit_kuri"],
                             reconciled=reconciled, attempts=attempts)
            if pr_filer is not None:
                # No sync needed: every attempt shipped the closure out BEFORE asking for the lock, so
                # the tip is already durable at origin. Filing is all that is left.
                self._file_pr(res, pr_filer, branch=branch, reason="contended",
                              base_commit_kuri=self._remote_head(branch, res.origin_root),
                              committed_at=committed_at)
            return res
        return PushResult("halted_exhausted", origin_root=self._origin_root(),
                          reconciled=reconciled, attempts=attempts)

    def push_fast_forward(self, *, signer: Any, committed_at: str, message: Optional[str] = None,
                          max_attempts: int = 3, contention_backoff: float = BLOCK_TIME_SECS,
                          transfer_concurrency: Optional[int] = None) -> PushResult:
        """Anchor the WHOLE fork root onto origin, but ONLY as a fast-forward of the base this worktree was
        built on. It never merges: when origin has moved since the clone/fetch (`known_root`), or moves
        inside the anchor window (the CAS refuses it), the result is `diverged`, and nothing is written.

        This is git's push contract, which `git-remote-mnem` needs and :meth:`push` deliberately does not
        give. `push` reconciles a moved origin by merging ONE branch, which is right for people editing a
        book and wrong for a git remote: a merged tree matches no git commit, and paths outside that branch
        (the remote's `/git/` refs) would be judged against a stale base. So the remote's rule is simpler
        and stricter: build every change on a fresh view of origin, anchor it pinned to that root, and on
        `diverged` start again from a fresh view.

        Outcomes: `fast_forward` (landed), `up_to_date` (the fork root IS origin's), `diverged` (origin
        moved; re-clone or fetch and rebuild), `contended` (another writer held the commit lock through
        every attempt — a bounded transient, retried after `contention_backoff`)."""
        from .kilai_types import commit_summary_from_message
        attempts = 0
        while attempts < max_attempts:
            attempts += 1
            remote_root = self._origin_root()
            if remote_root and remote_root == self.book.root_kuri:
                return PushResult("up_to_date", origin_root=remote_root, attempts=attempts)
            if (remote_root or None) != (self.origin.known_root or None):
                return PushResult("diverged", origin_root=remote_root, attempts=attempts)
            self._sync_out(transfer_concurrency)
            try:
                res = self.local_stack.anchor_book(self.origin.book_uuid, self.origin.channel_id,
                                                   signer=signer, committed_at=committed_at,
                                                   documents=self._documents(remote_root),
                                                   from_root=remote_root or "",
                                                   summary=commit_summary_from_message(message))
            except Exception as e:  # noqa: BLE001 — the anchor's ACQUIRE/CAS outcomes, classified below
                if _is_lock_contention(e):
                    if attempts < max_attempts and contention_backoff:
                        self._sleep(contention_backoff)
                    continue
                if _is_stale_base(e):
                    return PushResult("diverged", origin_root=self._origin_root(), attempts=attempts)
                raise
            if not res.landed:
                return PushResult("diverged", origin_root=self._origin_root(), attempts=attempts)
            self._ship_commit(res.commit_kuri)            # see `push`: the commit object must reach origin
            self.origin.known_root = self.book.root_kuri
            self.origin.rebase_tree(res.root_kuri or self.book.root_kuri)
            return PushResult("fast_forward", origin_root=res.root_kuri or self.book.root_kuri,
                              commit_kuri=res.commit_kuri, attempts=attempts)
        return PushResult("contended", origin_root=self._origin_root(), attempts=attempts)

    def _ship_commit(self, commit_kuri: Optional[str]) -> None:
        """Write the just-anchored book-commit yObj (cleartext, content-addressed) into ORIGIN's store —
        the one object `_sync_out` cannot carry, because the anchor creates it. See `push`."""
        from .store import ContentError
        if not commit_kuri:
            return
        store = self.local_stack.book_store(self.origin.book_uuid)
        remote_store = self.origin_stack.book_store(self.origin.book_uuid)
        if remote_store is store:
            return
        data = bytes(store.get(commit_kuri))
        put = remote_store.put(data)
        if put != commit_kuri:
            raise ContentError(f"origin stored the commit under {put}, not {commit_kuri}")

    def _sync_out(self, transfer_concurrency: Optional[int]) -> None:
        """Ship our closure into ORIGIN's store — the push-before-anchor half, extracted because the
        PR handoff needs it too (see `push`'s file-after-push note). ONE-cascade rule: a GCS origin
        gets a single PARALLEL rsync UP of the local store dir (the layout is byte-identical); a
        non-GCS origin (local / gateway / tests) falls back to the delta-synced DFS, bounded-concurrent
        so a node-less operator pushing over the media gateway transfers through a worker pool instead
        of one authorize-write + PUT at a time. Either way this runs BEFORE anything attests the root,
        so a failed transfer aborts rather than leaving an attested kuri that resolves to nothing."""
        store = self.local_stack.book_store(self.origin.book_uuid)
        remote_store = self.origin_stack.book_store(self.origin.book_uuid)
        if rsync_book(store, remote_store, direction="up"):
            return
        # A TIMEOUT mid-transfer RESUMES, bounded (env `MNEM_KILAI_SHIP_ATTEMPTS`, default 3; 1 = off).
        # Safe here and nowhere later: nothing has attested the root yet, the worktree's blobs were sealed
        # ONCE (so a re-run ships the same kuris), and `sync_tree` prunes every node origin already holds
        # and writes children before parents — so the next pass starts at the frontier, and a ship that
        # landed but timed out is skipped, not duplicated. An occasional stalled index mint would otherwise
        # fail a whole push; this is the retry `http_pool` deliberately does
        # not make (there, a retry doubles a stalled PUT's time to fail with no progress to keep).
        # Only a timeout is retried; the anchor never is (a timeout there may have LANDED — read the chain).
        attempts = ship_attempts()
        for attempt in range(1, attempts + 1):
            try:
                # `prior_root`: origin's last root we know of. Origin holding it means everything we
                # cloned is already there, so the transfer descends only into folders that changed —
                # without it a two-file push asked about every node in the book (a presence call per
                # node, slow on large books).
                sync_tree(store, remote_store, self.book.root_kuri,
                          home_book_uuid=self.origin.book_uuid,
                          concurrency=transfer_concurrency,   # None => sync_tree's resolved default
                          prior_root=self.origin.known_root)
                return
            except Exception as e:  # noqa: BLE001 — classified below; anything but a timeout re-raises
                if attempt == attempts or not is_timeout(e):
                    raise
                _log.warning("kilai: book %s: sync-out timed out (attempt %d/%d), resuming from the "
                             "frontier: %s", self.origin.book_uuid, attempt, attempts, e)

    def _file_pr(self, res: PushResult, pr_filer: Callable[..., tuple], *, branch: str,
                 reason: str, base_commit_kuri: Optional[str], committed_at: str) -> None:
        """Hand the push's VCS facts to the caller's filer and record the PR on `res`, IN PLACE.

        What goes in `params` is deliberately only what a merger cannot recompute: which branch, which
        tip to review, which base it was proposed against, and — on the conflicted lane — where the
        deferred `vcs_merge_state` sits. There is no `delta_summary`: a contributor's prose account of
        their own diff is a declaration, and a declaration never grants (the merger recomputes
        `diff_trees(base, tip)`, and a stored summary would be a second truth someone reads instead).

        A filer failure does NOT mask the push outcome. The push already happened — or already failed
        — and its result is the honest report; losing that report because the request book was
        unreachable would turn a recoverable "not landed, file a PR yourself" into a traceback about
        governance plumbing. So `pr_error` records why, and `kind` still says what became of the push."""
        head = self._gitbook().head(branch) or {}
        # THE LANE IS ALWAYS `bundle`, AND THE KEY IS `source_branch`, NOT `branch`. A push handoff happens
        # precisely BECAUSE the anchor did not land, so origin holds NO ref at this tip — not for a
        # conflicted merge, and not for a contended one. The commits live in origin's STORE (synced out,
        # unreferenced) and on this fork. `branch` would name a ref on the TARGET book, and a merger
        # following the documented procedure reads it as one: for a `push("main")` handoff that is
        # `diff("main", "main")` — empty — and `vcs_merge(main -> main)` — a no-op — after which the PR is
        # marked done and the contribution is silently gone. So the fork's branch name is informational
        # (`source_branch`), and `to_commit_kuri` is the authoritative pointer a merge must use.
        params = {"lane": "bundle", "reason": reason, "source_branch": branch,
                  "to_commit_kuri": head.get("commit_kuri") or res.commit_kuri}
        # The FORK ROOT, which is what makes the rest of the record resolvable. `merge_state_path` is a
        # path inside this fork's tree, so a merger navigating origin's ANCHORED root gets `NotInTree` —
        # the blob is durable at origin (the sync-out put it there) but reachable only through this root.
        # The tip's own closure needs it for the same reason. Omitting it was the unresolvable-pointer bug
        # fixed for the tip and left standing for the merge state.
        if self.book is not None and self.book.root_kuri:
            params["to_root_kuri"] = self.book.root_kuri
        if base_commit_kuri:
            params["base_commit_kuri"] = base_commit_kuri
        if res.merge_state_path:
            params["merge_state_path"] = res.merge_state_path
        if res.conflicts:
            paths = sorted({getattr(c, "path", str(c)) for c in res.conflicts})
            params["conflict_paths"] = paths[:64]
            if len(paths) > 64:
                # The TOTAL, named as the total. The first version called this field
                # `conflict_paths_truncated` while storing the total, so a reader summing "64 listed +
                # N truncated" over-counted — and a boolean-looking name holding an integer is the kind
                # of field people read without checking.
                params["conflict_paths_total"] = len(paths)
        try:
            number, path = pr_filer(target_book=self.origin.book_uuid, params=params,
                                    created_at=committed_at)
        except Exception as e:  # noqa: BLE001 — the caller's filer; never mask the push's own outcome
            res.pr_error = f"{type(e).__name__}: {e}"
            return
        res.pr_number, res.pr_path = number, path

    def _merge_origin(self, branch: str, remote_commit: str, *, author: dict, committed_at: str,
                      defer: bool):
        """Reconcile a moved origin INTO our branch: file origin's tip as a throwaway local ref
        (`rescue_branch` grafts the unfiled ancestor commit leaves in the same flip — its B#3b
        purpose), 3-way merge it into ours, then drop the throwaway ref. All local, chain-free."""
        git = self._gitbook()
        temp = f"origin-{branch}-{remote_commit.rsplit('/', 1)[-1][:8]}"
        git.rescue_branch(temp, remote_commit, updated_at=committed_at)
        try:
            return git.merge(temp, branch, author=author, committed_at=committed_at, defer=defer)
        finally:
            try:
                git.delete_branch(temp)
            except GitBookError:  # protected/already gone — the temp ref is best-effort cleanup
                pass

    def _documents(self, base_root: Optional[str]) -> list:
        """The anchor changelog: leaf deltas base→ours. Best-effort human log — the authoritative
        transition is the root CAS + the `changed` folders `anchor_book` computes."""
        if not base_root or not self.book.root_kuri:
            return []
        store = self.local_stack.book_store(self.origin.book_uuid)
        try:
            return [{"path": c.path, "change": c.change,
                     **({"kuri": c.to_kuri} if c.to_kuri else {})}
                    for c in diff_trees(store, base_root, self.book.root_kuri)]
        except Exception:  # noqa: BLE001 — a log-diff failure must never block a push
            return []


#: How many times one sealed object of a chunked file is offered to the store before the whole file fails.
CHUNK_WRITE_ATTEMPTS = 3


def _retryable_write(exc: BaseException) -> bool:
    """A failure a second offer of the SAME sealed bytes can cure: no answer (a timeout, a dropped or refused
    connection) or a server-side status (5xx, 429). A 4xx is the request itself being wrong and is not.
    Walked through causes, as the store wraps what the transport raised."""
    import urllib.error
    seen: set = set()
    todo = [exc]
    while todo:
        e = todo.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, urllib.error.HTTPError):
            return e.code >= 500 or e.code == 429
        if isinstance(e, (urllib.error.URLError, TimeoutError, ConnectionError)):
            return True
        todo.extend(x for x in (e.__cause__, e.__context__, getattr(e, "reason", None))
                    if isinstance(x, BaseException))
    return False


def _put_sealed(self, seal: Callable[[Any], bytes], *, attempts: Optional[int] = None,
                pause: Callable[[float], None] = time.sleep) -> str:
    """Seal ONCE (`seal(book)`), then store it in its own staged-write block, offering the same bytes again on
    a retryable failure. A large file is ~2,000 such writes; one stalled or dropped request among them used to
    throw the whole file away (a 60 s read timeout on one chunk could end a multi-gigabyte save). The object is
    content-addressed, so a second offer of the same bytes lands at the same address:
    harmless if the first one landed after all."""
    tries = int(attempts if attempts is not None else CHUNK_WRITE_ATTEMPTS)
    sealed: Optional[bytes] = None
    for attempt in range(tries):
        try:
            with self.staged_writes() as book:
                if sealed is None:
                    sealed = seal(book)
                return book.archiver.store.put(sealed)
        except Exception as e:  # noqa: BLE001 — decided by `_retryable_write`
            if attempt + 1 >= tries or not _retryable_write(e):
                raise
            _log.warning("a sealed object did not land (%s); offering it again (%d of %d)",
                        type(e).__name__, attempt + 2, tries)
            pause(min(2.0 ** attempt, 8.0))
    raise AssertionError("unreachable")


def _resume_prefix(self, resume, pieces, size_each: int, h, observe) -> tuple:
    """`put_stream(resume=...)`: read the chunks the progress already holds, for the hash and `observe` only.
    Returns `(file_id, kuris, plaintext bytes)`. Refuses progress made with another chunk size, a file shorter
    than it, or one whose last chunk is not at origin (`chunked.ChunkedError`)."""
    from . import chunked

    if not isinstance(resume, chunked.SealProgress):
        raise chunked.ChunkedError("resume is a chunked.SealProgress")
    if resume.chunk_size != size_each:
        raise chunked.ChunkedError(f"this progress was sealed in chunks of {resume.chunk_size} bytes, "
                                   f"not {size_each}")
    if resume.kuris:
        with self.staged_writes() as book:
            for kuri in {resume.kuris[0], resume.kuris[-1]}:      # the oldest (a reaper takes it first), the newest
                if not _at_origin(book.archiver.store, kuri):
                    raise chunked.ChunkedError("a chunk this progress names is not at origin")
    total = 0
    for i in range(len(resume.kuris)):
        piece = next(pieces, None)
        if piece is None or len(piece) != size_each:
            raise chunked.ChunkedError(f"the file ends before the {len(resume.kuris)} full chunks this "
                                       f"progress holds (at chunk {i})")
        if observe is not None:
            observe(piece)
        h.update(piece)
        total += len(piece)
    return resume.file_id, list(resume.kuris), total


def _at_origin(store, kuri: str) -> bool:
    """Is `kuri` in the store of record? A shallow worktree's store answers presence from its local cache
    first (`CachingProxyBackend.exists`), which can still hold an object origin has lost — ask origin."""
    origin = getattr(getattr(store, "backend", None), "origin", None)
    return bool(origin.exists(kuri)) if origin is not None else bool(store.has(kuri))


def _put_chunks_in_flight(self, pieces, size_each: int, file_id: str, h, observe, n: int, *,
                          kuris: Optional[list] = None, total: int = 0,
                          ceiling: Optional[Callable[[int], None]] = None,
                          landed: Optional[Callable[[list, bool], None]] = None) -> tuple:
    """`put_stream`'s loop with `n` chunks sealed and written at once (see its docstring), over `pieces` (an
    iterator of plaintext chunks), continuing after `kuris` (a resumed seal's). `ceiling(count)` raises when a
    bounded file outgrows its chunk count; `landed(kuris)` sees the list every time a chunk joins it — only
    ever a chunk durable at origin, in order. Returns `(chunk kuris in chunk order, plaintext bytes)`."""
    from collections import deque
    from concurrent.futures import ThreadPoolExecutor

    from . import chunked

    def seal_and_write(piece: bytes, index: int) -> str:
        return _put_sealed(self, lambda book: chunked.seal_chunk(piece, self.key, channel_id=book.channel_id,
                                                                 file_id=file_id, index=index))

    kuris = list(kuris or [])
    waiting: deque = deque()                  # (future, whether its chunk is full), in chunk order

    def join(item: tuple) -> None:
        future, full = item
        kuris.append(future.result())
        if landed is not None:
            landed(kuris, full)
    with ThreadPoolExecutor(max_workers=n, thread_name_prefix="put-stream") as pool:
        try:
            for piece in pieces:
                if ceiling is not None:
                    ceiling(len(kuris) + len(waiting))
                if observe is not None:
                    observe(piece)
                h.update(piece)
                total += len(piece)
                for f, _full in waiting:           # a write that already failed stops the reading now
                    if f.done() and f.exception() is not None:
                        raise f.exception()
                if len(waiting) >= n:          # never more than n ahead of the oldest unfinished write
                    join(waiting.popleft())
                waiting.append((pool.submit(seal_and_write, piece, len(kuris) + len(waiting)),
                                len(piece) == size_each))
                del piece
            while waiting:
                join(waiting.popleft())
        except BaseException:
            for f, _full in waiting:
                f.cancel()                    # not started: never runs. Running: finishes; the pool waits
            raise
    return kuris, total
