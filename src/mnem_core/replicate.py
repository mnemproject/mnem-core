"""Replication + completeness (storage sync) — copy a book's content between storage nodes (local / LAN /
cloud) with the ASSURANCE that nothing is missing, so it can live OFFLINE for the long term.

Content is content-addressed (blake3 kuris), which makes the two guarantees clean:
- **Integrity is automatic** — every read re-hashes (`ContentStore.get` rejects a tampered/substituted
  blob), so a copy can never silently corrupt, and an already-present kuri is a safe skip (idempotent).
- **Completeness is a SET question** — "is every kuri the book references present here?" The authoritative
  manifest for the CURRENT state is the transitive closure of the `root_kuri` (the folder yObjs + the leaf
  blobs) — a TREE WALK, not the channel's arikuri set (intermediate folder yObjs are not arikuris). For
  FULL HISTORY, add every commit yObj + each past root's closure (walk the commit chain).

Two copy strategies (the operator's two ways):
  - **by root_kuri (+ commits)** — walk the tree from the root; gets the folder structure too, so the
    destination can SERVE without re-cascading; delta-friendly via the commit chain. The default.
  - **by arikuri** — the channel's whole arikuri set (every leaf/commit/root ever filed); simple +
    chain-authoritative, but misses intermediate folder yObjs — combine with a root walk to serve.

Safe migrate (move, not copy) lives in `migrate.py` and builds on this: copy -> VERIFY the destination is
complete + intact -> only THEN delete from the source. The same `copy_missing(src, dest)` runs either
direction.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import logging
import os
import threading
from dataclasses import dataclass

from .commit import walk_commit_chain
from .kilai_types import VCS_COMMIT_YTYPE
from .navigate import leaf_source
from .store import ContentError, ContentIntegrityError, ContentMissing, ContentStore
from .tree import LIST_YTYPE

log = logging.getLogger(__name__)


def _as_yobj(data: bytes) -> dict | None:
    """Parse the cleartext yObj (folder or leaf metadata) out of a node's bytes, or None if the bytes
    aren't a yObj (a SEALED content blob — encrypted media — is opaque here, so it returns None and is
    treated as a terminal leaf blob)."""
    try:
        obj = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _folder_child_kuris(data: bytes) -> list[str] | None:
    """Parse a folder yObj's child kuris straight from its bytes (no store round-trip). Returns None if
    the bytes aren't a folder list yObj (i.e. a leaf blob)."""
    obj = _as_yobj(data)
    if obj is None or obj.get("ytype") != LIST_YTYPE:
        return None
    return [it["kuri"] for it in obj.get("items", []) if it.get("kuri")]


def _native_content_kuri(obj: dict | None, home_book_uuid: str) -> str | None:
    """The sealed content blob a leaf yObj points at via `source.ypath` — IFF the ypath names
    `home_book_uuid` (a NATIVE leaf, bytes owned by this book). None for a folder, a shortcut (ypath names
    another book — those bytes live in the content book it points at), or a yObj with no source. This is the
    link the tree walk must follow: in the ingest model the leaf→bytes edge is `source.ypath` (a string),
    NOT a Merkle child, so the sealed media is invisible to a structure-only walk.

    The parse is `navigate.leaf_source` (the one leaf-to-content rule); this is only the walk's POLICY
    over it — a shortcut or an unparseable ypath is "no native blob to follow", never an error."""
    try:
        src = leaf_source(obj)
    except ValueError:
        return None
    return src[1] if src is not None and src[0] == home_book_uuid else None


def _vcs_tree_kuri(obj: dict | None) -> str | None:
    """A kilai `vcs_commit` leaf's vtree root — the OTHER string edge a structure walk must follow
    (the vcs_closure rule): `tree_kuri` crosses the Merkle boundary exactly like
    `source.ypath`, so without this hop a replica silently drops every branch/historical snapshot
    tree. None for anything that isn't a vcs_commit yObj. Keyless — vcs leaves are cleartext."""
    if not obj or obj.get("ytype") != VCS_COMMIT_YTYPE:
        return None
    return obj.get("tree_kuri")


def tree_closure(store: ContentStore, root_kuri: str, *, home_book_uuid: str | None = None,
                 _blobs: set | None = None) -> set[str]:
    """Every kuri reachable from `root_kuri`: the root + all folder yObjs (the structure) + all leaf
    blobs — and, on a kilai repo book, every filed `vcs_commit` leaf's vtree closure (the §10 rule;
    `parents[]` links are satisfied by the filed commit leaves, which are ordinary tree leaves here).
    This is the complete set needed to SERVE the book at this root. Raises `ContentError` if the
    source is itself missing a referenced kuri (a real integrity problem, not a normal outcome).

    `_blobs` (optional, with `home_book_uuid`): a set into which each visited leaf's native sealed
    `source.ypath` blob is accumulated DURING this one walk — so `manifest()` needn't re-read every
    structural yObj a second time to find the media. It is kept SEPARATE from the returned structure
    set, so the return value is byte-identical whether or not it is passed (all existing callers, which
    pass neither, get the exact same structure-only set). Accumulating `_native_content_kuri` over every
    visited kuri is by construction equal to `_native_blobs(returned_set, home_book_uuid)`."""
    seen: set[str] = set()
    stack = [root_kuri]
    while stack:
        kuri = stack.pop()
        if kuri in seen:
            continue
        seen.add(kuri)
        obj = _as_yobj(store.get(kuri))
        if obj is not None and obj.get("ytype") == LIST_YTYPE:   # a folder -> recurse into children
            stack.extend(it["kuri"] for it in obj.get("items", []) if it.get("kuri"))
        else:
            vtree = _vcs_tree_kuri(obj)      # a vcs_commit leaf -> follow its snapshot tree
            if vtree:
                stack.append(vtree)
            # else: a sealed blob / plain leaf yObj -> terminal, already counted
        if _blobs is not None and home_book_uuid is not None:    # fold in the native blob for THIS node
            ck = _native_content_kuri(obj, home_book_uuid)       # None for folders/blobs/vcs-commit leaves
            if ck:
                _blobs.add(ck)
    return seen


def history_closure(store: ContentStore, head_commit_kuri: str, *, home_book_uuid: str | None = None,
                    _blobs: set | None = None) -> set[str]:
    """Every kuri in the FULL HISTORY reachable from the commit head: each commit yObj + the complete
    tree closure of the root it produced. Content-addressing dedups the overlap between versions.
    `_blobs`/`home_book_uuid` thread through to `tree_closure` (see there) so a content-aware manifest
    collects native media in ONE walk; the returned structure set is unchanged."""
    kuris: set[str] = set()
    for commit_kuri, commit in walk_commit_chain(store, head_commit_kuri):
        kuris.add(commit_kuri)
        root = commit.get("root_kuri")
        if root:
            kuris |= tree_closure(store, root, home_book_uuid=home_book_uuid, _blobs=_blobs)
    return kuris


# How many kuris one negotiation covers. The index refuses a larger batch outright (its own MAX_BATCH_KURIS
# is 128), and the client-side seams chunk to it too — so this is the planning-side pacing, not the ceiling.
NEGOTIATE_CHUNK = 128

# THE TRANSFER CONCURRENCY DEFAULT — one definition, for every direction.
#
# `sync_tree` used to default to `concurrency=1` (the serial DFS) and leave the worker pool as an opt-in.
# That default was a trap: a caller gets the slow path by NOT thinking about concurrency, and callers
# demonstrably do not think about it — the push opted in and the fetch never did, in the SAME file, for the
# same transfer in opposite directions, while a deep clone of a codebook over the media gateway moved ~935
# blobs in an hour one round-trip at a time. So the pool is what a caller gets for free, and the serial walk
# is the explicit ask (`concurrency=1`) for the callers that genuinely want it — see `sync_tree`.
DEFAULT_SYNC_CONCURRENCY = 8
SYNC_CONCURRENCY_ENV = "MNEM_SYNC_CONCURRENCY"
# The knob's former, push-only name. Honoured so a deployment that already tuned its gateway pushes keeps
# its setting; the name is a lie on the IN direction, which is why the primary knob is direction-neutral.
LEGACY_SYNC_CONCURRENCY_ENV = "MNEM_PUSH_CONCURRENCY"


def resolve_concurrency(explicit: int | None = None) -> int:
    """The transfer concurrency to use, by an EXPLICIT precedence: the caller's argument, else the
    environment (`MNEM_SYNC_CONCURRENCY`, then the legacy `MNEM_PUSH_CONCURRENCY`), else
    `DEFAULT_SYNC_CONCURRENCY`. An unparseable / out-of-range env value falls back to the default rather
    than failing the transfer — a typo'd knob must never break a push that would otherwise land. An
    explicit argument is NOT rescued that way: a caller passing a bad value is a bug, and `sync_tree`
    raises."""
    if explicit is not None:
        return explicit
    for name in (SYNC_CONCURRENCY_ENV, LEGACY_SYNC_CONCURRENCY_ENV):
        raw = os.environ.get(name)
        if raw is None:
            continue
        try:
            v = int(raw)
        except ValueError:
            continue
        if v >= 1:
            return v
    return DEFAULT_SYNC_CONCURRENCY


def concurrency_for_delta(dest: ContentStore, prior_root: str | None) -> int | None:
    """What a DELTA-DRIVEN caller (one that syncs a book it already holds an earlier root of) should pass
    as `sync_tree`'s `concurrency`: `1` when `dest` already holds `prior_root`, else `None` (take the
    parallel default).

    The asymmetry is real, not caution. The serial walk prunes an already-present node WITHOUT reading it
    from `src` — content-addressing makes one `dest.has()` stand for the whole subtree — so an incremental
    sync of a big book costs O(delta). The parallel coordinator's `plan` has no such short-circuit unless
    it is given `prior_root` (a push, whose `src` holds the prior tree): otherwise it reads EVERY structural
    node from `src` and prunes per node inside the workers, so the same incremental sync costs O(total)
    source reads. When `src` is a network store (a fetch over the media gateway) that
    turns a seconds-long delta into a full-tree crawl. Holding `prior_root` is the caller's evidence that
    there is a large present subtree to prune against; holding nothing (a clone, a first follow, an unborn
    destination) means there is nothing to prune and the pool is the whole win."""
    return 1 if (prior_root and dest.has(prior_root)) else None


def _negotiate(dest, kuris) -> frozenset:
    """Ask `dest` — in ONE call, if it can answer at all — which of `kuris` it ALREADY HOLDS, then
    pre-authorize the WRITES for the rest in one more. Returns the present subset.

    Two costs collapse here, in the order that matters. The dominant one is presence: a gateway-backed
    destination has no HEAD route, so `has()` probes by GETting the whole object and a push to a mostly
    up-to-date destination downloads the entire book to learn it need not send it. The second is
    authorization: every blob paid a full per-book gate verification of its own.

    BEST-EFFORT, both halves. A store without the seams answers nothing and every `has()`/`write` behaves
    exactly as before — the negotiation is an optimization, and a push that started failing because an
    optimization was unavailable would be a worse bug than the slowness it fixes."""
    try:
        present = dest.prefetch_presence(kuris) if hasattr(dest, "prefetch_presence") else frozenset()
    except Exception:  # noqa: BLE001 — unknown, not "absent": `has()` then probes per object as before
        present = frozenset()
    if hasattr(dest, "prefetch_write"):
        try:
            # The push writes each object itself, and a gateway destination puts it on the BOOK write grant
            # first — so it signs per-object URLs only when that grant is unusable.
            dest.prefetch_write([k for k in kuris if k not in present], skip_if_book_grant=True)
        except TypeError:   # a destination whose prefetch_write predates the keyword
            try:
                dest.prefetch_write([k for k in kuris if k not in present])
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001 — fall back to per-object `/authorize-write`, the same gate
            pass
    return frozenset(present)


def copy_missing(src: ContentStore, dest: ContentStore, kuris,
                 *, expectations: dict | None = None) -> list[str]:
    """Copy each kuri absent from `dest`, src -> dest. The read is integrity-verified at the source and
    the write re-hashes at the destination; a content mismatch raises. Already-present kuris are skipped
    (idempotent). Returns the kuris actually copied.

    `expectations` (optional): a dict this pass FILLS with `kuri → {size, crc32c|None}` for every
    kuri it pushed — the values "recorded at push" that `verify_present_meta` compares against the
    destination's HEAD metadata (the presence gate's cheap-correctness upgrade, no remote byte reads)."""
    copied: list[str] = []
    kuris = list(kuris)
    # NEGOTIATE FIRST: one "which of these do you already hold?" instead of a `has()` per kuri — which on a
    # gateway-backed destination is a full object DOWNLOAD each, since it has no HEAD route. Best-effort:
    # an answer it cannot give leaves `has()` exactly as it was. Then pre-authorize the writes for the rest
    # (one gate verification for the whole push instead of one per blob). Both are no-ops on a local store.
    _negotiate(dest, kuris)
    for kuri in kuris:
        if dest.has(kuri):
            continue
        data = src.get(kuri)            # integrity-verified read from the source
        stored = dest.put(data)         # re-hash + write at the destination
        if stored != kuri:
            raise ContentError(f"replication mismatch: {kuri} stored as {stored}")
        if expectations is not None:
            from .cloud_store import crc32c_b64  # noqa: PLC0415 — lazy: pure-local callers skip it
            expectations[kuri] = {"size": len(data), "crc32c": crc32c_b64(data)}
        copied.append(kuri)
    return copied


def verify_present(store: ContentStore, kuris) -> set[str]:
    """The kuris NOT recoverable from `store` — absent OR failing integrity. An EMPTY set is the
    assurance: every expected blob is present + intact (no files missing). NOTE: this READS every blob
    (a full integrity pass) — on a remote store that is O(closure) downloads; the pre-CAS write gate
    uses `verify_present_meta` instead (HEAD-shaped, metadata-only)."""
    missing: set[str] = set()
    for kuri in kuris:
        try:
            store.get(kuri)             # raises ContentError if absent or tampered
        except ContentError:
            missing.add(kuri)
    return missing


def verify_present_meta(store: ContentStore, kuris, *, expectations: dict | None = None) -> set[str]:
    """The PRESENCE GATE check, metadata-only: does the store durably HOLD every kuri — existence
    via a HEAD (`backend.stat`), plus, for kuris with recorded push `expectations`
    (`{size, crc32c|None}`), a size and stored-crc32c comparison that upgrades presence to cheap
    correctness (catches a pre-occupied name) with NO byte reads. Returns the kuris missing or
    mismatched (empty = gate passes).

    Scope honesty: this answers DURABILITY — "does the store hold the object the root is
    about to attest". The kuri↔bytes binding is enforced trustlessly at every read (verify-on-read);
    it is deliberately not re-proven here. A backend without `stat` (local dir, HTTP gateway) falls
    back to its exists check per kuri."""
    bad: set[str] = set()
    backend = getattr(store, "backend", None)
    stat = getattr(backend, "stat", None)
    for kuri in kuris:
        if not callable(stat):
            if not store.has(kuri):
                bad.add(kuri)
            continue
        meta = stat(kuri)
        if meta is None:
            bad.add(kuri)
            continue
        want = (expectations or {}).get(kuri)
        if not want:
            continue                                    # present; nothing recorded to compare against
        if meta.get("size") is not None and int(meta["size"]) != int(want["size"]):
            bad.add(kuri)
            continue
        if want.get("crc32c") and meta.get("crc32c") and meta["crc32c"] != want["crc32c"]:
            bad.add(kuri)                               # a pre-occupied name — the §3 alarm class
    return bad


@dataclass(frozen=True)
class ReplicationReport:
    """The outcome of a replication: how many kuris were expected, how many were copied this pass, and
    which (if any) are STILL missing at the destination. `missing == []` is the completeness assurance."""

    expected: int
    copied: int
    missing: list[str]

    @property
    def complete(self) -> bool:
        return not self.missing


def _native_blobs(src: ContentStore, structure: set[str], home_book_uuid: str) -> set[str]:
    """Each native leaf's sealed `source.ypath` content blob, for every yObj in `structure`. The step that
    pulls the actual media into the manifest (the leaf→bytes link is a string, not a tree child)."""
    blobs: set[str] = set()
    for kuri in structure:
        try:
            ck = _native_content_kuri(_as_yobj(src.get(kuri)), home_book_uuid)
        except ContentError:
            continue
        if ck:
            blobs.add(ck)
    return blobs


def manifest(src: ContentStore, *, root_kuri: str | None = None, history_head: str | None = None,
             arikuris=None, home_book_uuid: str | None = None) -> set[str]:
    """The set of kuris that constitute the book — the completeness manifest. Built from whatever's given:
    `root_kuri` (current-state tree closure — the default), `history_head` (full commit history), and/or
    `arikuris` (an explicit chain-authoritative set). At least one is required.

    Pass `home_book_uuid` for a CONTENT book so the manifest is **content-aware** — it ALSO includes each
    native leaf's sealed `source.ypath` blob (the actual media). WITHOUT it the manifest is structure-only
    (folders + leaf metadata yObjs) and a 'complete' replica would silently omit the bytes — the
    530 MB → 23 KB trap. Omit it only for an index book of shortcuts (whose bytes live elsewhere). NOTE:
    this materializes the whole set (O(N) kuris + O(N) reads) — for a large book prefer `sync_tree`."""
    kuris: set[str] = set()
    blobs: set[str] = set()   # native media, collected DURING the tree/history walk (no second read pass)
    if root_kuri:
        kuris |= tree_closure(src, root_kuri, home_book_uuid=home_book_uuid, _blobs=blobs)
    if history_head:
        kuris |= history_closure(src, history_head, home_book_uuid=home_book_uuid, _blobs=blobs)
    walked = set(kuris)       # everything the walks visited (their native blobs are already in `blobs`)
    if arikuris:
        kuris |= set(arikuris)
    if not kuris:
        raise ValueError("empty manifest — pass root_kuri, history_head, and/or arikuris")
    if home_book_uuid is not None:
        kuris |= blobs
        # only the arikuris the walk did NOT visit still need a native-blob read — the walked kuris'
        # blobs are already in `blobs`. (walked-blobs ∪ residue-blobs == _native_blobs(all), the old set.)
        kuris |= _native_blobs(src, set(arikuris or ()) - walked, home_book_uuid)
    return kuris


def replicate(src: ContentStore, dest: ContentStore, *, root_kuri: str | None = None,
              history_head: str | None = None, arikuris=None,
              home_book_uuid: str | None = None) -> ReplicationReport:
    """Replicate a book's content src -> dest and VERIFY the destination is complete (no files missing).
    Pass `home_book_uuid` (a CONTENT book) so completeness includes the sealed media blobs, not just the
    tree — `missing == []` then means the CONTENT is complete, not merely the structure.

    Simple + thorough, but O(N) every call (materializes the whole manifest, checks every kuri) — use it
    for a one-time full copy or an explicit deep verify. For CONTINUOUS / large-book sync use `sync_tree`,
    which is O(delta) and content-aware in one streaming pass."""
    kuris = manifest(src, root_kuri=root_kuri, history_head=history_head, arikuris=arikuris,
                     home_book_uuid=home_book_uuid)
    copied = copy_missing(src, dest, kuris)
    missing = verify_present(dest, kuris)
    return ReplicationReport(expected=len(kuris), copied=len(copied), missing=sorted(missing))


class _SourceMissing(ContentError):
    """`sync_tree`'s serial walk could not read a kuri from its SOURCE. A `ContentError`, so every caller
    that caught the old error still does; the attested pass catches this one narrowly — a destination-side
    mismatch is NOT it and still raises. `kuri` names the node actually missing, which for an attested
    folder can be a child several levels below the attested kuri."""

    def __init__(self, kuri: str, message: str):
        super().__init__(message)
        self.kuri = kuri


# The statuses a remote source answers for "no such object". `ContentStore.get` translates only a
# backend's FileNotFoundError/KeyError and propagates everything else VERBATIM by design, and
# `HttpGatewayBackend.read` re-raises urllib's HTTPError — so a gateway miss reaches the walk as an
# HTTPError(404), not a ContentError. Only these codes are absence; a 403 or a 5xx is a real failure.
_ABSENT_STATUS = frozenset({404, 410})


def _valid_attested(kuri) -> bool:
    """Is a chain-supplied arikuri a well-formed content address — `<scheme>://<lowercase hex>`? Anyone
    seated on a shared channel can file an arikuri, so the set is UNTRUSTED input: a malformed entry made
    `dest.has()` raise (aborting the book), and a path-shaped one (`x://../../etc/hosts`) reached
    `LocalDirBackend._path` as a filesystem path — an existence oracle outside the store root. Filtered
    BEFORE any `has()`/`get()`, with the same rule the media server's `Kuri::parse` applies."""
    if not isinstance(kuri, str):
        return False
    from .gateway_backend import _is_content_address   # noqa: PLC0415 — lazy: gateway → transport → push → here
    return _is_content_address(kuri)


@dataclass(frozen=True)
class SyncReport:
    """A Merkle-pruned sync. `folders`/`leaves`/`blobs` = nodes newly written this pass by kind (`blobs` =
    the sealed media), `bytes` = blob bytes moved, `pruned` = nodes skipped because already present (the
    Merkle short-circuit AND the resume primitive). A clean finish == the destination holds the full
    CONTENT closure, computed in O(delta) not O(total)."""

    folders: int
    leaves: int
    blobs: int
    bytes: int
    pruned: int
    # ATTESTED kuris (`sync_tree(arikuris=...)` / `sync_attested`) the SOURCE could not produce — absent or
    # failing integrity there; for an attested folder, the node actually missing below it. Reported (and
    # logged at WARNING), never copied, and they do not fail the sync: the source cannot give what it does
    # not hold, and refusing would stop the tree replicating too. Non-empty is a source integrity finding.
    unavailable: tuple = ()
    # Attested entries that are not well-formed content addresses (`_valid_attested`) — skipped unread.
    invalid: tuple = ()
    # Why the attested pass did NOT run on this sync (`list_attested`'s reason: no listing on this client,
    # the read raised, or the set does not cover the anchored root). "" when it ran or was not asked for.
    attested_error: str = ""
    # Records whose by-address media was NOT followed (`kilai.copy_record_media`), each as
    # "<path> (<kuri>): <why>" — a record that does not parse, an edge that is not a content address, an
    # edge naming another book. Reported and logged, never raised: one odd record must not fail a clone.
    skipped: tuple = ()

    @property
    def copied(self) -> int:
        return self.folders + self.leaves + self.blobs

    def plus(self, other: "SyncReport") -> "SyncReport":
        """Two passes' counts as one report (the attested pass + the tree sync)."""
        return SyncReport(self.folders + other.folders, self.leaves + other.leaves,
                          self.blobs + other.blobs, self.bytes + other.bytes, self.pruned + other.pruned,
                          tuple(dict.fromkeys((*self.unavailable, *other.unavailable))),
                          tuple(dict.fromkeys((*self.invalid, *other.invalid))),
                          self.attested_error or other.attested_error,
                          tuple(dict.fromkeys((*self.skipped, *other.skipped))))


def _serial_walker(src: ContentStore, dest: ContentStore, *, home_book_uuid: str | None, done: set,
                   c: dict, on_progress, on_subtree_done, source_miss_is_absent: bool = False):
    """The serial, Merkle-pruned, child-first walk (`sync_tree(concurrency=1)`), as a function of one kuri,
    sharing the counters `c` and the `done` frontier with its caller. `source_miss_is_absent` makes a
    remote source's 404/410 a `_SourceMissing` (the attested pass); off, the walk raises whatever the
    source raised, exactly as it always did."""

    def _report() -> None:
        if on_progress is not None:
            on_progress(SyncReport(c["folders"], c["leaves"], c["blobs"], c["bytes"], c["pruned"]))

    def _read(kuri: str) -> bytes:
        try:
            return src.get(kuri)                # integrity-verified read
        except (ContentMissing, ContentIntegrityError) as e:
            raise _SourceMissing(kuri, str(e)) from e   # still a ContentError for every existing caller
        except Exception as e:  # noqa: BLE001 — re-raised unless it is a remote "no such object"
            # Any OTHER ContentError (an authorize-request refusal: 403, a double 421, a 5xx) is a failure
            # to READ, never absence — it raises, exactly as it always did for a non-attested walk.
            if source_miss_is_absent and getattr(e, "code", None) in _ABSENT_STATUS:
                raise _SourceMissing(kuri, f"source has no {kuri} (HTTP {e.code})") from e
            raise

    def walk(kuri: str) -> None:
        if kuri in done or dest.has(kuri):
            c["pruned"] += 1                    # PRUNE: a recorded tip, or already present -> subtree present
            return
        data = _read(kuri)                      # missing -> fetch (integrity-verified read)
        obj = _as_yobj(data)
        if obj is not None and obj.get("ytype") == LIST_YTYPE:
            for it in obj.get("items", []):     # a folder: recurse into children FIRST (bottom-up)
                if it.get("kuri"):
                    walk(it["kuri"])
            kind = "folders"
        else:
            vtree = _vcs_tree_kuri(obj)
            if vtree:
                walk(vtree)                     # §10: a commit leaf's whole vtree ports BEFORE the leaf,
                #                                 so a present commit always implies its snapshot present
                #                                 (the prune/resume invariant extends to the DAG)
            # "blobs" = strictly an opaque sealed blob (bytes that failed yObj parse — `_as_yobj` → None);
            # every parsed non-folder yObj is a "leaf". A cleartext vcs_commit/ref/tag/merge_state leaf has
            # no `source`, but it is NOT sealed media — counting it as a blob inflated SyncReport.blobs/bytes.
            kind = "blobs" if obj is None else "leaves"
            if home_book_uuid is not None and kind == "leaves":
                ck = _native_content_kuri(obj, home_book_uuid)
                if ck:
                    # LATENT: this walk is not manifest-aware. A cleartext (or public-book) leaf naming a
                    # CHUNKED blob would land the manifest here WITHOUT its chunks, and the present
                    # manifest would then be pruned by every later pass. Sealed records are expanded by
                    # `kilai.copy_record_media`; a cleartext writer of chunked media needs the same.
                    walk(ck)                    # port the sealed BLOB before its leaf yObj (child-first)
            if kind == "blobs":
                c["bytes"] += len(data)
        stored = dest.put(data)                 # write AFTER its subtree/blob -> invariant preserved
        if stored != kuri:
            raise ContentError(f"sync mismatch: {kuri} stored as {stored}")
        c[kind] += 1
        if kind == "folders" and on_subtree_done is not None:
            on_subtree_done(kuri)               # this folder's whole subtree+bytes are now copied (a tip)
        _report()

    return walk


def _attested_pass(walk, dest: ContentStore, arikuris, *, exclude=(), book: str | None = None):
    """Walk every well-formed attested kuri (bar `exclude`) the destination lacks — ONE batched presence
    negotiation first when `dest` offers it, then the pruned child-first walk per kuri. Returns
    `(unavailable, invalid)`, each logged at WARNING with the book."""
    skip = set(exclude)
    attested: list = []
    invalid: list = []
    arikuris = list(arikuris)
    for k in dict.fromkeys(k for k in arikuris if isinstance(k, str)):
        if not k or k in skip:
            continue
        (attested if _valid_attested(k) else invalid).append(k)
    invalid.extend(repr(k) for k in arikuris if not isinstance(k, str))
    unavailable: list = []
    _negotiate(dest, attested)                  # ONE "which do you hold?" when dest can answer it
    try:
        for kuri in attested:
            try:
                walk(kuri)                      # present -> one prune; missing -> child-first copy
            except _SourceMissing as e:         # the source does not hold it: report, never block the tree
                if e.kuri not in unavailable:
                    unavailable.append(e.kuri)
                    where = "" if e.kuri == kuri else f" (below attested {kuri})"
                    log.warning("replicate: book %s: attested kuri %s unavailable at the source%s: %s",
                                book or "?", e.kuri, where, e)
    finally:
        if hasattr(dest, "clear_presence"):
            dest.clear_presence()               # a negotiated "present" is an assertion; never outlive the pass
    for k in invalid:
        log.warning("replicate: book %s: skipped a malformed attested kuri %r (not a content address)",
                    book or "?", k)
    return tuple(unavailable), tuple(invalid)


def sync_attested(src: ContentStore, dest: ContentStore, arikuris, *, home_book_uuid: str | None = None,
                  exclude=(), book: str | None = None, on_progress=None) -> SyncReport:
    """The attested pass ALONE: copy every chain-attested kuri `dest` lacks, child-first (see `sync_tree`'s
    `arikuris`). The one-shot BACKFILL for a replica whose root is already present — the root watermark
    skips a sync, so a replica made before attested copying existed never heals by itself — and the
    media half of a full archive copy (`preservation.replicate_book`, `Stack.replicate_book`, a kilai
    clone). O(arikuris) presence checks (batched when `dest` can), O(missing) copies."""
    c = {"folders": 0, "leaves": 0, "blobs": 0, "bytes": 0, "pruned": 0}
    walk = _serial_walker(src, dest, home_book_uuid=home_book_uuid, done=set(), c=c,
                          on_progress=on_progress, on_subtree_done=None, source_miss_is_absent=True)
    unavailable, invalid = _attested_pass(walk, dest, arikuris or (), exclude=exclude,
                                          book=book or home_book_uuid)
    return SyncReport(c["folders"], c["leaves"], c["blobs"], c["bytes"], c["pruned"], unavailable, invalid)


def attested_coverage_error(arikuris, root_kuri: str | None) -> str | None:
    """Why `arikuris` cannot be trusted as THIS book's attested set, or None when it can.

    A listing that SUCCEEDS can still be wrong: a stub client returns `[]` (the shape in `ops/book.py`,
    `ops/canvas-site-entrypoint.py`, `ops/serve-mnem-site.py`), and an operator juggling an inventory and
    a content channel can pass the wrong `channel_id`. Either way every attested kuri is vacuously
    "verified" and an archive or a move fails OPEN. The anchored root is ALWAYS an arikuri of its own
    channel (the anchor files it), so its absence is the check that rejects both."""
    if arikuris is None or not root_kuri:
        return None
    if root_kuri not in set(k for k in arikuris if isinstance(k, str)):
        n = len(list(arikuris))
        return (f"the attested set ({n} kuri(s)) does not include the book's anchored root {root_kuri} — "
                f"an empty listing or the wrong channel_id, so it is not this book's set")
    return None


def unattested_media_reason(chain, channel_id: int) -> str | None:
    """Why this channel's attested set CANNOT vouch for a content book's media, or None when it can (or
    the client cannot say). A Minimal ("thin") channel attests only commit + root — never a leaf or a
    derivative — so its root passes the coverage check while no media is listed, and an archive or a move
    would "verify" nothing.

    A client WITHOUT `channel_commit_policy` cannot say, and gets None (the caller notes that the policy
    is unknown — `commit_policy_unknown`). A read that RAISES fails CLOSED: its callers are an archive
    and a migration, and on a Minimal channel the coverage check that follows passes vacuously, so a
    transient failure answered with None would mark a media-less copy complete."""
    fn = getattr(chain, "channel_commit_policy", None)
    if not callable(fn):
        return None
    try:
        gran = (fn(channel_id) or {}).get("granularity")
    except Exception as e:  # noqa: BLE001 — an unreadable policy cannot vouch for the media: refuse
        log.warning("replicate: channel %s: the commit policy could not be read (%s: %s) — refusing to "
                    "treat its attested set as covering the media", channel_id, type(e).__name__, e)
        return (f"channel {channel_id}'s commit policy could not be read ({type(e).__name__}: {e}), so "
                f"its attested set cannot be trusted to list the media")
    if gran == "Minimal":
        return (f"channel {channel_id} has the Minimal commit policy: it attests only commits and roots, "
                f"never a record's media, so the media cannot be verified from the chain")
    return None


def commit_policy_unknown(chain) -> str | None:
    """A note when `chain` cannot report a channel's commit policy at all (no `channel_commit_policy`), so
    `unattested_media_reason` could not rule out a Minimal channel; None when it can."""
    if chain is not None and not callable(getattr(chain, "channel_commit_policy", None)):
        return (f"{type(chain).__name__} has no channel_commit_policy: the channel's commit policy is "
                f"unknown, so a Minimal channel could not be ruled out")
    return None


def list_attested(chain, channel_id: int, *, book: str | None = None, covers: str | None = None,
                  quiet: bool = False):
    """`(arikuris, None)`, or `(None, reason)` when this chain client cannot list the channel's attested
    kuris — it has no `list_arikuris`, or the read raised (a `RelayMnembook` holds no node and raises
    `ChainError` for it) — or, with `covers=<the anchored root>`, when the listing does not include that
    root (`attested_coverage_error`: an empty listing or the wrong channel). NEVER raises: a caller falls
    back to the tree-only sync and records `reason`, because failing the read must never cost the tree
    copy too. Logged at WARNING (`quiet=True`: DEBUG, for a caller that reports it otherwise)."""
    fn = getattr(chain, "list_arikuris", None)
    if not callable(fn):
        reason = f"{type(chain).__name__} has no list_arikuris"
    else:
        try:
            got = list(fn(channel_id))
        except Exception as e:  # noqa: BLE001 — degrade to the tree-only sync, loudly
            reason = f"list_arikuris({channel_id}) failed: {type(e).__name__}: {e}"
        else:
            reason = attested_coverage_error(got, covers)
            if reason is None:
                return got, None
    (log.debug if quiet else log.warning)(
        "replicate: book %s: attested pass NOT run (%s); the tree alone is replicated, so media a sealed "
        "record names by address may be missing", book or "?", reason)
    return None, reason


class DegradedListings:
    """Per-target state for an attested listing that FAILED, so a converger (`Replicator`, `Follower`) owes
    the target an attested pass while its root is already present — and does not re-list the channel on
    every cycle, forever, when the failure persists (a relay client raising each time is log spam; a node
    client failing coverage on a misconfigured `channel_id` is a full `Arikuris` scan per cycle).

    After the k-th consecutive failure the target sits out `2**(k-1) - 1` cycles (0, 1, 3, 7, …, capped at
    `MAX_SKIP`) before the next try. The WARNING is logged once per distinct reason; repeats are DEBUG."""

    MAX_SKIP = 63

    def __init__(self):
        self._state: dict = {}            # key -> {"fails": k, "skip": cycles left, "reason": str}

    def owed(self, key) -> bool:
        return key in self._state

    def due(self, key) -> bool:
        """Whether an owed target should try its listing THIS cycle (consumes one waiting cycle if not)."""
        st = self._state.get(key)
        if st is None:
            return False
        if st["skip"] > 0:
            st["skip"] -= 1
            return False
        return True

    def failed(self, key, reason: str, *, book: str | None = None) -> None:
        st = self._state.get(key)
        fails = (st["fails"] if st else 0) + 1
        repeat = st is not None and st["reason"] == reason
        self._state[key] = {"fails": fails, "skip": min(2 ** (fails - 1) - 1, self.MAX_SKIP),
                            "reason": reason}
        (log.debug if repeat else log.warning)(
            "replicate: book %s: attested pass NOT run (%s); the tree alone is replicated, so media a sealed "
            "record names by address may be missing — retrying with backoff (failure %d)",
            book or "?", reason, fails)

    def ok(self, key) -> None:
        self._state.pop(key, None)


def sync_tree(src: ContentStore, dest: ContentStore, root_kuri: str, *,
              home_book_uuid: str | None = None, on_progress=None,
              done_subtrees=None, on_subtree_done=None,
              concurrency: int | None = None, arikuris=None,
              book: str | None = None, prior_root: str | None = None) -> SyncReport:
    """SCALABLE, CONTENT-AWARE, RESUMABLE replication (the continuous-sync primitive). Copies from src to
    dest only what dest lacks, PRUNING any node already present — because content-addressing + the
    bottom-up write order guarantee a present node's WHOLE subtree is present. So a sync touches only the
    CHANGED paths: O(delta) work + O(tree-depth) memory, scaling to millions of leaves (an unchanged subtree
    is one `has()` skip — never read).

    **Concurrency** — parallel BY DEFAULT. `concurrency=None` (the default) resolves through
    `resolve_concurrency`: the caller's argument, else `MNEM_SYNC_CONCURRENCY` / the legacy
    `MNEM_PUSH_CONCURRENCY`, else `DEFAULT_SYNC_CONCURRENCY` (8). Distinct nodes then transfer through a
    bounded worker POOL — the win when `dest` (or `src`) is a NETWORK store whose put/has is a round trip
    (the media gateway a node-less operator pushes through, or clones a codebook down from: a serial full
    copy is N sequential authorize+PUT trips). `_sync_tree_parallel` preserves every invariant — bottom-up
    ordering by dependency gating (a node's PUT waits for its children, so a present node still implies a
    present subtree), content-awareness, the vtree hop, idempotent create-only PUTs, DAG dedup (a shared blob
    is put once), and the `done_subtrees` frontier — but trades the network subtree short-circuit for a
    per-node parallel `has` prune (optimal for a mostly-empty / unborn dest, O(N) probes for a small delta,
    unless `prior_root` below restores a subtree prune for unchanged paths) and holds O(N) planning state (fine for the codebook / operator pushes it exists for). The final closure
    + `SyncReport.copied` total are behaviour-identical to the serial path.

    `concurrency=1` selects the SERIAL DFS below, and stays a first-class path: it holds the Merkle SUBTREE
    short-circuit (an unchanged subtree is one `has()`, never read from `src`) and O(1) recursion for an
    arbitrarily deep tree, where the parallel `plan` recurses O(tree-DEPTH) and reads every structural node.
    So an INCREMENTAL sync of a large book — a delta fetch, a follower catching up one commit — should ask
    for it: `concurrency_for_delta` is that decision, written once. What changed is only which one you get
    by saying nothing, because saying nothing is what callers do.

    **`prior_root`** — a root the caller believes `dest` already holds (a push names origin's last-known
    root), whose tree `src` also holds. When `dest` holds it, the PARALLEL path prunes the subtrees that
    are UNCHANGED from that tree at the same path: before it plans a folder's children it diffs the
    folder against its prior twin (read from `src`, local for a push), asks `dest` in one call which of
    the unchanged children it holds, and never descends into those. A NEW or CHANGED folder is walked and
    negotiated node by node exactly as before, because "held" says nothing about its subtree: not every
    writer lands children before parents (an interrupted `rsync` up, `copy_missing` over a set), so a
    present new folder can sit over a missing leaf. An unchanged subtree was already part of a root
    `dest` held, which is the same trust the serial walk and a fetch's delta rest on. The point is an
    incremental push costing O(changed folders) instead of O(book). Ignored by the serial path.

    **Content-aware** (`home_book_uuid`): at each native leaf it ALSO follows `source.ypath` and ports the
    sealed media BLOB — the bytes that are not Merkle children and that a structure-only walk silently drops
    (the 530 MB → 23 KB trap). The blob is content-addressed too, so the same prune applies. Pass the book's
    own uuid for a content book; omit it for an index book of shortcuts (bytes live elsewhere).

    **Resumable**: re-running after a crash resumes for free — every already-copied node/blob is a single
    `has()` prune, so a re-run continues from the frontier. The blob is written BEFORE its leaf yObj, and a
    node before its parent, so a present node always implies a complete subtree+bytes — the prune (hence the
    resume) stays valid across interruptions.

    **Resume frontier** (`done_subtrees` / `on_subtree_done`): instead of holding every copied kuri, the
    caller persists a small set of FULLY-COPIED subtree tips (folder kuris). Pass them as `done_subtrees`
    and the walk skips such a tip WITHOUT reading it (its whole subtree+bytes are known-present —
    content-addressing guarantees it). `on_subtree_done(folder_kuri)` fires the moment a folder's entire
    subtree+blobs+yObj are written, so the caller can advance + persist the frontier. The set is O(folders),
    never O(leaves).

    **Status**: `on_progress(SyncReport)` is called as nodes land, for a live progress surface.
    (Caveat: a single folder with a huge fan-out still costs O(fan-out) at that node — keep the tree nested.)

    **Attested blobs** (`arikuris`): the book's chain-attested kuris (`list_arikuris(channel_id)`), for what
    NO tree walk can reach. A preservation-model record is a SEALED leaf, and the names of the blobs it holds
    by address — its `source.ypath` / `thumbnail.ypath` media, a chunked blob's chunks and manifest — sit
    inside the ciphertext, so the walk sees an opaque terminal and a replica got the record without its
    media. Those blobs are attested (`stage_record`'s `derivative_kuris` ride the anchor), so the arikuri
    set is the one complete list of them. Each one the destination LACKS (one batched presence negotiation
    when `dest` offers it, else a `has()` each — O(arikuris) probes, O(new) copies) goes through the same
    pruned bottom-up walk BEFORE the root: so an attested folder (a historical root) still lands child-first,
    and the root's presence at `dest` keeps meaning "everything attested at this sync is here" — the
    watermark `Replicator` skips on. `root_kuri` itself is excluded (it is walked last, as always). An
    attested kuri the SOURCE cannot produce (a local miss, an integrity failure, or a remote 404/410) is
    reported in `SyncReport.unavailable` — the node actually missing, logged at WARNING with `book` — not
    raised. The set is untrusted chain input, so an entry that is not a well-formed content address is
    skipped unread into `SyncReport.invalid`. The attested pass is the serial walk whatever `concurrency`
    says; the tree sync after it is unchanged. It relies on the data-book attestation rule: a Minimal
    ("thin") channel attests no leaves, and there the pass finds nothing to copy.

    Cost (stated, not hidden): the caller lists the channel's WHOLE arikuri set (`list_attested`), and
    every superseded root is an arikuri, so a replica fed this pass holds the book's full history, not
    only the current tree. Deriving the attested delta from the commits since the watermark is the
    follow-up that makes it O(delta)."""
    concurrency = resolve_concurrency(concurrency)
    if concurrency < 1:
        raise ValueError(f"concurrency must be >= 1, not {concurrency!r}")
    done = set(done_subtrees or ())
    c = {"folders": 0, "leaves": 0, "blobs": 0, "bytes": 0, "pruned": 0}
    unavailable: tuple = ()
    invalid: tuple = ()
    if arikuris:
        attested_walk = _serial_walker(src, dest, home_book_uuid=home_book_uuid, done=done, c=c,
                                       on_progress=on_progress, on_subtree_done=on_subtree_done,
                                       source_miss_is_absent=True)
        unavailable, invalid = _attested_pass(attested_walk, dest, arikuris, exclude=(root_kuri,),
                                              book=book or home_book_uuid)
    if concurrency > 1:
        # A real probe (no negotiation has run yet): the switch rests on the destination holding the prior
        # root, never on the caller's word. It only turns the speed-up on; what it may skip is limited to
        # subtrees unchanged from that root (see `_sync_tree_parallel`'s `prune_against`).
        against = prior_root if (prior_root and dest.has(prior_root)) else None
        rep = _sync_tree_parallel(src, dest, root_kuri, home_book_uuid=home_book_uuid,
                                  on_progress=on_progress, done_subtrees=done,
                                  on_subtree_done=on_subtree_done, concurrency=concurrency,
                                  base=dict(c), prune_against=against)
        return SyncReport(rep.folders, rep.leaves, rep.blobs, rep.bytes, rep.pruned, unavailable, invalid)
    walk = _serial_walker(src, dest, home_book_uuid=home_book_uuid, done=done, c=c,
                          on_progress=on_progress, on_subtree_done=on_subtree_done)
    walk(root_kuri)
    return SyncReport(c["folders"], c["leaves"], c["blobs"], c["bytes"], c["pruned"], unavailable, invalid)


# The most bytes the coordinator will HOLD from pre-reading one folder's children.
#
# This bounds the measured length of what came back, deliberately, because the folder manifest cannot
# answer the question. An item's `size` is "the leaf's logical (plaintext) byte size" (`tree.py`) — the
# FILE — while its `kuri` names the leaf yObj describing that file: `treebook._stage_leaf` builds
# `Leaf(kuri=leaf_kuri, size=len(data))`, so a 130-byte yObj routinely carries a 3MB declared size. An
# earlier version of this gated the pre-read on that field and therefore switched the whole optimisation
# OFF for every media book, which is the shape it matters most for. `size` is not an upper bound on the
# object either: a sealed blob is larger than its plaintext.
#
# Bounding what is actually in hand needs no such inference, and it is the quantity that matters — the
# pre-read holds bytes the walk used to re-read, so without a bound a wide folder of large children would
# sit in the coordinator all at once. See `_PRE_READ_BATCH_KURIS` for what "bound" means here precisely:
# the coordinator stops ASKING once it holds this much, which is not the same as never holding more.
_PRE_READ_MAX_BYTES = 64 << 20

# How many kuris one pre-read asks for at a time. The budget can only stop work at a request BOUNDARY, so
# this is what makes it a bound rather than an observation — without chunking, one call over a whole level
# returns whatever it returns and the budget is consulted after the fact.
#
# It is a FLOOR-TRIGGER, not a hard cap, and the difference is worth stating precisely: the check stops
# the NEXT request, so the coordinator can still exceed the budget by whatever the last one in flight
# returns. `HttpGatewayBackend.read_batch` retries deferrals up to `_BATCH_ROUNDS` times, so one call's
# worst case is `_BATCH_ROUNDS` responses — and a response is NOT capped at the media server's
# `MAX_BATCH_BYTES`: `http.rs` gates its budget on `served_any &&`, deliberately, so the first object
# served goes out whole however large it is (otherwise an object bigger than the budget would be
# unreachable through the route forever). So the true worst case is
# `_BATCH_ROUNDS x max(MAX_BATCH_BYTES, largest single object)` — unbounded in the object size, and
# reachable wherever a folder item's `kuri` IS the raw file rather than a leaf yObj (`publisher.py`).
#
# Kept as a floor-trigger anyway, because it is not a new exposure: `plan` already read every folder
# child with `src.get` before classifying it, so an oversized direct item always crossed the
# coordinator. What this changed is RETENTION — the bytes are now held rather than re-read — and that
# up to `_BATCH_ROUNDS` of them can be in hand at once. The claim this bound carries is "the coordinator
# stops ASKING once it holds this much"; "never holds more than this" is false and is not claimed.
_PRE_READ_BATCH_KURIS = 512


def _settle_exc(fut: "cf.Future", exc: BaseException) -> None:
    """Fail `fut`, tolerating a double-settle (two failing deps, or a submit racing a dep failure)."""
    try:
        fut.set_exception(exc)
    except cf.InvalidStateError:
        pass


def _settle_res(fut: "cf.Future", val) -> None:
    try:
        fut.set_result(val)
    except cf.InvalidStateError:
        pass


def _is_local_store(store) -> bool:
    """True for a ContentStore over a local directory (`LocalDirBackend`), where `has`/`get` are file reads."""
    from .store import LocalDirBackend
    return isinstance(getattr(store, "backend", None), LocalDirBackend)


def _sync_tree_parallel(src: ContentStore, dest: ContentStore, root_kuri: str, *,
                        home_book_uuid: str | None, on_progress, done_subtrees,
                        on_subtree_done, concurrency: int, base: dict | None = None,
                        prune_against: str | None = None) -> SyncReport:
    """The bounded-CONCURRENCY twin of `sync_tree`'s serial walk (its `concurrency > 1` path) — see that
    docstring for the contract. The SAME content-aware, bottom-up, resumable sync, but distinct nodes
    transfer through a worker pool: the win when put/has is a NETWORK round trip (the operator's node-less
    media-gateway push). Bottom-up ordering is held by DEPENDENCY GATING — a node's PUT is dispatched only
    after every child (a folder's items, a leaf's sealed blob, a vcs leaf's vtree) is durably present — so a
    present node still implies a present subtree and the crash/resume prune stays valid. PUTs are
    content-addressed create-only (distinct kuris parallelize safely); each kuri is planned ONCE (DAG dedup),
    so a shared blob is never double-put (no `<kuri>.tmp` race on a local dest). Any worker failure aborts
    the whole sync (it RAISES, exactly as the serial path does — the push then never anchors a root whose
    closure isn't durable).

    Structure (the deadlock-free shape): the coordinator (this thread) drives `plan`, a DFS over SRC — local
    and cheap for an OUT push — that classifies each node and registers a dependency-gated PUT; the worker
    POOL only runs the PUTs. Dependency-completion callbacks never block — they only submit — so the pool
    cannot deadlock (no worker ever waits on another worker). Large sealed blobs are read LAZILY inside their
    worker (`plan_blob`), never materialized in the coordinator. (`plan` recurses O(tree-DEPTH) — a directory
    walk's nesting, not its file count — and reads every structural node from `src`, which is why
    `concurrency=1` remains the right ask for an incremental sync of a big tree; both are correct at the
    codebook / operator-push scale.)"""
    done = set(done_subtrees or ())
    # `base`: counts already booked by an earlier pass of the same sync (the attested pass), so progress
    # and the final report continue from them instead of restarting at zero.
    c = {"folders": 0, "leaves": 0, "blobs": 0, "bytes": 0, "pruned": 0, **(base or {})}
    lock = threading.Lock()        # guards the counters + the (single-threaded-contract) caller callbacks
    planned: dict = {}             # kuri -> Future["durably present"]; touched ONLY on the coordinator thread
    fetched: dict = {}             # kuri -> bytes, pre-read by the parent; consumed once, coordinator-only
    abort: list = []               # first worker/dep exception — the whole sync then fails (before any anchor)
    ex = cf.ThreadPoolExecutor(max_workers=concurrency)
    # A SEPARATE pool for the coordinator's sibling pre-reads, because the pre-reads and the PUTs compete
    # for workers: `ex`'s slots are held by PUTs that the coordinator is producing, so a coordinator
    # queueing its reads behind them waits on work it has not finished creating. Head-of-line blocking,
    # measured as the clone going SLOWER when the pool was shared.
    #
    # It is NOT a deadlock, and the comment rescued with this code said it was. `_gate`/`_submit` dispatch
    # only when their deps are already resolved and no worker ever waits on another (the invariant
    # `_sync_tree_parallel`'s own docstring states), so sharing the pool cannot hang — `rx = ex` passes the
    # suite. Kept separate for the latency, and the reason is stated correctly so nobody "fixes" the wrong
    # thing later.
    rx = cf.ThreadPoolExecutor(max_workers=concurrency)

    def _progress_locked() -> None:                            # caller holds `lock` (callbacks serialized)
        if on_progress is not None:
            on_progress(SyncReport(c["folders"], c["leaves"], c["blobs"], c["bytes"], c["pruned"]))

    def _resolved() -> "cf.Future":
        f: cf.Future = cf.Future()
        f.set_result(None)
        return f

    # THE NEGOTIATION, per chunk. The coordinator buffers each kuri it plans and, every NEGOTIATE_CHUNK (and
    # once more when planning ends), asks the destination which of them it already holds and pre-authorizes
    # the writes for the rest — two round trips per 128 nodes, replacing one presence GET and one
    # `/authorize-write` per node. A node's PUT is gated on its chunk's answer as well as on its children,
    # so a worker never races ahead of the negotiation and falls back to the per-object probe it exists to
    # avoid. The flush runs on the COORDINATOR thread, never in a worker, so it cannot deadlock the pool.
    #
    # A destination with neither seam (every local store) is not negotiable: `_note` hands back an
    # already-resolved future and the walk is what it was, node for node.
    _dest_backend = getattr(dest, "backend", None)
    negotiable = any(getattr(_dest_backend, seam, None) is not None
                     for seam in ("prefetch_presence", "prefetch_write"))
    chunk: list = []
    chunk_fut: "cf.Future" = cf.Future()

    def _flush_negotiation() -> None:
        nonlocal chunk_fut
        if not chunk:
            return
        batch, fut = list(chunk), chunk_fut
        chunk.clear()
        chunk_fut = cf.Future()
        try:
            _negotiate(dest, batch)
        finally:
            _settle_res(fut, None)      # ALWAYS: a gate waiting on an unsettled future never runs

    # PRUNE MODE (`prune_against` = a prior root `dest` holds): before a folder's children are planned,
    # the coordinator diffs the folder against its twin in the prior tree, asks `dest` which UNCHANGED
    # children it holds, and marks those planned-and-present, so `plan` never reads, pre-reads or
    # negotiates anything beneath them. Only unchanged subtrees: a new or changed folder being present
    # proves nothing about what is under it, since not every writer lands children first. `prior_of`
    # pairs each changed folder with its prior twin as the walk descends; `asked` remembers what was
    # already negotiated, so `_note` does not ask again.
    asked: set = set()
    prior_of: dict = {root_kuri: prune_against} if prune_against else {}

    def _item_key(it: dict):
        return it.get("yobj") or it.get("yobj_name")

    def _prune_unchanged(kuri: str, items: list) -> None:
        pk = prior_of.pop(kuri, None)
        if pk is None:
            return
        try:
            prior = _as_yobj(src.get(pk))
        except Exception:  # noqa: BLE001 — no prior twin to diff against: walk this folder in full
            return
        if prior is None or prior.get("ytype") != LIST_YTYPE:
            return
        before = {_item_key(it): it.get("kuri") for it in prior.get("items", []) if it.get("kuri")}
        same = []
        for it in items:
            was = before.get(_item_key(it))
            if was == it["kuri"]:
                same.append(it["kuri"])
            elif was:
                prior_of.setdefault(it["kuri"], was)     # changed: diff its children in turn
        _prune_held(same)

    def _prune_held(kuris: list) -> None:
        fresh = [k for k in dict.fromkeys(kuris) if k not in planned and k not in done and k not in asked]
        if not fresh:
            return
        if negotiable:
            held = _negotiate(dest, fresh)    # ONE call for the level (chunked by the backend if huge)
            asked.update(fresh)
        else:
            held = [k for k in fresh if dest.has(k)]    # a local destination: `has` is a stat, not a trip
        for k in held:
            _prune_tip(k)

    def _note(kuri: str) -> "cf.Future":
        """Buffer `kuri` into the open negotiation chunk; returns the future that resolves once that chunk
        has been negotiated."""
        if not negotiable or kuri in asked:
            return _resolved()
        chunk.append(kuri)
        fut = chunk_fut
        if len(chunk) >= NEGOTIATE_CHUNK:
            _flush_negotiation()
        return fut

    def _submit(task, out: "cf.Future") -> None:
        """Dispatch `task` (deps already met) onto the pool, funnelling its outcome into `out`. Never blocks
        a worker — dep callbacks only ever reach here to submit, so the pool can't deadlock."""
        if abort:
            _settle_exc(out, abort[0])
            return
        try:
            wf = ex.submit(task)
        except RuntimeError as e:                              # pool already shutting down (a sibling failed)
            _settle_exc(out, e)
            return

        def _done(f: "cf.Future") -> None:
            exc = f.exception()
            if exc is not None:
                if not abort:
                    abort.append(exc)
                _settle_exc(out, exc)
            else:
                _settle_res(out, None)
        wf.add_done_callback(_done)

    def _gate(deps: list, task) -> "cf.Future":
        """A Future that runs `task` on the pool AFTER every dep resolves successfully; fails WITHOUT running
        `task` if any dep fails (an already-resolved dep fires its callback inline on this thread)."""
        out: cf.Future = cf.Future()
        if not deps:
            _submit(task, out)
            return out
        pending = [len(deps)]

        def _cb(dep: "cf.Future") -> None:
            if dep.exception() is not None:
                _settle_exc(out, dep.exception())
                return
            with lock:
                pending[0] -= 1
                ready = pending[0] == 0
            if ready:
                _submit(task, out)
        for d in deps:
            d.add_done_callback(_cb)
        return out

    def _put_structural(kuri: str, data: bytes, kind: str):
        """Worker for an already-read structural node (folder / leaf yObj): idempotent has-prune, then put."""
        def run() -> None:
            if abort:
                return
            if dest.has(kuri):
                with lock:
                    c["pruned"] += 1
                    _progress_locked()
                return
            stored = dest.put(data)
            if stored != kuri:
                raise ContentError(f"sync mismatch: {kuri} stored as {stored}")
            with lock:
                c[kind] += 1
                _progress_locked()
                if kind == "folders" and on_subtree_done is not None:
                    on_subtree_done(kuri)              # this folder's whole subtree+bytes are now copied (a tip)
        return run

    def _put_blob(kuri: str, held: "bytes | None" = None):
        """Worker for a sealed media blob: read LAZILY from src here (never held in the coordinator), then
        idempotent-put. Its `bytes` count is booked here.

        `held` is bytes the coordinator ALREADY has, from the sibling pre-read, and passing them is not an
        optimisation of a slow path — it is the difference between one read and two. A pre-read fetches a
        child before knowing whether it parses as a yObj; when it does not, the child is an opaque blob and
        this worker used to fetch it AGAIN, so every such leaf on a batched level was read twice and the
        batch made the clone do MORE work, not less. Its own test caught that: 6 siblings served in one
        batch, then 7 individual reads.
        """
        def run() -> None:
            if abort:
                return
            if dest.has(kuri):
                with lock:
                    c["pruned"] += 1
                    _progress_locked()
                return
            data = held if held is not None else src.get(kuri)   # integrity-verified read
            stored = dest.put(data)
            if stored != kuri:
                raise ContentError(f"sync mismatch: {kuri} stored as {stored}")
            with lock:
                c["blobs"] += 1
                c["bytes"] += len(data)
                _progress_locked()
        return run

    def _prune_tip(kuri: str) -> "cf.Future":
        with lock:
            c["pruned"] += 1                          # a recorded tip / `done` frontier: subtree known-present
            _progress_locked()
        planned[kuri] = _resolved()
        return planned[kuri]

    def _pre_read(items: list) -> None:
        """Get a folder's children's BYTES as cheaply as this `src` allows, for `plan` to consume instead of
        reading them one at a time.

        THE WALK HAD TWO HALVES AND ONLY ONE WAS CONCURRENT. Sealed blobs already transferred through the
        worker pool (`plan_blob`), but the STRUCTURAL nodes — every folder yObj and every leaf yObj, which
        on a code book is one per file and the dominant count — were read by `src.get` on the coordinator
        thread, one after another. So a clone parallelized its PUTs and then queued behind its own reads.

        This is the only place that knows a whole SIBLING SET at once, which is why all three cheapenings
        live here rather than scattered: the batch, the authorization, and the parallel remainder. They run
        in that order for a reason given at each step.

        Bounded by construction: only a folder's direct children are handled, the LBFS taxonomy caps a
        folder at ~1000 entries, and these are small yObjs — the large sealed media is reached from a leaf's
        `source.ypath` by `plan_blob`, which still reads lazily inside its own worker and is never
        materialized here. Every failure is dropped rather than raised: `plan` falls back to its own `get`,
        which is where a real error belongs.
        """
        if not items:
            return
        kids = [it["kuri"] for it in items]
        want = [k for k in kids if k not in planned and k not in done and k not in fetched]
        if len(want) < 2:
            return                                     # nothing to overlap
        held = 0                                       # bytes this call has put into `fetched`

        # ONE REQUEST FOR THE WHOLE LEVEL, when `src` can do that. Reading the siblings in PARALLEL (the
        # remainder path below) removes the waiting but not the trips: a folder of N children is still N
        # requests, each with its own authorization, connection and redirect follow, and a pool of W
        # workers turns that into N/W waves rather than into one call. A batch is one call for the level.
        #
        # It answers only for what the gateway HOLDS: a miss, or a redirect it will not inline, comes back
        # absent. So the batch and the parallel reads are not alternatives — the batch SHRINKS the set the
        # parallel reads still have to cover, and whatever it could not serve takes the path that already
        # knows how to follow a redirect.
        batch = getattr(src, "read_batch", None)
        if batch is not None:
            # ASKED IN CHUNKS, so the budget can stop the ASKING. `held` was incremented here and read
            # only in the wave loop below, so one `batch(want)` over a whole level stored everything it
            # returned no matter how much that was — the budget bounded the fallback and not the path this
            # function exists to add. Measured at a scaled-down budget: 4x the bound, never engaged.
            for start in range(0, len(want), _PRE_READ_BATCH_KURIS):
                if held >= _PRE_READ_MAX_BYTES:
                    break
                chunk = [k for k in want[start:start + _PRE_READ_BATCH_KURIS] if k not in fetched]
                if not chunk:
                    continue
                try:
                    got = batch(chunk)
                except Exception:  # noqa: BLE001 — an optimisation; the per-object reads are the answer
                    got = {}
                if not got:
                    continue
                # NOT filtered to the requested set here. A filter was behaviourally inert (its mutation
                # left the suite green) and — as the review established by experiment — the reason first
                # recorded for that was WRONG: an unsolicited entry that the walk happens to reach later
                # IS popped by `plan` and IS put to the destination. What makes that safe is
                # `ContentStore.read_batch` re-hashing every frame with the store's own hasher, so bytes
                # can only ever enter under the address they hash to; and the transport
                # (`HttpGatewayBackend._parse_batch`) drops kuris nobody asked for, with its own test.
                # The safety is real and it lives in those two places, not here.
                for k, data in got.items():
                    if k not in fetched:
                        fetched[k] = data
                        held += len(data)
            want = [k for k in want if k not in fetched]
            if not want:
                # The whole level arrived. A short-circuit only — `prefetch([])` and an empty `rx.map`
                # below are both no-ops on an empty list, so this changes no BEHAVIOUR. (Its mutation is
                # no longer inert, because the test that used to allow it now asserts `prefetches == []`
                # exactly; the line it protects is still not the one doing the work — passing the
                # REMAINDER rather than the full sibling set is, and that has its own test.)
                return

        # AUTHORIZE WHAT IS LEFT, IN ONE TRIP. A remote src gates every read: the device signature, the
        # chain-key delegation and the on-chain listener check are per-BOOK facts, and charging them per
        # object is what made opening a book ~90 round trips to the index (see `make_gateway_batch_mint`).
        #
        # AFTER the batch and over the REMAINDER, which is the whole reason the order matters: a capability
        # minted for an object the batch already served is a round trip bought for nothing, and on a level
        # the batch serves whole that is the level's entire authorization cost. Best-effort and untyped by
        # design: a local store has no `prefetch`, returns 0, and reads are correct either way — this
        # decides how many times the gate is paid, never whether the bytes are right.
        try:
            pre = getattr(src, "prefetch", None)
            if pre is not None:
                pre(want)
        except Exception:  # noqa: BLE001 — an authorization batch is an optimisation, never a failure
            pass
        # IN WAVES, so the budget can stop the reads rather than only the storing. `Executor.map` submits
        # every task up front, so one call over a whole folder would read all of it into memory whatever
        # this loop then chose to keep. A wave is `concurrency` objects, which is the peak the walk already
        # had before any of this — one in flight per worker.
        try:
            for i in range(0, len(want), concurrency):
                if held >= _PRE_READ_MAX_BYTES:
                    # The rest are left to `plan`, which reads them itself exactly as it always did. This
                    # gives up some batching on a folder of very large children; it never gives up
                    # correctness, and the alternative is holding the folder.
                    break
                wave = want[i:i + concurrency]
                for k, data in zip(wave, rx.map(_read_one, wave)):
                    if data is not None:
                        fetched[k] = data
                        held += len(data)
        except Exception:  # noqa: BLE001 — an optimisation; `plan` re-reads and reports properly
            pass

    def _read_one(kuri: str):
        try:
            return src.get(kuri)
        except Exception:  # noqa: BLE001 — let `plan` hit it again and raise in the right place
            return None

    dest_is_local = _is_local_store(dest)

    def _held_locally(kuri: str):
        """LOCAL-FIRST: a node a LOCAL destination already holds is read from there, not fetched from src.
        Content-addressed (`ContentStore.get` re-hashes), so the held copy IS the node. It is what lets a
        worktree whose store already holds an object re-clone a book whose origin cannot serve it (a
        gateway refusing a very large object, the case that motivated this) — and saves the download
        otherwise. Never for a REMOTE destination: there `has` is itself a network round trip."""
        if not dest_is_local:
            return None
        try:
            return dest.get(kuri) if dest.has(kuri) else None
        except Exception:  # noqa: BLE001 — an optimisation; src is read instead
            return None

    def plan(kuri: str) -> "cf.Future":
        """Coordinator DFS over SRC: classify the node, recurse into children, register a dependency-gated
        PUT, and return its 'durably present' Future (memoized — a shared kuri is planned once)."""
        if kuri in planned:
            return planned[kuri]
        if kuri in done:
            return _prune_tip(kuri)
        # Served from the sibling pre-read when this node's PARENT already fetched it (see the folder
        # branch below). `pop`, not `get`: the bytes are handed over once and the buffer never grows into a
        # second copy of the tree.
        data = fetched.pop(kuri, None)
        if data is None:
            data = _held_locally(kuri)
        if data is None:
            data = src.get(kuri)                      # a small structural yObj (blobs are reached via the edge below)
        obj = _as_yobj(data)
        if obj is not None and obj.get("ytype") == LIST_YTYPE:
            items = [it for it in obj.get("items", []) if it.get("kuri")]
            kids = [it["kuri"] for it in items]
            if prior_of:
                _prune_unchanged(kuri, items)         # unchanged + held children resolve here, unread
            _pre_read(items)                          # the whole level, as cheaply as this src allows
            deps = [plan(k) for k in kids]
            fut = _gate(deps + [_note(kuri)], _put_structural(kuri, data, "folders"))
        else:
            deps: list = []
            vtree = _vcs_tree_kuri(obj)
            if vtree:
                deps.append(plan(vtree))              # §10: the commit leaf's vtree ports before the leaf
            if obj is None:                           # an opaque node walked directly — a terminal blob
                # `data` is in hand either way (popped from the pre-read, or read just above), so hand it
                # over rather than making the worker fetch the same bytes a second time.
                fut = _gate(deps + [_note(kuri)], _put_blob(kuri, data))
            else:
                if home_book_uuid is not None:
                    ck = _native_content_kuri(obj, home_book_uuid)
                    if ck:
                        deps.append(plan_blob(ck))    # the sealed media, read lazily in its own worker
                fut = _gate(deps + [_note(kuri)], _put_structural(kuri, data, "leaves"))
        planned[kuri] = fut
        return fut

    def plan_blob(kuri: str) -> "cf.Future":
        """Plan a node KNOWN to be a sealed content blob (a leaf's `source.ypath`) WITHOUT reading it in the
        coordinator — its (potentially large) bytes are pulled lazily inside the worker."""
        if kuri in planned:
            return planned[kuri]
        if kuri in done:
            return _prune_tip(kuri)
        # A kuri can be BOTH a folder item and some leaf's `source.ypath` target, in which case the
        # pre-read already holds it and re-reading it here is the same double read `plan` was fixed for.
        fut = _gate([_note(kuri)], _put_blob(kuri, fetched.pop(kuri, None)))
        planned[kuri] = fut
        return fut

    err: BaseException | None = None
    try:
        root_fut = plan(root_kuri)
        _flush_negotiation()                          # the tail chunk — before we block, or its PUTs never run
        try:
            root_fut.result()                         # block the coordinator until the whole DAG lands or fails
        except BaseException as e:                    # noqa: BLE001 — surface the first failure (pre-anchor)
            err = e
    finally:
        ex.shutdown(wait=True)                        # let in-flight workers settle before we return/raise
        rx.shutdown(wait=False)                       # pre-reads are pure optimisation — nothing to settle
        # THE TRANSFER IS OVER: drop the negotiation cache. A remembered "present" is the destination's
        # ASSERTION (weaker than the GET probe it replaced, which fetched the bytes and checked the
        # content-address), and the pre-anchor durability gate must probe for real — so a destination that
        # wrongly claimed to hold a blob costs a REFUSED anchor, never an anchored root whose closure is not
        # durable.
        if hasattr(dest, "clear_presence"):
            dest.clear_presence()
    if err is not None:
        raise err
    if abort:
        raise abort[0]
    return SyncReport(c["folders"], c["leaves"], c["blobs"], c["bytes"], c["pruned"])
