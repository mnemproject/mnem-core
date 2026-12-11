"""A `store.Backend` over a mnem MEDIA GATEWAY — the write path for a remote ACTANT that runs NO node.

`LocalDirBackend` and `CloudObjectStoreBackend` assume you are INSIDE the deployment (a filesystem, or GCS
creds). A joiner-operator on their laptop has neither: they hold their chain key + the book's content key,
and they are an actant of the channel — nothing more. But an actant CAN still git-push a channel they seat
on, because every step of the push goes through a door that already exists on the deployment:

  • **read/write bytes** — over the gateway's serve (`GET /<book>/objects/<kuri>`) + accept
    (`POST /<book>/objects`) routes. The gate is a short-TTL **capability** the index mints on an authorized
    request; the byte push gates only on a LISTENER capability (an actant is a listener), because
    content-addressing makes a push self-validating — you can only ever store bytes under the kuri they hash
    to, so who-may-push is the only thing left to authorize. The authority that actually MOVES a book (advance
    the root, write the projection) is actant-gated elsewhere (the chain anchor + `POST /projection`), not
    here.
  • **mint the capability** — `POST /authorize-request`: the ephemeral device key signs `(book, kuri)`,
    a one-time chain-key delegation vouches for the device, the index checks the on-chain listener set and
    mints a capability (+ a `redirect_url` for a private object store). The precious chain key signs the
    delegation ONCE, cold — never a per-request signature. This is the SAME endpoint `content.remote_read`
    and `ops/collect-keys.py` use to read; here it authorizes the push too.

So this backend moves OPAQUE SEALED bytes keyed by kuri (the archiver seals/unseals a layer up — the gateway
never sees a key), which is exactly the `store.Backend` contract. Inject it into a stack's per-book store and
the whole treebook/kilai/operator-push machinery works from a laptop, unchanged.

Network + minting are INJECTED (`mint`, `get`, `post`), so the logic is unit-tested with fakes — no live
gateway, no chain, no substrate."""
from __future__ import annotations

import time as _time
from typing import Callable, Optional, Tuple

from .store import ContentError, ContentIntegrityError, blake3_kuri
from .transport import CAPABILITY_HEADER, KURI_HEADER, _default_get, _default_post

REDIRECT_HEADER = "x-mnem-redirect"
MISDIRECTED_STATUS = 421          # the media gateway's "not mine — ask them" (mirrors the index 421)


def _is_content_address(kuri: str) -> bool:
    """Is `kuri` a form the media server's `Kuri::parse` will accept — `<scheme>://<hash>`, the scheme
    lowercase alphanumeric and the hash lowercase hex, both non-empty?

    Kept in step with the media server's `Kuri::parse` DELIBERATELY, and it is a
    filter rather than a validation: this decides only what goes in a batch body, never what is a legal
    kuri anywhere else. A kuri rejected here still reaches the per-object path, where a real error is
    raised in the place that owns it.
    """
    scheme, sep, digest = kuri.partition("://")
    if not sep or not scheme or not digest:
        return False
    # `c.isascii() and ...`, because `str.isdigit()` is UNICODE: '²'.isdigit() is True, so the earlier
    # binding accepted "blake3²://abcdef" — which `Kuri::parse` (`is_ascii_digit`) refuses, 400ing the
    # whole chunk. A filter meant to keep malformed kuris out of a batch body cannot itself be wider than
    # the parser it is filtering for.
    return (all(c.isascii() and (c.islower() or c.isdigit()) for c in scheme)
            and all(c in "0123456789abcdef" for c in digest))


def _misdirect_status(exc: Exception) -> bool:
    """True iff a media GET/PUT/POST failure is a 421 misdirect (the gateway does not serve this book).
    urllib raises HTTPError with `.code`; anything else (404, timeout, TLS) is a plain failure, not a
    reroute signal."""
    return getattr(exc, "code", None) == MISDIRECTED_STATUS

# Statuses that say "not now" rather than "not here": a book grant refused with one of these may be
# honoured a second later, so the refusal is kept to the backend that saw it and never shared. 421 is here
# because the media server never sends it — only a proxy in front of it can, and a proxy's routing is not
# a statement about whether the server honours book grants.
_TRANSIENT_4XX = frozenset({408, 421, 425, 429})


#: How many book-grant misses IN A ROW, on a grant this backend has already seen served, retire it — see
#: `HttpGatewayBackend.read`. One miss on a proven grant is an object the server cannot see yet.
_PROVEN_MISSES_TO_RETIRE = 3


def _is_definitive_refusal(exc: Exception) -> bool:
    """A failure that says THIS SERVER will not honour a book grant — a 4xx that is not a "try again".

    Everything else stays per-backend, as it always was: a 5xx (a cold start, an overloaded server, or the
    old image's `500` on the `*` sentinel), and any failure with no status at all (a timeout, a reset
    connection, a TLS error). Those look EXACTLY like a refusal once the per-object retry succeeds, and a
    refusal shared across the deployment turns book grants off for every backend for
    `BOOK_GRANT_REFUSAL_TTL_SECONDS` — on a server that accepts them. (Found by a test gate.)"""
    code = getattr(exc, "code", None)
    return isinstance(code, int) and 400 <= code < 500 and code not in _TRANSIENT_4XX


# THE BULK WRITE (`POST /:book/objects/put`). One request per
# reference level, split so none exceeds this many bytes — under the media server's own 24 MiB ceiling and
# Cloud Run's 32 MiB request limit. An object larger than `PUT_OBJECT_MAX_BYTES` keeps the per-object path.
PUT_BATCH_MAX_BYTES = 16 * 1024 * 1024
PUT_OBJECT_MAX_BYTES = 8 * 1024 * 1024
#: Consecutive per-object grant writes that fail before a push stops trying the grant for
#: `BOOK_GRANT_RETRY_SECONDS` and signs per-object URLs in batches again.
GRANT_WRITE_FAILURES_BEFORE_BACKOFF = 3
#: …and no more frames than the media server takes in one request (`MAX_PUT_FRAMES`).
PUT_BATCH_MAX_FRAMES = 4096
#: Statuses that say "this media server will not take bulk writes": no route (one predating W2: 404/405),
#: the token refused (403), or no durable store to write into (503, W2b). Remembered deployment-wide — a
#: backend lives for one `book_store()`, so a latch kept on it cost every commit a doomed POST of its first
#: level — for `BOOK_GRANT_REFUSAL_TTL_SECONDS`, except a 503: a cold start sends one too,
#: so it is remembered for `BOOK_GRANT_RETRY_SECONDS` only (see `BookGrantMemory.note_put_route_refused`).
_NO_PUT_ROUTE = frozenset({403, 404, 405, 503})
#: THE ORDERED BULK WRITE (`POST /:book/objects/put-levels`): every level of a flush
#: in one request, written by the server in order. A media server that has `put` may still predate THIS route,
#: so its absence (404/405) is remembered SEPARATELY from the put route's — and the flush then writes one
#: `put` per level, as before. A 403 or 503 means what it means on `put` and is remembered as `put`'s.
_NO_PUT_LEVELS_ROUTE = frozenset({404, 405})
#: The barrier line between two levels of a put-levels body (a frame header starts with a kuri, so the
#: server cannot read it as one).
PUT_LEVEL_BARRIER = b"--\n"


# The most kuris to put in ONE batch. The index enforces the same ceiling, and a request over it is
# REFUSED — so a client that does not chunk silently loses batching on exactly the layouts it was built
# for: `read_subtree` prefetches every matched leaf, and one BFS level of a two-hex shard is up to 256.
# Chunking makes a large read more batches, never a fallback to per-object minting.
MAX_BATCH_KURIS = 128

# The MEDIA server's own ceiling for `POST /objects/batch`, which is a DIFFERENT number from the index's
# above and must not borrow it. Over this the media server refuses the WHOLE request (400, "too many
# kuris in one batch"), so an un-chunked oversized level degraded to ZERO objects rather than to more
# batches — measured: 5000 kuris, one request, nothing served. The index's 128 would work but would cost
# 32x the requests on a wide folder, which is the thing this route exists to stop paying.
_BATCH_MAX_KURIS = 4096
_BATCH_ROUNDS = 4          # bounded retries for `-2` deferrals; the server guarantees progress

# How long to wait before AUTOMATICALLY re-attempting a book-grant acquisition that failed. Bounds the
# cost of an index that cannot mint one (one failed round trip a minute per backend, not one per read)
# WITHOUT turning a transient failure into a permanent downgrade — which a boolean latch did, because
# `_book_cap` re-enters the acquire branch after a failed renewal.
BOOK_GRANT_RETRY_SECONDS = 60.0

# How long a DEFINITIVE book-grant refusal is believed across backends. A media server that holds no
# bytes (a private bucket, every read a 302 to a per-object signed URL) cannot honour a book grant at all,
# and one built to will not start doing so mid-request; ten minutes re-asks a server that gains a mount
# without paying the refusal on every read in between.
BOOK_GRANT_REFUSAL_TTL_SECONDS = 600.0


class BookGrantMemory:
    """What ONE deployment has learned about whether its media server takes book grants — shared by every
    `HttpGatewayBackend` its factory builds.

    **THE REFUSAL WAS REMEMBERED FOR THE LIFE OF A BACKEND, AND A BACKEND LIVES FOR ONE `book_store()`.**
    `read` latches `_book_grant_unavailable` once a per-object retry proves the book grant specifically was
    refused — correct, and scoped to `self`. But `bootstrap.kilai.build_stacks`'s factory builds a NEW
    backend on every `book_store()` call, and a shallow worktree calls it per read path. Measured on a
    client app's lane, one store asked `/authorize-prefix` **once per object** and fetched each object TWICE —
    ask for the grant, spend it on a GET that is refused, mint per-object, GET the same object again — e.g. on
    a media server with no durable volume, which can never accept a book grant.

    So the factory hands every backend one of these. A backend constructed without one gets its own,
    which is exactly the old per-instance behaviour. Keyed by book: one deployment's factory has one media
    base, so the book is what varies. Refusals expire (`BOOK_GRANT_REFUSAL_TTL_SECONDS`) rather than
    stick, so a server that later mounts its bucket is re-tried.

    **AND A GRANT, NOT ONLY A REFUSAL.** Remembering only the "no" left the "yes" re-learned the same way:
    each new backend asked `/authorize-prefix` again for a grant the previous one already held — one ask
    per `read_shallow` in a single store. A granted capability is kept here until its own expiry and
    handed to the next backend. **SAFE BECAUSE ONE MEMORY SERVES ONE REQUESTER:** `build_stacks` builds
    one per factory, and a factory mints for a single identity (`owner_kp`) — never share one of these
    across identities, since a book grant is a bearer token for the whole book."""

    def __init__(self, *, ttl: float = BOOK_GRANT_REFUSAL_TTL_SECONDS, now: Callable = None):
        import threading
        self._ttl = float(ttl)
        self._now = now or _time.time
        self._refused: dict = {}
        self._granted: dict = {}           # book -> (capability, expires_at)
        self._write_granted: dict = {}     # book -> (write capability, expires_at)
        self._write_mint_failed: dict = {} # book -> when a write-grant mint last raised
        self._put_refused: dict = {}       # book -> (when the bulk route refused, for how long)
        self._put_levels_refused: dict = {}  # book -> when the ORDERED bulk route was found missing
        self._lock = threading.Lock()

    def granted(self, book: str):
        """A grant another backend obtained for `book`, while it has more than the reuse margin left."""
        with self._lock:
            held = self._granted.get(book)
        if held is None or self._now() >= held[1] - GRANT_EXPIRY_MARGIN_SECONDS:
            return None
        return held

    def note_granted(self, book: str, cap: str, expires_at: float) -> None:
        with self._lock:
            self._granted[book] = (cap, float(expires_at))

    # ---- the WRITE grant and the bulk route : shared for the same reason ----
    def write_granted(self, book: str):
        with self._lock:
            held = self._write_granted.get(book)
        if held is None or self._now() >= held[1] - GRANT_EXPIRY_MARGIN_SECONDS:
            return None
        return held

    def note_write_granted(self, book: str, cap: str, expires_at: float) -> None:
        with self._lock:
            self._write_granted[book] = (cap, float(expires_at))
            self._write_mint_failed.pop(book, None)

    def write_mint_backing_off(self, book: str) -> bool:
        with self._lock:
            at = self._write_mint_failed.get(book)
        return at is not None and self._now() - at < BOOK_GRANT_RETRY_SECONDS

    def note_write_mint_failed(self, book: str) -> None:
        with self._lock:
            self._write_mint_failed[book] = self._now()

    def put_route_refused(self, book: str) -> bool:
        with self._lock:
            held = self._put_refused.get(book)
        return held is not None and self._now() - held[0] < held[1]

    def note_put_route_refused(self, book: str, *, transient: bool = False) -> None:
        """Remember a bulk-route refusal: for the refusal TTL, or — `transient`, a 503, which W2b sends for
        a node with no durable store but a Cloud Run cold start or overload also sends — for
        `BOOK_GRANT_RETRY_SECONDS` only, so one blip does not keep a deployment on signed PUTs for ten
        minutes."""
        with self._lock:
            self._put_refused[book] = (self._now(),
                                       min(BOOK_GRANT_RETRY_SECONDS, self._ttl) if transient else self._ttl)
            self._write_granted.pop(book, None)

    def put_levels_refused(self, book: str) -> bool:
        """This media server has no ordered bulk route (`put-levels`) — learned by one backend, believed by
        every backend of the requester for the refusal TTL, as `put_route_refused` is for `put`."""
        with self._lock:
            at = self._put_levels_refused.get(book)
        return at is not None and self._now() - at < self._ttl

    def note_put_levels_refused(self, book: str) -> None:
        """A 404/405 on `put-levels`: a media server predating it. Says nothing about `put` or the grant."""
        with self._lock:
            self._put_levels_refused[book] = self._now()

    def forget_grant(self, book: str, cap: str) -> None:
        """Drop `cap` — a backend found it refused — unless another backend has since replaced it."""
        with self._lock:
            if self._granted.get(book, (None,))[0] == cap:
                self._granted.pop(book, None)

    def refused(self, book: str) -> bool:
        with self._lock:
            at = self._refused.get(book)
            return at is not None and self._now() - at < self._ttl

    def note_refused(self, book: str) -> None:
        with self._lock:
            self._refused[book] = self._now()
            self._granted.pop(book, None)

    def note_accepted(self, book: str) -> None:
        """A book grant WORKED for `book` — forget any refusal, whoever recorded it. The self-heal for a
        refusal that was learned wrongly or has since stopped being true."""
        with self._lock:
            self._refused.pop(book, None)

# Safety margin subtracted from a grant's OWN `expires_at` before reuse. The server states the expiry; this
# only keeps the client from spending the last seconds of it, since a grant is used some time after it is
# fetched and the media server checks it later still.
#
# An earlier version guessed a fixed 300s reuse window from a docstring that said capabilities live an
# hour. They do not — that was the DELEGATION expiry; `index.authz.DEFAULT_TTL_SECONDS` is 300. So the
# window equalled the lifetime exactly and the cache would hand out credentials with seconds left, which
# `exists()` turns into a false "object absent". Never infer a TTL a server can tell you.
GRANT_EXPIRY_MARGIN_SECONDS = 30

# A grant with no `expires_at` (an index that predates the field) is reused for this long at most.
GRANT_REUSE_SECONDS = 60

# mint(book, kuri) -> (capability, redirect_url|None): authorize a (book, kuri) and hand back the header(s).
Mint = Callable[[str, str], Tuple[str, Optional[str]]]
# put(book, kuri, data) -> None: durably write sealed bytes to the authoritative store (signed PUT into GCS).
Put = Callable[[str, str, bytes], None]


def _default_put(url: str, data: bytes) -> None:
    # Through the kept-alive pool (see `http_pool`): every signed PUT of a commit went to the same bucket
    # host, and each paid its own TLS handshake. STREAMED, so the timeout is a stall limit and a slow but
    # steady uplink ships a body of any size (`http_pool.request`, `transport.GATEWAY_PUT_TIMEOUT_DEFAULT`).
    from .http_pool import request
    from .transport import gateway_put_timeout
    request("PUT", url, body=bytes(data), headers={"Content-Type": "application/octet-stream"},
            timeout=gateway_put_timeout(), stream=True)


class HttpGatewayBackend:
    """A `store.Backend` (write/read/exists/delete by kuri) over a media gateway for ONE book. `mint(book,
    kuri) -> (capability, redirect_url|None)` authorizes each object; `get(url, headers) -> bytes` and
    `post(url, data, headers) -> bytes` are the HTTP client (urllib by default, injected for tests)."""

    def __init__(self, media_base: str, book_uuid: str, mint: Mint, *,
                 get: Callable = None, post: Callable = None, put: Optional["Put"] = None,
                 resolver=None, batch_mint: Callable = None, batch_put: Callable = None,
                 presence: Callable = None, http_put: Callable = None, book_mint: Callable = None,
                 grant_memory: Optional["BookGrantMemory"] = None, book_write_mint: Callable = None):
        self._media_static = str(media_base).rstrip("/")   # the constructor floor (today's behavior)
        self._book = book_uuid
        self._mint = mint
        self._get = get or (lambda url, headers: _default_get(url, headers))
        self._post = post or (lambda url, data, headers: _default_post(url, data, headers))
        self._put = put   # (book, kuri, data) -> None: DURABLE write to the authoritative store; else local-only
        # OPTIONAL endpoint_resolver.EndpointResolver: resolve the MEDIA base per-book from the chain-published
        # channel_config binding, and FOLLOW a media 421 once. None → self._media is the static base, byte-for
        # -byte today's behavior (no chain read, no retry).
        self._resolver = resolver
        self._batch_mint = batch_mint
        self._book_mint = book_mint
        # THE BOOK GRANT: (capability, expires_at) covering every kuri in this book, or None. One token
        # instead of one per object, so a transfer's negotiation count stops scaling with its object
        # count — and a renewal is ONE call rather than N. `None` means either the route was never wired
        # or this index does not offer it; both fall through to the per-object path unchanged.
        self._book_grant = None
        # …and whether asking is still worth it. An index without the route answers the same way every
        # time, so a transfer of 10 000 objects must not ask 10 000 times: one refusal closes the door for
        # the life of this backend. Distinguishing "no route" from a transient failure is the caller's
        # concern; treating both as permanent would be wrong, so ONLY a definitive answer sets this.
        self._grant_memory = grant_memory if grant_memory is not None else BookGrantMemory()
        self._book_grant_unavailable = self._grant_memory.refused(book_uuid)
        # A media server that predates the batch route answers 404/405 for it. Without a latch every
        # level of every clone pays one wasted POST forever, uncounted — the same shape
        # `_book_grant_unavailable` exists for one layer up. Counted, so a deployment on the slow path is
        # visible rather than merely slow.
        self._batch_unavailable = False
        self.batch_route_refusals = 0
        #: Earliest time an automatic book-grant ACQUISITION may be attempted again. On a COLD PARALLEL
        #: start that is one book mint plus (workers - 1) per-object mints, not one wasted mint: the
        #: first burst of reads all find no grant and race into the window together. Self-correcting once
        #: the grant lands, deliberately unlocked — a lock here would be held across an index round trip
        #: on the hot read path, and two real races in this class have already come from cleverness here.
        #: A TIME, not a
        #: boolean, and the difference is a real defect rather than a style choice: `_book_cap` re-enters
        #: the acquire branch after a failed RENEWAL (it drops the stale grant first), so a single 502 at
        #: the renewal boundary latched a boolean and disabled the grant for the life of the backend —
        #: silently, with `_book_grant_unavailable` False and `book_grant_refusals` 0, so the observability
        #: this file exists for reported a healthy deployment while every read paid per object. One
        #: transient blip turned every later read into a per-object mint, though a book mint would have
        #: succeeded every time. It also contradicted `prefetch_book`'s own docstring, which refuses to
        #: latch a transient failure for exactly this reason.
        self._book_grant_retry_after = 0.0
        # OBSERVABLE, because two correct silent degrades compose into a lie. `navigate._prefetch` swallows
        # by design and this backend falls back to per-object mints — so a deployment where the book grant
        # never works looks EXACTLY like the slow clone it was meant to replace, and nobody learns the
        # media-server half never shipped. This counts every refusal, so a caller can tell "no book grants
        # here" from "book grants working"; without it the difference is invisible in production.
        self.book_grant_refusals = 0
        # THE BOOK WRITE GRANT (`/authorize-write-prefix`): one HMAC token for every write into this book,
        # where `/authorize-write-batch` IAM-signed a URL per object (~5 s for a twenty-object commit). Spent
        # at the media server's bulk write route; `None` → today's signed PUTs, unchanged.
        self._book_write_mint = book_write_mint
        self._book_write = None                   # (capability, expires_at)
        self._book_write_retry_after = 0.0
        #: The media server has no bulk write route (it predates W2) or refused the token — latched, so a
        #: commit does not pay a failed request per level; counted, so a deployment on the slow path shows.
        self._put_route_unavailable = False
        #: Consecutive per-object writes on the book grant that did not land (a stale media binding, a
        #: failing mount, a timeout). At `GRANT_WRITE_FAILURES_BEFORE_BACKOFF` the push stops trying the
        #: grant until `_grant_write_retry_after`, so `prefetch_write` signs in batches again meanwhile.
        self._grant_write_failures = 0
        self._grant_write_retry_after = 0.0
        self.grant_write_backoffs = 0
        self.put_route_refusals = 0
        #: …and the ORDERED bulk route (`put-levels`) is missing: latched and counted the same way, apart
        #: from `put`'s, since a media server can have `put` and predate `put-levels`.
        self._put_levels_unavailable = False
        self.put_levels_refusals = 0
        #: True once a read served on the BOOK grant has actually come back — the media server holds this
        #: book's bytes and honours the grant. Until then a per-object prefetch is still worth minting,
        #: because a grant the media server refuses sends every read back to per-object mints.
        self._book_grant_proven = False
        #: Consecutive book-grant reads that FAILED while the grant was proven and whose per-object retry
        #: then served — see `read`. Reset by any read the grant serves.
        self._proven_misses = 0
        #: Kuris THIS backend has written. A book-grant miss on one of them is no evidence about the grant
        #: — the media server may simply not see a just-written object yet (a hypothesis for the
        #: gcsfuse-mounted server, not a measurement) — so it is neither counted nor allowed to retire the
        #: grant, and `prefetch` still mints for them so they keep a batched fallback.
        self._written_here: set = set()
        # kuri -> (capability, redirect_url, minted_at). Populated by `prefetch`, READ (not popped) by
        # `_grant`: one object is commonly read more than once in a single open — `load` walks the folder
        # tree and a subsequent subtree read walks part of it again — and popping made every one of those
        # repeats pay a fresh single mint. That was most of the un-batched
        # reads left after the level prefetch went in.
        #
        # Reuse is bounded by `GRANT_REUSE_SECONDS`, well inside the capability's own TTL, so a long-lived
        # process (a long-lived server may hold a backend for the life of the instance) can never serve a capability
        # that has quietly expired — it re-mints instead. The cap TTL is the security boundary; this is
        # just a shorter, self-imposed one.
        self._grants: dict = {}
        # WRITE side, the exact mirror of `_grants`: kuri -> (put_url, expires_at). Populated by
        # `prefetch_write` over `/authorize-write-batch`, spent by `write`.
        self._batch_put = batch_put
        self._put_grants: dict = {}
        self._http_put = http_put or _default_put
        # PRESENCE, the negotiation cache. `_present` is what the destination said it already holds (plus
        # everything we have since written); `_absent` is what it said it lacks. `exists` answers from
        # either instead of downloading the object to find out.
        #
        # BOTH directions are cached because both round trips are real: a probe for an object the store
        # HAS costs a full download, and a probe for one it LACKS costs a 404 — which is every object of a
        # first push. They fail differently, though, and only one of them is safe to be wrong:
        #   • a stale ABSENT costs a redundant write. Content-addressing makes that idempotent, so the
        #     worst case is bytes sent twice.
        #   • a stale PRESENT would SKIP a blob, so it is bounded instead: only an answer about a kuri we
        #     actually asked about is cached, and `clear_presence` drops the lot when the transfer ends, so
        #     the pre-anchor durability gate probes the store rather than a remembered assertion.
        # An answer that never arrived (a failed batch) caches NEITHER — unknown is not absent.
        self._presence = presence
        self._present: set = set()
        self._absent: set = set()

    def prefetch_presence(self, kuris) -> frozenset:
        """THE NEGOTIATION — ask the destination, in ONE call, which of `kuris` it already holds. Returns
        that subset (empty when there is no presence seam or the call failed).

        This is the biggest cost in a push, not the authorization. `exists` has no HEAD route, so it probes
        by GETting the whole object; a push to a destination that already holds most of the closure
        therefore DOWNLOADS THE ENTIRE BOOK to discover it need not send it. One question replaces that.

        HOW IT FAILS, deliberately, in both directions:
          • an UNAVAILABLE or failing batch yields the empty set — "unknown", so the caller's `exists` falls
            back to the per-object GET probe exactly as before. Never "absent" (which would silently
            re-upload the world) and never "present" (which would skip a blob and let an anchor reference a
            closure that is not durable). This holds CHUNK BY CHUNK: only kuris a chunk actually came back
            for are recorded either way, so a batch that dies halfway leaves its tail unknown rather than
            declaring it absent.
          • the answer is filtered to exactly what was ASKED FOR, so a destination naming kuris nobody
            requested cannot seed the cache.

        TRUST MODEL, pinned: a "present" assertion is WEAKER than the GET probe it replaces — the probe
        fetches the bytes and verifies the content-address, while this is the store's word. It is the same
        authority that serves the reads, so it is not a new trust relationship; but to keep the weaker
        answer out of the place where strength matters, the cache is dropped (`clear_presence`) when the
        transfer ends. The pre-anchor durability gate (`Stack._verify_durable` → `backend.exists`) then
        probes for real, so a false "present" costs a refused anchor, never a phantom one."""
        if self._presence is None:
            return frozenset()
        wanted = [k for k in dict.fromkeys(str(k) for k in kuris if k) if k not in self._present]
        if not wanted:
            return frozenset()
        held: set = set()
        answered: set = set()      # the kuris a chunk actually came back for — NOT simply everything asked
        try:
            # CHUNKED, for the same reason the read prefetch is: over the ceiling the index refuses
            # outright, and the failure is swallowed below — so an unchunked oversized batch would lose the
            # negotiation silently, which is the whole cost back.
            for i in range(0, len(wanted), MAX_BATCH_KURIS):
                sent = wanted[i:i + MAX_BATCH_KURIS]
                held.update(self._presence(self._book, sent) or ())
                answered.update(sent)          # only AFTER the call returned: a chunk that raised is unknown
        except Exception:  # noqa: BLE001 — see the docstring: unknown, so fall back to per-object probes
            if not answered:
                return frozenset()
        fresh = frozenset(k for k in held if k in answered)      # only what was ASKED for
        self._present.update(fresh)
        self._absent.update(answered - fresh)                    # answered-about and not held → send it
        self._absent.difference_update(fresh)
        return fresh

    def clear_presence(self) -> None:
        """Drop the negotiation cache. Called when a transfer ends, so nothing AFTER it — above all the
        pre-anchor durability gate — is served a remembered assertion instead of a real probe."""
        self._present.clear()
        self._absent.clear()

    def prefetch_write(self, kuris, *, skip_if_book_grant: bool = False) -> int:
        """Authorize `kuris` for WRITING in ONE round trip so the PUTs that follow need none. Returns how
        many pre-authorized PUT URLs were cached; a no-op (0) without a `batch_put`, so every caller can
        call it blindly.

        `skip_if_book_grant`: the caller is about to `write` these one by one, and `write` puts an object on
        the BOOK write grant first. Signing a URL per object would then be pure cost — the index mints them
        one after another, ~0.17 s each (a code-book push of thousands of objects spent most of its time
        on it) — so nothing is signed while the grant is usable. Objects over `PUT_OBJECT_MAX_BYTES` then
        take the per-object `/authorize-write` in `write`, the same gate, one call each.

        The write mirror of `prefetch`, and it degrades identically: a failing or unavailable batch is
        swallowed and each `write` falls back to the per-object `/authorize-write` it always used. Never to
        an UNAUTHORIZED write — the fallback is the same gate, run per object, by the same code as before."""
        if self._batch_put is None:
            return 0
        if skip_if_book_grant and self._accept_on_book_grant():
            return 0
        wanted = [k for k in dict.fromkeys(str(k) for k in kuris if k) if k not in self._put_grants]
        if not wanted:
            return 0
        got: dict = {}
        try:
            for i in range(0, len(wanted), MAX_BATCH_KURIS):
                got.update(self._batch_put(self._book, wanted[i:i + MAX_BATCH_KURIS]) or {})
        except Exception:  # noqa: BLE001 — see the docstring: fall back to per-object authorization
            if not got:
                return 0
        now = _time.time()
        asked = set(wanted)                     # only what was ASKED for (the read prefetch's rule)
        fresh = {k: v for k, v in (got or {}).items() if k in asked}
        self._put_grants.update({k: (url, exp if exp else now + GRANT_REUSE_SECONDS)
                                 for k, (url, exp) in fresh.items()})
        return len(fresh)

    def _put_grant(self, kuri: str) -> Optional[str]:
        """The pre-authorized PUT URL for one object, or None (→ authorize it per object). A stale entry is
        dropped rather than spent: a signed URL that has expired would fail the PUT, and a push that fails
        because a cache was optimistic is worse than one that pays a mint."""
        cached = self._put_grants.pop(kuri, None)   # pop, not get+del — this runs under the sync worker pool
        if cached is None:
            return None
        url, expires_at = cached
        if _time.time() < expires_at - GRANT_EXPIRY_MARGIN_SECONDS:
            return url                              # spent once: a kuri is written at most once per push
        return None

    def prefetch(self, kuris) -> int:
        """Authorize `kuris` in ONE round trip so the reads that follow need none. Returns how many grants
        were cached. A no-op (returns 0) without a `batch_mint`, so every caller can prefetch blindly and a
        backend that cannot batch simply mints per object as before.

        BEST-EFFORT BY DESIGN: a failing batch is swallowed and the reads fall back to per-object mints. The
        prefetch is an optimization, and a caller that has already been authorized per object must not start
        failing because the bulk path is unavailable — the authorization itself is still enforced, once per
        object, by exactly the code that enforced it before."""
        if self._batch_mint is None:
            return 0
        # **NOTHING TO MINT ONCE THE BOOK GRANT HAS BEEN PROVEN.** `_grant` answers every read from the book
        # grant first, so per-object grants minted now are never read with — otherwise
        # many `/authorize-batch` calls and tens of seconds in one small window, every one wasted. Proven, not
        # merely held: a grant the media server refuses is how a deployment without the bytes behaves, and
        # there the per-object grants are exactly what the reads fall back to.
        wanted = [k for k in dict.fromkeys(str(k) for k in kuris if k) if k not in self._grants]
        if self._book_grant_proven and self._book_cap() is not None:
            # …EXCEPT what this backend just wrote: those may miss on the grant (see `_written_here`), and
            # their batched per-object grants are the fallback the read-back then uses.
            wanted = [k for k in wanted if k in self._written_here]
        if not wanted:
            return 0
        got: dict = {}
        try:
            # CHUNKED. Over the ceiling the index refuses outright, so an unchunked oversized batch loses
            # batching entirely — and does so silently, since the failure is swallowed below.
            for i in range(0, len(wanted), MAX_BATCH_KURIS):
                got.update(self._batch_mint(self._book, wanted[i:i + MAX_BATCH_KURIS]) or {})
        except Exception:  # noqa: BLE001 — see the docstring: fall back to per-object mints
            if not got:
                return 0
        now = _time.time()
        # Only what was ASKED FOR. The response is ingested into a cache that later reads trust, so an
        # index returning grants for kuris nobody requested must not populate it.
        asked = set(wanted)
        fresh = {k: v for k, v in (got or {}).items() if k in asked}
        self._grants.update({k: (cap, redirect, exp if exp else now + GRANT_REUSE_SECONDS)
                             for k, (cap, redirect, exp) in fresh.items()})
        return len(fresh)

    def prefetch_book(self) -> bool:
        """Negotiate ONE capability for this whole book. True if a grant is now held.

        The bulk authorize that does not go stale object-by-object: `prefetch` mints per-kuri grants and a
        long transfer outlives them, at which point every read pays its own mint again — an authorization
        round trip per object. One book grant is renewed with one call.

        BEST-EFFORT, like `prefetch`: an index without the route, or a refusal, leaves the per-object path
        exactly as it was, so a caller may call this blindly.

        WHAT IS REMEMBERED IS NARROWER THAN IT READS, so it is stated exactly: ONLY a 200 carrying no
        capability sets `_book_grant_unavailable`. An index that does not serve the route at all answers
        404, which `make_gateway_book_mint` raises as `ContentError`, and the `except` below deliberately
        does NOT mark it permanent — a raise cannot distinguish "no such route" from "the index blinked",
        and treating a blink as permanent would keep a deployment on the slow path with nothing to show
        why. The cost is one extra ask per transfer against an index without the route, which is bounded
        and visible; the alternative is unbounded and silent."""
        if self._book_mint is None or self._book_grant_unavailable:
            return False
        try:
            cap, expires_at = self._book_mint(self._book)
        except Exception:  # noqa: BLE001 — see the docstring: fall back to per-object mints
            # Not marked unavailable: this may be a transient index blip, and closing the door on one
            # failure would silently keep a whole deployment on the slow path.
            return False
        if not cap:
            self._note_book_grant_refused()       # a 200 with no capability is a definitive "no"
            return False
        now = _time.time()
        # COERCED HERE, INSIDE A GUARD, because this is the only place `_book_grant` is ever assigned and
        # therefore the only place a malformed expiry can enter. An index answering with an ISO string
        # made this line raise `ValueError` straight out of `prefetch_book` — and `prefetch_book` is now
        # reachable from `read()`, so that surfaced as a raise out of a store read and, through
        # `exists()`, as FALSE FOR A PRESENT OBJECT.
        #
        # A guard in `_book_cap` cannot help: by the time a value is in `_book_grant` it has already been
        # coerced here. That is where the first version of this fix went, and deleting it left the suite
        # green — a guard that survives its own mutation, which this file warns about at the
        # `read_batch` site, written on a comment's false premise that the coercion was already inside
        # a `try`.
        try:
            expiry = float(expires_at) if expires_at else now + GRANT_REUSE_SECONDS
        except (TypeError, ValueError):
            # Unusable expiry: treat the grant as not offered rather than guess a lifetime for a token
            # the server described in terms we do not understand. Not `unavailable` — the route answered,
            # so this may be one bad response — and the backoff bounds the retry.
            return False
        self._book_grant = (cap, expiry)
        self._grant_memory.note_granted(self._book, cap, expiry)
        return True

    def _note_book_grant_refused(self, *, share: bool = True) -> None:
        """Latch a refusal on THIS backend, as it always was; tell every other backend of this deployment
        only when `share` — i.e. only when the refusal is definitive (see `_is_definitive_refusal`)."""
        self._book_grant_unavailable = True
        self.book_grant_refusals += 1
        if share:
            self._grant_memory.note_refused(self._book)

    def _book_cap(self):
        """The live book grant's capability — renewed ONCE if it has gone stale — or `None` if this backend
        holds no usable book grant.

        Extracted so there is exactly ONE definition of "the book grant is live". `_read_batch_once` read
        `self._book_grant[0]` directly, which skipped the expiry margin entirely: the index mints a
        300-second capability, so any transfer still running after ~4.5 minutes — which is every clone
        this route exists for — POSTed an expired token, took a 403, swallowed it, and returned `{}`. The
        level then paid per object, silently, and the grant was never renewed on that path because nothing
        in it ever looked at the clock. The slow path was the DEFAULT for any clone big enough to matter,
        which is the only kind worth batching.
        """
        book = self._book_grant
        if book is None:
            # ACQUIRE IT. Nothing outside this class ever called `prefetch_book`, so in production the
            # grant was never obtained at all — `_grant` skipped its book branch, `read_batch` early
            # returned `{}`, and every layer built on the book-scoped capability was INERT while passing
            # its own tests. The tests passed because they call `prefetch_book()` themselves; so did the
            # live probes. Verifying the mechanism is not verifying that anything reaches it.
            now = _time.time()
            if self._book_mint is None or self._book_grant_unavailable:
                return None
            shared = self._grant_memory.granted(self._book)
            if shared is not None:
                self._book_grant = shared        # another backend of this requester already holds one
                return shared[0]
            if now < self._book_grant_retry_after:
                return None                      # backing off — per-object until the window opens
            # Set BEFORE the attempt, so a raising mint still backs off rather than retrying per read.
            self._book_grant_retry_after = now + BOOK_GRANT_RETRY_SECONDS
            if not self.prefetch_book():
                return None
            book = self._book_grant
            if book is None:
                return None
        cap, expires_at = book
        if _time.time() < expires_at - GRANT_EXPIRY_MARGIN_SECONDS:
            return cap
        self._book_grant = None                  # stale — drop it and try to renew ONCE
        shared = self._grant_memory.granted(self._book)
        if shared is not None and shared[0] != cap and not self._book_grant_unavailable:
            self._book_grant = shared            # a sibling already renewed it: spend that, mint nothing
            return shared[0]
        # BOUND ONCE, not read twice. `prefetch_book()` succeeding does not mean `self._book_grant` is
        # still set when the next line reads it: `read` retires the grant on a book-grant refusal and this
        # method nulls it above, and `_grant` runs under `pmap`'s threads. A `... and self._book_grant is
        # not None` followed by `return self._book_grant[0]` is two reads of a value another thread writes
        # between them — `TypeError: 'NoneType' object is not subscriptable` out of a store read, which
        # `exists()` then swallows into "absent". The extracted version reintroduced exactly the race the
        # docstring below `_grant` was written about; this is the shape it had before.
        renewed = self._book_grant if self.prefetch_book() else None
        return renewed[0] if renewed is not None else None

    def _grant(self, kuri: str):
        """`(capability, redirect_url, is_book_grant)` for one object — from the book grant if one is held,
        else the prefetch cache while it is fresh, else a per-object mint. A stale entry is dropped and
        re-minted rather than sent, so an expired capability can never be handed to the media server as if
        it were live.

        THE THIRD ELEMENT IS RETURNED, not re-derived by the caller, and that is a concurrency fix rather
        than tidiness. `read` used to decide by re-reading `self._book_grant` AFTER this returned; under
        `pmap`'s threads another thread crossing the expiry margin nulls it in between, so the read omits
        `x-mnem-kuri`, the media server answers 400 — and `exists()` swallows that into "absent", which is
        the worst possible shape for it to take. Deciding here, on the value actually being returned, is
        atomic with choosing it."""
        # `pop`, not `get` + `del`: this runs under `pmap`'s threads, and two paths routinely resolve to
        # the SAME kuri under content addressing, so a check-then-delete raced and raised a bare KeyError
        # out of a store read — which `exists()` then swallowed into "absent".
        # THE BOOK GRANT FIRST, because it answers for every object without a round trip. Checked with
        # the same expiry margin as a per-object grant: a token that expires in flight is a failed read,
        # and the whole reason this exists is that the previous scheme's grants went stale mid-transfer.
        # UNCONDITIONAL, because `_book_cap` now acquires as well as renews. Guarding this on
        # `self._book_grant is not None` meant the first read could never take the book path, and no read
        # after it either — the grant only ever existed if a caller had reached past this class to fetch
        # one, and none did.
        cap = self._book_cap()
        if cap is not None:
            return cap, None, True               # no redirect: a signed URL is per-object by construction
        cached = self._grants.pop(kuri, None)
        if cached is not None:
            cap, redirect, expires_at = cached
            if _time.time() < expires_at - GRANT_EXPIRY_MARGIN_SECONDS:
                self._grants[kuri] = cached      # still good: keep it for the next read of this object
                return cap, redirect, False
        cap, redirect = self._mint(self._book, kuri)
        return cap, redirect, False

    def _object_grant(self, kuri: str):
        """`(capability, redirect_url)` for ONE object on the per-object path: a still-fresh grant that
        `prefetch` batched, else a mint. The book-grant fallback in `read` used to mint unconditionally,
        so the batched per-object grants it had prefetched for exactly this case went unused."""
        cached = self._grants.pop(kuri, None)
        if cached is not None:
            cap, redirect, expires_at = cached
            if _time.time() < expires_at - GRANT_EXPIRY_MARGIN_SECONDS:
                self._grants[kuri] = cached
                return cap, redirect
        return self._mint(self._book, kuri)

    @property
    def _media(self) -> str:
        """The media base for THIS book: the resolver's per-book binding when wired (published channel_config
        media_endpoint → deployment core → the constructor static base), else the constructor value verbatim.
        Any resolution miss OR FAILURE falls back to the static base — a transient chain/index blip must
        never fail a media op that would have succeeded statically (never a None URL, never worse than
        today)."""
        if self._resolver is None:
            return self._media_static
        try:
            resolved = self._resolver.resolve(self._book).get("media")
        except Exception:  # noqa: BLE001 — resolution is best-effort; the static base is the floor
            return self._media_static
        return str(resolved).rstrip("/") if resolved else self._media_static

    def _rebind_media_on_misdirect(self, body=None) -> str:
        """Re-resolve the media base after a 421 (drop the cache, resolve again — chain-authoritative when
        chain-backed, else follow the 421 body hint). Returns the fresh base, or the static base if the
        resolver has nothing new (or itself fails — the caller then surfaces the ORIGINAL 421, not a new
        error). No resolver → the static base (caller stops after the single try)."""
        if self._resolver is None:
            return self._media_static
        try:
            fresh = self._resolver.handle_misdirect(self._book, body if isinstance(body, dict) else None)
            base = fresh.get("media")
        except Exception:  # noqa: BLE001
            return self._media_static
        return str(base).rstrip("/") if base else self._media_static

    def _object_url(self, kuri: str, base: Optional[str] = None) -> str:
        return f"{(base or self._media)}/{self._book}/objects/{kuri}"

    def write(self, kuri: str, data: bytes) -> None:
        """Push sealed bytes. With a DURABLE `put` seam (an index-minted signed PUT into the authoritative
        content bucket) the bytes land where the deployment reads them — closing the gap where the media
        gateway's accept route only wrote its EPHEMERAL local disk (so a push never reached GCS and a reader
        hitting the bucket got `unknown kuri`). Without it (local/dev, no cloud bucket) fall back to the
        accept route, which derives + stores the kuri locally. Content-addressing makes either path
        self-validating — bytes can only ever land under the kuri they hash to.

        A PRE-AUTHORIZED URL (from `prefetch_write`) is spent first: N blobs then cost ONE gate verification
        instead of N. Its absence is not an error — the per-object `put` below is the same authorization,
        run the way it always was."""
        pre = self._put_grant(kuri)
        if pre is not None:
            self._http_put(pre, data)             # durable, already authorized: no index round trip at all
            self._mark_written(kuri)              # we just made it present; never re-probe for it
            return
        if self._put is not None and self._write_on_book_grant(kuri, data):
            return
        if self._put is not None:
            self._put(self._book, kuri, data)     # durable: PUT to the signed bucket URL (index-resolved)
            self._mark_written(kuri)
            return
        # A WRITE token where the index offers one: a media server past W2 takes nothing else here.
        cap = self._book_write_cap() or self._mint(self._book, kuri)[0]

        # accept route is book-scoped (`/<book>/objects`); it returns the derived kuri as text/plain. With a
        # resolver, a 421 (this media gateway does not serve the book) re-resolves the media base and retries
        # ONCE at the new endpoint — the media mirror of the index 421 contract.
        def _push(base: str) -> str:
            return self._post(f"{base}/{self._book}/objects", data, {CAPABILITY_HEADER: cap}).decode().strip()

        base = self._media
        try:
            derived = _push(base)
        except Exception as exc:  # noqa: BLE001
            fresh = self._rebind_media_on_misdirect() if _misdirect_status(exc) else None
            if fresh is None or fresh == base:
                raise
            derived = _push(fresh)
        if derived and derived != kuri:
            raise ContentError(f"gateway stored bytes under {derived}, not {kuri} (corrupt push)")
        self._mark_written(kuri)

    def _accept_on_book_grant(self) -> bool:
        """Whether an object may be written on the book write grant right now: the bulk put route has not
        refused it (this backend's latch, or the shared memory — a 503 there lasts BOOK_GRANT_RETRY_SECONDS),
        the push is not backing off after repeated failures, and a grant is held or can be minted."""
        if self._put_route_unavailable or self._grant_memory.put_route_refused(self._book):
            return False
        if _time.time() < self._grant_write_retry_after:
            return False
        return self._book_write_cap() is not None

    def _write_on_book_grant(self, kuri: str, data: bytes) -> bool:
        """Write ONE object on the BOOK write grant — no per-object index call — as a one-frame request to
        the media server's bulk put route (`write_batch`). Returns True when it is stored under `kuri`;
        False when this path cannot be used (too big, no grant, a refusal, a failure), and the caller then
        writes it the per-object signed way.

        It uses the bulk put route: the single-object accept route reads its body under the framework's
        2 MiB default, while the put route takes `PUT_BATCH_MAX_BYTES` and records its refusals in the
        shared memory, where a 503 is remembered briefly. Same
        guarantees as the signed PUT, and one stronger: the media server writes durably (503 on a node that
        is not) and re-derives the kuri from the bytes, refusing a mismatch."""
        if len(data) > PUT_OBJECT_MAX_BYTES or not self._accept_on_book_grant():
            return False
        unwritten = self.write_batch([(kuri, data)])
        if unwritten is None or kuri in unwritten:
            self._grant_write_failures += 1
            if self._grant_write_failures >= GRANT_WRITE_FAILURES_BEFORE_BACKOFF:
                self._grant_write_retry_after = _time.time() + BOOK_GRANT_RETRY_SECONDS
                self._grant_write_failures = 0
                self.grant_write_backoffs += 1
            return False
        self._grant_write_failures = 0
        return True

    def _book_write_cap(self) -> Optional[str]:
        """The live book WRITE capability — acquired or renewed on demand — or `None` if this index does not
        offer one. A mint that raises (an index without the route, a blip) backs off rather than latching,
        exactly as the read grant does: a raise cannot tell "no route" from "the index blinked"."""
        if self._book_write_mint is None:
            return None
        held = self._book_write
        now = _time.time()
        if held is not None and now < held[1] - GRANT_EXPIRY_MARGIN_SECONDS:
            return held[0]
        shared = self._grant_memory.write_granted(self._book)   # another backend of this requester's
        if shared is not None:
            self._book_write = shared
            return shared[0]
        if now < self._book_write_retry_after or self._grant_memory.write_mint_backing_off(self._book):
            return None
        self._book_write_retry_after = now + BOOK_GRANT_RETRY_SECONDS
        try:
            cap, expires_at = self._book_write_mint(self._book)
            expiry = float(expires_at) if expires_at else now + GRANT_REUSE_SECONDS
        except Exception:  # noqa: BLE001 — see the docstring
            self._grant_memory.note_write_mint_failed(self._book)
            return None
        if not cap:
            self._grant_memory.note_write_mint_failed(self._book)
            return None
        self._book_write = (cap, expiry)
        self._book_write_retry_after = 0.0
        self._grant_memory.note_write_granted(self._book, cap, expiry)
        return cap

    def write_batch(self, items) -> Optional[set]:
        """Write MANY objects through the media server's bulk write route, on the book write grant.

        `items` is `[(kuri, bytes)]` — ONE REFERENCE LEVEL, so nothing in it names anything else in it (the
        caller, `DeferredWrites.flush`, orders levels). Returns the set of kuris NOT written — each to be
        written the per-object way — or `None` when the route cannot be used at all (no write grant, a
        media server predating W2, a refused token, a failed request): the caller then writes the whole
        level as it always did. Never raises for a route problem; the per-object path is the fallback.

        The server re-derives every kuri from its bytes and refuses a mismatch, so a batch can never place
        bytes at another address; a frame it did not answer `ok`/`held` is simply returned as unwritten."""
        if self._put_route_unavailable or self._grant_memory.put_route_refused(self._book):
            return None
        items = [(str(k), bytes(d)) for k, d in items]
        big = {k for k, d in items if len(d) > PUT_OBJECT_MAX_BYTES}
        small = [(k, d) for k, d in items if k not in big]
        if not small:
            return set(big)
        cap = self._book_write_cap()
        if cap is None:
            return None
        chunks: list = [[]]
        size = 0
        for k, d in small:
            if chunks[-1] and (size + len(d) > PUT_BATCH_MAX_BYTES or len(chunks[-1]) >= PUT_BATCH_MAX_FRAMES):
                chunks.append([])
                size = 0
            chunks[-1].append((k, d))
            size += len(d)
        unwritten = set(big)
        for chunk in chunks:
            body = b"".join(f"{k} {len(d)}\n".encode("ascii") + d for k, d in chunk)
            try:
                raw = self._post(f"{self._media}/{self._book}/objects/put", body, {CAPABILITY_HEADER: cap})
            except Exception as exc:  # noqa: BLE001 — the per-object path is always there
                code = getattr(exc, "code", None)
                if code in _NO_PUT_ROUTE:
                    # A 503 is "not now" (a cold start, an overload, or a node with no durable store) and is
                    # remembered for BOOK_GRANT_RETRY_SECONDS in the shared memory only; latching it on the
                    # backend would keep a long push on signed PUTs for its whole life.
                    if code != 503:
                        self._put_route_unavailable = True
                    self.put_route_refusals += 1
                    self._book_write = None
                    self._grant_memory.note_put_route_refused(self._book, transient=(code == 503))
                if chunk is chunks[0]:
                    return None                  # nothing written yet: the caller writes the level itself
                unwritten.update(k for k, _d in chunk)
                continue
            answered = {}
            for line in bytes(raw).decode("utf-8", "replace").splitlines():
                kuri, _, status = line.strip().rpartition(" ")
                answered[kuri] = status
            for k, _d in chunk:
                if answered.get(k) in ("ok", "held"):
                    self._mark_written(k)
                else:
                    unwritten.add(k)
        return unwritten

    def write_levels(self, levels) -> Optional[set]:
        """Write a whole flush's REFERENCE LEVELS through the media server's ordered bulk route, children
        first, in as few requests as the limits allow.

        `levels` is `[[(kuri, bytes)]]` in reference order (`store._reference_levels`): nothing in a level
        names anything in the same or a later level. The server writes level k only after every frame of
        level k−1 answered `ok`/`held`, and answers everything after a failed level `skipped`, unwritten — so
        a failure leaves only complete subtrees, whatever the request boundaries. Consecutive levels
        are PACKED into one request under `PUT_BATCH_MAX_BYTES` / `PUT_BATCH_MAX_FRAMES`; a level too big for
        what is left is split across requests, and each request is sent only after the previous one wrote
        EVERY frame. Packing stops before the first level holding an object over `PUT_OBJECT_MAX_BYTES`: that
        level and everything after it are left for the caller, since writing a later level before it would
        break the order.

        **A KURI NOT RETURNED IS DURABLE, AND CALLERS MAY RELY ON IT** (`store._write_levels_first`,
        `Stack.anchor_book_delta`): the server answers a frame `ok`/`held` only after `sync_all` into its
        durable root, and refuses the route (503) on a node without one — W2b, which `put-levels`
        postdates. Only `ok`/`held` frames are counted written here; anything else is returned.

        Returns the set of kuris NOT written — the caller resumes its per-level path from the first level
        that holds one — or `None` when the route cannot be used at all (no write grant, a media server
        without `put-levels`, a refused token, a first request that failed): the caller then writes every
        level the way it did before this existed. Never raises for a route problem."""
        if (self._put_levels_unavailable or self._put_route_unavailable
                or self._grant_memory.put_levels_refused(self._book)
                or self._grant_memory.put_route_refused(self._book)):
            return None
        levels = [[(str(k), bytes(d)) for k, d in level] for level in levels]
        every = [k for level in levels for k, _d in level]
        cut = next((i for i, level in enumerate(levels)
                    if any(len(d) > PUT_OBJECT_MAX_BYTES for _k, d in level)), len(levels))
        sendable = [level for level in levels[:cut] if level]
        if not sendable:
            return set(every)
        cap = self._book_write_cap()
        if cap is None:
            return None
        requests = self._pack_levels(sendable)
        written: set = set()
        for n, request in enumerate(requests):
            body = PUT_LEVEL_BARRIER.join(
                b"".join(f"{k} {len(d)}\n".encode("ascii") + d for k, d in level) for level in request)
            try:
                raw = self._post(f"{self._media}/{self._book}/objects/put-levels", body, {CAPABILITY_HEADER: cap})
            except Exception as exc:  # noqa: BLE001 — the per-level path is always there
                code = getattr(exc, "code", None)
                if code in _NO_PUT_LEVELS_ROUTE:
                    self._put_levels_unavailable = True
                    self.put_levels_refusals += 1
                    self._grant_memory.note_put_levels_refused(self._book)
                elif code in _NO_PUT_ROUTE:          # 403 / 503: what `put` would answer too
                    if code != 503:                  # a 503 is brief, in the shared memory only
                        self._put_route_unavailable = True
                    self.put_route_refusals += 1
                    self._book_write = None
                    self._grant_memory.note_put_route_refused(self._book, transient=(code == 503))
                if n == 0:
                    return None                  # nothing written: the caller writes every level itself
                break
            answered = {}
            for line in bytes(raw).decode("utf-8", "replace").splitlines():
                kuri, _, status = line.strip().rpartition(" ")
                answered[kuri] = status
            # A frame counts as written ONLY on its own `ok`/`held` line: a missing line (a short or truncated
            # 200 body) is "not written". And once a level holds a frame that did not answer so, nothing in a
            # LATER level of this request is believed either, whatever its line says — the caller resumes
            # from that level, and a `held` re-write of something that did land costs nothing.
            complete = True
            for level in request:
                if not complete:
                    break
                for k, _d in level:
                    if answered.get(k) in ("ok", "held"):
                        self._mark_written(k)
                        written.add(k)
                    else:
                        complete = False
            if not complete:
                break                            # the next request would sit above what did not land
        return {k for k in every if k not in written}

    @staticmethod
    def _pack_levels(levels) -> list:
        """`levels` as requests: each a list of (partial) levels whose encoded body stays within
        `PUT_BATCH_MAX_BYTES` and `PUT_BATCH_MAX_FRAMES`. Levels fill a request in order; one that does not
        fit continues in the next request. A single frame larger than the budget still goes (alone) —
        `write_levels` never hands one over `PUT_OBJECT_MAX_BYTES`, which is under it."""
        requests: list = [[]]
        size = frames = 0
        for level in levels:
            requests[-1].append([])
            if len(requests[-1]) > 1:
                size += len(PUT_LEVEL_BARRIER)
            for k, d in level:
                cost = len(k) + len(str(len(d))) + 2 + len(d)
                if frames and (size + cost > PUT_BATCH_MAX_BYTES or frames >= PUT_BATCH_MAX_FRAMES):
                    if not requests[-1][-1]:
                        requests[-1].pop()       # the level had not started here: begin it in the next
                    requests.append([[]])
                    size = frames = 0
                requests[-1][-1].append((k, d))
                size += cost
                frames += 1
        return requests

    def _mark_written(self, kuri: str) -> None:
        """A blob we just PUT is present, whatever the negotiation said a moment ago."""
        self._present.add(kuri)
        self._absent.discard(kuri)
        self._written_here.add(kuri)

    def read_batch(self, kuris) -> dict:
        """Fetch MANY objects in ONE request. `{kuri: bytes}` for those served — absent keys are the
        caller's to fetch individually.

        A clone's cost is round trips, not bytes: each object on the per-object path is a capability mint,
        a gateway GET and a redirect follow, so at thousands of objects the latency is the whole bill. This
        collapses a level of the tree into one call.

        REQUIRES A BOOK GRANT, because a per-object capability names one kuri and cannot cover a list — the
        request shape that primitive exists for. Returns `{}` without one rather than guessing, so a caller
        can always fall back.

        EVERY OBJECT IS VERIFIED against the kuri that named it, exactly as `read` does. The batch is a
        transport optimisation and changes nothing about trust: a frame whose bytes hash elsewhere is
        dropped, not returned, so a tampered or truncated stream costs a re-fetch rather than corrupting a
        tree.

        Three answers per kuri, and the difference matters to the caller:
          · bytes            — served;
          · `-1` absent      — this gateway does not hold it; fetch it individually;
          · `-2` deferred    — held, but over the response budget; ASK AGAIN and it will be served.
        Deferred kuris are retried here, bounded, because the server guarantees progress (its first served
        object is unconditional) — so the loop terminates rather than needing the caller to know the rule.
        """
        # DROPPED BEFORE SENDING, not after being refused. The media server parses every line of the
        # request body and answers 400 for the WHOLE request if any one of them is not a content address —
        # so a single malformed entry in a level costs the entire chunk its batch, and the caller silently
        # pays per object for a hundred healthy objects because of one bad one. A kuri that cannot be sent
        # is simply left out; it is absent from the result, which already means "fetch it yourself", and
        # `read` raises there with a real error. This never rejects a kuri the server would have accepted:
        # it is the same constraint `Kuri::parse` applies (lowercase-alnum scheme, lowercase hex hash).
        wanted = [k for k in (str(k) for k in dict.fromkeys(kuris) if k) if _is_content_address(k)]
        if not wanted or self._batch_unavailable:
            # The `self._book_grant is None` test that used to be here made this route unreachable on a
            # backend that had never been handed a grant — which was every backend in production, since
            # nothing acquired one. `_read_batch_once` goes through `_book_cap`, which now ACQUIRES as
            # well as renews and returns None when it genuinely cannot, so the check was both wrong and
            # redundant.
            return {}
        out: dict = {}
        # CHUNKED AT THE MEDIA SERVER'S CEILING, because over it the server refuses the whole request and
        # a wide folder would get nothing at all rather than several batches.
        for start in range(0, len(wanted), _BATCH_MAX_KURIS):
            pending = wanted[start:start + _BATCH_MAX_KURIS]
            for _round in range(_BATCH_ROUNDS):
                got, deferred = self._read_batch_once(pending)
                out.update(got)
                if got:
                    self._book_grant_proven = True       # the media server served on the book grant
                if not deferred or not got:
                    # No deferrals left, or a round that served NOTHING — the second is the important
                    # guard: it means asking again cannot help, so retrying would spin. The caller fetches
                    # the rest per object.
                    break
                pending = deferred
            if self._batch_unavailable:
                break                            # no route here at all; stop paying for the remaining chunks
        return out

    def _note_batch_absent(self, exc: Exception) -> None:
        """Latch "this media server has no batch route" on a definitive 404/405, and count it.

        Definitive rather than transient, which is why it latches: a server without the route will not grow
        one mid-transfer, and re-asking costs a wasted POST on every level for the rest of the clone. Kept
        separate from `_book_grant_unavailable` — the index can mint book grants while the media server is
        older than this route, and conflating them would give up the grant, which still speeds up every
        per-object read, over a missing batch endpoint.

        The count therefore reaches 1 and stops, by construction (the same shape as
        `book_grant_refusals`). It is a flag with a number's type: what makes it useful is that a
        deployment silently on the per-object path is READABLE, not that it accumulates.
        """
        if getattr(exc, "code", None) in (404, 405):
            self._batch_unavailable = True
            self.batch_route_refusals += 1

    def _read_batch_once(self, kuris) -> tuple:
        """One batch request. `({kuri: bytes}, [deferred kuris])`; `({}, [])` on any failure.

        Follows a media 421 ONCE, exactly as `read` and `write` do, and LATCHES a 404/405 — a server
        without the route will never grow one mid-transfer, and re-asking every level is a wasted POST per
        level for the rest of the clone.
        """
        cap = self._book_cap()          # NOT `self._book_grant[0]` — see `_book_cap`
        if not cap:
            return {}, []
        body = "\n".join(kuris).encode("utf-8")
        base = self._media
        headers = {CAPABILITY_HEADER: cap}
        try:
            raw = self._post(f"{base}/{self._book}/objects/batch", body, headers)
        except Exception as exc:  # noqa: BLE001 — a batch is an optimisation; per-object is the answer
            if _misdirect_status(exc):
                fresh = self._rebind_media_on_misdirect()
                if fresh is not None and fresh != base:
                    try:
                        raw = self._post(f"{fresh}/{self._book}/objects/batch", body, headers)
                    except Exception as retry_exc:  # noqa: BLE001
                        # The REBOUND endpoint gets the same latch. A 421 says "ask them", and if `them`
                        # has no batch route then this deployment has none — leaving the latch unset here
                        # meant a rebound book paid a wasted POST on every level for the rest of the clone,
                        # which is the case the latch was added for.
                        self._note_batch_absent(retry_exc)
                        return {}, []
                    return self._parse_batch(bytes(raw), kuris)
                return {}, []
            self._note_batch_absent(exc)
            return {}, []
        return self._parse_batch(bytes(raw), kuris)

    def _parse_batch(self, raw: bytes, requested) -> tuple:
        """Parse the framed stream. Malformed input yields what was read so far, never an exception: the
        caller's fallback is per-object fetching, and a parse error must degrade to that rather than
        failing a clone.

        FILTERED TO EXACTLY WHAT WAS ASKED FOR. `prefetch`, `prefetch_write` and `prefetch_presence` each
        state and enforce this rule and this did not: a server naming kuris nobody requested could seed
        the result, and — worse — a `-2` for an unrequested kuri went into `pending`, so the next round
        went and asked for a kuri the caller never wanted. A response is untrusted input even from a
        server we are authorized against.
        """
        want = frozenset(str(k) for k in requested)
        served: dict = {}
        deferred: list = []
        i = 0
        while i < len(raw):
            nl = raw.find(b"\n", i)
            if nl < 0:
                break
            head = raw[i:nl].decode("utf-8", "replace")
            i = nl + 1
            kuri, _, length = head.rpartition(" ")
            try:
                n = int(length)
            except ValueError:
                break            # a malformed header — stop, keeping the frames already read
            if n < 0:
                if n == -2 and kuri in want:
                    deferred.append(kuri)
                continue
            data = raw[i:i + n]
            i += n
            # A truncated final frame needs no separate guard: the slice comes back short, its hash does
            # not match, and it is dropped by the check below — which is the same outcome, held by the
            # check that is load-bearing anyway. An explicit `i + n > len(raw)` break was behaviourally
            # inert (its mutation left the suite green), and an inert guard reads as the thing protecting
            # the invariant.
            if kuri in want and blake3_kuri(data) == kuri:
                served[kuri] = data
            # …else DROPPED, silently and deliberately: the caller re-fetches it individually and `read`
            # raises there. A batch must never be a way to smuggle in bytes that fail their own address,
            # nor an object that was never asked for.
        return served, deferred

    def read(self, kuri: str) -> bytes:
        """Fetch sealed bytes + verify the content-address before returning (trustless — a substituted blob
        is rejected). The gateway 302s a private-bucket read to a signed URL; urllib follows it. The archiver
        unseals a layer up."""
        cap, redirect, is_book_grant = self._grant(kuri)
        cap_used = cap
        headers = {CAPABILITY_HEADER: cap}
        if redirect:
            headers[REDIRECT_HEADER] = redirect
        if is_book_grant:
            # A book grant covers every kuri here, so it cannot itself say WHICH one — the server needs
            # this to know. `_grant` reports it with the capability it chose, so this cannot disagree with
            # what is actually in the request even while another thread is renewing the grant.
            headers[KURI_HEADER] = kuri

        # As with write: a resolver follows a media 421 once (re-resolve the base, retry at the new endpoint).
        base = self._media
        try:
            data = self._get(self._object_url(kuri, base), headers)
            if is_book_grant:
                self._grant_memory.note_accepted(self._book)   # it WORKED — heal any shared refusal
                self._book_grant_proven = True
                self._proven_misses = 0
        except Exception as exc:  # noqa: BLE001
            fresh = self._rebind_media_on_misdirect() if _misdirect_status(exc) else None
            if fresh is not None and fresh != base:
                data = self._get(self._object_url(kuri, fresh), headers)
            elif is_book_grant:
                # THE MEDIA SERVER MAY NOT ACCEPT BOOK GRANTS. Retry this read on the per-object path —
                # the one that worked before any of this existed — and decide from the RESULT.
                #
                # Deliberately NOT keyed on a status code. The obvious rule — "degrade on a 4xx" — is
                # wrong for the window this exists to survive: the index that MINTS book grants can be
                # deployed before the media server that understands them, and that server answers 500,
                # not 4xx (`Kuri::parse` rejects the `*` sentinel and `serve` returns
                # INTERNAL_SERVER_ERROR). A 4xx-only rule fires in every window except the one that
                # actually happens.
                #
                # RETIRE ONLY IF THE RETRY SUCCEEDS, which is the whole discrimination. An earlier version
                # retired on ANY failure, and a 404 for a genuinely absent object is such a failure — so
                # the first cache miss killed the grant for the life of the backend. That is not a corner:
                # `exists()` probes with a GET because the gateway has no HEAD route, and probing objects
                # that are NOT yet there is the normal case in the very clone/push workload this exists to
                # speed up. The optimisation switched itself off on first contact with its own use case,
                # and the counter reported a healthy deployment as broken.
                #
                # A failed retry means the object is absent — the book grant proved nothing either way, so
                # it survives and the exception propagates untouched. A SUCCEEDED retry means the object is
                # there and the book grant specifically was refused: that, and only that, is evidence
                # about the server. Costs no extra request over the previous version.
                cap, redirect = self._object_grant(kuri)       # NOT `_grant`: that would hand back the
                retry = {CAPABILITY_HEADER: cap}               # book grant we are trying to go around
                if redirect:
                    retry[REDIRECT_HEADER] = redirect
                data = self._get(self._object_url(kuri, base), retry)
                # Reached only when the per-object read SUCCEEDED.
                #
                # **A MISS ON SOMETHING THIS BACKEND JUST WROTE IS NOT EVIDENCE.** The media server may not
                # see a just-written object yet (a hypothesis for a gcsfuse-mounted bucket), and the gate's
                # read-back reads exactly those, all at once — so counting them would retire the grant, and
                # share the refusal deployment-wide, on every commit.
                #
                # **AND A PROVEN GRANT IS NOT RETIRED BY ONE MISS ON ANYTHING ELSE.** Three in a row, with
                # no served read between them, retire it: that is a server that stopped honouring the grant.
                # (`_proven_misses` is not locked; under concurrent reads "in a row" is approximate.)
                if kuri in self._written_here:
                    pass
                elif self._book_grant_proven and self._proven_misses < _PROVEN_MISSES_TO_RETIRE - 1:
                    self._proven_misses += 1
                else:
                    # Retire for the life of this backend, not per read, so later reads go straight down
                    # the per-object path.
                    self._book_grant = None
                    self._book_grant_proven = False
                    self._proven_misses = 0
                    self._grant_memory.forget_grant(self._book, cap_used)
                    self._note_book_grant_refused(share=_is_definitive_refusal(exc))
            else:
                raise
        if blake3_kuri(data) != kuri:
            raise ContentIntegrityError(f"content-address mismatch for {kuri} (fetched bytes hash elsewhere)")
        return data

    def exists(self, kuri: str) -> bool:
        """Answered from the NEGOTIATION cache when it holds this kuri (`prefetch_presence`, or a write this
        backend already made); otherwise the gateway has no HEAD route, so probe with a GET. Any
        fetch/verify failure → not present here.

        The GET probe is why a push used to cost a full download of everything already present — it is the
        fallback now, not the norm, and it stays whole so an unavailable negotiation costs speed and nothing
        else."""
        if kuri in self._present:
            return True
        if kuri in self._absent:
            return False
        try:
            self.read(kuri)
            return True
        except Exception:  # noqa: BLE001 — any failure means "not readable here", which is what exists asks
            return False

    def delete(self, kuri: str) -> None:
        """The shared gateway is append/write-once for a remote pusher — deletion is a custodian/GC concern,
        not a remote actant's. No-op (kilai's push path never deletes on origin; migration is node-side)."""
        return None


def _index_post(resolver, book: str, static_base: str, path: str, body: dict,
                post_json: Callable[[str, dict], Tuple[int, dict]]) -> Tuple[int, dict]:
    """One index POST, endpoint-resolved: with a `resolver` (endpoint_resolver.EndpointResolver) the base
    comes from the chain-published per-book binding and a 421 misdirect is followed ONCE; without one the
    static `index_base` is used verbatim (today's behavior). A resolver with no answer falls back to the
    static base — never a None URL."""
    if resolver is None:
        return post_json(f"{static_base}{path}", body)
    from .endpoint_resolver import with_misdirect_retry

    def _call(base) -> Tuple[int, dict]:
        return post_json(f"{str(base or static_base).rstrip('/')}{path}", body)

    return with_misdirect_retry(resolver, book, _call)


def _misdirect_detail(status: int, grant) -> str:
    """Name the advertised endpoint on a (double-)421 so the operator can fix the binding in one read."""
    if status == 421 and isinstance(grant, dict):
        return (f"misdirected — this index does not serve the book; its channel is published to "
                f"{grant.get('index_endpoint')!r}")
    return f"{grant.get('detail') if isinstance(grant, dict) else grant}"


def make_gateway_mint(*, index_base: str, requester: str, chain_sign: Callable[[bytes], str],
                      now: Callable[[], int], nonce: Callable[[], str],
                      post_json: Callable[[str, dict], Tuple[int, dict]],
                      ttl_seconds: int = 3600, resolver=None) -> Mint:
    """A `mint(book, kuri) -> (capability, redirect_url|None)` that authorizes each object via the index's
    `POST /authorize-request`. `chain_sign` is the cold chain key (injected — substrate stays at the CLI
    edge); `requester` is its ss58 address; `post_json(url, body) -> (status, json)` is the HTTP client.
    `resolver` (optional) resolves the index per book from the chain-published binding + follows a 421 once.
    Raises `ContentError` on a non-200 (so a push/read fails loudly rather than sending an empty cap)."""
    from .reqauth import authorize_request_body

    base = str(index_base).rstrip("/")

    def mint(book: str, kuri: str) -> Tuple[str, Optional[str]]:
        body = authorize_request_body(requester, chain_sign, book, kuri,
                                      now=now(), nonce=nonce(), ttl_seconds=ttl_seconds)
        status, grant = _index_post(resolver, book, base, "/authorize-request", body, post_json)
        if status != 200 or "capability" not in grant:
            raise ContentError(f"authorize-request failed ({status}): {_misdirect_detail(status, grant)}")
        return grant["capability"], grant.get("redirect_url")

    return mint


def make_gateway_book_mint(*, index_base: str, requester: str, chain_sign: Callable[[bytes], str],
                          now: Callable[[], int], nonce: Callable[[], str],
                          post_json: Callable[[str, dict], Tuple[int, dict]],
                          ttl_seconds: int = 3600, resolver=None):
    """A `book_mint(book) -> (capability, expires_at)` over `POST /authorize-prefix`: ONE token for the
    whole book.

    `batch_mint` reduced the negotiation to one call per CHUNK, and on a long transfer that still failed:
    the grants EXPIRE before the reads reach them and the reads fall back to per-object mints — the cost
    restored, silently. This makes the negotiation count independent of the object count.

    Raises `ContentError` on a non-200, like the other two mints — EXCEPT that the caller is expected to
    treat an unavailable route as "this index does not offer book grants" and carry on with per-object
    mints. That distinction lives at the call site (`GatewayBackend.prefetch_book`), not here: this
    function's job is to report faithfully what the server said."""
    from .reqauth import authorize_prefix_body

    base = str(index_base).rstrip("/")

    def book_mint(book: str):
        body = authorize_prefix_body(requester, chain_sign, book, now=now(), nonce=nonce(),
                                     ttl_seconds=ttl_seconds)
        status, out = _index_post(resolver, book, base, "/authorize-prefix", body, post_json)
        if status != 200 or "capability" not in out:
            raise ContentError(f"authorize-prefix failed ({status}): {_misdirect_detail(status, out)}")
        # The SERVER states the expiry — the same lesson `batch_mint` records: a client that assumes a TTL
        # gets it wrong.
        return out["capability"], out.get("expires_at")

    return book_mint


def make_gateway_book_write_mint(*, index_base: str, requester: str, chain_sign: Callable[[bytes], str],
                                now: Callable[[], int], nonce: Callable[[], str],
                                post_json: Callable[[str, dict], Tuple[int, dict]],
                                ttl_seconds: int = 3600, resolver=None):
    """A `book_write_mint(book) -> (capability, expires_at)` over `POST /authorize-write-prefix`: ONE WRITE
    token for the whole book, on the actant gate — the write twin of `make_gateway_book_mint`, and the
    replacement for one IAM-signed PUT URL per object. Raises `ContentError` on a non-200 (the caller treats
    an unavailable route as "use signed PUTs")."""
    from .reqauth import authorize_write_prefix_body

    base = str(index_base).rstrip("/")

    def book_write_mint(book: str):
        body = authorize_write_prefix_body(requester, chain_sign, book, now=now(), nonce=nonce(),
                                           ttl_seconds=ttl_seconds)
        status, out = _index_post(resolver, book, base, "/authorize-write-prefix", body, post_json)
        if status != 200 or "capability" not in out:
            raise ContentError(f"authorize-write-prefix failed ({status}): {_misdirect_detail(status, out)}")
        return out["capability"], out.get("expires_at")

    return book_write_mint


def make_gateway_batch_mint(*, index_base: str, requester: str, chain_sign: Callable[[bytes], str],
                            now: Callable[[], int], nonce: Callable[[], str],
                            post_json: Callable[[str, dict], Tuple[int, dict]],
                            ttl_seconds: int = 3600, resolver=None):
    """A `batch_mint(book, kuris) -> {kuri: (capability, redirect_url|None, expires_at|None)}` over
    `POST /authorize-batch`.

    The read twin of what kilai does for writes: N stages cost nothing, one finalize pays. Here N objects
    cost ONE authorization — the device signature, the chain-key delegation and the on-chain listener check
    are per-BOOK facts, and charging them per object is what made opening a book ~90 round trips to the
    index. Same gate, same per-kuri capabilities; run once.

    Raises `ContentError` on a non-200, exactly as the per-object mint does, so a batch fails loudly rather
    than degrading to a partial set the caller would read as "these are the only objects I may have"."""
    from .reqauth import authorize_batch_body

    base = str(index_base).rstrip("/")

    def batch_mint(book: str, kuris) -> dict:
        wanted = sorted(set(str(k) for k in kuris))
        if not wanted:
            return {}
        body = authorize_batch_body(requester, chain_sign, book, wanted,
                                    now=now(), nonce=nonce(), ttl_seconds=ttl_seconds)
        status, out = _index_post(resolver, book, base, "/authorize-batch", body, post_json)
        if status != 200 or "grants" not in out:
            raise ContentError(f"authorize-batch failed ({status}): {_misdirect_detail(status, out)}")
        # (capability, redirect_url, expires_at). The SERVER states the expiry; a client that assumes a
        # TTL gets it wrong — this one assumed an hour when capabilities live 300s.
        return {g["kuri"]: (g["capability"], g.get("redirect_url"), g.get("expires_at"))
                for g in out["grants"]}

    return batch_mint


def make_gateway_put(*, index_base: str, requester: str, chain_sign: Callable[[bytes], str],
                     now: Callable[[], int], nonce: Callable[[], str],
                     post_json: Callable[[str, dict], Tuple[int, dict]],
                     http_put: Callable[[str, bytes], None] = _default_put,
                     ttl_seconds: int = 3600, resolver=None) -> Put:
    """A durable `put(book, kuri, data)` — the WRITE mirror of `make_gateway_mint`. R3-write-authorizes
    `(book, kuri)` at the index's `POST /authorize-write` (actant-gated; the index holds the bucket creds),
    gets back a signed PUT URL into the authoritative content bucket, and PUTs the sealed bytes there. So a
    remote actant's push lands in the durable store the deployment reads — not the gateway's ephemeral disk.
    `resolver` (optional) resolves the index per book + follows a 421 once, exactly as the mint does.
    Raises `ContentError` on a non-200 authorize or a missing `put_url`."""
    from .reqauth import authorize_request_body

    base = str(index_base).rstrip("/")

    def put(book: str, kuri: str, data: bytes) -> None:
        body = authorize_request_body(requester, chain_sign, book, kuri,
                                      now=now(), nonce=nonce(), ttl_seconds=ttl_seconds)
        status, grant = _index_post(resolver, book, base, "/authorize-write", body, post_json)
        if status != 200 or not (isinstance(grant, dict) and grant.get("put_url")):
            raise ContentError(f"authorize-write failed ({status}): {_misdirect_detail(status, grant)}")
        http_put(grant["put_url"], data)

    return put


def make_gateway_batch_put(*, index_base: str, requester: str, chain_sign: Callable[[bytes], str],
                           now: Callable[[], int], nonce: Callable[[], str],
                           post_json: Callable[[str, dict], Tuple[int, dict]],
                           ttl_seconds: int = 3600, resolver=None):
    """A `batch_put(book, kuris) -> {kuri: (put_url, expires_at|None)}` over `POST /authorize-write-batch`.

    The write twin of `make_gateway_batch_mint`, and the same argument holds on this side: the device
    signature, the chain-key delegation and the on-chain ACTANT check are per-BOOK facts, so charging the
    whole gate per object was doing per-object work to answer a per-book question — measured at over half a
    second of authorization per blob, which is minutes of a push of a few hundred files spent
    proving the same thing once per file.

    Raises `ContentError` on a non-200, exactly as the per-object `put` does. `prefetch_write` swallows that
    and falls back to per-object authorization; nothing here decides to write unauthorized."""
    from .reqauth import authorize_batch_body

    base = str(index_base).rstrip("/")

    def batch_put(book: str, kuris) -> dict:
        wanted = sorted(set(str(k) for k in kuris))
        if not wanted:
            return {}
        body = authorize_batch_body(requester, chain_sign, book, wanted,
                                    now=now(), nonce=nonce(), ttl_seconds=ttl_seconds)
        status, out = _index_post(resolver, book, base, "/authorize-write-batch", body, post_json)
        if status != 200 or "grants" not in out:
            raise ContentError(f"authorize-write-batch failed ({status}): {_misdirect_detail(status, out)}")
        return {g["kuri"]: (g["put_url"], g.get("expires_at")) for g in out["grants"]}

    return batch_put


def make_gateway_presence(*, index_base: str, requester: str, chain_sign: Callable[[bytes], str],
                          now: Callable[[], int], nonce: Callable[[], str],
                          post_json: Callable[[str, dict], Tuple[int, dict]],
                          ttl_seconds: int = 3600, resolver=None):
    """A `presence(book, kuris) -> set of the kuris the destination HOLDS` over `POST /presence-batch` —
    the push negotiation, signed and gated exactly like the other batches (one token bound to the set).

    This is what a push has been missing entirely. Without it `HttpGatewayBackend.exists` probes by GETting
    the whole object, so pushing a few hundred files to a destination that already holds most of them downloads
    those in full before sending the few that are new. Git asks once and transfers once; this is the asking.

    Raises `ContentError` on a non-200 (an index that predates the route 404s / 403s). `prefetch_presence`
    swallows it into "unknown" and the caller probes per object — never into "absent", which would re-upload
    everything, and never into "present", which would skip a blob the anchor is about to attest."""
    from .reqauth import authorize_batch_body

    base = str(index_base).rstrip("/")

    def presence(book: str, kuris) -> set:
        wanted = sorted(set(str(k) for k in kuris))
        if not wanted:
            return set()
        body = authorize_batch_body(requester, chain_sign, book, wanted,
                                    now=now(), nonce=nonce(), ttl_seconds=ttl_seconds)
        status, out = _index_post(resolver, book, base, "/presence-batch", body, post_json)
        if status != 200 or "present" not in out:
            raise ContentError(f"presence-batch failed ({status}): {_misdirect_detail(status, out)}")
        return set(out["present"])

    return presence
