"""Chain-resolved endpoint binding (stage 2 of multi-index scale-out): WHICH index/media a book talks to.

The custodian publishes a channel's operating policy — including its `index_endpoint`/`media_endpoint`
DATA GATE — as a PUBLIC `channel_config` on the channel's on-chain `functional_metadata`
(`physical.channel_config`). Stage 1 taught the index to answer 421 for a channel published elsewhere;
this module teaches CLIENTS to resolve that binding and to FOLLOW the 421, so a custodian re-publish
actually reroutes traffic (within a cache TTL) instead of requiring restarts.

`EndpointResolver.resolve(book)` → `{"index": url|None, "media": url|None}` with the precedence the
design fixed in `resolve_endpoints`: the book's published override WINS; unset fields fall back to the
deployment's core endpoints; anything still unset falls back to the caller's STATIC endpoints (today's
env/config values — so a resolver-less or chain-less caller behaves exactly as before). Chain + store
reads happen at FIRST USE per book and on TTL expiry, never per request; ANY resolution failure serves
the static fallback on a short failure TTL (the resolver must never make a working static setup worse).

`with_misdirect_retry` is the client half of the 421 contract: call once at the resolved endpoint; on
421 re-resolve (chain-authoritative when a chain client is wired; else follow the 421 body's advertised
endpoint — an ADVISORY hint whose worst case is relaying one device-key-bound, freshness-windowed
authorize request to a host that still cannot forge sealed content-addressed bytes or hold any key
material) and retry EXACTLY once. Never a third try — two 421s means the routing state
itself is inconsistent, and that must surface loudly, not spin.

Everything here is stdlib + injected I/O; `channel_config` (same package) is imported lazily, and any failure
reading it degrades gracefully to static mode.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Optional

MISDIRECTED_STATUS = 421          # the index's "not mine — ask them" (see index/routing.py)

DEFAULT_TTL_SECONDS = 300.0       # a clean resolve: re-read the published binding every ~5 min
DEFAULT_FAILURE_TTL_SECONDS = 30.0  # a failed resolve: retry soon, don't hammer a broken chain read
_CACHE_CAP = 10_000


class EndpointResolver:
    """`book_uuid -> {"index", "media"}`, chain-published binding first, static config as the floor.

    Modes, by what is wired:
      - CHAIN-BACKED (`mnembook` + `store_factory`): the published `channel_config` override wins;
        `deployment_config` core endpoints then `static_endpoints` fill the gaps. Re-resolve on TTL.
      - PURE-STATIC (either missing): every resolve returns core/static merged — byte-for-byte the
        behavior of the callers' existing hardcoded endpoints, so passing a static-only resolver is
        always safe.

    `store_factory(book_uuid)` returns a content store that can `get` the channel's public config bytes
    (they live at the book's prefix of the deployment bucket — same seam as the index-side guard).
    Thread-safe: callers (TeeRepository mirrors, gateway backends) run on threadpools."""

    def __init__(self, *, mnembook: Any = None, store_factory: Optional[Callable[[str], Any]] = None,
                 deployment_config: Optional[dict] = None, static_endpoints: Optional[dict] = None,
                 ttl_seconds: float = DEFAULT_TTL_SECONDS,
                 failure_ttl_seconds: float = DEFAULT_FAILURE_TTL_SECONDS,
                 clock: Callable[[], float] = time.time):
        self._mnembook = mnembook
        self._store_factory = store_factory
        self._deployment_config = deployment_config
        self._static = dict(static_endpoints or {})
        self._ttl = ttl_seconds
        self._failure_ttl = failure_ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        # book_uuid -> (endpoints, expires_at); endpoints is the RESOLVED {"index", "media"} dict
        self._cache: dict[str, tuple[dict, float]] = {}

    @property
    def chain_backed(self) -> bool:
        return self._mnembook is not None and self._store_factory is not None

    def resolve(self, book_uuid: str) -> dict:
        now = self._clock()
        with self._lock:
            cached = self._cache.get(book_uuid)
            if cached is not None and now < cached[1]:
                return dict(cached[0])
        endpoints, ttl = self._lookup(book_uuid)      # chain/store I/O outside the lock
        with self._lock:
            if len(self._cache) >= _CACHE_CAP:
                self._prune(now)
            self._cache[book_uuid] = (endpoints, now + ttl)
        return dict(endpoints)

    def invalidate(self, book_uuid: str) -> None:
        with self._lock:
            self._cache.pop(book_uuid, None)

    def handle_misdirect(self, book_uuid: str, body: Optional[dict]) -> dict:
        """The 421 reaction: drop the cached binding, then re-resolve. Chain-backed → re-read the
        published config (AUTHORITATIVE — a hostile/stale 421 body cannot redirect a chain-holding
        client). Static-only → follow the body's advertised endpoints (the hint is chain-public data
        relayed by an index; cached on the failure TTL so a bad hint self-corrects quickly; what a
        follower sends is only a device-key-bound signed authorize, never key material)."""
        self.invalidate(book_uuid)
        if self.chain_backed:
            return self.resolve(book_uuid)
        hint_index = (body or {}).get("index_endpoint")
        if not hint_index:
            return self.resolve(book_uuid)            # no usable hint: static merge (caller stops after retry)
        endpoints = {"index": hint_index,
                     "media": (body or {}).get("media_endpoint") or self._merged_static().get("media")}
        now = self._clock()
        with self._lock:
            if len(self._cache) >= _CACHE_CAP:
                self._prune(now)
            self._cache[book_uuid] = (endpoints, now + self._failure_ttl)
        return dict(endpoints)

    def _merged_static(self) -> dict:
        """The no-chain floor: deployment core endpoints, then the caller's static values."""
        core = {"index": None, "media": None}
        if self._deployment_config:
            core = {"index": self._deployment_config.get("core_index_endpoint"),
                    "media": self._deployment_config.get("core_media_endpoint")}
        return {"index": core["index"] or self._static.get("index"),
                "media": core["media"] or self._static.get("media")}

    def _lookup(self, book_uuid: str) -> tuple[dict, float]:
        """One binding read. Precedence: published channel_config override → deployment core → static.
        Any failure (no chain client, `physical` not installed, chain/store blip, unbound book,
        malformed config) → the static merge on the SHORT ttl — never worse than today."""
        if not self.chain_backed:
            return self._merged_static(), self._ttl
        try:
            channel_id = self._mnembook.channel_for_book(book_uuid)
            if channel_id is None:
                return self._merged_static(), self._failure_ttl
            # lazy only for the import cost; channel_config lives in this package now (it was the archivist's `physical`)
            from .channel_config import read_channel_config, resolve_endpoints
            cfg = read_channel_config(self._mnembook, self._store_factory(book_uuid), channel_id)
            resolved = resolve_endpoints(cfg, self._deployment_config)
            return ({"index": resolved["index"] or self._static.get("index"),
                     "media": resolved["media"] or self._static.get("media")}, self._ttl)
        except Exception:  # noqa: BLE001 — resolution must never break a caller that worked statically
            return self._merged_static(), self._failure_ttl

    def _prune(self, now: float) -> None:
        """Caller holds `self._lock` (the index guard's F1 lesson: never comprehend an unlocked dict
        that request threads insert into)."""
        live = {b: v for b, v in self._cache.items() if now < v[1]}
        self._cache = live if len(live) < _CACHE_CAP else {}


def static_resolver(index: Optional[str] = None, media: Optional[str] = None) -> EndpointResolver:
    """A pure-static resolver over today's env/config endpoints — what a caller passes when it holds no
    chain client. `resolve` always returns these; `handle_misdirect` follows the 421 hint."""
    return EndpointResolver(static_endpoints={"index": index, "media": media})


def with_misdirect_retry(resolver: EndpointResolver, book_uuid: str,
                         call: Callable[[str], tuple[int, dict]]) -> tuple[int, dict]:
    """`call(index_base_url) -> (status, json)` once at the resolved endpoint; on 421 re-resolve
    (`handle_misdirect`) and retry EXACTLY once at the new endpoint. Two 421s (or no usable endpoint to
    retry against) return the LAST response — loud, never a spin. Any resolver works; a static-only one
    follows the 421 body's hint."""
    base = resolver.resolve(book_uuid).get("index")
    status, out = call(base)
    if status != MISDIRECTED_STATUS:
        return status, out
    fresh = resolver.handle_misdirect(book_uuid, out if isinstance(out, dict) else None)
    fresh_base = fresh.get("index")
    if not fresh_base or fresh_base == base:
        return status, out                            # nowhere new to go — surface the 421 itself
    return call(fresh_base)


def make_index_authorize(resolver: EndpointResolver,
                         post_json: Callable[[str, dict], tuple[int, dict]],
                         book_uuid: str) -> Callable[[Any, Any], str]:
    """An `authorize(token, delegation) -> capability` for `content.remote_read.RemoteReader`, bound to
    the RESOLVED index for `book_uuid` with the 421 retry-once built in. Raises on any non-200 (the
    reader's fail-loud contract); the raise for a double-421 names the endpoint the index advertised,
    so an operator can fix their config in one read."""

    def authorize(token: Any, delegation: Any) -> str:
        body = {"token": {"book": token.book, "kuri": token.kuri, "ts": token.ts, "nonce": token.nonce,
                          "signature": token.signature},
                "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                               "expiry": delegation.expiry, "signature": delegation.signature}}

        def _call(base: str) -> tuple[int, dict]:
            if not base:            # resolver has no index at all (no published/core/static) — fail LOUD,
                raise RuntimeError(  # never stringify None into a "None/authorize-request" POST
                    f"no index endpoint resolved for {book_uuid} — the resolver has no published, "
                    f"deployment-core, or static index configured")
            return post_json(f"{str(base).rstrip('/')}/authorize-request", body)

        status, grant = with_misdirect_retry(resolver, book_uuid, _call)
        if status == MISDIRECTED_STATUS:
            raise RuntimeError(f"index misdirect for {book_uuid}: this index does not serve the book — "
                               f"its channel is published to {grant.get('index_endpoint')!r}")
        if status != 200 or "capability" not in grant:
            raise RuntimeError(f"authorize-request failed ({status}): "
                               f"{grant.get('detail') if isinstance(grant, dict) else grant}")
        return grant["capability"]

    return authorize
