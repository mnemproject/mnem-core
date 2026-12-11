"""W2 — propagate a book's lookup-path PROJECTION to the shared/master index as part of the write.

The gap (found by the first live joiner probe): a custodian's LOCAL tooling writes the book's
path→kuri projection into its LOCAL index db, but the shared content-node index that remote members
actually read through never receives it — so a granted reader 403s (the read gate resolves path→kuri
from the projection the public index never got). The interim fix was a per-book manual
`ops/sync-index-projection.py compute → ship JSON → apply`; this module is the durable one.

The projection is NON-SECRET — logical paths + blake3 kuris, no key material, fully rebuildable from the
book's root. So a custodian's write path PUSHES it (it does not require the writer to run on the node):
R3 write-authed (same pair as `/ingest` — the proven address must be an ACTANT of the book's channel),
with the CHAIN key staying LOCAL (it signs one cold delegation; a fresh ephemeral device key signs each
push). The push lands at the master index's `POST /books/{book}/projection`.

Three pieces:
  `RemoteIndexRepository` — an `index.Repository` WRITE-face (a pusher): `put_book`/`remove_book` sign and
      POST; reads raise (it's a mirror, never a source of truth).
  `TeeRepository` — fans every write to the LOCAL repo (so the custodian's own reads/resume keep working)
      AND to each mirror; reads always come from local. Wire it via `build_stack(index_pusher=…)`.
  `IndexReadClient` — the READ face over the index's public surface (`GET /books/{uuid}/root_kuri`): the
      ONE http client for asking an index what it thinks a book's root is, so a new reader (the B6 commit
      poller) does not become the sixth hand-rolled `urlopen` of the same URL.

The invariant holds: the cloud (content-node) index is the ONE master; a custodian's local index is
a read-through cache that writes THROUGH the master, never a second master."""
from __future__ import annotations

import json
import logging
import os
import secrets
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Iterable, Mapping, Optional

from .endpoint_resolver import MISDIRECTED_STATUS
from .reqauth import Delegation, make_delegation, new_device_key, device_pub_hex, sign_request

_LOG = logging.getLogger("mnem.index_sync")

#: The field a NEW index's projection refusal carries (`index.projection.ROW_FACTS_MARKER`): its value
#: "supported" says the refusing revision takes the IX1b row facts, so the facts are not why it refused.
ROW_FACTS_MARKER = "row_facts"

# Branch projections key on the pseudo-book `<book>@<branch>`; `@` is the separator
# (`content.kilai_types.branch_projection_key`). They are a LOCAL read cache derived from the tree — a
# remote reader that has the root rebuilds them on `load()` — and the master index gates
# `/books/{book}/projection` on `channel_actants(channel_for_book(book))`, which can't resolve a
# pseudo-book. So the pusher skips them; the main-tree projection (the joiner-read gap) always propagates.
_BRANCH_SEP = "@"


def projection_kuri(root_kuri: str, paths: Mapping[str, str],
                    ytypes: Optional[Mapping[str, str]] = None,
                    sizes: Optional[Mapping[str, int]] = None,
                    ancestry: Optional[Mapping[str, Any]] = None,
                    commit: Optional[Mapping[str, Any]] = None) -> str:
    """The content-binding digest for a projection push — blake3 over the canonical JSON of exactly what
    is being pushed (`{root_kuri, paths}`, plus `ytypes`/`sizes` when the push carries them). Computed
    identically on both sides (the pusher here + the index endpoint), so the signed `token.kuri` binds the
    signature to THIS projection and a token can't be replayed onto a different one. Kept in `content`
    (not `index`) so a keyless joiner/ops box that has no fastapi can still compute it — mirrors
    `ops/file-request.py`'s ingest digest.

    An absent/empty carried map OMITS its key entirely, so the digest of a push that carries neither is
    byte-identical to what this computed before they existed — an old pusher and a new index still agree.
    A carrying push does NOT verify against an older index, so the index is deployed before the pusher.
    The IX1b row facts (`ancestry`, `commit`) ride the same way: signed when present, absent otherwise."""
    from .store import blake3_kuri
    from .tree import canonical_json
    body: dict = {"root_kuri": root_kuri, "paths": dict(paths)}
    if ytypes:
        body["ytypes"] = dict(ytypes)
    if sizes:
        body["sizes"] = dict(sizes)
    if ancestry:
        body["ancestry"] = {p: list(v) for p, v in ancestry.items()}
    if commit:
        body["commit"] = dict(commit)
    return blake3_kuri(canonical_json(body).encode("utf-8"))


def stamp_kuri(rows: Mapping[str, str], commit: Mapping[str, Any], added: Iterable[str]) -> str:
    """The content-binding digest for a STAMP push (`POST /books/{book}/projection/stamp`, IX1b gate
    round 3) — blake3 over the canonical JSON of exactly what is being stamped: the rows (`{path: kuri}`,
    the kuri each row must still be at), the commit stamp (`{kuri, committed_at}`) and the sorted `added`
    paths. Computed identically on both sides, like `projection_kuri`, so the signed `token.kuri` binds the
    signature to THIS stamp and a token cannot be replayed to stamp other rows or another commit."""
    from .store import blake3_kuri
    from .tree import canonical_json
    body = {"rows": dict(rows), "commit": dict(commit), "added": sorted(added)}
    return blake3_kuri(canonical_json(body).encode("utf-8"))


def acl_snapshot_kuri(channels: Mapping, books: Mapping, cursor: Mapping) -> str:
    """The content-binding digest for an ACL projection push — blake3 over the canonical JSON of the WHOLE
    body (`{channels, books, cursor}`), so the signed `token.kuri` binds the signature to THIS exact ACL
    snapshot. Without it the R3 token (which signs only book/kuri/ts/nonce) leaves the security-critical
    body unsigned, and a captured trusted-pusher token could be replayed with an attacker-authored ACL
    table (the chain-free index's ONLY authoritative ACL source). Computed identically on the pusher + the
    index. Channel keys are normalized to str so both sides agree regardless of int/str typing."""
    from .store import blake3_kuri
    from .tree import canonical_json
    body = {"channels": {str(k): channels[k] for k in channels},
            "books": dict(books), "cursor": dict(cursor)}
    return blake3_kuri(canonical_json(body).encode("utf-8"))


def acl_heartbeat_kuri(finalized_head: int, chain_head: int, block_number: Optional[int]) -> str:
    """The binding digest for an ACL HEARTBEAT push (`/acl/heartbeat`) — blake3 over the canonical JSON of
    the claim (`{finalized_head, chain_head, block_number}`), so the signed `token.kuri` pins the signature
    to THIS exact heartbeat. `block_number` is the confirmed-unchanged block the cursor may advance to
    (None on the heads-only path — a halt or an already-current cursor — which never advances the block).
    A captured heartbeat is then bound to its own values; combined with the route's monotonic guard a
    replay can only re-assert the same/older head (a no-op), never advance the cursor further. Computed
    identically on the pusher (the lean watcher) + the index; kept in `content` so a keyless watcher box
    with no fastapi can compute it."""
    from .store import blake3_kuri
    from .tree import canonical_json
    body = {"finalized_head": int(finalized_head), "chain_head": int(chain_head),
            "block_number": (None if block_number is None else int(block_number))}
    return blake3_kuri(canonical_json(body).encode("utf-8"))


class IndexPushError(Exception):
    """A projection push to a master index failed (network, or a non-2xx from the endpoint)."""


class IndexStampUnsupported(IndexPushError):
    """The master index has no stamp route (an index older than IX1b gate round 3: 404/405/422). The
    mirror cannot stamp; the local index was stamped, and ONLY THE BACKFILL heals the master's rows."""


class IndexUnreachable(Exception):
    """The index could not be reached / did not answer usably (network, timeout, 5xx, unparseable body).

    DISTINCT from "the index answered, and it does not know that book" (a 404 → `root_kuri()` returns
    `None`). A consumer must keep the two apart: an unreachable index must never overwrite what was
    previously observed, and an unknown book is a real answer, not a failure."""


class IndexMisdirected(IndexUnreachable):
    """ The index answered with `421 Misdirected Request` — "not mine, ask them" (the same contract
    `endpoint_resolver.MISDIRECTED_STATUS` names for the write side and `gateway_backend` names for media):
    THIS index does not serve the book's channel, not "the book/network is down." A `421` folded into the
    generic `IndexUnreachable` reads as an outage on every index — including whichever OTHER index the book
    is actually healthy on — which is precisely the confidently-WRONG verdict B6 (commit_tracking) exists to
    avoid (a MISSING answer is recoverable; a wrong one is not). Kept a SUBCLASS of `IndexUnreachable` so any
    caller that only ever meant "no usable answer, don't disturb the record" still catches it — but a caller
    that wants to react differently (query a different index instead of reporting an outage) can catch this
    subtype first. `advertised_endpoint` is the index's `index_endpoint` misdirect hint, when it sent one."""

    def __init__(self, message: str, *, advertised_endpoint: Optional[str] = None) -> None:
        super().__init__(message)
        self.advertised_endpoint = advertised_endpoint


def _index_post_timeout() -> float:
    # lazily: `transport` imports `push`, and this module must not pull that in at import time
    from .transport import index_post_timeout
    return index_post_timeout()


def _index_projection_timeout() -> float:
    from .transport import index_projection_timeout
    return index_projection_timeout()


def _urllib_post(url: str, body: dict, *, timeout: float,
                 headers: Optional[Mapping[str, str]] = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json", **dict(headers or {})},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — our own index URL
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {"detail": e.read().decode(errors="replace")}


def _urllib_get(url: str, *, timeout: float, headers: Optional[Mapping[str, str]] = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — our own index URL
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read() or b"{}")
        except Exception:  # noqa: BLE001 — an error body is not required to be JSON
            body = {}
        return e.code, body if isinstance(body, dict) else {}


class IndexReadClient:
    """The READ face of the index client — the ONE place our code GETs from a master index.

    Before this, FOUR call sites hand-rolled the same `urlopen(f"{index}/books/{u}/root_kuri")` with four
    different timeouts and four different error conventions: `ops/verify-index-completeness.py:48`,
    `ops/register-join.py:217` (via `_http_json`), the custodian's tooling, and
    the drive service. (`mnembook.transport` is NOT one of them — it has no `root_kuri` GET at all; its
    `_http_get_json` is the relayer path.) Leaving those four unconsolidated is safe; new readers go through
    here instead of adding a fifth.

    `GET /books/{uuid}/root_kuri` is not the index's whole per-book read surface: `GET /books/{uuid}/list`
    exists too (`services/index/index/app.py:207`), takes `?folder=`/`?prefix=` and paginates through
    `limit`/`cursor` → `next_cursor`. What the index has NO endpoint for is ENUMERATION or aggregation —
    there is no "list this archive's books" and no count API (a count means walking `list`) — so a caller
    that wants "every book of this archive" must bring its own book list (from a whoami / deployment record)
    and ask per book. That is a property of the service, not an omission here.

    `get(url) -> (status, dict)` is injected in tests; production uses urllib (no `requests` dep, so a
    keyless ops box still works). `root_kuri` is UNAUTHENTICATED — a root kuri is public, non-secret
    metadata (the same value the chain publishes as custodian metadata).

    THE LISTING ROUTES ARE SIGNED when the client is given a reader (`requester` + `chain_sign`, best a
    `reqauth.signer_delegate`): `list`, `recent`, `row`, `folders` and `resolve` send `X-Mnem-Token` +
    `X-Mnem-Delegation` (`reqauth.list_request_headers`), which the index verifies against the book's read
    ACL. They show a book's path tree, so an index that requires them (`INDEX_REQUIRE_LIST_AUTH`), and the
    arann network door in front of a local index, answer them only signed. A signed call then hands an
    injected `get(url, headers=…)` / `post(url, body, headers=…)` its headers. Without a reader nothing
    changes: the call is unsigned, as before.

    Signing is an aid, never a new way to fail: when the signature cannot be made (an extension popup
    refused, no room page open) or the index refuses the signed call with a 403 (an index with no chain
    verifier wired, whose accept-both still serves unsigned), the call is made once more unsigned and the
    index decides."""

    def __init__(self, base_url: str, *, timeout: float = 5.0,
                 get: Optional[Callable[..., tuple[int, dict]]] = None,
                 post: Optional[Callable[..., tuple[int, dict]]] = None,
                 requester: Optional[str] = None, chain_sign: Optional[Callable[[bytes], str]] = None,
                 now: Optional[Callable[[], int]] = None, nonce: Optional[Callable[[], str]] = None) -> None:
        self._base = str(base_url or "").rstrip("/")
        if not self._base:
            raise ValueError("IndexReadClient requires a base index url")
        self._timeout = float(timeout)
        self._get = get or (lambda url, headers=None: _urllib_get(url, timeout=self._timeout, headers=headers))
        self._post = post or (lambda url, body, headers=None: _urllib_post(url, body, timeout=self._timeout,
                                                                           headers=headers))
        if (requester is None) != (chain_sign is None):
            raise ValueError("IndexReadClient signs with BOTH requester and chain_sign, or neither")
        if chain_sign is not None:
            from .reqauth import SessionDelegate, session_delegate
            if not isinstance(chain_sign, SessionDelegate):
                # one delegation per session, never one per listing (a popup each, for an extension key)
                chain_sign = session_delegate(requester, chain_sign, ttl_seconds=3600)
        self._requester, self._chain_sign = requester, chain_sign
        self._now = now or (lambda: int(time.time()))
        self._nonce = nonce or (lambda: secrets.token_hex(8))

    @classmethod
    def for_signer(cls, base_url: str, signer: Any, **kw: Any) -> "IndexReadClient":
        """A client whose listings are signed by `signer` (a `Keypair`, or anything with `ss58_address` and
        `sign(bytes)`), through the session delegation the gateway's reads use (`reqauth.signer_delegate`)."""
        from .reqauth import signer_delegate
        return cls(base_url, requester=signer.ss58_address, chain_sign=signer_delegate(signer), **kw)

    @property
    def signs(self) -> bool:
        """This client sends the signed headers on the listing routes."""
        return self._chain_sign is not None

    def _list_headers(self, book_uuid: str, route: str) -> Optional[dict]:
        """The signed headers for one listing, or None when this client has no reader or the signature could
        not be made (logged; the call goes unsigned and the index decides)."""
        if self._chain_sign is None:
            return None
        from .reqauth import list_request_headers
        try:
            return list_request_headers(self._requester, self._chain_sign, book_uuid, route=route,
                                        now=int(self._now()), nonce=self._nonce())
        except Exception as e:  # noqa: BLE001 — a refused popup or an absent page: unsigned, never a raise
            _LOG.warning("could not sign the %s listing of %s (%s: %s) — asking unsigned", route, book_uuid,
                         type(e).__name__, e)
            return None

    def _call(self, book_uuid: str, route: str, url: str, body: Optional[dict] = None) -> tuple[int, Any]:
        """One listing call, signed when this client can sign, and once more unsigned when the signed one is
        refused (403). An unsigned client makes exactly the call it always made: `get(url)` / `post(url, body)`."""
        headers = self._list_headers(book_uuid, route)
        if headers is None:
            return self._get(url) if body is None else self._post(url, body)
        status, out = (self._get(url, headers=headers) if body is None
                       else self._post(url, body, headers=headers))
        if status == 403:
            _LOG.warning("the index refused the signed %s listing of %s (403) — asking unsigned", route,
                         book_uuid)
            return self._get(url) if body is None else self._post(url, body)
        return status, out

    @property
    def base_url(self) -> str:
        return self._base

    def root_kuri(self, book_uuid: str) -> Optional[str]:
        """The index's current view of a book's anchored root, or `None` when the index answers but does
        not know the book (404 / an empty `root_kuri`). Raises `IndexUnreachable` when the index did not
        answer usably — the caller must be able to tell "no root" from "no answer"."""
        url = f"{self._base}/books/{book_uuid}/root_kuri"
        try:
            status, body = self._get(url)
        except Exception as e:  # noqa: BLE001 — every transport failure is one condition to the caller
            raise IndexUnreachable(f"{url}: {type(e).__name__}: {e}") from e
        if status == 404:
            return None
        if status == MISDIRECTED_STATUS:
            detail = (body or {}).get("detail", "")
            endpoint = (body or {}).get("index_endpoint")
            raise IndexMisdirected(
                f"{url}: HTTP 421 {detail} — this index does not serve this book's channel".strip(),
                advertised_endpoint=endpoint)
        if status != 200:
            raise IndexUnreachable(f"{url}: HTTP {status} {(body or {}).get('detail', '')}".strip())
        if not isinstance(body, dict):
            raise IndexUnreachable(f"{url}: non-object response body")
        root = body.get("root_kuri")
        if root in (None, ""):
            return None
        if not isinstance(root, str):
            raise IndexUnreachable(f"{url}: root_kuri is not a string ({type(root).__name__})")
        return root


    # ---- IX2: the timeline reads (`GET /books/{b}/recent`, `/row`, `/folders`) -------------------------

    def _get_json(self, url: str, *, absent_ok: bool = False, book_uuid: str = "", route: str = "",
                  payload: Optional[dict] = None) -> Optional[dict]:
        """GET `url` (POST `payload` to it, when given) → its JSON object, signed as the `route` listing of
        `book_uuid` when this client signs. 404 → None when `absent_ok`; 421 → `IndexMisdirected`; a 400 (a
        parameter the index refuses) → `ValueError`; every other failure → `IndexUnreachable` — so a caller
        can tell "nothing there" from "no answer" (the reason this class exists)."""
        try:
            status, body = self._call(book_uuid, route, url, payload) if route else self._get(url)
        except Exception as e:  # noqa: BLE001 — every transport failure is one condition to the caller
            raise IndexUnreachable(f"{url}: {type(e).__name__}: {e}") from e
        body = body if isinstance(body, dict) else None
        if status == 404 and absent_ok:
            return None
        if status == MISDIRECTED_STATUS:
            raise IndexMisdirected(
                f"{url}: HTTP 421 {(body or {}).get('detail', '')} — this index does not serve this "
                f"book's channel".strip(), advertised_endpoint=(body or {}).get("index_endpoint"))
        if status == 400:
            raise ValueError(f"{url}: HTTP 400 {(body or {}).get('detail', '')}".strip())
        if status != 200 or body is None:
            raise IndexUnreachable(f"{url}: HTTP {status} {(body or {}).get('detail', '')}".strip())
        return body

    def _book_url(self, book_uuid: str, route: str, params: Mapping[str, Any]) -> str:
        from urllib.parse import quote, urlencode
        q = urlencode({k: v for k, v in params.items() if v not in (None, "")})
        return f"{self._base}/books/{quote(book_uuid, safe='')}/{route}" + (f"?{q}" if q else "")

    def recent(self, book_uuid: str, *, prefix: str, ytype: str = "", before: str = "", since: str = "",
               cursor: str = "", limit: Optional[int] = None) -> dict:
        """One IX2 page: `{rows, cursor}` (and the echoed `prefix`/`ytype`/`before`/`since`) — the book's
        LEAF rows under `prefix` (1–3 segments; All is `/archive/`), newest `changed_at` first, `path`
        ascending in a second. Pass the returned `cursor` back for the next page; it is None at exhaustion.
        `before`/`since` are the inclusive upper/lower bounds on `changed_at` (a single-property range),
        each a UTC `YYYY-MM-DDTHH:MM:SSZ`. A refused parameter raises `ValueError`."""
        return self._get_json(self._book_url(book_uuid, "recent", {
            "prefix": prefix, "ytype": ytype, "before": before, "since": since,
            "cursor": cursor, "limit": limit}), book_uuid=book_uuid, route="recent")

    def row(self, book_uuid: str, path: str) -> Optional[dict]:
        """The `/recent` row of the leaf at `path`, or None when the book holds no leaf there."""
        body = self._get_json(self._book_url(book_uuid, "row", {"path": path}), absent_ok=True,
                              book_uuid=book_uuid, route="row")
        return None if body is None else body.get("row")

    def folders(self, book_uuid: str, parent: str) -> list[str]:
        """The curated sub-folder names under `parent` (shard buckets excluded) — the Resources filter."""
        body = self._get_json(self._book_url(book_uuid, "folders", {"parent": parent}),
                              book_uuid=book_uuid, route="folders")
        return [str(n) for n in body.get("folders") or []]

    # ---- the path projection (`GET /books/{b}/list`, `POST /books/{b}/resolve`) --------------------------

    def list_folder(self, book_uuid: str, *, folder: str = "/", ytype: str = "", order: str = "",
             cursor: str = "", limit: Optional[int] = None) -> dict:
        """One `/list` page: `{entries, next_cursor, …}` — `folder`'s direct children, or with `ytype` the
        book's entries of that type across every folder (newest first unless `order="asc"`). Pass the
        returned `next_cursor` back for the next page; it is None at exhaustion."""
        return self._get_json(self._book_url(book_uuid, "list", {
            "folder": folder, "ytype": ytype, "order": order, "cursor": cursor, "limit": limit}),
            book_uuid=book_uuid, route="list")

    def resolve(self, book_uuid: str, paths: Iterable[str]) -> dict:
        """`{root_kuri, kuris: {path: kuri | None}}` for `paths` in ONE call (`POST /books/{b}/resolve`).
        A `root_kuri` of None makes no None in `kuris` authoritative (the index's own docstring says why)."""
        from urllib.parse import quote
        url = f"{self._base}/books/{quote(book_uuid, safe='')}/resolve"
        return self._get_json(url, book_uuid=book_uuid, route="resolve", payload={"paths": [str(p) for p in paths]})


class RemoteIndexRepository:
    """Push a book's projection to a master index's `POST /books/{book}/projection`, R3 write-authed.

    ONE instance holds one ephemeral device key and re-uses one chain-signed delegation (re-minted near
    expiry) — the cold chain key signs the delegation, never each request. `post(url, body) -> (status,
    dict)` is injected for tests; production uses urllib (no `requests` dep, so a keyless ops box works).
    `chain_sign(msg: bytes) -> hex` is the custodian's sr25519 signer (`lambda m: keypair.sign(m).hex()`,
    the repo convention). Only the WRITE face is real; reads raise — this is a mirror, not a source."""

    def __init__(self, *, base_url: str, address: str, chain_sign: Callable[[bytes], str],
                 post: Optional[Callable[[str, dict], tuple[int, dict]]] = None,
                 now: Optional[Callable[[], int]] = None, nonce: Optional[Callable[[], str]] = None,
                 delegation_ttl: int = 3600, timeout: Optional[float] = None,
                 resolver: Any = None) -> None:
        self._base = str(base_url).rstrip("/")
        self._address = address
        # optional `EndpointResolver` (endpoint_resolver.py): resolve the master index PER BOOK from the
        # chain-published binding + follow a 421 misdirect once. None (the default) keeps the static
        # `base_url` behavior exactly — a single-index deployment never changes.
        self._resolver = resolver
        self._chain_sign = chain_sign
        # The budget for each POST (the projection `put_book` and its `stamp`): an explicit `timeout`, else
        # env `MNEM_INDEX_POST_TIMEOUT` read PER CALL (default 30 s, the index mint's budget). It was a fixed
        # 10 s, which a whole-book projection push missed on a saturated uplink (the anchor
        # landed, the projection follow-on timed out and only warned).
        self._post = post or (lambda url, body: _urllib_post(
            url, body, timeout=timeout if timeout is not None else _index_post_timeout()))
        # The whole-book `projection` POST gets its own, longer budget (env `MNEM_INDEX_PROJECTION_TIMEOUT`,
        # default 300 s): its body and the index's work grow with the book, and a 12k-path code book missed
        # the 30 s one on every push. An injected `post` serves both routes, as it always did.
        self._post_projection = post or (lambda url, body: _urllib_post(
            url, body, timeout=timeout if timeout is not None else _index_projection_timeout()))
        self._now = now or (lambda: int(time.time()))
        self._nonce = nonce or (lambda: secrets.token_hex(8))
        self._delegation_ttl = delegation_ttl
        self._device_key = new_device_key()
        self._device_pub = device_pub_hex(self._device_key)
        self._delegation: Optional[Delegation] = None

    @property
    def base_url(self) -> str:
        """The static master-index origin this pusher was constructed with (the resolver's floor)."""
        return self._base

    def bind_resolver(self, resolver: Any) -> None:
        """Late-bind an `EndpointResolver` (only if none was given): `build_stack` calls this at tee
        time — it is the one place that already holds the chain client + per-book store the resolver
        needs, and the caller-constructed pusher predates them. Idempotent-by-refusal: an explicitly
        constructed resolver is never overwritten."""
        if self._resolver is None:
            self._resolver = resolver

    def _delegation_for(self, now: int) -> Delegation:
        """The cold chain key vouches for the device key once; re-mint only when the cached delegation is
        gone or within a minute of expiry (a long-lived custodian process refreshes as needed)."""
        if self._delegation is None or self._delegation.expiry - now < 60:
            self._delegation = make_delegation(self._address, self._device_pub, now + self._delegation_ttl,
                                               chain_sign=self._chain_sign)
        return self._delegation

    #: Carries the IX1b row facts over the wire (signed in the digest): the master's `put_book` applies
    #: `row_facts` to them, so a push that lands before the adopt still stamps its rows.
    projects_row_facts = True

    def put_book(self, book_uuid: str, *, root_kuri: str, paths: Mapping[str, str],
                 ytypes: Optional[Mapping[str, str]] = None,
                 sizes: Optional[Mapping[str, int]] = None,
                 ancestry: Optional[Mapping[str, Any]] = None,
                 commit: Optional[Mapping[str, Any]] = None) -> None:
        if _BRANCH_SEP in book_uuid:                 # branch projection — local-only, rebuildable (see above)
            return
        paths = dict(paths)
        # The carried facts travel INSIDE the signed digest, not beside it: the master's projection is
        # what answers `/list?ytype=`, so an unsigned label would be a field an attacker could rewrite on
        # a body whose paths they cannot touch.
        ytypes = {p: t for p, t in (ytypes or {}).items() if t is not None}
        sizes = {p: s for p, s in (sizes or {}).items() if s is not None}
        ancestry = {p: list(v) for p, v in (ancestry or {}).items() if v}
        commit = {k: v for k, v in dict(commit or {}).items() if k in ("kuri", "committed_at") and v} \
            if commit and commit.get("kuri") else {}
        status, out = self._push(book_uuid, root_kuri, paths, ytypes, sizes, ancestry, commit)
        if status == 403 and (ancestry or commit) and out.get(ROW_FACTS_MARKER) != "supported":
            # ROLLING-DEPLOY DEGRADE. An index that predates the IX1b row facts ignores the `ancestry` /
            # `commit` fields (pydantic drops unknown keys), recomputes the digest WITHOUT them, finds it
            # does not match the signed one, and answers exactly what it answers any failed check:
            # `403 {"detail": "not authorized"}`. A NEW index's refusal carries `row_facts: "supported"`
            # (`index.projection`), so this branch is reached only for a revision that cannot take the
            # facts — never for a new index's transient 403 (`is_actant` briefly false after an anchor),
            # which raises below with the facts intact for the caller's own retry. One retry, signed
            # over the pre-IX1b digest: an old index accepts it and the rows land UNSTAMPED; a real
            # denial 403s again and raises. ONLY THE BACKFILL heals those rows: this push sets the
            # master's root, so the adopt that follows answers `current` and writes no rows at all —
            # fill-if-absent never runs over them.
            _LOG.warning("projection push for %s refused with the IX1b row facts by an index that does not "
                         "take them (403, no row_facts marker) — retrying without them; its rows land "
                         "unstamped until ops/backfill-index-facts.py runs", book_uuid)
            status, out = self._push(book_uuid, root_kuri, paths, ytypes, sizes, {}, {})
        if not (200 <= status < 300):
            raise IndexPushError(f"projection push for {book_uuid} rejected ({status}): {out.get('detail')}")

    def _push(self, book_uuid: str, root_kuri: str, paths: dict, ytypes: dict, sizes: dict,
              ancestry: dict, commit: dict) -> tuple:
        """Sign and POST one projection body; returns `(status, body)`. A fresh token (nonce + digest) per
        call, so the degrade retry is its own signed request."""
        now = self._now()
        token = sign_request(self._device_key, book_uuid,
                             projection_kuri(root_kuri, paths, ytypes, sizes, ancestry, commit),
                             now, self._nonce())
        delegation = self._delegation_for(now)
        body = {
            "token": {"book": token.book, "kuri": token.kuri, "ts": token.ts, "nonce": token.nonce,
                      "signature": token.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature},
            "root_kuri": root_kuri, "paths": paths,
        }
        if ytypes:
            body["ytypes"] = ytypes
        if sizes:
            body["sizes"] = sizes
        if ancestry:
            body["ancestry"] = ancestry
        if commit:
            body["commit"] = commit
        return self._send(book_uuid, "projection", body)

    def _send(self, book_uuid: str, route: str, body: dict) -> tuple:
        """POST `body` to the book's `/books/{book}/{route}` on the master — resolved per book and
        following one 421 misdirect when a resolver is bound; the static base otherwise."""
        post = self._post_projection if route == "projection" else self._post
        if self._resolver is not None:
            from .endpoint_resolver import MISDIRECTED_STATUS, with_misdirect_retry

            def _call(base: Any) -> tuple[int, dict]:
                # a resolver with no answer falls back to the static base — never a None URL
                return post(f"{str(base or self._base).rstrip('/')}/books/{book_uuid}/{route}", body)

            status, out = with_misdirect_retry(self._resolver, book_uuid, _call)
            if status == MISDIRECTED_STATUS:
                # both tries misdirected: the routing state is inconsistent — name the advertised
                # endpoint so the operator can fix the binding in one read (TeeRepository keeps this
                # non-fatal for the local write; the mirror reconciles via sync-index-projection push)
                raise IndexPushError(
                    f"{route} push for {book_uuid} misdirected (421): this index does not serve the "
                    f"book — its channel is published to {out.get('index_endpoint')!r}")
            return status, out
        return post(f"{self._base}/books/{book_uuid}/{route}", body)

    #: Stamps rows on the master in place (`stamp_rows` → `POST /books/{book}/projection/stamp`), signed
    #: and authorized exactly as the projection push. `index_refresh.supports_stamp` reads this.
    stamps_rows = True

    #: The statuses that mean "this index has no stamp route" — an index older than IX1b gate round 3
    #: (404: unknown path; 405/422: a route shape it does not serve). Never a denial.
    _NO_STAMP_ROUTE = (404, 405, 422)

    def stamp_rows(self, book_uuid: str, rows: Mapping[str, str], *, commit: Mapping[str, Any],
                   added: Iterable[str]) -> int:
        """Stamp `rows` on the master with `commit`, FILL-IF-ABSENT (`Repository.stamp_rows`): the master
        applies its own `stamp_rows`, so a row still at the pushed kuri takes the commit for each stamp it
        lacks and keeps every stamp it has. The digest (`stamp_kuri`) covers the rows, the commit stamp and
        `added`, signed like the projection push. Raises `IndexStampUnsupported` (an `IndexPushError`) when
        the index has no stamp route — behind a `TeeRepository` that is a WARNING through
        `on_mirror_error`, and the local index is already stamped; the master's rows then wait for the
        backfill (`ops/backfill-index-facts.py`). Any other non-2xx raises `IndexPushError` the same way."""
        if _BRANCH_SEP in book_uuid:                 # branch projection — local-only (see put_book)
            return 0
        rows = dict(rows)
        stamp = {k: v for k, v in dict(commit or {}).items() if k in ("kuri", "committed_at") and v}
        added = sorted({p for p in added if p in rows})
        if not rows or not stamp.get("kuri"):
            return 0
        now = self._now()
        token = sign_request(self._device_key, book_uuid, stamp_kuri(rows, stamp, added), now, self._nonce())
        delegation = self._delegation_for(now)
        body = {
            "token": {"book": token.book, "kuri": token.kuri, "ts": token.ts, "nonce": token.nonce,
                      "signature": token.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature},
            "rows": rows, "commit": stamp, "added": added,
        }
        status, out = self._send(book_uuid, "projection/stamp", body)
        if status in self._NO_STAMP_ROUTE:
            raise IndexStampUnsupported(
                f"stamp push for {book_uuid} not taken ({status}): this index has no stamp route (older "
                f"than IX1b gate round 3) — {len(rows)} row(s) stay unstamped on it until "
                f"ops/backfill-index-facts.py runs; the local index is stamped")
        if not (200 <= status < 300):
            raise IndexPushError(f"stamp push for {book_uuid} rejected ({status}): {out.get('detail')}")
        return int(out.get("stamped") or 0)

    #: There is no incremental-refresh endpoint over HTTP (see `refresh_paths`). DECLARED, because a
    #: caller that only asks `hasattr` gets "yes" from the method below and then a raise — and behind a
    #: `TeeRepository` that raise is swallowed into a log, so the master index would silently stop
    #: receiving projections from the first write onward. `index_refresh.supports_delta` reads this.
    supports_incremental_refresh = False

    def refresh_paths(self, book_uuid: str, *, root_kuri: str, upserts: Mapping[str, str],
                      removals: Iterable[str],
                      ytypes: Optional[Mapping[str, str]] = None,
                      sizes: Optional[Mapping[str, int]] = None, **_row_facts: Any) -> None:
        # Incremental refresh over HTTP is NOT built: the master index refreshes ITSELF server-side (its
        # chain watcher runs `content.index_refresh.refresh_tree` against its own local repo on every root
        # advance), so a remote pusher never needs to send a delta. If a delta ever must be pushed from a
        # laptop, reconcile with a wholesale `put_book` (ops/sync-index-projection.py push). Raising (not
        # silently dropping) keeps the TeeRepository's mirror-error path honest.
        raise NotImplementedError(
            "RemoteIndexRepository has no incremental-refresh endpoint — the master index refreshes "
            "server-side via its chain watcher; push a wholesale projection (put_book) to reconcile a mirror")

    def remove_book(self, book_uuid: str) -> None:
        # Whole-book removal is a decommission concern (the master index is retired with its channel), and
        # branch keys are never pushed — so there is nothing to un-push here. A no-op keeps the Repository
        # write-face total without inventing a delete endpoint the master doesn't need.
        return

    def _read_only(self, *_a, **_k):
        raise NotImplementedError("RemoteIndexRepository is a push mirror, not a read source")

    root_kuri = kuri_for = paths = _read_only


class TeeRepository:
    """A write-tee over an `index.Repository`: writes go to `local` FIRST (authoritative — the custodian's
    own reads/resume depend on it) then to each mirror; reads always come from `local`. A mirror failure is
    routed to `on_mirror_error(book_uuid, exc)` (default: log a warning) and NEVER breaks the local write —
    the commit/anchor still succeeds, and the stale mirror is reconcilable with `ops/sync-index-projection.py
    push` (the break-glass). So propagation is best-effort-durable, not a new failure mode on the write path."""

    def __init__(self, local: Any, mirrors: Any,
                 on_mirror_error: Optional[Callable[[str, Exception], None]] = None) -> None:
        self._local = local
        self._mirrors = list(mirrors)
        self._on_error = on_mirror_error or self._default_on_error

    @staticmethod
    def _default_on_error(book_uuid: str, exc: Exception) -> None:
        _LOG.warning("index projection push failed for %s: %s — local write kept; reconcile with "
                     "ops/sync-index-projection.py push", book_uuid, exc)

    @property
    def projects_row_facts(self) -> bool:
        """The tee takes the IX1b row facts (type ancestry, commit stamps) exactly when its LOCAL backend
        does, and hands each mirror the facts only when that mirror declares them too (a
        `RemoteIndexRepository` does — they travel signed to the master) — so every other mirror gets the
        write it always got."""
        from .index_refresh import projects_row_facts
        return projects_row_facts(self._local)

    @staticmethod
    def _for(mirror: Any, row_facts: dict) -> dict:
        from .index_refresh import projects_row_facts
        return row_facts if projects_row_facts(mirror) else {}

    def put_book(self, book_uuid: str, *, root_kuri: str, paths: Mapping[str, str],
                 ytypes: Optional[Mapping[str, str]] = None,
                 sizes: Optional[Mapping[str, int]] = None, **row_facts: Any) -> None:
        self._local.put_book(book_uuid, root_kuri=root_kuri, paths=paths, ytypes=ytypes, sizes=sizes,
                             **row_facts)
        for mirror in self._mirrors:
            try:
                mirror.put_book(book_uuid, root_kuri=root_kuri, paths=paths, ytypes=ytypes, sizes=sizes,
                                **self._for(mirror, {k: v for k, v in row_facts.items()
                                                     if k in ("ancestry", "commit")}))
            except Exception as exc:  # noqa: BLE001 — a mirror is best-effort; local is the source of truth
                self._on_error(book_uuid, exc)

    @property
    def supports_incremental_refresh(self) -> bool:
        """A delta through this tee reaches everything only if EVERY backend can take one — all of them
        or none. The tee's whole design is that a mirror failure is logged and never breaks the local
        write, which is right for a transient push failure and wrong for a PERMANENT incapability: a
        mirror with no delta endpoint would be swallowed on every write, so the local index advances and
        the master silently freezes. Answering honestly here sends the caller to the wholesale write,
        which is the only form both backends can take — and is exactly what the mirror received before
        the write-through learned to send deltas at all."""
        from .index_refresh import supports_delta
        return all(supports_delta(r) for r in (self._local, *self._mirrors))

    def refresh_paths(self, book_uuid: str, *, root_kuri: str, upserts: Mapping[str, str],
                      removals: Iterable[str],
                      ytypes: Optional[Mapping[str, str]] = None,
                      sizes: Optional[Mapping[str, int]] = None, **row_facts: Any) -> None:
        # Local (authoritative) first; mirrors best-effort. A RemoteIndexRepository mirror has no delta
        # endpoint (it raises), so its failure is routed to on_mirror_error and NEVER breaks the local
        # refresh — the master keeps itself fresh via its own watcher, and a stale mirror reconciles with a
        # wholesale push. So an incremental refresh on the custodian's own index is never a new failure mode.
        self._local.refresh_paths(book_uuid, root_kuri=root_kuri, upserts=upserts, removals=removals,
                                  ytypes=ytypes, sizes=sizes, **row_facts)
        for mirror in self._mirrors:
            try:
                mirror.refresh_paths(book_uuid, root_kuri=root_kuri, upserts=upserts, removals=removals,
                                     ytypes=ytypes, sizes=sizes, **self._for(mirror, row_facts))
            except Exception as exc:  # noqa: BLE001 — a mirror is best-effort; local is the source of truth
                self._on_error(book_uuid, exc)

    @property
    def local_writer(self) -> Any:
        """The LOCAL index alone — what a LOAD's write-through writes to (`index_refresh.local_writer`).
        A load projects an already-anchored root; the master gets it from the lane that committed it,
        stamped. Forwarding a load to the mirror pre-empted the master's adopt with unstamped rows."""
        return self._local

    @property
    def stamps_rows(self) -> bool:
        """The tee stamps rows exactly when its LOCAL (authoritative) index does. A mirror that cannot is
        skipped, and one that fails is a warning (`on_mirror_error`) — the local stamp is the write that
        must land; the master's rows wait for the backfill (`IndexStampUnsupported` says so)."""
        from .index_refresh import supports_stamp
        return supports_stamp(self._local)

    def stamp_rows(self, book_uuid: str, rows: Mapping[str, str], *, commit: Mapping[str, Any],
                   added: Iterable[str]) -> int:
        from .index_refresh import supports_stamp
        added = list(added)
        n = self._local.stamp_rows(book_uuid, rows, commit=commit, added=added)
        for mirror in self._mirrors:
            if not supports_stamp(mirror):
                continue
            try:
                mirror.stamp_rows(book_uuid, rows, commit=commit, added=added)
            except Exception as exc:  # noqa: BLE001 — a mirror is best-effort; local is the source of truth
                self._on_error(book_uuid, exc)
        return n

    def set_root(self, book_uuid: str, root_kuri: str) -> None:
        """The ROOT-LAST write (`index_refresh.refresh_tree`): local first, then each mirror that has one.
        Only reached when every backend took the delta (`supports_incremental_refresh`)."""
        self._local.set_root(book_uuid, root_kuri)
        for mirror in self._mirrors:
            if hasattr(mirror, "set_root"):
                try:
                    mirror.set_root(book_uuid, root_kuri)
                except Exception as exc:  # noqa: BLE001 — a mirror is best-effort
                    self._on_error(book_uuid, exc)

    def remove_book(self, book_uuid: str) -> None:
        self._local.remove_book(book_uuid)
        for mirror in self._mirrors:
            try:
                mirror.remove_book(book_uuid)
            except Exception as exc:  # noqa: BLE001
                self._on_error(book_uuid, exc)

    # two-head model: the heads are LOCAL-only state — the master
    # index keeps its OWN heads via its watcher's reconcile, so there is no mirror fan-out; guarded
    # by hasattr so a tee over an older repository stays a no-op (the stack's lane-1 write is
    # best-effort on legacy indexes).
    def record_serving_head(self, book_uuid: str, *, commit_kuri: str, root_kuri: str,
                            at: float) -> None:
        if hasattr(self._local, "record_serving_head"):
            self._local.record_serving_head(book_uuid, commit_kuri=commit_kuri,
                                            root_kuri=root_kuri, at=at)

    def record_anchored_head(self, book_uuid: str, *, commit_kuri: str, root_kuri: str,
                             block_number=None, at: float = 0.0) -> None:
        if hasattr(self._local, "record_anchored_head"):
            self._local.record_anchored_head(book_uuid, commit_kuri=commit_kuri,
                                             root_kuri=root_kuri, block_number=block_number, at=at)

    def book_heads(self, book_uuid: str):
        return self._local.book_heads(book_uuid) if hasattr(self._local, "book_heads") else None

    # reads: the local repo is the read source (a mirror never serves reads)
    def root_kuri(self, book_uuid: str):
        return self._local.root_kuri(book_uuid)

    def kuri_for(self, book_uuid: str, path: str):
        return self._local.kuri_for(book_uuid, path)

    def paths(self, book_uuid: str):
        return self._local.paths(book_uuid)


def pusher_from_env(*, chain_sign: Callable[[bytes], str], address: str,
                    resolver: Any = None) -> Optional[RemoteIndexRepository]:
    """Build a `RemoteIndexRepository` from `MNEM_SHARED_INDEX_URL` (the master index origin, e.g.
    `https://index.example.org`), or None when unset (a purely local/single-node deployment).
    `resolver` (optional `EndpointResolver`) makes the push follow the chain-published per-book binding
    (+ the 421 misdirect) with MNEM_SHARED_INDEX_URL as its static floor."""
    base = os.environ.get("MNEM_SHARED_INDEX_URL")
    if not base:
        return None
    return RemoteIndexRepository(base_url=base, address=address, chain_sign=chain_sign,
                                 resolver=resolver)
