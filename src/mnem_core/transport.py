"""M2 — the real HTTP transport: turn R2/W2's injected seams into node-to-node calls against a
media server's serve (GET) + accept (POST) routes.

- `make_http_get(mint)` → the `http_get(url)` R2's `ReadThroughCache` consumes: parse the serve-by-kuri
  URL, mint a `(book, kuri)` capability, GET with the `x-mnem-capability` header, return the sealed bytes.
- `make_send(book, mint)` → the `send(host, new_root, fragment)` W2's `push_to_receivers` consumes: POST
  each blob to the accept route (the receiver derives + returns the kuri); a `PushAck` reports what stored.

Auth here is the **intra-deployment HMAC capability** (the index mints, the media server verifies). The
**cross-operator** path is a signed request — a follow-on. The HTTP client is injected (`get`/`post`),
so the wiring is unit-tested without a live server; production uses the stdlib `urllib` defaults.
"""
from __future__ import annotations

import math
import os
import ssl
import urllib.request
from typing import Callable

from .push import PushAck

CAPABILITY_HEADER = "x-mnem-capability"
# Which object a BOOK-SCOPED capability is being spent on. A per-object capability names its own kuri, so
# the media server IGNORES this header for one — it can never widen an existing grant. Sent only when a
# book grant is in use, because a book grant authorizes every kuri in the book and therefore cannot say
# which one is wanted. A header rather than the URL path: a kuri contains `://`, and the path would have
# to survive a client, a proxy and a CDN all normalizing that.
KURI_HEADER = "x-mnem-kuri"


def _tls_context(url: str):
    """A certifi-backed SSL context for an ``https://`` gateway, else None (urllib's default for http). A
    public gateway that omits an intermediate cert makes the stdlib client fail to chain to a CA (``curl``
    works via system trust, Python doesn't — a real cross-operator retrieval hit *"unable to get local
    issuer certificate"* and had to set ``SSL_CERT_FILE`` by hand). certifi's bundle fixes it; if certifi is
    absent, fall back to the system default rather than break."""
    if not url.lower().startswith("https"):
        return None
    try:
        import certifi  # noqa: PLC0415
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # noqa: BLE001 — no certifi: system default trust
        return None


#: How long ONE socket read of a gateway GET / POST may wait with no data before it is a failure — a limit
#: per read, so a slow but steady stream never trips it. What trips it is a stall: on a poor link
#: (measured at tens of KB/s down) a kilai clone of a code book hit gaps of more than 30 s with no
#: bytes at all and failed there, however often it was resumed.
GATEWAY_GET_TIMEOUT_DEFAULT = 30.0
GATEWAY_POST_TIMEOUT_DEFAULT = 60.0
#: The signed PUT of ONE object into the store. Sent as bytes, a WRITE's timeout was not a stall limit:
#: since Python 3.5 a socket timeout bounds the WHOLE `sendall`, so it capped the time to send the body.
#: Measured on an operator uplink of tens of KB/s: every object over ~3.3 MB timed out at 60 s
#: ("The write operation timed out"), so a 15 MB portal model could never ship. `_default_put` now
#: STREAMS the body (`http_pool.request(stream=True)`), so this is how long the send may go WITHOUT
#: PROGRESS — and the time to answer — not a cap on the whole body: any steady uplink ships.
GATEWAY_PUT_TIMEOUT_DEFAULT = 60.0


def _env_seconds(name: str, default: float) -> float:
    """A positive, finite number of seconds from env `name`, else `default`. A bad, non-positive or
    infinite value never disarms the timeout (same rule as `mnembook.client.ws_read_timeout`); infinity
    would also make every socket raise `OverflowError`."""
    raw = os.environ.get(name)
    try:
        v = float(raw) if raw else default
    except ValueError:
        return default
    return v if (v > 0 and math.isfinite(v) and v <= 86400) else default


#: Seconds one POST to the INDEX may take — the `/authorize-*` mints and presence negotiation a gateway
#: push makes per object or per book (`bootstrap.kilai._post_json`). It was a literal 30 there, the one
#: transport budget no env reached: on a live deployment ONE mint in a few hundred stalled past it and
#: failed a whole push part-way. Default unchanged; raise it with env `MNEM_INDEX_POST_TIMEOUT`.
#: `index_sync.RemoteIndexRepository` (the projection `put_book`) uses it too, unless given a `timeout`.
INDEX_POST_TIMEOUT_DEFAULT = 30.0


def index_post_timeout() -> float:
    """Seconds one POST to the index may take (env `MNEM_INDEX_POST_TIMEOUT`, default 30)."""
    return _env_seconds("MNEM_INDEX_POST_TIMEOUT", INDEX_POST_TIMEOUT_DEFAULT)


#: Seconds the whole-book PROJECTION push (`RemoteIndexRepository.put_book`, one POST carrying every path
#: of the book) may take. It shared the 30 s mint budget above, which a 12k-path code book missed on both
#: of its pushes: the anchor landed and the follow-on only warned, leaving the index to the watcher. Its
#: body and the index's work both grow with the book, so it gets its own budget, never below the mint's.
INDEX_PROJECTION_TIMEOUT_DEFAULT = 300.0


def index_projection_timeout() -> float:
    """Seconds one projection push may take (env `MNEM_INDEX_PROJECTION_TIMEOUT`, default 300), and never
    less than `index_post_timeout()`."""
    return max(_env_seconds("MNEM_INDEX_PROJECTION_TIMEOUT", INDEX_PROJECTION_TIMEOUT_DEFAULT),
               index_post_timeout())


def gateway_get_timeout() -> float:
    """Seconds one gateway GET may take (env `MNEM_GATEWAY_GET_TIMEOUT`, default 30)."""
    return _env_seconds("MNEM_GATEWAY_GET_TIMEOUT", GATEWAY_GET_TIMEOUT_DEFAULT)


def gateway_put_timeout() -> float:
    """Seconds a signed PUT may STALL (env `MNEM_GATEWAY_PUT_TIMEOUT`, default 60): the body is streamed a block
    at a time (`http_pool.request(stream=True)`), so the timeout bounds each send, not the whole object — see
    `GATEWAY_PUT_TIMEOUT_DEFAULT`."""
    return _env_seconds("MNEM_GATEWAY_PUT_TIMEOUT", GATEWAY_PUT_TIMEOUT_DEFAULT)


def gateway_post_timeout() -> float:
    """Seconds one gateway POST may take, a batch read included (env `MNEM_GATEWAY_POST_TIMEOUT`,
    default 60)."""
    return _env_seconds("MNEM_GATEWAY_POST_TIMEOUT", GATEWAY_POST_TIMEOUT_DEFAULT)


def _default_get(url: str, headers: dict) -> bytes:
    # Through the kept-alive pool — a fresh TLS connection per call cost ~3x the request itself
    # (see `http_pool`). Same semantics: HTTPError with `.code` on >= 400, redirects followed.
    from .http_pool import request
    return request("GET", url, headers=headers, timeout=gateway_get_timeout(), trust="certifi")[1]


def _default_post(url: str, data: bytes, headers: dict) -> bytes:
    from .http_pool import request
    h = {**headers, "Content-Type": "application/octet-stream"}
    return request("POST", url, body=bytes(data), headers=h, timeout=gateway_post_timeout(),
                   trust="certifi")[1]


def _parse_serve_url(url: str) -> tuple[str, str]:
    """`<host>/<book>/objects/<kuri>` → (book, kuri). The kuri is what the cap authorizes; the serve route
    serves the cap's kuri, so the path segment and the cap's kuri are the same address."""
    left, kuri = url.split("/objects/", 1)
    book = left.rstrip("/").split("/")[-1]
    return book, kuri


def make_http_get(mint: Callable[[str, str], str], *, get: Callable = _default_get) -> Callable[[str], bytes]:
    """`http_get(url)` for the read-through cache: mint a `(book, kuri)` capability for the requested URL
    and GET it with the capability header. Raises on any failure (the cache treats it as a host miss and
    tries the next reach-tier host)."""
    def http_get(url: str) -> bytes:
        book, kuri = _parse_serve_url(url)
        return get(url, {CAPABILITY_HEADER: mint(book, kuri)})
    return http_get


def make_send(book: str, mint: Callable[[str, str], str], *, post: Callable = _default_post) -> Callable:
    """`send(host, new_root, fragment)` for push-on-write: POST each blob in the fragment to the host's
    accept route (`<host>/<book>/objects`) with a capability. The receiver derives + stores the kuri; we
    return a `PushAck` of what we pushed (complete by construction — the uploader sent the full delta)."""
    def send(host: str, new_root: str, fragment) -> PushAck:
        base = f"{str(host).rstrip('/')}/{book}/objects"
        stored = []
        for kuri, data in fragment.items():
            post(base, data, {CAPABILITY_HEADER: mint(book, kuri)})   # raises → push_to_receivers errors-out this host
            stored.append(kuri)
        return PushAck(new_root=new_root, stored=sorted(stored), already=[], missing=[])
    return send
