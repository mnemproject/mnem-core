"""One pooled, kept-alive HTTP client for the hot paths — with urllib's semantics, exactly.

**EVERY CALL PAID FOR A NEW TLS CONNECTION.** The gateway GET/POST (`transport`), the signed PUT into the
bucket (`gateway_backend`) and the index's JSON posts (`/authorize-*`, via `bootstrap.kilai._post_json`)
each went through `urllib.request.urlopen`, which opens a fresh TCP + TLS connection per request and
closes it. A handshake is about three round trips against the request's one. Measured from a laptop to
the tenant's index: **246 ms median per call, against 80 ms on a kept-alive connection** — and a
two-action commit on a client app's lane made dozens of such calls. `transport._tls_context`
also rebuilt the certifi SSL context, from disk, on every call.

**WHAT MUST NOT CHANGE, because code downstream reads it:**

- any final status outside 2xx raises `urllib.error.HTTPError` carrying `.code` and a readable body — the 421 rebind
  (`gateway_backend._misdirect_status`) and the definitive-refusal rule (`_is_definitive_refusal`) both
  read `.code`, and `_post_json` reads the error body;
- a connection failure raises `urllib.error.URLError` (no `.code`), as urllib does;
- GET redirects are followed, up to urllib's 10 (a private-bucket gateway read is a 302 to a per-object
  signed URL), keeping the request's headers as urllib's redirect handler does;
- the body comes back as sent — never gzip-decoded — because these are content-addressed bytes;
- each caller keeps the TLS trust it had, and a configured proxy is honoured by falling back to urllib;
- an HTTP status is NEVER retried — a 503 surfaces at once, exactly as before.

**THE ONE RETRY, AND WHY IT IS SAFE.** A kept-alive connection the server closes under a request fails in a
way a fresh-connection client never met, so THAT — and only that — is retried, once. A timeout, a refused
connection or any HTTP status is never retried. Every call on these paths is idempotent (content-addressed
PUTs and POSTs, capability mints), so a request the server processed and whose answer was lost does no
harm repeated.

**AN IDLE CONNECTION IS NOT TRUSTED.** A connection that sat in the pool for minutes may be
dead in a way nothing reports: a home/mobile NAT drops its state silently, so there is no FIN or RST for
urllib3's dropped-connection check to see, the request is written into a black hole, and the caller waits out
its whole timeout. Live, that failed a gateway push (an index mint, 15 minutes after the previous one, never
reached App Engine — no request log — and timed out at 30 s) and hung another for 10 minutes on a signed PUT.
Two defences, both at the pool: a connection idle longer than `MNEM_HTTP_IDLE_RESET_S` (default 60 s) is
closed when it is taken out and the request opens a fresh one (`_FreshAfterIdle` — the same move urllib3
makes for a connection it can SEE was dropped); and every socket gets TCP keepalive (`_keepalive_options`),
so a NAT sees traffic on an idle connection and a dead peer is noticed by the kernel.

**AND WHAT DIFFERS FROM URLLIB, ON PURPOSE:** a redirected PUT or POST raises rather than being re-issued as
a body-less GET — see `request`.

**OPTIONAL.** `urllib3` is present wherever `requests` is (a client app's image pins it) but is not a declared
dependency of `content`, and this package is vendored into images that do not carry it. Without it every
call goes through `urllib` exactly as before.
"""
from __future__ import annotations

import io
import threading
import urllib.error
import urllib.request
from typing import Optional

_LOCK = threading.Lock()
_POOLS: dict = {}          # (trust, SSL_CERT_FILE, SSL_CERT_DIR) -> urllib3.PoolManager
_UNAVAILABLE = False

#: urllib's own redirect ceiling (`HTTPRedirectHandler.max_redirections`).
_MAX_REDIRECTS = 10


def _ssl_context(trust: str):
    """The TLS trust each caller had under urllib, kept per caller — changing it silently breaks a
    deployment behind a private CA. `certifi` is what `transport._tls_context` used for
    the gateway; `default` is urllib's own default context, which honours `SSL_CERT_FILE`/`SSL_CERT_DIR`,
    and is what the signed PUT and the index's JSON posts had."""
    import ssl
    if trust == "certifi":
        try:
            import certifi  # noqa: PLC0415
            return ssl.create_default_context(cafile=certifi.where())
        except Exception:  # noqa: BLE001 — no certifi: system trust, as transport did
            pass
    return ssl.create_default_context()


#: A pooled connection idle longer than this is reopened rather than reused (env `MNEM_HTTP_IDLE_RESET_S`).
IDLE_RESET_S_DEFAULT = 60.0

#: TCP keepalive: first probe after this many idle seconds, then every `_KEEPALIVE_INTERVAL_S`, giving up
#: after `_KEEPALIVE_PROBES` — a dead peer on an idle connection is noticed in about a minute.
_KEEPALIVE_IDLE_S = 30
_KEEPALIVE_INTERVAL_S = 10
_KEEPALIVE_PROBES = 3


def idle_reset_s() -> float:
    """Seconds a pooled connection may sit idle and still be reused (env `MNEM_HTTP_IDLE_RESET_S`,
    default 60). A bad, non-positive or absurd value keeps the default — it never disables the reset."""
    import math
    import os
    raw = os.environ.get("MNEM_HTTP_IDLE_RESET_S")
    try:
        v = float(raw) if raw else IDLE_RESET_S_DEFAULT
    except ValueError:
        return IDLE_RESET_S_DEFAULT
    return v if (v > 0 and math.isfinite(v) and v <= 86400) else IDLE_RESET_S_DEFAULT


def _keepalive_options(candidates: Optional[list] = None) -> list:
    """urllib3's default socket options plus TCP keepalive, keeping only what THIS platform accepts.

    The idle option is `TCP_KEEPIDLE` on Linux/Windows and `TCP_KEEPALIVE` on macOS. Each option is tried on
    a throwaway socket first: urllib3 applies them at connect, so one the kernel rejects would fail EVERY
    connection rather than just go without keepalive."""
    import socket
    from urllib3.connection import HTTPConnection
    if candidates is None:
        idle = getattr(socket, "TCP_KEEPIDLE", None) or getattr(socket, "TCP_KEEPALIVE", None)
        candidates = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
        for opt, val in ((idle, _KEEPALIVE_IDLE_S),
                         (getattr(socket, "TCP_KEEPINTVL", None), _KEEPALIVE_INTERVAL_S),
                         (getattr(socket, "TCP_KEEPCNT", None), _KEEPALIVE_PROBES)):
            if opt is not None:
                candidates.append((socket.IPPROTO_TCP, opt, val))
    accepted = list(HTTPConnection.default_socket_options or [])
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError:                        # e.g. out of descriptors: no keepalive beats no pool
        return accepted
    try:
        for level, opt, val in candidates:
            try:
                probe.setsockopt(level, opt, val)
            except OSError:
                continue
            accepted.append((level, opt, val))
    finally:
        probe.close()
    return accepted


def _fresh_after_idle_classes() -> dict:
    """`pool_classes_by_scheme` whose pools stamp each connection when it is returned and CLOSE one that
    has been idle longer than `idle_reset_s()` when it is taken out — the next request on it reconnects,
    exactly as after urllib3's own `is_connection_dropped` close. Read per checkout, so the env applies
    without rebuilding the pool. Built on `_get_conn`/`_put_conn` (same signatures in urllib3 1.26 and 2.x);
    if either is missing, the stock classes are returned and only keepalive applies."""
    import time
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    if not all(hasattr(HTTPConnectionPool, m) for m in ("_get_conn", "_put_conn")):
        return {"http": HTTPConnectionPool, "https": HTTPSConnectionPool}

    class _FreshAfterIdle:
        def _get_conn(self, timeout=None):
            conn = super()._get_conn(timeout)
            released = getattr(conn, "_mnem_released_at", None)
            if released is not None and time.monotonic() - released > idle_reset_s():
                conn.close()
            return conn

        def _put_conn(self, conn):
            if conn is not None:
                conn._mnem_released_at = time.monotonic()
            return super()._put_conn(conn)

    class FreshHTTPConnectionPool(_FreshAfterIdle, HTTPConnectionPool):
        pass

    class FreshHTTPSConnectionPool(_FreshAfterIdle, HTTPSConnectionPool):
        pass

    return {"http": FreshHTTPConnectionPool, "https": FreshHTTPSConnectionPool}


def _pool(trust: str = "default"):
    """The process-wide pool for `trust`, or None when `urllib3` is not installed.

    Keyed on `SSL_CERT_FILE`/`SSL_CERT_DIR` as well as the trust: urllib read them on EVERY call, and the
    websocket connect sets `SSL_CERT_FILE` at its first use — so a pool built before that must not keep the
    trust it was built with."""
    global _UNAVAILABLE
    if _UNAVAILABLE:
        return None
    import os
    slot = (trust, os.environ.get("SSL_CERT_FILE"), os.environ.get("SSL_CERT_DIR"))
    pool = _POOLS.get(slot)
    if pool is not None:
        return pool
    with _LOCK:
        pool = _POOLS.get(slot)
        if pool is None and not _UNAVAILABLE:
            try:
                import urllib3
            except ImportError:
                _UNAVAILABLE = True
                return None
            # NO AUTOMATIC RETRIES AND NO AUTOMATIC REDIRECTS AT THE POOL: both are decided per request
            # below, because urllib3's defaults differ from urllib's in ways a test gate measured.
            pool = urllib3.PoolManager(num_pools=32, maxsize=16, block=False, retries=False,
                                       ssl_context=_ssl_context(trust),
                                       socket_options=_keepalive_options())
            # an idle connection is reopened, not trusted (module docstring)
            pool.pool_classes_by_scheme = _fresh_after_idle_classes()
            _POOLS[slot] = pool
    return pool


def _proxied(url: str) -> bool:
    """urllib honoured `http(s)_proxy`; a pool dials direct. When a proxy applies, use urllib."""
    from urllib.parse import urlparse
    parsed = urlparse(url)
    proxies = urllib.request.getproxies()
    return bool(proxies.get(parsed.scheme)) and not urllib.request.proxy_bypass(parsed.hostname or "")


def _timed_out(exc: BaseException) -> bool:
    import urllib3
    return isinstance(exc, (TimeoutError, urllib3.exceptions.TimeoutError))


def is_timeout(exc: BaseException) -> bool:
    """True when `exc`, or anything it was raised from, is a TIMEOUT — by TYPE, never by message.

    `request` raises a no-response failure as `URLError(<urllib3 error>) from <urllib3 error>`, and callers
    wrap that again (`ContentError(...) from e`), so the timeout is usually a cause, not the outer type.
    Walked: `__cause__`, `__context__`, `URLError.reason`, and exception `args` (a stalled send arrives as
    `ProtocolError("Connection aborted.", TimeoutError(...))`, see `_dropped`). This module still never
    retries a timeout itself; this is for a caller that knows its operation is safe to repeat."""
    try:                                   # this module also runs without urllib3 (`_via_urllib`)
        import urllib3
        kinds: tuple = (TimeoutError, urllib3.exceptions.TimeoutError)
        # urllib3 files a REFUSED connection and a failed DNS lookup under its TimeoutError
        # (`NewConnectionError`, and `NameResolutionError` beneath it). Those are an origin that is not
        # there, not a stall: retrying them only delays the honest failure.
        not_stalls: tuple = (urllib3.exceptions.NewConnectionError,)
    except ImportError:
        kinds, not_stalls = (TimeoutError,), ()
    seen: set = set()
    todo = [exc]
    while todo:
        e = todo.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, kinds) and not isinstance(e, not_stalls):
            return True
        reason = getattr(e, "reason", None)
        todo.extend(a for a in getattr(e, "args", ()) if isinstance(a, BaseException))
        todo.extend(x for x in (e.__cause__, e.__context__, reason) if isinstance(x, BaseException))
    return False


def _dropped(exc: Exception) -> bool:
    """The ONE failure worth a retry: the server closed a kept-alive connection under this request — a
    failure a fresh-connection client never met. A TIMEOUT is not this and is never retried (retrying one
    tripled the time to fail and sent a slow POST twice).

    **A timeout can arrive DRESSED AS a dropped connection.** A send that stalls (a server that stops
    reading a PUT body) surfaces as `ProtocolError("Connection aborted.", TimeoutError(...))` — the outer
    type is the retryable one and the builtin `TimeoutError` is only inside it. Checking the outer type
    alone retried a stalled 64 MiB PUT, doubling its time to fail.

    **OVER TLS THE SAME CLOSE CAN ARRIVE AS A TLS EOF.** When the far end closes a kept-alive TLS
    connection, the next request on it may fail as `urllib3.exceptions.SSLError` wrapping
    `ssl.SSLEOFError` ("UNEXPECTED_EOF_WHILE_READING") instead of a `ProtocolError`. It is the same
    failure, and it was not retried: one such close on a signed bucket PUT once ended a large upload's
    seal after thousands of chunks had landed. Only that TLS close (`SSLEOFError` /
    `SSLZeroReturnError`) counts — a certificate or handshake failure is not a dropped connection."""
    import ssl

    import urllib3
    if _timed_out(exc):
        return False
    causes = [a for a in exc.args if isinstance(a, BaseException)] + [exc.__cause__, exc.__context__]
    if any(c is not None and _timed_out(c) for c in causes):
        return False
    if isinstance(exc, urllib3.exceptions.SSLError):
        return any(isinstance(c, (ssl.SSLEOFError, ssl.SSLZeroReturnError)) for c in causes)
    return isinstance(exc, urllib3.exceptions.ProtocolError)


def request(method: str, url: str, *, body: Optional[bytes] = None, headers: Optional[dict] = None,
            timeout: float = 30.0, trust: str = "default", stream: bool = False) -> tuple:
    """`(status, body_bytes)` for a 2xx; raises `urllib.error.HTTPError` for any other final status and
    `urllib.error.URLError` when there is no response — exactly as `urllib.request.urlopen` does.

    Redirects are followed for GET and HEAD only (up to urllib's 10). A PUT or POST that is redirected
    RAISES, where urllib re-issued a 301/302/303 POST as a body-less GET: silently changing the method is
    how a durable write "succeeds" without landing, and no caller here expects a redirect on a write.

    **`stream=True` MAKES `timeout` A STALL LIMIT FOR THE BODY, NOT A TOTAL.** Bytes go to the socket in
    ONE `sendall`, and since Python 3.5 a socket timeout bounds the whole of it: a 15 MB body on a slow
    uplink can never beat 60 s, however steadily it flows (a handful of pictures from a slow uplink, each
    ending in "The write operation timed out"). Streamed, the body goes as a file — urllib3 and
    http.client send it a block at a time, each block its own `sendall` — so the timeout fires only when a
    block makes no progress for that long. Measured against a server reading at 400 KB/s: an 8 MB body
    failed at the 5 s timeout as bytes and landed in 23.6 s streamed. The length is sent as
    `Content-Length` (never chunked: a signed bucket PUT needs it), and each attempt gets a fresh stream,
    so the one retry never sends a body the first attempt already drained."""
    if stream and body is not None:
        headers = {**(headers or {}), "Content-Length": str(len(body))}

    def payload():
        return io.BytesIO(body) if stream and body is not None else body

    pool = None if _proxied(url) else _pool(trust)
    if pool is None:
        return _via_urllib(method, url, body=payload(), headers=headers, timeout=timeout, trust=trust)
    import urllib3
    follow = method.upper() in ("GET", "HEAD")
    retries = urllib3.Retry(total=None, connect=0, read=0, other=0, status=0,
                            redirect=_MAX_REDIRECTS if follow else 0, raise_on_redirect=True,
                            raise_on_status=False)
    last: Optional[Exception] = None
    for attempt in (0, 1):
        try:
            r = pool.request(method, url, body=payload(), headers=dict(headers or {}), redirect=follow,
                             retries=retries, preload_content=True, decode_content=False,
                             timeout=urllib3.Timeout(connect=timeout, read=timeout))
            break
        except urllib3.exceptions.MaxRetryError as e:          # carries the real cause as `.reason`
            last = e.reason if e.reason is not None else e
        except urllib3.exceptions.HTTPError as e:
            last = e
        if attempt == 0 and _dropped(last):
            continue
        raise urllib.error.URLError(last) from last
    if not 200 <= r.status < 300:
        raise urllib.error.HTTPError(url, r.status, r.reason or "", r.headers, io.BytesIO(r.data or b""))
    return r.status, r.data or b""


def _via_urllib(method: str, url: str, *, body, headers, timeout, trust: str = "default") -> tuple:
    kw = {}
    if trust == "certifi" and url.lower().startswith("https"):
        kw["context"] = _ssl_context("certifi")
    req = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
    with urllib.request.urlopen(req, timeout=timeout, **kw) as r:  # noqa: S310 — operator/index URLs
        return r.status, r.read()


def _reset_for_tests() -> None:
    """Drop the pools (and forget an import failure) — for tests that swap the transport underneath."""
    global _UNAVAILABLE
    with _LOCK:
        for pool in _POOLS.values():
            pool.clear()
        _POOLS.clear()
        _UNAVAILABLE = False
