"""A streamed body makes the timeout a STALL limit, not a cap on the whole send.

Found live (2026-10-23): a resident's local app staged a 15 MB picture seven times, and seven times the signed
PUT failed with "The write operation timed out" at 60 s — sent as bytes, the body is ONE `sendall`, and a socket
timeout bounds all of it. Real sockets against a local server that reads slowly: as bytes the PUT fails at the
timeout; streamed it lands, however long it takes, because each block is its own `sendall`.
"""
from __future__ import annotations

import io
import threading
import time
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

urllib3 = pytest.importorskip("urllib3")

import mnem_core.http_pool as http_pool  # noqa: E402

RATE = 2 * 1024 * 1024           # what the server reads, bytes/s
BODY = 16 * 1024 * 1024          # ~8 s at RATE: well past the timeout below
TIMEOUT = 3.0


@pytest.fixture
def slow_server():
    got: list = []

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_PUT(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            seen = 0
            try:
                while seen < n:
                    piece = self.rfile.read(min(64 * 1024, n - seen))
                    if not piece:
                        return
                    seen += len(piece)
                    time.sleep(len(piece) / RATE)
            except OSError:
                return
            got.append((seen, self.headers.get("Transfer-Encoding")))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    http_pool._reset_for_tests()
    yield f"http://127.0.0.1:{srv.server_address[1]}/o", got
    srv.shutdown()
    http_pool._reset_for_tests()


def test_as_bytes_the_timeout_caps_the_whole_send(slow_server):
    url, _got = slow_server
    t = time.monotonic()
    with pytest.raises(urllib.error.URLError):
        http_pool.request("PUT", url, body=b"x" * BODY, timeout=TIMEOUT)
    assert time.monotonic() - t < BODY / RATE                 # gave up long before the body could arrive


def test_streamed_a_slow_steady_body_lands_past_the_timeout(slow_server):
    url, got = slow_server
    t = time.monotonic()
    assert http_pool.request("PUT", url, body=b"x" * BODY, timeout=TIMEOUT, stream=True) == (200, b"ok")
    assert time.monotonic() - t > 2 * TIMEOUT                 # it really did outlast the timeout
    assert got == [(BODY, None)]                              # every byte, by Content-Length, not chunked


class _Dropping:
    """A pool whose first request is dropped by the server (the one retried failure); records each body."""

    def __init__(self):
        self.bodies: list = []
        self.headers: list = []

    def request(self, method, url, *, body, headers, **kw):
        self.bodies.append(body.read() if hasattr(body, "read") else body)
        self.headers.append(headers)
        if len(self.bodies) == 1:
            raise urllib3.exceptions.ProtocolError("Connection aborted.", ConnectionResetError(54, "reset"))
        return urllib3.response.HTTPResponse(body=io.BytesIO(b"ok"), status=200, preload_content=True)


def test_the_retry_sends_the_whole_body_again(monkeypatch):
    pool = _Dropping()
    monkeypatch.setattr(http_pool, "_pool", lambda trust="default": pool)
    monkeypatch.setattr(http_pool, "_proxied", lambda url: False)
    assert http_pool.request("PUT", "https://bucket/o", body=b"sealed", stream=True) == (200, b"ok")
    assert pool.bodies == [b"sealed", b"sealed"]              # a fresh stream, not the drained one
    assert all(h["Content-Length"] == "6" for h in pool.headers)


def test_through_a_proxy_the_body_streams_too(monkeypatch):
    seen: dict = {}

    class _Resp(io.BytesIO):
        status = 200

    def urlopen(req, timeout, **kw):
        seen["data"], seen["length"] = req.data, req.get_header("Content-length")
        return _Resp(b"ok")

    monkeypatch.setattr(http_pool, "_proxied", lambda url: True)
    monkeypatch.setattr(http_pool.urllib.request, "urlopen", urlopen)
    assert http_pool.request("PUT", "https://bucket/o", body=b"sealed", stream=True) == (200, b"ok")
    assert hasattr(seen["data"], "read") and seen["length"] == "6"


class _TlsClosed(_Dropping):
    """A pool whose first request meets a TLS EOF on a kept-alive connection (mummai, 2026-11-19)."""

    def __init__(self, first):
        super().__init__()
        self.first = first

    def request(self, method, url, *, body, headers, **kw):
        self.bodies.append(body.read() if hasattr(body, "read") else body)
        self.headers.append(headers)
        if len(self.bodies) == 1:
            raise urllib3.exceptions.MaxRetryError(None, url, reason=self.first)
        return urllib3.response.HTTPResponse(body=io.BytesIO(b"ok"), status=200, preload_content=True)


def _ssl_error(inner):
    try:
        raise urllib3.exceptions.SSLError(inner) from inner
    except urllib3.exceptions.SSLError as e:
        return e


def test_a_TLS_EOF_on_a_kept_alive_connection_is_retried_once(monkeypatch):
    import ssl
    pool = _TlsClosed(_ssl_error(ssl.SSLEOFError(8, "[SSL: UNEXPECTED_EOF_WHILE_READING] unexpected eof")))
    monkeypatch.setattr(http_pool, "_pool", lambda trust="default": pool)
    monkeypatch.setattr(http_pool, "_proxied", lambda url: False)
    assert http_pool.request("PUT", "https://bucket/o", body=b"sealed", stream=True) == (200, b"ok")
    assert pool.bodies == [b"sealed", b"sealed"]


def test_a_TLS_failure_that_is_not_a_close_is_not_retried(monkeypatch):
    import ssl
    pool = _TlsClosed(_ssl_error(ssl.SSLCertVerificationError(1, "certificate verify failed")))
    monkeypatch.setattr(http_pool, "_pool", lambda trust="default": pool)
    monkeypatch.setattr(http_pool, "_proxied", lambda url: False)
    with pytest.raises(urllib.error.URLError):
        http_pool.request("PUT", "https://bucket/o", body=b"sealed", stream=True)
    assert pool.bodies == [b"sealed"]
