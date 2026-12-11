"""Without urllib3 — the content venv, and any image that vendors `content` without it — `http_pool`
must behave exactly as the `urllib` code it replaced: same bytes, same `HTTPError.code`."""
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mnem_core import http_pool


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        code = 404 if self.path == "/missing" else 200
        body = b"ok" if code == 200 else b"nope"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_without_urllib3_the_pool_falls_back_to_urllib_with_the_same_semantics(monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    http_pool._reset_for_tests()
    monkeypatch.setattr(http_pool, "_pool", lambda *a, **k: None)      # as if urllib3 were not installed
    try:
        assert http_pool.request("GET", f"{base}/ok") == (200, b"ok")
        with pytest.raises(urllib.error.HTTPError) as caught:
            http_pool.request("GET", f"{base}/missing")
        assert caught.value.code == 404
    finally:
        srv.shutdown()
        http_pool._reset_for_tests()
