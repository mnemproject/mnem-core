"""An idle pooled connection is REOPENED, not trusted; every socket carries TCP keepalive.

Found live (2026-10-15): an index mint 15 minutes after the previous one went out on a kept-alive connection a
NAT had silently dropped — App Engine logged no request at all — and timed out at 30 s; another run hung 10
minutes on a signed PUT the same way. Real sockets against a local keep-alive server: the client's source port
says whether a connection was reused or reopened.
"""
from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

urllib3 = pytest.importorskip("urllib3")

import mnem_core.http_pool as http_pool  # noqa: E402


@pytest.fixture
def server():
    ports: list = []

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"                      # keep-alive

        def do_GET(self):  # noqa: N802
            ports.append(self.client_address[1])
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    http_pool._reset_for_tests()
    yield f"http://127.0.0.1:{srv.server_address[1]}/", ports
    srv.shutdown()
    http_pool._reset_for_tests()


def test_a_recent_connection_is_reused(server, monkeypatch):
    url, ports = server
    monkeypatch.delenv("MNEM_HTTP_IDLE_RESET_S", raising=False)
    for _ in range(3):
        assert http_pool.request("GET", url) == (200, b"ok")
    assert len(ports) == 3 and len(set(ports)) == 1


def test_a_connection_idle_past_the_limit_is_reopened(server, monkeypatch):
    url, ports = server
    monkeypatch.delenv("MNEM_HTTP_IDLE_RESET_S", raising=False)
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    http_pool.request("GET", url)
    clock[0] += 30                                         # inside the default 60 s: reused
    http_pool.request("GET", url)
    clock[0] += 61                                         # idle past it: a fresh connection
    http_pool.request("GET", url)
    assert ports[0] == ports[1] != ports[2]


def test_the_idle_limit_is_an_env_setting(server, monkeypatch):
    url, ports = server
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setenv("MNEM_HTTP_IDLE_RESET_S", "5")
    http_pool.request("GET", url)
    clock[0] += 6
    http_pool.request("GET", url)
    assert ports[0] != ports[1]


def test_idle_reset_s_parsing(monkeypatch):
    monkeypatch.delenv("MNEM_HTTP_IDLE_RESET_S", raising=False)
    assert http_pool.idle_reset_s() == 60.0
    monkeypatch.setenv("MNEM_HTTP_IDLE_RESET_S", "120")
    assert http_pool.idle_reset_s() == 120.0
    for bad in ("0", "-1", "inf", "x"):
        monkeypatch.setenv("MNEM_HTTP_IDLE_RESET_S", bad)
        assert http_pool.idle_reset_s() == 60.0


def test_every_pooled_socket_gets_keepalive(server):
    url, _ = server
    pm = http_pool._pool("default")
    opts = pm.connection_pool_kw["socket_options"]
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in opts
    assert (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1) in opts       # urllib3's default kept
    http_pool.request("GET", url)
    conn = pm.connection_from_url(url).pool.queue[-1]                 # the connection just returned
    assert conn.sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)


def test_an_option_the_kernel_rejects_is_dropped_not_fatal():
    bogus = (socket.IPPROTO_TCP, 0x7FFF, 1)
    opts = http_pool._keepalive_options([(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1), bogus])
    assert bogus not in opts and (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in opts
