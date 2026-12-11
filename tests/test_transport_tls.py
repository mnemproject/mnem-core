"""The content transport must trust an https gateway that omits an intermediate cert (a real retrieval hit
'unable to get local issuer certificate'). _tls_context returns a certifi-backed context for https, None for
http (urllib's default)."""
import ssl

import pytest

from mnem_core.transport import _tls_context


def test_https_gets_a_certifi_context():
    pytest.importorskip("certifi")
    ctx = _tls_context("https://gw.example.test/BK/objects/blake3://" + "a" * 64)
    assert isinstance(ctx, ssl.SSLContext)


def test_http_gets_no_context():
    assert _tls_context("http://127.0.0.1:8066/BK/objects/x") is None
