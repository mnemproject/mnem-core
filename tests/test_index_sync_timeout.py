"""`RemoteIndexRepository`'s POST budget: an explicit `timeout`, else env `MNEM_INDEX_POST_TIMEOUT` read per
call (default 30 s). It was a fixed 10 s, which a whole-book projection push missed on a saturated uplink."""
from __future__ import annotations

import mnem_core.index_sync as index_sync
from mnem_core.index_sync import RemoteIndexRepository


def _capture(monkeypatch):
    seen = []
    monkeypatch.setattr(index_sync, "_urllib_post",
                        lambda url, body, *, timeout: seen.append(timeout) or (200, {}))
    return seen


def _pusher(**kw):
    return RemoteIndexRepository(base_url="https://idx", address="5A", chain_sign=lambda m: "00", **kw)


def test_the_default_budget_is_the_env_setting_read_per_call(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.delenv("MNEM_INDEX_POST_TIMEOUT", raising=False)
    p = _pusher()
    p._post("https://idx/x", {})
    monkeypatch.setenv("MNEM_INDEX_POST_TIMEOUT", "180")
    p._post("https://idx/x", {})
    assert seen == [30.0, 180.0]


def test_an_explicit_timeout_still_wins(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.setenv("MNEM_INDEX_POST_TIMEOUT", "180")
    _pusher(timeout=7)._post("https://idx/x", {})
    assert seen == [7]


def _routes(monkeypatch):
    seen = []
    monkeypatch.setattr(index_sync, "_urllib_post",
                        lambda url, body, *, timeout: seen.append((url.rsplit("/", 1)[1], timeout))
                        or (200, {}))
    return seen


def test_the_whole_book_projection_gets_its_own_longer_budget(monkeypatch):
    """A 12k-path code book missed the 30 s mint budget on every push; the projection POST carries the
    whole book, so it has its own budget (default 300 s) while the small routes keep theirs."""
    seen = _routes(monkeypatch)
    for k in ("MNEM_INDEX_POST_TIMEOUT", "MNEM_INDEX_PROJECTION_TIMEOUT"):
        monkeypatch.delenv(k, raising=False)
    p = _pusher()
    p._send("b-1", "projection", {})
    p._send("b-1", "stamp", {})
    monkeypatch.setenv("MNEM_INDEX_PROJECTION_TIMEOUT", "900")
    p._send("b-1", "projection", {})
    assert seen == [("projection", 300.0), ("stamp", 30.0), ("projection", 900.0)]


def test_the_projection_budget_is_never_below_the_mint_budget(monkeypatch):
    seen = _routes(monkeypatch)
    monkeypatch.setenv("MNEM_INDEX_PROJECTION_TIMEOUT", "60")
    monkeypatch.setenv("MNEM_INDEX_POST_TIMEOUT", "600")
    _pusher()._send("b-1", "projection", {})
    assert seen == [("projection", 600.0)]


def test_an_explicit_timeout_wins_for_the_projection_too(monkeypatch):
    seen = _routes(monkeypatch)
    monkeypatch.setenv("MNEM_INDEX_PROJECTION_TIMEOUT", "900")
    _pusher(timeout=7)._send("b-1", "projection", {})
    assert seen == [("projection", 7)]
