"""`KilaiLocal._sync_out` resumes a TIMED-OUT transfer (bounded); `is_timeout` finds a timeout by type
anywhere in the cause chain; the index POST budget is an env setting.

Found live (2026-10-15): one index `/authorize-*` mint in a few hundred stalled past its fixed 30 s and
failed a 280-object gateway push at object 146. `sync_tree` prunes what origin holds and writes children
first, so a second pass starts at the frontier — the retry is a resume, and it happens before any anchor.
"""
from __future__ import annotations

import urllib.error
from types import SimpleNamespace

import pytest

import mnem_core.kilai as kilai_mod
from mnem_core.http_pool import is_timeout
from mnem_core.kilai import KilaiLocal, ship_attempts
from mnem_core.store import ContentError
from mnem_core.transport import INDEX_POST_TIMEOUT_DEFAULT, index_post_timeout


def _wrapped_read_timeout() -> Exception:
    """The shape `http_pool.request` raises on a stalled read, wrapped once more by a caller."""
    inner = TimeoutError("Read timed out. (read timeout=30)")
    try:
        try:
            raise urllib.error.URLError(inner) from inner
        except urllib.error.URLError as e:
            raise ContentError(f"authorize failed: {e}") from e
    except ContentError as outer:
        return outer


# ---- is_timeout -----------------------------------------------------------------------------------------

def test_a_timeout_anywhere_in_the_chain_is_a_timeout():
    assert is_timeout(_wrapped_read_timeout())
    assert is_timeout(TimeoutError("read"))


def test_the_urllib3_shapes_are_timeouts_too():
    urllib3 = pytest.importorskip("urllib3")
    inner = urllib3.exceptions.ReadTimeoutError(None, "/authorize-write", "Read timed out.")
    try:
        raise urllib.error.URLError(inner) from inner
    except urllib.error.URLError as e:
        assert is_timeout(e)
    assert is_timeout(urllib3.exceptions.ProtocolError("Connection aborted.", TimeoutError("send")))
    assert not is_timeout(urllib3.exceptions.ProtocolError("Connection aborted.", ConnectionResetError()))
    # a refused connection / failed DNS lookup is filed under urllib3's TimeoutError, but is not a stall
    refused = urllib3.exceptions.NewConnectionError(None, "Failed to establish a new connection: refused")
    try:
        raise urllib.error.URLError(refused) from refused
    except urllib.error.URLError as e:
        assert not is_timeout(e)


@pytest.mark.parametrize("err", [
    urllib.error.HTTPError("u", 504, "Gateway Timeout", {}, None),       # a server's answer, not a stall
    ContentError("unknown kuri blake3://00"),
    ContentError("the read timed out"),                                    # message alone never counts
    ConnectionResetError("peer reset"),
])
def test_anything_else_is_not(err):
    assert not is_timeout(err)


def test_a_cyclic_chain_terminates():
    a, b = ValueError("a"), ValueError("b")
    a.__context__, b.__context__ = b, a
    assert not is_timeout(a)


# ---- the env knobs --------------------------------------------------------------------------------------

def test_the_index_post_budget_defaults_to_30_and_is_settable(monkeypatch):
    monkeypatch.delenv("MNEM_INDEX_POST_TIMEOUT", raising=False)
    assert index_post_timeout() == INDEX_POST_TIMEOUT_DEFAULT == 30.0
    monkeypatch.setenv("MNEM_INDEX_POST_TIMEOUT", "120")
    assert index_post_timeout() == 120.0
    for bad in ("0", "-5", "inf", "nope"):
        monkeypatch.setenv("MNEM_INDEX_POST_TIMEOUT", bad)
        assert index_post_timeout() == 30.0


def test_ship_attempts_default_override_and_bounds(monkeypatch):
    monkeypatch.delenv("MNEM_KILAI_SHIP_ATTEMPTS", raising=False)
    assert ship_attempts() == 3
    monkeypatch.setenv("MNEM_KILAI_SHIP_ATTEMPTS", "1")
    assert ship_attempts() == 1
    for bad in ("0", "11", "x"):
        monkeypatch.setenv("MNEM_KILAI_SHIP_ATTEMPTS", bad)
        assert ship_attempts() == 3


# ---- _sync_out ------------------------------------------------------------------------------------------

def _worktree():
    stack = SimpleNamespace(book_store=lambda uuid: f"store:{uuid}")
    return SimpleNamespace(local_stack=stack, origin_stack=stack,
                           origin=SimpleNamespace(book_uuid="b-1", known_root="blake3://" + "b" * 64),
                           book=SimpleNamespace(root_kuri="blake3://" + "a" * 64))


def _run(monkeypatch, outcomes, *, rsync=False):
    calls = []

    def fake_sync_tree(src, dst, root, **kw):
        calls.append((src, dst, root, kw))
        out = outcomes[len(calls) - 1]
        if isinstance(out, BaseException):
            raise out

    monkeypatch.setattr(kilai_mod, "rsync_book", lambda *a, **k: rsync)
    monkeypatch.setattr(kilai_mod, "sync_tree", fake_sync_tree)
    KilaiLocal._sync_out(_worktree(), 4)
    return calls


def test_a_timed_out_pass_resumes(monkeypatch):
    monkeypatch.delenv("MNEM_KILAI_SHIP_ATTEMPTS", raising=False)
    calls = _run(monkeypatch, [_wrapped_read_timeout(), _wrapped_read_timeout(), None])
    assert len(calls) == 3
    assert all(c[2] == "blake3://" + "a" * 64 and c[3]["concurrency"] == 4 for c in calls)


def test_the_retry_is_bounded(monkeypatch):
    monkeypatch.delenv("MNEM_KILAI_SHIP_ATTEMPTS", raising=False)
    with pytest.raises(ContentError):
        _run(monkeypatch, [_wrapped_read_timeout()] * 3)


def test_anything_but_a_timeout_fails_at_once(monkeypatch):
    with pytest.raises(ContentError, match="unknown kuri"):
        calls = _run(monkeypatch, [ContentError("unknown kuri blake3://00"), None])
        assert len(calls) == 1


def test_one_attempt_disables_the_retry(monkeypatch):
    monkeypatch.setenv("MNEM_KILAI_SHIP_ATTEMPTS", "1")
    with pytest.raises(ContentError):
        _run(monkeypatch, [_wrapped_read_timeout(), None])


def test_an_rsync_origin_never_reaches_the_walk(monkeypatch):
    assert _run(monkeypatch, [], rsync=True) == []


def test_every_pass_names_origins_known_root_so_the_walk_prunes(monkeypatch):
    """Without `prior_root` the parallel walk asks origin about every node of the book on a two-file push."""
    calls = _run(monkeypatch, [TimeoutError("read timed out"), None])
    assert [c[3]["prior_root"] for c in calls] == ["blake3://" + "b" * 64] * 2
