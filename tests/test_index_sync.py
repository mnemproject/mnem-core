"""W2 — the custodian write-through to a master index: the projection digest, the `RemoteIndexRepository`
pusher (R3 write-authed, keys local), and the `TeeRepository` fan-out (local authoritative, mirror best-
effort). The pusher's body is fed straight into `reqauth.authorize_write` to prove the endpoint accepts it."""
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mnem_core import reqauth
from mnem_core.index_sync import (IndexPushError, RemoteIndexRepository, TeeRepository, projection_kuri)

ROOT = "blake3://root"
PATHS = {"/": ROOT, "/a.txt": "blake3://a"}


def _ed_verify(address, message, signature):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(address)).verify(bytes.fromhex(signature), message)
        return True
    except Exception:
        return False


# --- projection_kuri --------------------------------------------------------------------------------

def test_projection_kuri_is_deterministic_and_order_independent():
    a = projection_kuri(ROOT, {"/": ROOT, "/a.txt": "blake3://a"})
    b = projection_kuri(ROOT, {"/a.txt": "blake3://a", "/": ROOT})   # different insertion order
    assert a == b                                                     # canonical_json sorts keys
    assert projection_kuri(ROOT, PATHS) != projection_kuri("blake3://other", PATHS)


# --- RemoteIndexRepository (the pusher) -------------------------------------------------------------

class FakePoster:
    def __init__(self, status=200):
        self.status = status
        self.calls = []

    def __call__(self, url, body):
        self.calls.append((url, body))
        return self.status, {"status": "written"}


def _pusher(poster, *, address="5Custodian"):
    chain_key = reqauth.new_device_key()
    # the pusher's `address` must be the delegation address AND what the receiver treats as the actant;
    # here the ed25519 "chain key" public bytes ARE the address (matches _ed_verify).
    addr = reqauth.device_pub_hex(chain_key)
    return (RemoteIndexRepository(base_url="https://idx.example/", address=addr,
                                  chain_sign=lambda m: chain_key.sign(m).hex(), post=poster,
                                  now=lambda: 1_700_000_000, nonce=lambda: "n1"), addr)


def test_push_posts_a_valid_actant_authed_body():
    poster = FakePoster()
    pusher, addr = _pusher(poster)
    pusher.put_book("BK", root_kuri=ROOT, paths=PATHS)

    assert len(poster.calls) == 1
    url, body = poster.calls[0]
    assert url == "https://idx.example/books/BK/projection"
    assert body["root_kuri"] == ROOT and body["paths"] == PATHS
    # the token is content-bound to THIS projection
    assert body["token"]["book"] == "BK"
    assert body["token"]["kuri"] == projection_kuri(ROOT, PATHS)
    # and the exact body the receiver gets passes authorize_write for the actant
    token = reqauth.RequestToken(**body["token"])
    delegation = reqauth.Delegation(**body["delegation"])
    proven = reqauth.authorize_write(token, delegation, chain_verify=_ed_verify,
                                     is_actant=lambda b, a: a == addr, now=1_700_000_000)
    assert proven == addr


def test_push_raises_on_non_2xx():
    pusher, _ = _pusher(FakePoster(status=403))
    with pytest.raises(IndexPushError):
        pusher.put_book("BK", root_kuri=ROOT, paths=PATHS)


def test_push_skips_branch_pseudo_books():
    poster = FakePoster()
    pusher, _ = _pusher(poster)
    pusher.put_book("BK@feature", root_kuri=ROOT, paths=PATHS)   # branch projection — local-only
    assert poster.calls == []


def test_delegation_is_reused_across_pushes():
    poster = FakePoster()
    pusher, _ = _pusher(poster)
    pusher.put_book("BK", root_kuri=ROOT, paths=PATHS)
    pusher.put_book("BK2", root_kuri=ROOT, paths=PATHS)
    d1 = poster.calls[0][1]["delegation"]
    d2 = poster.calls[1][1]["delegation"]
    assert d1 == d2                                              # one cold delegation, reused


# --- TeeRepository ----------------------------------------------------------------------------------

class SpyRepo:
    def __init__(self, *, fail=False):
        self.fail = fail
        self.puts = []
        self.removed = []
        self._store = {}

    def put_book(self, book_uuid, *, root_kuri, paths, ytypes=None, sizes=None):
        if self.fail:
            raise RuntimeError("mirror down")
        self.puts.append((book_uuid, root_kuri, dict(paths)))
        self._store[book_uuid] = (root_kuri, dict(paths))

    def remove_book(self, book_uuid):
        if self.fail:
            raise RuntimeError("mirror down")
        self.removed.append(book_uuid)

    def root_kuri(self, book_uuid):
        return self._store.get(book_uuid, (None, None))[0]

    def kuri_for(self, book_uuid, path):
        return self._store.get(book_uuid, (None, {}))[1].get(path)

    def paths(self, book_uuid):
        return list(self._store.get(book_uuid, (None, {}))[1])


def test_tee_writes_local_and_mirror_reads_from_local():
    local, mirror = SpyRepo(), SpyRepo()
    tee = TeeRepository(local, [mirror])
    tee.put_book("BK", root_kuri=ROOT, paths=PATHS)
    assert local.puts == mirror.puts == [("BK", ROOT, PATHS)]
    # reads come from local
    assert tee.root_kuri("BK") == ROOT
    assert tee.kuri_for("BK", "/a.txt") == "blake3://a"
    assert sorted(tee.paths("BK")) == sorted(PATHS)


def test_tee_mirror_failure_is_nonfatal_and_local_survives():
    local, mirror = SpyRepo(), SpyRepo(fail=True)
    errors = []
    tee = TeeRepository(local, [mirror], on_mirror_error=lambda bk, exc: errors.append((bk, str(exc))))
    tee.put_book("BK", root_kuri=ROOT, paths=PATHS)          # must NOT raise
    assert local.puts == [("BK", ROOT, PATHS)]               # local write kept
    assert errors and errors[0][0] == "BK"                   # error routed, not swallowed silently
    assert tee.root_kuri("BK") == ROOT                       # and readable from local


def test_tee_remove_fans_out():
    local, mirror = SpyRepo(), SpyRepo()
    tee = TeeRepository(local, [mirror])
    tee.remove_book("BK")
    assert local.removed == mirror.removed == ["BK"]


# --- RemoteIndexRepository WITH an EndpointResolver (the 421 misdirect follow) -----------------------

from mnem_core.endpoint_resolver import static_resolver   # noqa: E402


class ScriptedPoster:
    """A poster that misdirects at base A and serves at base B — proves the pusher follows the 421 once."""

    def __init__(self, misdirect_base, hint_endpoint, *, hint_base=None):
        self.misdirect_base = misdirect_base
        self.hint = hint_endpoint            # what the 421 body advertises (where B lives)
        self.hint_base = hint_base or hint_endpoint
        self.calls = []

    def __call__(self, url, body):
        self.calls.append((url, body))
        if url.startswith(self.misdirect_base):
            return 421, {"error": "misdirected", "index_endpoint": self.hint}
        return 200, {"status": "written"}


def _pusher_with_resolver(poster, resolver):
    chain_key = reqauth.new_device_key()
    addr = reqauth.device_pub_hex(chain_key)
    return RemoteIndexRepository(base_url="https://A/", address=addr,
                                 chain_sign=lambda m: chain_key.sign(m).hex(), post=poster,
                                 now=lambda: 1_700_000_000, nonce=lambda: "n1", resolver=resolver)


def test_push_with_resolver_follows_421_to_the_hinted_base():
    poster = ScriptedPoster(misdirect_base="https://A", hint_endpoint="https://B")
    resolver = static_resolver(index="https://A")
    pusher = _pusher_with_resolver(poster, resolver)
    pusher.put_book("BK", root_kuri=ROOT, paths=PATHS)               # succeeds after following the hint
    assert len(poster.calls) == 2                                    # exactly two posts
    assert poster.calls[0][0].startswith("https://A")
    assert poster.calls[1][0].startswith("https://B")


def test_push_with_resolver_double_421_raises_naming_the_endpoint():
    # every base misdirects → both tries 421 → loud IndexPushError naming the advertised endpoint
    class AlwaysMisdirect:
        def __init__(self):
            self.calls = []

        def __call__(self, url, body):
            self.calls.append(url)
            return 421, {"error": "misdirected", "index_endpoint": "https://elsewhere"}

    poster = AlwaysMisdirect()
    resolver = static_resolver(index="https://A")
    pusher = _pusher_with_resolver(poster, resolver)
    with pytest.raises(IndexPushError, match="https://elsewhere"):
        pusher.put_book("BK", root_kuri=ROOT, paths=PATHS)
    assert len(poster.calls) == 2                                    # never a third try


def test_tee_double_421_mirror_is_nonfatal():
    # the resolver-driven double-421 raises IndexPushError in the mirror — TeeRepository keeps it non-fatal
    poster = ScriptedPoster(misdirect_base="https://", hint_endpoint="https://elsewhere")  # both misdirect
    resolver = static_resolver(index="https://A")
    mirror = _pusher_with_resolver(poster, resolver)
    local = SpyRepo()
    errors = []
    tee = TeeRepository(local, [mirror], on_mirror_error=lambda bk, exc: errors.append((bk, str(exc))))
    tee.put_book("BK", root_kuri=ROOT, paths=PATHS)                 # must NOT raise
    assert local.puts == [("BK", ROOT, PATHS)]                      # local write kept
    assert errors and "elsewhere" in errors[0][1]                   # advertised endpoint surfaced


def test_push_without_resolver_421_raises_loud():
    # the old path: no resolver → a 421 is just a non-2xx → IndexPushError (loud, generic)
    pusher, _ = _pusher(FakePoster(status=421))
    with pytest.raises(IndexPushError):
        pusher.put_book("BK", root_kuri=ROOT, paths=PATHS)


def test_bind_resolver_binds_once_and_refuses_overwrite():
    pusher, _ = _pusher(FakePoster())
    first = static_resolver(index="https://first")
    second = static_resolver(index="https://second")
    pusher.bind_resolver(first)
    assert pusher._resolver is first
    pusher.bind_resolver(second)                                    # refused — already bound
    assert pusher._resolver is first


# --- stamp_rows (IX1b gate round 3): the tee fans the stamp out, the remote signs it ----------------------

from mnem_core.index_sync import IndexStampUnsupported, stamp_kuri   # noqa: E402


class StampingRepo(SpyRepo):
    """A repository that stamps rows in place (declared + implemented)."""
    stamps_rows = True

    def __init__(self, *, fail=False):
        super().__init__(fail=fail)
        self.stamps = []

    def stamp_rows(self, book_uuid, rows, *, commit, added):
        if self.fail:
            raise RuntimeError("mirror down")
        self.stamps.append((book_uuid, dict(rows), dict(commit), list(added)))
        return len(rows)


STAMP = {"kuri": "blake3://c1", "committed_at": "2026-09-28T01:00:00Z"}


def test_tee_stamps_local_first_then_every_mirror_that_can_stamp():
    local, can, cannot = StampingRepo(), StampingRepo(), SpyRepo()
    tee = TeeRepository(local, [cannot, can])
    from mnem_core.index_refresh import supports_stamp
    assert supports_stamp(tee)                                            # the tee answers for its local
    n = tee.stamp_rows("BK", {"/a.txt": "blake3://a"}, commit=STAMP, added=iter(["/a.txt"]))
    assert n == 1
    assert local.stamps == can.stamps == [("BK", {"/a.txt": "blake3://a"}, STAMP, ["/a.txt"])]
    assert not hasattr(cannot, "stamps")                                  # skipped, not called


def test_tee_stamp_mirror_failure_is_a_warning_and_the_local_stamp_stands():
    local, mirror = StampingRepo(), StampingRepo(fail=True)
    errors = []
    tee = TeeRepository(local, [mirror], on_mirror_error=lambda bk, exc: errors.append((bk, exc)))
    assert tee.stamp_rows("BK", {"/a.txt": "blake3://a"}, commit=STAMP, added=[]) == 1   # must NOT raise
    assert local.stamps and errors and errors[0][0] == "BK"


def test_tee_does_not_stamp_when_its_local_cannot():
    from mnem_core.index_refresh import supports_stamp
    assert not supports_stamp(TeeRepository(SpyRepo(), [StampingRepo()]))


def test_remote_stamp_posts_a_signed_body_over_rows_commit_and_added():
    poster = FakePoster()
    pusher, addr = _pusher(poster)
    rows = {"/a.txt": "blake3://a", "/b.txt": "blake3://b"}
    pusher.stamp_rows("BK", rows, commit={**STAMP, "root_kuri": "blake3://r"}, added=["/b.txt", "/zz"])
    (url, body), = poster.calls
    assert url == "https://idx.example/books/BK/projection/stamp"
    assert body["rows"] == rows and body["commit"] == STAMP        # the stamp only: kuri + committed_at
    assert body["added"] == ["/b.txt"]                              # `added` ∩ rows, sorted
    assert body["token"]["kuri"] == stamp_kuri(rows, STAMP, ["/b.txt"])
    token = reqauth.RequestToken(**body["token"])
    delegation = reqauth.Delegation(**body["delegation"])
    reqauth.authorize_write(token, delegation, chain_verify=_ed_verify, is_actant=lambda b, a: a == addr,
                            now=1_700_000_000)
    assert stamp_kuri(rows, STAMP, ["/b.txt"]) != stamp_kuri(rows, STAMP, [])   # `added` is bound
    assert stamp_kuri(rows, STAMP, ["/b.txt"]) != stamp_kuri(rows, {**STAMP, "kuri": "blake3://c2"}, ["/b.txt"])


def test_remote_stamp_skips_branch_pseudo_books_and_empty_stamps():
    poster = FakePoster()
    pusher, _ = _pusher(poster)
    assert pusher.stamp_rows("BK@main", {"/a": "blake3://a"}, commit=STAMP, added=[]) == 0
    assert pusher.stamp_rows("BK", {}, commit=STAMP, added=[]) == 0
    assert pusher.stamp_rows("BK", {"/a": "blake3://a"}, commit={"committed_at": "x"}, added=[]) == 0
    assert poster.calls == []


def test_remote_stamp_against_an_old_index_is_unsupported_and_names_the_backfill():
    pusher, _ = _pusher(FakePoster(status=404))
    with pytest.raises(IndexStampUnsupported, match="backfill-index-facts"):
        pusher.stamp_rows("BK", {"/a": "blake3://a"}, commit=STAMP, added=[])
    pusher, _ = _pusher(FakePoster(status=500))
    with pytest.raises(IndexPushError) as e:
        pusher.stamp_rows("BK", {"/a": "blake3://a"}, commit=STAMP, added=[])
    assert not isinstance(e.value, IndexStampUnsupported)


def test_tee_over_a_remote_routes_an_old_index_stamp_to_the_mirror_error_path():
    """The production pair against an OLD master: local stamped, the mirror's 404 is a warning."""
    local = StampingRepo()
    pusher, _ = _pusher(FakePoster(status=404))
    errors = []
    tee = TeeRepository(local, [pusher], on_mirror_error=lambda bk, exc: errors.append(exc))
    assert tee.stamp_rows("BK", {"/a.txt": "blake3://a"}, commit=STAMP, added=["/a.txt"]) == 1
    assert local.stamps == [("BK", {"/a.txt": "blake3://a"}, STAMP, ["/a.txt"])]
    assert len(errors) == 1 and isinstance(errors[0], IndexStampUnsupported)


def test_tee_stamps_local_BEFORE_every_mirror():
    """Round-4 survivor q2: local is authoritative and goes first — a mirror's raise or a slow master must
    never stand between the commit and the local stamp."""
    order = []

    class Ordered(StampingRepo):
        def __init__(self, name):
            super().__init__()
            self.name = name

        def stamp_rows(self, book_uuid, rows, *, commit, added):
            order.append(self.name)
            return super().stamp_rows(book_uuid, rows, commit=commit, added=added)

    tee = TeeRepository(Ordered("local"), [Ordered("m1"), Ordered("m2")])
    tee.stamp_rows("BK", {"/a.txt": "blake3://a"}, commit=STAMP, added=[])
    assert order == ["local", "m1", "m2"]


def test_a_load_writes_to_the_tee_s_local_index_only():
    """IX1b gate round 4: `index_refresh.local_writer(tee)` is the local index — what a LOAD's write-through
    writes to. A bare repository is its own local writer."""
    from mnem_core.index_refresh import local_writer
    local, mirror = SpyRepo(), SpyRepo()
    tee = TeeRepository(local, [mirror])
    assert local_writer(tee) is local
    assert local_writer(local) is local
    local_writer(tee).put_book("BK", root_kuri=ROOT, paths=PATHS)
    assert local.puts == [("BK", ROOT, PATHS)] and mirror.puts == []
