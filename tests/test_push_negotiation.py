"""The two halves a gateway-backed push was missing, measured as ROUND TRIPS — because the round-trip
count IS the defect.

A 321-file push to a code book over the media gateway took over 600 seconds. Two costs, in the order they
matter:

  1. PRESENCE. `HttpGatewayBackend.exists` has no HEAD route, so it probes by GETting the whole object.
     The replicate planners call `has()` per node, so pushing to a destination that ALREADY HOLDS most of
     the closure downloads the entire book in order to discover it need not send it. Pure waste, and the
     dominant cost. Git asks "which of these do you have?" once; `prefetch_presence` is that question.
  2. AUTHORIZATION. The read path got `/authorize-batch`; the write path got parallelism only, so every
     blob paid a full per-book gate verification of its own — signature, delegation, on-chain actant read,
     measured at ~0.63s each against the live tenant index.

Both seams are OPT-IN, which is what makes "before" measurable here: an `HttpGatewayBackend` built without
`presence=`/`batch_put=` is the old path exactly, node for node.
"""
from __future__ import annotations

import pytest

from mnem_core.cascade import Leaf, cascade
from mnem_core.gateway_backend import (
    HttpGatewayBackend, make_gateway_batch_put, make_gateway_presence)
from mnem_core.leaf import build_document_leaf
from mnem_core.replicate import LIST_YTYPE, _as_yobj, copy_missing, sync_tree, tree_closure
from mnem_core.store import ContentError, ContentStore, LocalDirBackend, blake3_kuri
from mnem_core.tree import canonical_json

BOOK = "book-push"
MEDIA = "https://media.mnem.com"


class CountingCloud:
    """One fake index + one fake bucket behind the gateway seams, COUNTING every round trip it serves.

    `calls` is the measurement: `GET` is an object download (what `exists` costs without a negotiation),
    `PUT` a bucket write, and the three `authorize*`/`presence` counters are index calls. Nothing here is
    slow; the point is the count."""

    def __init__(self, held: dict | None = None):
        self.objects: dict[str, bytes] = dict(held or {})
        self.calls: dict[str, int] = {}
        self.fail_presence = False
        self.fail_batch_put = False
        self.lie_present: set = set()      # claim these are held when they are not
        self.asked: list = []              # every kuri a presence call asked about, in order

    def _bump(self, name: str) -> None:
        self.calls[name] = self.calls.get(name, 0) + 1

    def total(self) -> int:
        return sum(self.calls.values())

    # --- index seams ---------------------------------------------------------------------------------
    def mint(self, book, kuri):
        self._bump("authorize-request")
        return "cap", None

    def put(self, book, kuri, data):
        self._bump("authorize-write")                 # the per-object gate the batch replaces
        self._bump("PUT")
        self.objects[kuri] = bytes(data)

    def batch_put(self, book, kuris):
        if self.fail_batch_put:
            raise ContentError("index has no /authorize-write-batch")
        self._bump("authorize-write-batch")
        return {k: (f"https://bucket/put/{k}", None) for k in kuris}

    def presence(self, book, kuris):
        if self.fail_presence:
            raise ContentError("index has no /presence-batch")
        self._bump("presence-batch")
        self.asked.extend(kuris)
        return {k for k in kuris if k in self.objects or k in self.lie_present}

    # --- bucket / gateway seams ----------------------------------------------------------------------
    def http_put(self, url, data):
        self._bump("PUT")
        self.objects[url.split("/put/", 1)[1]] = bytes(data)

    def get(self, url, headers):
        self._bump("GET")
        kuri = url.split("/objects/", 1)[1]
        if kuri not in self.objects:
            raise RuntimeError("404")
        return self.objects[kuri]

    def post(self, url, data, headers):
        self._bump("POST")
        kuri = blake3_kuri(data)
        self.objects[kuri] = bytes(data)
        return kuri.encode()


def _backend(cloud: CountingCloud, *, negotiate: bool) -> HttpGatewayBackend:
    """`negotiate=False` is the BEFORE path: the seams unwired, which is byte-for-byte what a gateway
    backend did before this change."""
    return HttpGatewayBackend(
        MEDIA, BOOK, cloud.mint, get=cloud.get, post=cloud.post, put=cloud.put,
        http_put=cloud.http_put,
        batch_put=cloud.batch_put if negotiate else None,
        presence=cloud.presence if negotiate else None)


def _book(store: ContentStore, n: int):
    """A realistic content book: n sealed blobs, each with a `document` leaf pointing at it, cascaded into
    a nested folder tree. Returns its root kuri."""
    entries = []
    folders = ["/src", "/src/pkg", "/docs", "/"]
    for i in range(n):
        data = f"blob-{i}-".encode() * 20
        ck = store.put(data)
        leaf = build_document_leaf(BOOK, ck, mime_type="application/octet-stream",
                                   native_path=f"{folders[i % len(folders)]}/f{i}.bin")
        lk = store.put(canonical_json(leaf).encode("utf-8"))
        entries.append(Leaf(path=f"{folders[i % len(folders)]}/f{i}.bin", kuri=lk,
                            ytype="/ytypes/document/", size=len(data)))
    return cascade(entries, store).root_kuri


def _push(src, cloud, root, *, negotiate: bool, concurrency: int = 8):
    dest = ContentStore(_backend(cloud, negotiate=negotiate))
    return sync_tree(src, dest, root, home_book_uuid=BOOK, concurrency=concurrency)


# ---- the negotiation: a push to a destination that already holds everything ------------------------------

def test_a_push_of_what_the_destination_ALREADY_HAS_costs_no_downloads(tmp_path):
    """THE DEFECT. Every object is already present, so the correct push transfers nothing — and used to
    DOWNLOAD THE WHOLE BOOK to find that out, because `exists` probes with a GET."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 20)
    closure = tree_closure(src, root, home_book_uuid=BOOK)
    blobs = {k: src.get(k) for k in closure}
    blobs.update({k: src.get(k) for k in _blob_kuris(src, root)})

    before = CountingCloud(held=dict(blobs))
    _push(src, before, root, negotiate=False)
    after = CountingCloud(held=dict(blobs))
    _push(src, after, root, negotiate=True)

    assert before.calls.get("GET", 0) > 0, "the old path downloaded to answer exists() — else nothing to fix"
    assert after.calls.get("GET", 0) == 0, "a negotiated push must not download a single object"
    assert after.calls.get("PUT", 0) == 0, "nothing was missing; nothing may be written"
    assert after.calls.get("presence-batch", 0) == 1, "one question, not one per object"
    assert after.total() < before.total()


def test_a_FIRST_push_probes_nothing_either(tmp_path):
    """The other direction of the same answer. A destination holding NOTHING used to cost a 404 probe per
    object on top of every write; the negotiation answers those too. A stale ABSENT is the safe way to be
    wrong — content-addressing makes a redundant write idempotent."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 16)
    n = len(tree_closure(src, root, home_book_uuid=BOOK) | _blob_kuris(src, root))

    before = CountingCloud()
    _push(src, before, root, negotiate=False)
    after = CountingCloud()
    _push(src, after, root, negotiate=True)

    assert before.calls["GET"] == n, "the old path probed each absent object with a GET"
    assert after.calls.get("GET", 0) == 0
    assert after.calls["PUT"] == n and after.calls["presence-batch"] == 1


def _blob_kuris(store, root):
    """The sealed media blobs behind the leaves (they hang off `source.ypath`, not the Merkle edges)."""
    from mnem_core.replicate import _as_yobj, _native_content_kuri
    out = set()
    for k in tree_closure(store, root, home_book_uuid=BOOK):
        ck = _native_content_kuri(_as_yobj(store.get(k)), BOOK)
        if ck:
            out.add(ck)
    return out


def test_a_FAILING_presence_batch_falls_back_to_per_object_has_and_still_pushes(tmp_path):
    """An index that predates `/presence-batch` must cost speed and nothing else. The failure is
    "unknown" — the per-object GET probe, exactly as before. NOT "absent": that would be cheap and wrong,
    and it would re-upload every object the destination already holds. NOT "present" either: that would
    skip a blob and let an anchor reference a closure that is not durable.

    The destination here already holds HALF the closure, which is what makes the difference visible — a
    failure read as "absent" pushes all of it and still passes a completeness check."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 8)
    closure = tree_closure(src, root, home_book_uuid=BOOK) | _blob_kuris(src, root)
    held = sorted(closure)[: len(closure) // 2]
    cloud = CountingCloud(held={k: src.get(k) for k in held})
    cloud.fail_presence = True

    _push(src, cloud, root, negotiate=True)

    assert cloud.calls.get("presence-batch", 0) == 0, "the failing call is not counted; it is fallen back on"
    assert cloud.calls["GET"] == len(closure), "the fallback must be the per-object probe it always was"
    assert cloud.calls["PUT"] == len(closure) - len(held), \
        "an unavailable negotiation was read as 'holds none of them' and re-uploaded what was already there"
    assert set(cloud.objects) >= closure, "the push must still land the whole closure"


def test_a_presence_answer_naming_a_kuri_NOBODY_ASKED_FOR_is_dropped(tmp_path):
    """The answer seeds a cache the pusher then trusts to skip uploads. An extra kuri in it would make the
    pusher skip an object it never negotiated over."""
    cloud = CountingCloud()
    asked = [blake3_kuri(b"a"), blake3_kuri(b"b")]
    unasked = blake3_kuri(b"never-asked")
    # the index answers with a kuri that was never in the question — the case the filter exists for
    cloud.presence = lambda book, kuris: {blake3_kuri(b"a"), unasked}
    be = _backend(cloud, negotiate=True)

    got = be.prefetch_presence(asked)

    assert got == frozenset({blake3_kuri(b"a")})
    assert unasked not in be._present, "an answer nobody asked for got into the cache reads trust"
    assert be.exists(unasked) is False                       # not in the cache → probed, and absent


def test_a_LYING_present_does_not_survive_the_transfer(tmp_path):
    """THE TRUST MODEL, pinned. A "present" assertion is WEAKER than the GET probe it replaces — the probe
    fetches the bytes and checks the content-address; this is the store's word. So the negotiation cache is
    dropped when the transfer ends, and the pre-anchor durability gate (`Stack._verify_durable` →
    `backend.exists`) probes for real. A destination that wrongly claims to hold a blob therefore costs a
    REFUSED anchor, never an anchored root whose closure is not durable."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 6)
    missing = sorted(_blob_kuris(src, root))[0]
    cloud = CountingCloud()
    cloud.lie_present = {missing}                 # claims to hold a blob it does not have

    dest = ContentStore(_backend(cloud, negotiate=True))
    sync_tree(src, dest, root, home_book_uuid=BOOK, concurrency=4)

    assert missing not in cloud.objects, "the push believed the claim and skipped it (that is the risk)"
    # …and the wall that catches it: after the transfer the cache is gone, so the durability check that
    # gates the anchor asks the store itself and gets the truth.
    assert dest.has(missing) is False, "a stale 'present' was laundered into the pre-anchor gate"


# ---- the write batch: one gate verification, not N ------------------------------------------------------

def test_N_blobs_cost_ONE_write_authorization_not_N(tmp_path):
    """The write twin of `/authorize-batch`. The count of authorize calls IS the defect: 321 files used to
    mean 321 full gate verifications."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 24)

    before = CountingCloud()
    _push(src, before, root, negotiate=False)
    after = CountingCloud()
    _push(src, after, root, negotiate=True)

    n = len(tree_closure(src, root, home_book_uuid=BOOK) | _blob_kuris(src, root))
    assert before.calls["authorize-write"] == n, "the old path authorized once per object"
    assert after.calls.get("authorize-write", 0) == 0, "no per-object authorization should remain"
    assert after.calls["authorize-write-batch"] == 1, f"{n} objects must cost ONE gate verification"
    assert after.calls["PUT"] == n, "every object must still be written exactly once"
    assert set(after.objects) >= set(before.objects)


def test_a_FAILING_write_batch_falls_back_to_per_object_authorization(tmp_path):
    """The fallback is the SAME gate, run per object, by the same code as before — never an unauthorized
    write. A push that started failing because an optimization was unavailable would be the worse bug."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 8)
    cloud = CountingCloud()
    cloud.fail_batch_put = True

    _push(src, cloud, root, negotiate=True)

    closure = tree_closure(src, root, home_book_uuid=BOOK) | _blob_kuris(src, root)
    assert cloud.calls["authorize-write"] == len(closure), "every write must be authorized, one way or other"
    assert set(cloud.objects) >= closure


def test_a_write_grant_for_a_kuri_that_was_NOT_asked_for_is_dropped():
    """The cache is spent as a pre-authorized URL. A grant nobody requested must not get into it."""
    cloud = CountingCloud()
    a, b = blake3_kuri(b"a"), blake3_kuri(b"b")
    cloud.batch_put = lambda book, kuris: {a: ("https://bucket/put/" + a, None),
                                           "blake3://unasked": ("https://bucket/put/x", None)}
    be = _backend(cloud, negotiate=True)
    assert be.prefetch_write([a, b]) == 1                     # only `a`; the unasked grant is dropped
    assert be._put_grant("blake3://unasked") is None


def test_an_OVERSIZED_batch_is_CHUNKED_not_sent_whole(tmp_path):
    """Over the ceiling the index refuses outright, and both prefetches swallow their failures — so an
    unchunked oversized batch would lose batching SILENTLY, which is the whole cost back."""
    from mnem_core.gateway_backend import MAX_BATCH_KURIS
    cloud = CountingCloud()
    sizes: list[int] = []
    inner_put, inner_presence = cloud.batch_put, cloud.presence
    cloud.batch_put = lambda book, ks: (sizes.append(len(ks)), inner_put(book, ks))[1]
    cloud.presence = lambda book, ks: (sizes.append(len(ks)), inner_presence(book, ks))[1]

    be = _backend(cloud, negotiate=True)
    kuris = [blake3_kuri(f"k{i}".encode()) for i in range(MAX_BATCH_KURIS * 2 + 5)]
    be.prefetch_presence(kuris)
    be.prefetch_write(kuris)

    assert sizes, "nothing was batched at all"
    assert max(sizes) <= MAX_BATCH_KURIS, f"a chunk of {max(sizes)} exceeds the index's ceiling"
    assert len(be._put_grants) == len(kuris), "chunking must still authorize every kuri"


# ---- the invariants the speed-up may not cost ------------------------------------------------------------

def test_the_transfer_still_precedes_the_anchor_and_a_FAILED_transfer_aborts_the_push(tmp_path):
    """The ONE-cascade rule's transfer half. A failing write must RAISE out of `sync_tree`, so the caller
    never reaches its anchor — a root whose closure is not durable must never be attested. The negotiation
    must not swallow that."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 10)
    cloud = CountingCloud()
    doomed = sorted(_blob_kuris(src, root))[0]

    def refusing_put(url, data):
        if url.endswith(doomed):
            raise ContentError("bucket refused the write")
        cloud._bump("PUT")
        cloud.objects[url.split("/put/", 1)[1]] = bytes(data)

    cloud.http_put = refusing_put
    anchored: list = []

    with pytest.raises(ContentError):
        _push(src, cloud, root, negotiate=True)
        anchored.append(root)                       # unreachable: the transfer raised first

    assert anchored == [], "the push anchored a root whose closure never landed"
    assert root not in cloud.objects, "the root must not be written when its closure failed"


def test_copy_missing_negotiates_once_instead_of_probing_per_kuri(tmp_path):
    """The other planner on the same seam: `copy_missing` looped `dest.has()` per kuri, which on a gateway
    destination is a full download each."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    kuris = [src.put(f"payload-{i}".encode() * 10) for i in range(12)]
    held = {k: src.get(k) for k in kuris[:9]}

    cloud = CountingCloud(held=dict(held))
    dest = ContentStore(_backend(cloud, negotiate=True))
    copied = copy_missing(src, dest, kuris)

    assert sorted(copied) == sorted(kuris[9:]), "only the genuinely-absent kuris are copied"
    assert cloud.calls.get("GET", 0) == 0, "presence was still answered by downloading"
    assert cloud.calls["presence-batch"] == 1
    assert cloud.calls["authorize-write-batch"] == 1


def test_a_LOCAL_destination_is_untouched_by_any_of_this(tmp_path):
    """Neither seam exists on a local store, so the walk is what it was — node for node, no negotiation
    futures, no behaviour change."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    dest = ContentStore(LocalDirBackend(tmp_path / "dst"))
    root = _book(src, 12)
    rep = sync_tree(src, dest, root, home_book_uuid=BOOK, concurrency=4)
    assert rep.folders + rep.leaves + rep.blobs > 0
    assert dest.prefetch_presence(["blake3://x"]) == frozenset()
    assert dest.prefetch_write(["blake3://x"]) == 0
    dest.clear_presence()                           # a no-op, not an AttributeError
    for k in tree_closure(src, root, home_book_uuid=BOOK):
        assert dest.has(k)


# ---- the client seams over the wire ----------------------------------------------------------------------

def _ed_chain():
    from mnem_core.reqauth import new_device_key
    key = new_device_key()
    return (lambda m: key.sign(m).hex(), key.public_key().public_bytes_raw().hex())


def test_batch_put_posts_ONE_request_bound_to_the_SET():
    from mnem_core.reqauth import batch_scope
    chain_sign, addr = _ed_chain()
    calls = []

    def post_json(url, body):
        calls.append((url, body))
        return 200, {"grants": [{"kuri": k, "put_url": f"https://put/{k}", "expires_at": 1300}
                                for k in body["kuris"]]}

    batch = make_gateway_batch_put(index_base="https://index.mnem.com/", requester=addr,
                                   chain_sign=chain_sign, now=lambda: 1000, nonce=lambda: "nnn",
                                   post_json=post_json)
    got = batch(BOOK, ["blake3://a", "blake3://b"])

    assert len(calls) == 1, "a batch that still posts per kuri is not a batch"
    assert calls[0][0] == "https://index.mnem.com/authorize-write-batch"
    assert calls[0][1]["token"]["kuri"] == batch_scope(["blake3://a", "blake3://b"])
    assert got == {"blake3://a": ("https://put/blake3://a", 1300),
                   "blake3://b": ("https://put/blake3://b", 1300)}


def test_presence_posts_ONE_request_and_both_seams_fail_LOUD_on_a_refusal():
    chain_sign, addr = _ed_chain()
    calls = []

    def post_json(url, body):
        calls.append(url)
        return 200, {"present": ["blake3://a"]}

    presence = make_gateway_presence(index_base="https://idx", requester=addr, chain_sign=chain_sign,
                                     now=lambda: 1000, nonce=lambda: "n", post_json=post_json)
    assert presence(BOOK, ["blake3://a", "blake3://b"]) == {"blake3://a"}
    assert calls == ["https://idx/presence-batch"]

    # a refusal RAISES here; the prefetches above are what turn that into a fallback, so that the decision
    # to degrade is made in one place rather than by every caller guessing.
    refused = make_gateway_presence(index_base="https://idx", requester=addr, chain_sign=chain_sign,
                                    now=lambda: 1000, nonce=lambda: "n",
                                    post_json=lambda u, b: (403, {}))
    with pytest.raises(ContentError):
        refused(BOOK, ["blake3://a"])
    refused_put = make_gateway_batch_put(index_base="https://idx", requester=addr, chain_sign=chain_sign,
                                         now=lambda: 1000, nonce=lambda: "n",
                                         post_json=lambda u, b: (404, {}))
    with pytest.raises(ContentError):
        refused_put(BOOK, ["blake3://a"])


def test_a_negotiation_that_dies_HALFWAY_leaves_its_tail_unknown():
    """The chunk-by-chunk edge of the same rule. If chunk 1 is answered and chunk 2 raises, the kuris in
    chunk 2 were never answered about — they must stay UNKNOWN (probed per object) rather than be recorded
    absent because they were merely asked about."""
    from mnem_core.gateway_backend import MAX_BATCH_KURIS
    cloud = CountingCloud()
    kuris = [blake3_kuri(f"k{i}".encode()) for i in range(MAX_BATCH_KURIS + 10)]
    seen = {"n": 0}

    def flaky(book, ks):
        seen["n"] += 1
        if seen["n"] > 1:
            raise ContentError("the index gave up mid-negotiation")
        return set(ks[:3])

    cloud.presence = flaky
    be = _backend(cloud, negotiate=True)
    got = be.prefetch_presence(kuris)

    assert got == frozenset(kuris[:3]), "the answered chunk's PRESENT verdicts still stand"
    assert all(k in be._absent for k in kuris[3:MAX_BATCH_KURIS]), "the answered chunk's absences stand too"
    assert not any(k in be._absent or k in be._present for k in kuris[MAX_BATCH_KURIS:]), \
        "the chunk that never answered was recorded as absent — a re-upload asserted, not observed"


# ---- the push on the BOOK write grant: no per-object signing at all (mummai, 2026-10-22) ------------------
#
# A 9,000-object code-book push spent ~25 minutes in `/authorize-write-batch`: the index signs one GCS URL
# per object, one after another. The media server already writes durably on ONE book-scoped grant, and
# re-derives every kuri from the bytes, so the push now writes there first.


class GrantCloud(CountingCloud):
    """`CountingCloud` plus the book write grant and the media server's routes: the bulk put route
    (`/objects/put`, frames `<kuri> <len>\\n<bytes>`) and the single-object accept route. `put_status`
    makes the bulk route answer an HTTP status (a server without the route, a refused token, a node that is
    not durable, a failing mount)."""

    def __init__(self, held=None):
        super().__init__(held)
        self.put_status: int | None = None
        self.caps_seen: list = []
        self.frame_sizes: list = []

    def book_write_mint(self, book):
        self._bump("authorize-write-prefix")
        return "book-write-cap", None

    def post(self, url, data, headers):
        if url.endswith(f"/{BOOK}/objects/put"):
            self.caps_seen.append(headers.get("x-mnem-capability"))
            if self.put_status is not None:
                import urllib.error
                raise urllib.error.HTTPError(url, self.put_status, "refused", {}, None)
            self._bump("put-route")
            out, i, body = [], 0, bytes(data)
            while i < len(body):
                nl = body.index(b"\n", i)
                kuri, n = body[i:nl].decode().split(" ")
                blob = body[nl + 1: nl + 1 + int(n)]
                i = nl + 1 + int(n)
                self.frame_sizes.append(len(blob))
                if blake3_kuri(blob) != kuri:
                    out.append(f"{kuri} mismatch")
                    continue
                out.append(f"{kuri} {'held' if kuri in self.objects else 'ok'}")
                self.objects[kuri] = blob
            return ("\n".join(out) + "\n").encode()
        if url.endswith(f"/{BOOK}/objects"):
            self._bump("accept")              # the single-object route: its body cap is 2 MiB; never used
        return super().post(url, data, headers)


def _grant_backend(cloud: GrantCloud) -> HttpGatewayBackend:
    return HttpGatewayBackend(
        MEDIA, BOOK, cloud.mint, get=cloud.get, post=cloud.post, put=cloud.put, http_put=cloud.http_put,
        batch_put=cloud.batch_put, presence=cloud.presence, book_write_mint=cloud.book_write_mint)


def _want(src, root):
    return tree_closure(src, root, home_book_uuid=BOOK) | _blob_kuris(src, root)


def test_a_push_on_the_book_write_grant_signs_nothing_per_object(tmp_path):
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 24)
    cloud = GrantCloud()
    dest = ContentStore(_grant_backend(cloud))
    sync_tree(src, dest, root, home_book_uuid=BOOK, concurrency=4)

    n = len(_want(src, root))
    assert cloud.calls.get("authorize-write-batch", 0) == 0, "no per-object URL may be signed"
    assert cloud.calls.get("authorize-write", 0) == 0
    assert cloud.calls.get("PUT", 0) == 0
    assert cloud.calls.get("accept", 0) == 0, "the 2 MiB-capped single-object route is never used"
    assert cloud.calls["authorize-write-prefix"] == 1, "ONE book grant for the whole push"
    assert cloud.calls["put-route"] == n and len(cloud.frame_sizes) == n, "each object written once"
    assert set(cloud.caps_seen) == {"book-write-cap"}, "the put route is spent on the WRITE grant"
    assert all(dest.has(k) for k in tree_closure(src, root, home_book_uuid=BOOK))


def test_an_object_between_2_and_8_mib_goes_over_the_put_route(tmp_path):
    """The single-object accept route reads its body with the framework's 2 MiB default (review of #794);
    an object up to PUT_OBJECT_MAX_BYTES must take the put route instead."""
    import mnem_core.gateway_backend as gb
    cloud = GrantCloud()
    backend = _grant_backend(cloud)
    blob = b"x" * (3 * 1024 * 1024)
    kuri = blake3_kuri(blob)
    assert len(blob) <= gb.PUT_OBJECT_MAX_BYTES
    backend.write(kuri, blob)
    assert cloud.objects[kuri] == blob
    assert cloud.calls.get("accept", 0) == 0 and cloud.calls["put-route"] == 1
    assert cloud.calls.get("authorize-write", 0) == 0


@pytest.mark.parametrize("status", [403, 404, 405, 503])
def test_a_refused_put_route_falls_back_and_loses_nothing(tmp_path, status):
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 24)
    cloud = GrantCloud()
    cloud.put_status = status
    backend = _grant_backend(cloud)
    sync_tree(src, ContentStore(backend), root, home_book_uuid=BOOK, concurrency=4)

    assert _want(src, root) <= set(cloud.objects), "a refused fast path must never drop an object"
    assert cloud.calls.get("put-route", 0) == 0
    assert backend.put_route_refusals >= 1


def test_a_503_is_not_latched_on_the_backend():
    """A 503 is "not now" (a Cloud Run cold start answers it): it lives in the shared memory for
    BOOK_GRANT_RETRY_SECONDS, never as a latch for the backend's life (the #737 rule)."""
    cloud = GrantCloud()
    cloud.put_status = 503
    backend = _grant_backend(cloud)
    blob = b"cold start"
    backend.write(blake3_kuri(blob), blob)
    assert blake3_kuri(blob) in cloud.objects                       # fell back, nothing lost
    assert backend._put_route_unavailable is False
    assert backend._grant_memory.put_route_refused(BOOK) is True     # remembered, briefly


def test_a_definitive_refusal_still_latches_the_backend():
    cloud = GrantCloud()
    cloud.put_status = 404                                          # a server without the route
    backend = _grant_backend(cloud)
    blob = b"no route"
    backend.write(blake3_kuri(blob), blob)
    assert blake3_kuri(blob) in cloud.objects
    assert backend._put_route_unavailable is True


def test_repeated_failures_back_off_and_batch_signing_resumes(monkeypatch):
    """A failure that is not a refusal (a stale media binding, a failing mount) must not make every object
    pay a wasted POST and an unbatched gate: after a few in a row the push backs off the grant, and
    `prefetch_write` signs in batches again."""
    import mnem_core.gateway_backend as gb
    cloud = GrantCloud()
    cloud.put_status = 500
    backend = _grant_backend(cloud)
    for i in range(gb.GRANT_WRITE_FAILURES_BEFORE_BACKOFF):
        b = f"fail-{i}".encode()
        backend.write(blake3_kuri(b), b)
        assert blake3_kuri(b) in cloud.objects
    assert backend.grant_write_backoffs == 1
    posts = cloud.calls.get("put-route", 0) + len(cloud.caps_seen)
    assert backend.prefetch_write([blake3_kuri(b"later")], skip_if_book_grant=True) == 1, \
        "while backing off, the push signs per-object URLs in a batch again"
    later = b"later"
    backend.write(blake3_kuri(later), later)
    assert len(cloud.caps_seen) + cloud.calls.get("put-route", 0) == posts, "no POST during the backoff"


def test_the_backoff_counts_CONSECUTIVE_failures_only():
    """A success resets the count, so an intermittent fault does not back the push off early."""
    import mnem_core.gateway_backend as gb
    cloud = GrantCloud()
    backend = _grant_backend(cloud)
    pattern = [500] + [None] + [500] * (gb.GRANT_WRITE_FAILURES_BEFORE_BACKOFF - 1)
    for i, status in enumerate(pattern):
        cloud.put_status = status
        b = f"obj-{i}".encode()
        backend.write(blake3_kuri(b), b)
        assert blake3_kuri(b) in cloud.objects
    assert backend.grant_write_backoffs == 0, "a success in between must reset the run of failures"


def test_a_503_from_put_levels_is_not_latched_either():
    """`write_levels` follows the same rule as `write_batch`: a 503 lives in the shared memory only."""
    cloud = GrantCloud()
    backend = _grant_backend(cloud)

    def refuse(url, data, headers):
        import urllib.error
        raise urllib.error.HTTPError(url, 503, "cold start", {}, None)

    backend._post = refuse
    blob = b"level"
    assert backend.write_levels([[(blake3_kuri(blob), blob)]]) is None
    assert backend._put_route_unavailable is False


def test_an_object_over_the_limit_keeps_the_signed_put(tmp_path, monkeypatch):
    import mnem_core.gateway_backend as gb
    monkeypatch.setattr(gb, "PUT_OBJECT_MAX_BYTES", 10)        # every object here is "big"
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    root = _book(src, 4)
    cloud = GrantCloud()
    sync_tree(src, ContentStore(_grant_backend(cloud)), root, home_book_uuid=BOOK, concurrency=2)

    want = _want(src, root)
    assert want <= set(cloud.objects)
    assert cloud.calls.get("put-route", 0) == 0, "nothing over the limit goes through the grant routes"
    assert cloud.calls.get("authorize-write", 0) == len(want), "each big object keeps its per-object gate"


def test_the_commit_flush_still_pre_signs_its_leftovers():
    """`DeferredWrites.flush` calls `prefetch_write` WITHOUT the keyword: its leftovers (objects the bulk
    routes did not take) keep their pre-signed URLs, so the commit path is unchanged."""
    cloud = GrantCloud()
    backend = _grant_backend(cloud)
    kuris = [blake3_kuri(f"x{i}".encode()) for i in range(3)]
    assert backend.prefetch_write(kuris) == 3
    assert cloud.calls["authorize-write-batch"] == 1
    assert backend.prefetch_write([blake3_kuri(b"y")], skip_if_book_grant=True) == 0
    assert cloud.calls["authorize-write-batch"] == 1


# ---- an INCREMENTAL push prunes what origin already holds (prior_root) -----------------------------------

def _entries(store: ContentStore, n: int, *, tag: str = "blob") -> list:
    """`n` document leaves spread over a nested tree, as cascade entries (so two versions can share most
    of their structure)."""
    folders = [f"/src/m{i}/pkg" for i in range(12)] + ["/docs", "/"]
    out = []
    for i in range(n):
        data = f"{tag}-{i}-".encode() * 20
        ck = store.put(data)
        path = f"{folders[i % len(folders)]}/f{i}.bin"
        leaf = build_document_leaf(BOOK, ck, mime_type="application/octet-stream", native_path=path)
        lk = store.put(canonical_json(leaf).encode("utf-8"))
        out.append(Leaf(path=path, kuri=lk, ytype="/ytypes/document/", size=len(data)))
    return out


def _two_versions(src: ContentStore, n: int = 600):
    """v1, then v2 = v1 plus ONE new file in ONE folder — the shape of a small push to a big book."""
    base = _entries(src, n)
    v1 = cascade(base, src).root_kuri
    extra = _entries(src, 1, tag="new")[0]
    extra = Leaf(path="/src/m3/pkg/new.bin", kuri=extra.kuri, ytype=extra.ytype, size=extra.size)
    v2 = cascade(base + [extra], src).root_kuri
    return v1, v2


def _holding(src, root) -> dict:
    ks = tree_closure(src, root, home_book_uuid=BOOK) | _blob_kuris(src, root)
    return {k: src.get(k) for k in ks}


def test_an_INCREMENTAL_push_asks_about_changed_folders_only(tmp_path):
    """THE DEFECT. Adding one file to a big book asked the destination about EVERY node (one presence call
    per 128), because the parallel planner had no subtree prune. Naming the root origin already holds
    makes it descend only into the folders that changed — and still land everything that is new."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    v1, v2 = _two_versions(src)
    new = set(_holding(src, v2)) - set(_holding(src, v1))

    before = CountingCloud(held=_holding(src, v1))
    sync_tree(src, ContentStore(_backend(before, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8)
    after = CountingCloud(held=_holding(src, v1))
    sync_tree(src, ContentStore(_backend(after, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8,
              prior_root=v1)

    assert before.calls["presence-batch"] >= 10, "the full walk negotiates the whole closure in chunks"
    # root + one call per folder on the changed path (/, /src, /src/m3, /src/m3/pkg) + the new leaf's blob
    assert after.calls["presence-batch"] <= 6, after.calls
    assert after.calls.get("GET", 0) == 1, "one real probe of the prior root, and no other download"
    assert after.calls["PUT"] == len(new), "exactly the new objects are written"
    assert set(_holding(src, v2)) <= set(after.objects), "the whole new closure is at the destination"


def test_a_prior_root_the_destination_does_NOT_hold_switches_the_prune_off(tmp_path):
    """The switch is a real probe of the prior ROOT: a destination holding all of v1 except its root gets
    the full walk, presence call for presence call."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    v1, v2 = _two_versions(src, n=600)
    held = _holding(src, v1)
    del held[v1]
    full = CountingCloud(held=dict(held))
    sync_tree(src, ContentStore(_backend(full, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8)
    cloud = CountingCloud(held=dict(held))
    sync_tree(src, ContentStore(_backend(cloud, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8,
              prior_root=v1)
    assert cloud.calls["presence-batch"] == full.calls["presence-batch"] >= 10
    assert set(_holding(src, v2)) <= set(cloud.objects)


def test_a_NEW_folder_origin_holds_without_its_leaf_is_still_walked(tmp_path):
    """Not every writer lands children first (an interrupted rsync up, copy_missing over a set), so a held
    new folder says nothing about what is under it. Only subtrees unchanged from the prior root prune."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    v1, v2 = _two_versions(src, n=200)
    held = _holding(src, v1)
    new = set(_holding(src, v2)) - set(held)
    folders = {k for k in new if (o := _as_yobj(src.get(k))) and o.get("ytype") == LIST_YTYPE}
    deepest = [f for f in folders
               if any(it["kuri"] in new and it["kuri"] not in folders for it in _as_yobj(src.get(f))["items"])]
    for f in folders - {v2}:
        held[f] = src.get(f)                       # every new folder landed; the new leaf and blob did not
    assert deepest and deepest[0] in held
    cloud = CountingCloud(held=held)
    sync_tree(src, ContentStore(_backend(cloud, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8,
              prior_root=v1)
    assert set(_holding(src, v2)) <= set(cloud.objects)


def test_nothing_is_asked_about_twice(tmp_path):
    """A delta larger than one negotiation chunk: what the folder diff already asked is not asked again."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    base = _entries(src, 200)
    v1 = cascade(base, src).root_kuri
    extra = [Leaf(path=f"/src/m3/pkg/n{i}.bin", kuri=e.kuri, ytype=e.ytype, size=e.size)
             for i, e in enumerate(_entries(src, 400, tag="new"))]
    v2 = cascade(base + extra, src).root_kuri
    held = _holding(src, v1)
    # an UNCHANGED folder origin lacks: the folder diff asks about it, finds it absent, and walks it —
    # the walk must not ask the same question again
    gone = next(it["kuri"] for it in _as_yobj(src.get(v2))["items"]
                if it.get("ytype") == LIST_YTYPE and it["kuri"] in held and it["kuri"] != v1)
    del held[gone]
    cloud = CountingCloud(held=held)
    sync_tree(src, ContentStore(_backend(cloud, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8,
              prior_root=v1)
    assert gone in cloud.asked and gone in cloud.objects
    assert len(cloud.asked) == len(set(cloud.asked)), "a kuri was negotiated twice"
    assert set(_holding(src, v2)) <= set(cloud.objects)


def test_pushing_the_root_origin_already_holds_writes_nothing(tmp_path):
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    v1, _ = _two_versions(src, n=200)
    cloud = CountingCloud(held=_holding(src, v1))
    sync_tree(src, ContentStore(_backend(cloud, negotiate=True)), v1, home_book_uuid=BOOK, concurrency=8,
              prior_root=v1)
    assert cloud.calls.get("PUT", 0) == 0
    assert cloud.calls["presence-batch"] <= 2


def test_an_interrupted_incremental_push_resumes_and_completes(tmp_path):
    """Half of the delta landed before a failure (children first, so no parent without its subtree). The
    re-run with the same `prior_root` prunes what landed and finishes the rest."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    v1, v2 = _two_versions(src, n=200)
    new = sorted(set(_holding(src, v2)) - set(_holding(src, v1)))
    held = _holding(src, v1)
    blobs = _blob_kuris(src, v2) - set(held)
    held.update({k: src.get(k) for k in blobs})   # the new blob landed; nothing above it did
    cloud = CountingCloud(held=held)
    sync_tree(src, ContentStore(_backend(cloud, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8,
              prior_root=v1)
    assert set(_holding(src, v2)) <= set(cloud.objects)
    assert cloud.calls["PUT"] == len(new) - len(blobs)


def test_prior_root_prunes_against_a_LOCAL_destination_too(tmp_path):
    """No negotiation seam: the prune asks `has()`, which on a local store is a stat."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    v1, v2 = _two_versions(src, n=200)
    dest = ContentStore(LocalDirBackend(tmp_path / "dest"))
    sync_tree(src, dest, v2, home_book_uuid=BOOK, concurrency=8)
    full = sync_tree(src, dest, v2, home_book_uuid=BOOK, concurrency=8)        # nothing new: all pruned
    dest2 = ContentStore(LocalDirBackend(tmp_path / "dest2"))
    sync_tree(src, dest2, v1, home_book_uuid=BOOK, concurrency=8)
    rep = sync_tree(src, dest2, v2, home_book_uuid=BOOK, concurrency=8, prior_root=v1)
    new = set(_holding(src, v2)) - set(_holding(src, v1))
    assert rep.folders + rep.leaves + rep.blobs == len(new)
    assert rep.pruned * 10 < full.pruned, "unchanged subtrees were pruned at their tips, not node by node"
    assert all(dest2.has(k) for k in _holding(src, v2))


def test_a_prior_folder_src_cannot_read_falls_back_to_the_full_walk(tmp_path):
    """The diff reads each prior twin from `src`; one it cannot read means "no twin", never a failed push."""
    src = ContentStore(LocalDirBackend(tmp_path / "src"))
    v1, v2 = _two_versions(src, n=200)
    cloud = CountingCloud(held=_holding(src, v1))
    real_get = src.get
    src.get = lambda k: (_ for _ in ()).throw(ContentError("gone")) if k == v1 else real_get(k)
    sync_tree(src, ContentStore(_backend(cloud, negotiate=True)), v2, home_book_uuid=BOOK, concurrency=8,
              prior_root=v1)
    assert set(_holding(src, v2)) <= set(cloud.objects)
