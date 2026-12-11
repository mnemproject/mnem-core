"""Slice T4: the tree-backed book — file content at a path, and resolve/list/retrieve through the
tree (root_kuri), replacing the flat BookIndex. Each file() re-cascades to a fresh root_kuri; the
leaf arikuri is still filed on the channel; the book round-trips content by path."""
import pytest

from mnem_core.archiver import Archiver
from mnem_core.crypto import generate_key
from mnem_core.navigate import NotInTree
from mnem_core.store import ContentStore, LocalDirBackend
from mnem_core.treebook import TreeBook, TreeIndex


class FakeMnembook:
    """Records filed arikuris; lists them back per channel (the chain placement, faked)."""

    def __init__(self):
        self.filed = []

    def add_arikuri(self, kuri, channel_id, *, signer, idempotent=False):
        # The REAL client rejects a duplicate unless `idempotent=True` (the pallet hard-rejects it), so the
        # fake enforces the same rule — otherwise a caller that forgets the flag passes here and fails on
        # chain, which is exactly the gap the reuse branch opened.
        if any(k == kuri and c == channel_id for k, c, _ in self.filed):
            if not idempotent:
                raise RuntimeError(f"ArikuriAlreadyAdded: {kuri} on channel {channel_id}")
            return
        self.filed.append((kuri, channel_id, signer))

    def list_arikuris(self, channel_id):
        return sorted(k for k, c, _ in self.filed if c == channel_id)


def _book(tmp_path, channel_id=7):
    archiver = Archiver(ContentStore(LocalDirBackend(tmp_path)), FakeMnembook())
    return TreeBook(archiver, channel_id=channel_id)


def test_empty_book_has_no_root_and_resolve_raises(tmp_path):
    b = _book(tmp_path)
    assert b.root_kuri is None
    with pytest.raises(NotInTree):
        b.resolve("/anything")


def test_file_then_retrieve_by_path(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    kuri = b.file("/docs/a.txt", b"hello tree", key=key, signer="actant")
    assert kuri.startswith("blake3://")
    assert b.root_kuri.startswith("blake3://")
    assert b.resolve("/docs/a.txt") == kuri          # path resolves to the leaf kuri
    assert b.retrieve("/docs/a.txt", key=key) == b"hello tree"   # decrypts back


def test_each_file_is_arikuri_on_channel(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    b.file("/a.txt", b"one", key=key, signer="actant")
    b.file("/b.txt", b"two", key=key, signer="actant")
    assert [c[1] for c in b.archiver.mnembook.filed] == [7, 7]   # both filed on the channel


def test_filing_changes_root_kuri(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    b.file("/a.txt", b"one", key=key, signer="s")
    r1 = b.root_kuri
    b.file("/docs/b.txt", b"two", key=key, signer="s")
    assert b.root_kuri != r1


def test_list_reflects_the_tree(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    b.file("/a.txt", b"one", key=key, signer="s")
    b.file("/docs/b.txt", b"two", key=key, signer="s")
    root = sorted((c.label, c.is_folder) for c in b.list("/"))
    assert root == [("/a.txt", False), ("/docs", True)]
    docs = [(c.label, c.is_folder) for c in b.list("/docs")]
    assert docs == [("/docs/b.txt", False)]


def test_file_many_lands_a_whole_batch_in_one_cascade(tmp_path, monkeypatch):
    """The ONE-cascade rule: file_many seals + stores N leaves but cascades EXACTLY ONCE — never the
    per-file loop's N re-cascades (O(N²) hashing + a fresh version of every ancestor folder per
    insert). Spy on the cascade the batch invokes and assert a single call for a many-file batch."""
    import mnem_core.treebook as tb
    calls = {"n": 0}
    real = tb.cascade

    def counting(*args, **kw):
        calls["n"] += 1
        return real(*args, **kw)

    monkeypatch.setattr(tb, "cascade", counting)
    b = _book(tmp_path)
    key = generate_key()
    items = [{"path": f"/docs/shard{i % 7}/f{i}.txt", "data": f"body-{i}".encode()} for i in range(200)]
    kuris = b.file_many(items, key=key)
    assert calls["n"] == 1                                  # ONE cascade for the whole 200-file batch
    assert len(kuris) == 200 and len(set(kuris)) == 200     # a distinct leaf kuri per file, input order


def test_file_many_round_trips_every_leaf_by_path(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    items = [{"path": f"/a/b/f{i}.txt", "data": f"content {i}".encode()} for i in range(25)]
    kuris = b.file_many(items, key=key)
    for it, k in zip(items, kuris):
        assert b.resolve(it["path"]) == k                   # each path resolves to its own leaf kuri
        assert b.retrieve(it["path"], key=key) == it["data"]   # …and decrypts back to the input bytes


def test_file_many_matches_a_full_cascade_over_the_same_leaves(tmp_path):
    """file_many's root is exactly what a single `cascade` over the produced leaves gives — i.e. the
    batch really is one cascade over the whole set, not an incremental drift."""
    from mnem_core.cascade import Leaf, cascade
    b = _book(tmp_path)
    key = generate_key()
    items = [{"path": f"/x/f{i}.dat", "data": bytes([i])} for i in range(16)]
    kuris = b.file_many(items, key=key)
    leaves = [Leaf(path=it["path"], kuri=k, size=len(it["data"])) for it, k in zip(items, kuris)]
    assert cascade(leaves, b.store).root_kuri == b.root_kuri


def test_file_many_files_arikuris_only_when_asked(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    b.file_many([{"path": "/a.txt", "data": b"one"}, {"path": "/b.txt", "data": b"two"}], key=key)
    assert b.archiver.mnembook.filed == []                  # default file_arikuri=False: no chain writes
    b.file_many([{"path": "/c.txt", "data": b"three"}], key=key, signer="op", file_arikuri=True)
    assert [c[0] for c in b.archiver.mnembook.filed] == [b.resolve("/c.txt")]   # exactly the one leaf


def test_file_many_empty_is_a_noop(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    assert b.file_many([], key=key) == []
    assert b.root_kuri is None                              # nothing filed → no root


def test_file_many_per_item_ytype_is_honoured(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    b.file_many([{"path": "/typed.bin", "data": b"x", "ytype": "/ytypes/blob/"}], key=key)
    child = next(c for c in b.list("/") if c.label == "/typed.bin")
    assert child.ytype == "/ytypes/blob/"


def test_refiling_a_path_replaces_the_leaf(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    b.file("/a.txt", b"first", key=key, signer="s")
    r1 = b.root_kuri
    new_kuri = b.file("/a.txt", b"second", key=key, signer="s")  # same path, new content
    assert b.resolve("/a.txt") == new_kuri
    assert b.retrieve("/a.txt", key=key) == b"second"
    assert b.root_kuri != r1
    assert [c.label for c in b.list("/")] == ["/a.txt"]   # still one entry, not two


def test_walk_returns_all_filed_leaves(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    paths = ["/a.txt", "/docs/b.txt", "/docs/sub/c.txt"]
    for p in paths:
        b.file(p, p.encode(), key=key, signer="s")
    assert sorted(path for path, _ in b.walk()) == sorted(paths)


def test_ingest_then_retrieve_by_path(tmp_path):
    import json
    b = _book(tmp_path)
    key = generate_key()
    content_kuri = b.ingest("/2019/wedding/ceremony.mp4", b"the video bytes",
                            key=key, signer="actant", mime_type="application/octet-stream")
    assert content_kuri.startswith("blake3://")
    # retrieve follows source.ypath transparently and unseals
    assert b.retrieve("/2019/wedding/ceremony.mp4", key=key) == b"the video bytes"
    # the tree leaf is a document yObj (not the raw bytes); its source.ypath names THIS book + the content
    leaf_kuri = b.resolve("/2019/wedding/ceremony.mp4")
    leaf = json.loads(b.store.get(leaf_kuri))
    assert leaf["ytype"] == "/ytypes/document/"
    from mnem_core.files import parse_ypath
    assert parse_ypath(leaf["source"]["ypath"]) == ("book", content_kuri)   # default book_uuid is "book"


def test_ingest_files_the_content_arikuri(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    content_kuri = b.ingest("/a.mp4", b"x", key=key, signer="s", mime_type="application/octet-stream")
    assert content_kuri in [k for k, _c, _s in b.archiver.mnembook.filed]


def test_ingest_records_native_path_provenance(tmp_path):
    import json
    b = _book(tmp_path)
    key = generate_key()
    b.ingest("/family/wedding.mp4", b"x", key=key, signer="s", mime_type="application/octet-stream",
             native_path="/DCIM/100GOPRO/G1.MP4")
    leaf = json.loads(b.store.get(b.resolve("/family/wedding.mp4")))
    assert leaf["provenance"]["native_path"] == "/DCIM/100GOPRO/G1.MP4"


def test_ingest_real_image_builds_rich_image_yobj(tmp_path):
    """P1c: ingesting REAL media builds the right ytype with extracted metadata — an image leaf is an
    /ytypes/image/ yObj with dimensions + a generated thumbnail, not a raw-bytes 'document'."""
    import json

    from mnem_core import media_meta
    if not (media_meta.ffprobe_available() and media_meta.ffmpeg_available()):
        pytest.skip("ffmpeg/ffprobe not installed")
    from _pngfix import tiny_png
    png = tiny_png(2, 2)
    b = _book(tmp_path)
    key = generate_key()
    b.ingest("/photos/p1.png", png, key=key, signer="actant", mime_type="image/png")
    leaf = json.loads(b.store.get(b.resolve("/photos/p1.png")))
    assert leaf["ytype"] == "/ytypes/image/"
    assert leaf["dimensions"] == {"width": 2, "height": 2}
    assert leaf["thumbnail"]["ypath"].startswith("/book/files/")     # a real generated thumbnail
    assert leaf["source"]["mime_type"] == "image/png"
    assert leaf["extracted_metadata"]["size_bytes"] == len(png)
    assert b.retrieve("/photos/p1.png", key=key) == png             # bytes still round-trip


def test_ingest_video_without_extractor_is_rejected(tmp_path, monkeypatch):
    """require-an-extractor: you cannot ingest a video when ffprobe is unavailable (no thin yObj)."""
    from mnem_core import media_meta
    monkeypatch.setattr(media_meta, "ffprobe_available", lambda: False)
    b = _book(tmp_path)
    with pytest.raises(media_meta.MetadataExtractionError):
        b.ingest("/v.mp4", b"not a real video", key=generate_key(), signer="s", mime_type="video/mp4")


def test_ingest_many_cascades_once_one_root_move(tmp_path):
    """The batch primitive: N files staged, ONE cascade → ONE root. Each file does NOT move the root."""
    b = _book(tmp_path)
    key = generate_key()
    items = [{"path": f"/docs/f{i}.txt", "data": f"file {i}".encode(), "mime_type": "text/plain"}
             for i in range(3)]
    root, content_kuris, documents = b.ingest_many(items, key=key, signer="s")
    assert root.startswith("blake3://") and len(content_kuris) == 3 and len(documents) == 3
    assert all(d["change"] == "added" for d in documents)
    assert {d["path"] for d in documents} == {"/docs/f0.txt", "/docs/f1.txt", "/docs/f2.txt"}
    for i in range(3):                                          # all retrievable via their leaf yObj's ypath
        assert b.retrieve(f"/docs/f{i}.txt", key=key) == f"file {i}".encode()
    filed = {k for k, _c, _s in b.archiver.mnembook.filed}      # the 3 content arikuris were filed
    assert set(content_kuris) <= filed


def test_has_path_survives_reload_so_resume_does_not_refile(tmp_path):
    """gap #3: a resumed book must recognize already-filed paths (with dashes) — the run re-filed because
    its hand-rolled check compared normalized NAMES; has_path is path-keyed + normalize-stable across load."""
    from mnem_core.archiver import Archiver
    from mnem_core.store import ContentStore, LocalDirBackend

    store = ContentStore(LocalDirBackend(tmp_path))
    archiver = Archiver(store, FakeMnembook())
    key = generate_key()
    a = TreeBook(archiver, channel_id=7, book_uuid="BK")
    a.ingest("/reels/reel-1-interview-40s.mp4", b"vid", key=key, signer="s",
             mime_type="application/octet-stream")
    root = a.root_kuri

    b = TreeBook(archiver, channel_id=7, book_uuid="BK")   # fresh process — the resume case
    b.load(root)
    assert b.has_path("/reels/reel-1-interview-40s.mp4")   # recognized → ingest_disk won't re-file it


def test_ingest_delegates_to_ingest_many(tmp_path):
    # single-file ingest still works (now routed through ingest_many) — no behavior change
    b = _book(tmp_path)
    key = generate_key()
    ck = b.ingest("/a.pdf", b"alpha", key=key, signer="s", mime_type="application/pdf")
    assert ck.startswith("blake3://") and b.retrieve("/a.pdf", key=key) == b"alpha"


def test_ingest_and_load_round_trip(tmp_path):
    from mnem_core.archiver import Archiver
    store = ContentStore(LocalDirBackend(tmp_path))
    archiver = Archiver(store, FakeMnembook())
    key = generate_key()
    a = TreeBook(archiver, channel_id=7, book_uuid="BK")
    a.ingest("/docs/a.pdf", b"alpha", key=key, signer="s", mime_type="application/pdf")
    r1 = a.root_kuri

    b = TreeBook(archiver, channel_id=7, book_uuid="BK")   # fresh process, SAME store
    b.load(r1)
    assert b.root_kuri == r1
    assert b.retrieve("/docs/a.pdf", key=key) == b"alpha"   # retrieve works after load (follows ypath)


def test_treeindex_resolves_through_the_tree(tmp_path):
    # the serving PathIndex backed by the tree (what ContentServer reads through)
    b = _book(tmp_path)
    key = generate_key()
    leaf = b.file("/docs/a.txt", b"x", key=key, signer="s")
    idx = TreeIndex({"BK": b})
    assert idx.kuri_for("BK", "docs/a.txt") == leaf       # filed path -> leaf kuri
    assert idx.kuri_for("BK", "nope.txt") is None          # absent path -> None (server: NotFound)
    assert idx.kuri_for("UNKNOWN", "docs/a.txt") is None   # unknown book -> None


def test_treeindex_none_before_anything_filed(tmp_path):
    idx = TreeIndex({"BK": _book(tmp_path)})  # book exists but empty (root_kuri is None)
    assert idx.kuri_for("BK", "anything") is None


class _FakeRepo:
    """Duck-typed index.Repository — records write-throughs + serves root_kuri back (for resume)."""

    def __init__(self):
        self.calls = []
        self._roots = {}

    def put_book(self, book_uuid, *, root_kuri, paths, ytypes=None, sizes=None):
        self.calls.append((book_uuid, root_kuri, dict(paths)))
        self.facts = (dict(ytypes or {}), dict(sizes or {}))
        self._roots[book_uuid] = root_kuri

    def root_kuri(self, book_uuid):
        return self._roots.get(book_uuid)


def test_writes_projection_through_to_repository(tmp_path):
    repo = _FakeRepo()
    archiver = Archiver(ContentStore(LocalDirBackend(tmp_path)), FakeMnembook())
    b = TreeBook(archiver, channel_id=7, book_uuid="BK", repository=repo)
    key = generate_key()
    b.file("/docs/a.txt", b"x", key=key, signer="s")
    assert len(repo.calls) == 1
    book_uuid, root_kuri, paths = repo.calls[-1]
    assert book_uuid == "BK" and root_kuri == b.root_kuri
    assert paths["/docs/a.txt"] == b.resolve("/docs/a.txt")   # leaf
    assert paths["/docs"] == b.resolve("/docs")               # folder
    assert paths["/"] == b.root_kuri                          # root
    b.file("/readme", b"r", key=key, signer="s")              # second cascade → second write-through
    assert len(repo.calls) == 2
    assert repo.calls[-1][2]["/readme"] == b.resolve("/readme")


def test_write_through_carries_the_leaf_ytype_and_size(tmp_path):
    """The projection can only answer "which entries are posts" if the write-through hands over what the
    leaf map already holds — the ytype and the plaintext size."""
    from mnem_core.tree import LIST_YTYPE

    repo = _FakeRepo()
    archiver = Archiver(ContentStore(LocalDirBackend(tmp_path)), FakeMnembook())
    b = TreeBook(archiver, channel_id=7, book_uuid="BK", repository=repo)
    b.file("/docs/a.txt", b"hello", key=generate_key(), signer="s")
    ytypes, sizes = repo.facts
    assert ytypes["/docs/a.txt"] == b._leaves["/docs/a.txt"].ytype
    assert sizes["/docs/a.txt"] == 5                          # the plaintext bytes, not the sealed ones
    assert ytypes["/docs"] == LIST_YTYPE and ytypes["/"] == LIST_YTYPE
    assert "/docs" not in sizes and "/" not in sizes          # a folder's bytes are its children's


def test_no_repository_still_works(tmp_path):
    b = _book(tmp_path)  # repository=None
    b.file("/a", b"x", key=generate_key(), signer="s")
    assert b.root_kuri.startswith("blake3://")


def test_load_reconstructs_leaves_and_root_ytype_preserving(tmp_path):
    from mnem_core.cascade import cascade
    store = ContentStore(LocalDirBackend(tmp_path))
    archiver = Archiver(store, FakeMnembook())
    key = generate_key()
    a = TreeBook(archiver, channel_id=7, book_uuid="BK")
    a.file("/docs/a.txt", b"alpha", key=key, signer="s", ytype="/ytypes/document/")
    a.file("/img.png", b"beta", key=key, signer="s", ytype="/ytypes/image/")  # non-default ytype
    r1 = a.root_kuri

    b = TreeBook(archiver, channel_id=7, book_uuid="BK")   # fresh process, SAME store
    b.load(r1)
    assert b.root_kuri == r1
    assert b.retrieve("/docs/a.txt", key=key) == b"alpha"           # reads work after load
    assert sorted(p for p, _ in b.walk()) == ["/docs/a.txt", "/img.png"]
    # the reconstructed leaves (incl. ytype) re-cascade to the SAME root — write path consistent
    assert cascade(b._leaves.values(), store).root_kuri == r1


def test_resume_from_repository(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    repo = _FakeRepo()
    archiver = Archiver(store, FakeMnembook())
    key = generate_key()
    a = TreeBook(archiver, channel_id=7, book_uuid="BK", repository=repo)
    a.file("/a.txt", b"x", key=key, signer="s")

    b = TreeBook(archiver, channel_id=7, book_uuid="BK", repository=repo)   # fresh
    assert b.resume() is True
    assert b.root_kuri == a.root_kuri and b.retrieve("/a.txt", key=key) == b"x"


def test_resume_false_when_nothing_to_load(tmp_path):
    assert _book(tmp_path).resume() is False                        # no repository
    repo = _FakeRepo()
    archiver = Archiver(ContentStore(LocalDirBackend(tmp_path / "s2")), FakeMnembook())
    assert TreeBook(archiver, channel_id=7, book_uuid="BK", repository=repo).resume() is False  # repo empty


def test_unfile_removes_the_path_and_moves_the_root(tmp_path):
    """kilai: unfile is tree-membership retirement — the "removed" change kind's producer. The path
    is gone from the new tree, but the sealed bytes and every prior root (a complete snapshot that
    still reaches the leaf) are untouched."""
    b = _book(tmp_path)
    key = generate_key()
    b.file("/a.txt", b"one", key=key, signer="s")
    kuri_b = b.file("/docs/b.txt", b"two", key=key, signer="s")
    r_before = b.root_kuri

    r_after = b.unfile("/docs/b.txt")
    assert r_after != r_before
    assert sorted(p for p, _ in b.walk()) == ["/a.txt"]
    with pytest.raises(NotInTree):
        b.resolve("/docs/b.txt")
    # the old root is still a complete snapshot: load it back and the leaf is there
    b.load(r_before)
    assert b.resolve("/docs/b.txt") == kuri_b


def test_unfile_then_regraft_reproduces_the_same_root(tmp_path):
    """Content-addressing makes the tree history-independent: removing a leaf and re-grafting the
    IDENTICAL leaf yObj lands back on the exact root kuri (same leaf kuris ⇒ same cascade ⇒ same
    root). Grafting pins the leaf bytes — file() re-SEALS each call (fresh nonce ⇒ fresh kuri), so
    plaintext re-filing converges logically but not byte-for-byte."""
    b = _book(tmp_path)
    key = generate_key()
    b.file("/a.txt", b"one", key=key, signer="s")
    leaf_yobj = {"label": "/b.note", "body": "a tiny structural leaf"}
    b.graft_shortcuts([("/b.note", leaf_yobj, 23)])
    r_original = b.root_kuri
    b.unfile("/b.note")
    assert b.root_kuri != r_original
    b.graft_shortcuts([("/b.note", leaf_yobj, 23)])
    assert b.root_kuri == r_original


def test_unfile_unknown_path_raises(tmp_path):
    b = _book(tmp_path)
    key = generate_key()
    b.file("/a.txt", b"one", key=key, signer="s")
    with pytest.raises(NotInTree):
        b.unfile("/never-filed.txt")


# ---------------------------------------------------------------------------------------------------
# read_subtree / subtree_leaves / retrieve_many — the batched sharded read (#26).
#
# Two properties here are load-bearing and neither was guarded when they were written: the filter runs
# BEFORE the fetch, and a leaf that WAS asked for and will not open is not swallowed. A swallowing
# implementation returns a SHORT list that looks like a complete one, which is the worst available
# failure for a custodian listing a ledger.
# ---------------------------------------------------------------------------------------------------

def test_read_subtree_never_fetches_a_leaf_the_match_excluded(tmp_path):
    """The placement of the filter, as behaviour rather than as a comment. A record folder may hold a
    leaf this book's key cannot open — `public=True` files plaintext by design — so a reader that fetches
    everything and filters after turns one stray note in /projects/ into a total read outage."""
    b = _book(tmp_path)
    key = generate_key()
    b.file("/projects/aa/aa/p1.yobj", b'{"uuid": "p1"}', key=key, signer="c")
    b.file("/projects/README.md", b"a plaintext note, not sealed with this key",
           key=key, signer="c", public=True)

    # `match` is OPTIONAL, and omitting it must be a working call on a clean book — an earlier version of
    # this signature swallowed the `= None` into the type annotation, making `match` REQUIRED. That turned
    # every `read_subtree(folder, key=…)` into a TypeError, and made the assertion below pass for the wrong
    # reason: a bare `raises(Exception)` cannot tell "fetched a leaf it should not have" from "the method
    # does not accept these arguments".
    clean = _book(tmp_path / "clean")
    clean.file("/projects/aa/aa/p1.yobj", b'{"uuid": "p1"}', key=key, signer="c")
    assert [p for p, _blob in clean.read_subtree("/projects/", key=key)] == ["/projects/aa/aa/p1.yobj"]

    # unfiltered over the stray leaf: it is fetched, and unsealing it fails — the SPECIFIC failure
    from mnem_core.crypto import DecryptionError
    with pytest.raises(DecryptionError):
        b.read_subtree("/projects/", key=key)

    got = b.read_subtree("/projects/", key=key, match=lambda p: p.endswith(".yobj"))
    assert [p for p, _blob in got] == ["/projects/aa/aa/p1.yobj"]


def test_read_subtree_does_NOT_swallow_a_matched_leaf_that_will_not_open(tmp_path):
    """The docstring's safety claim, at both worker settings. A reader that dropped this leaf would
    report one project where the book holds two."""
    b = _book(tmp_path)
    key, other = generate_key(), generate_key()
    b.file("/projects/aa/aa/p1.yobj", b'{"uuid": "p1"}', key=key, signer="c")
    b.file("/projects/bb/bb/p2.yobj", b'{"uuid": "p2"}', key=other, signer="c")   # sealed to another key

    for workers in (1, 8):
        with pytest.raises(Exception):
            b.read_subtree("/projects/", key=key, match=lambda p: p.endswith(".yobj"),
                           workers=workers)


def test_subtree_leaves_is_path_sorted(tmp_path):
    """`read_subtree`, `subtree_leaves` and every caller's docstring promise path-sorted. Callers happen
    to re-sort today, so nothing breaks if this rots — which is exactly why it needs saying once."""
    b = _book(tmp_path)
    key = generate_key()
    for p in ("/r/zz/zz/z.yobj", "/r/aa/aa/a.yobj", "/r/mm/mm/m.yobj"):
        b.file(p, b"{}", key=key, signer="c")
    paths = [p for p, _k in b.subtree_leaves("/r/")]
    assert paths == sorted(paths) and len(paths) == 3


def test_retrieve_many_pairs_every_blob_with_its_own_path(tmp_path):
    """Input order, not completion order — `read_subtree` zips these back together, so a pool that
    returned completion order would hand every record another record's path."""
    b = _book(tmp_path)
    key = generate_key()
    paths = [f"/r/{i:02d}/{i:02d}/r{i}.yobj" for i in range(12)]
    for i, p in enumerate(paths):
        b.file(p, f'{{"n": {i}}}'.encode(), key=key, signer="c")

    for workers in (1, 8):
        blobs = b.retrieve_many(paths, key=key, workers=workers)
        assert [bl.decode() for bl in blobs] == [f'{{"n": {i}}}' for i in range(12)]


# ---- re-staging unchanged content keeps its kuri (the book stops growing a copy per commit) --------

def test_file_many_reuses_the_kuri_when_the_content_is_UNCHANGED(tmp_path):
    """THE BOOK-SIZE FIX. `seal` uses a fresh random nonce per call by design, so re-sealing identical
    plaintext produces different ciphertext and therefore a different kuri. `import-dir` re-stages a whole
    tree, so every commit rewrote every leaf: a 358-file import made 358 new blobs to change one file.

    It cost three things at once — the book grew by a full copy per commit (thousands of objects for a tree
    of a few hundred, all of which a clone downloads), the commit diff listed every file so history said
    nothing, and a push conflicted on files nobody touched because `merge_trees` compares kuris."""
    book, key = _book(tmp_path), generate_key()
    first = book.file_many([{"path": "/a.txt", "data": b"alpha"},
                            {"path": "/b.txt", "data": b"beta"}], key=key)
    again = book.file_many([{"path": "/a.txt", "data": b"alpha"},
                            {"path": "/b.txt", "data": b"beta"}], key=key)
    assert again == first, "re-staging identical content minted new kuris"


def test_file_many_re_seals_only_what_actually_CHANGED(tmp_path):
    book, key = _book(tmp_path), generate_key()
    first = book.file_many([{"path": "/a.txt", "data": b"alpha"},
                            {"path": "/b.txt", "data": b"beta"}], key=key)
    after = book.file_many([{"path": "/a.txt", "data": b"alpha"},          # unchanged
                            {"path": "/b.txt", "data": b"beta CHANGED"}], key=key)
    assert after[0] == first[0], "an untouched file was re-sealed"
    assert after[1] != first[1], "a changed file must get a new kuri"
    assert book.retrieve("/b.txt", key=key) == b"beta CHANGED"
    assert book.retrieve("/a.txt", key=key) == b"alpha"


def test_a_same_size_but_different_file_is_not_mistaken_for_unchanged(tmp_path):
    """Size is only the cheap pre-filter — the bytes decide. Two different files of equal length must not
    collapse into one kuri, which would silently serve the wrong content."""
    book, key = _book(tmp_path), generate_key()
    first = book.file_many([{"path": "/a.txt", "data": b"aaaaa"}], key=key)
    after = book.file_many([{"path": "/a.txt", "data": b"bbbbb"}], key=key)   # same length, different bytes
    assert after[0] != first[0]
    assert book.retrieve("/a.txt", key=key) == b"bbbbb"


def test_a_public_leaf_is_untouched_by_the_reuse_path(tmp_path):
    """A public leaf is stored UNSEALED, so it is already content-addressed over its plaintext and dedupes
    on its own. It is excluded from the reuse branch rather than relying on an unseal that would fail."""
    book, key = _book(tmp_path), generate_key()
    a = book.file_many([{"path": "/p.txt", "data": b"public bytes", "public": True}], key=key)
    b = book.file_many([{"path": "/p.txt", "data": b"public bytes", "public": True}], key=key)
    assert a == b, "an unsealed leaf should be identical by content addressing alone"


def test_a_reused_kuri_files_its_arikuri_IDEMPOTENTLY(tmp_path):
    """F4 from review. The pallet HARD-REJECTS a duplicate arikuri. Before the reuse branch a fresh nonce
    guaranteed a fresh kuri on every stage, so the duplicate was unreachable; reusing an unchanged leaf's
    kuri makes it reachable on any re-stage. Without `idempotent=True` the second call raises
    ArikuriAlreadyAdded — a re-import of an unchanged tree would fail on the chain write."""
    book, key = _book(tmp_path), generate_key()
    signer = object()
    first = book.file_many([{"path": "/a.txt", "data": b"alpha"}], key=key,
                           file_arikuri=True, signer=signer)
    again = book.file_many([{"path": "/a.txt", "data": b"alpha"}], key=key,
                           file_arikuri=True, signer=signer)   # must not raise
    assert again == first


def test_retrieve_leaf_follows_an_INGESTED_leaf_to_its_bytes_on_a_tree_that_was_never_loaded(tmp_path):
    """`retrieve_leaf` is `retrieve` minus the path lookup — so it must keep `retrieve`'s one non-obvious
    rule: an `ingest()`ed leaf is a `document` yObj whose `source.ypath` names the sealed bytes. Handing the
    leaf kuri straight to `unseal` would return the yObj, not the file. And the reader never loads."""
    store = ContentStore(LocalDirBackend(tmp_path))
    archiver = Archiver(store, FakeMnembook())
    key = generate_key()
    a = TreeBook(archiver, channel_id=7, book_uuid="BK")
    a.ingest("/docs/a.pdf", b"alpha", key=key, signer="s", mime_type="application/pdf")
    leaf = a.resolve("/docs/a.pdf")

    b = TreeBook(archiver, channel_id=7, book_uuid="BK")   # fresh process, SAME store, NOT loaded
    assert b.retrieve_leaf(leaf, key=key) == b"alpha"
    assert b.root_kuri is None
