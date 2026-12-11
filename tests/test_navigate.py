"""Slice T3: tree navigation / listing. Reads the tree the cascade built — list a folder's children,
resolve a path to a kuri (O(depth), not a full scan), and walk every leaf back out of a root_kuri
(proving the tree round-trips the cascade input — it is the rebuildable durable truth)."""
import pytest

from mnem_core.cascade import Leaf, cascade
from mnem_core.navigate import (NotInTree, children, list_folder, resolve, walk_leaf_entries,
                              walk_leaves, walk_subtree_leaves)
from mnem_core.store import ContentStore, LocalDirBackend

K = {c: "blake3://" + c * 32 for c in ("aa", "bb", "cc")}
LEAVES = [
    Leaf("/photos/a.jpg", K["aa"]),
    Leaf("/photos/b.jpg", K["bb"]),
    Leaf("/notes.txt", K["cc"]),
]


class CountingStore:
    """Wraps a ContentStore, counting get() calls — to prove navigation is O(depth), not O(tree)."""

    def __init__(self, inner):
        self.inner = inner
        self.gets = 0

    def put(self, data):
        return self.inner.put(data)

    def get(self, kuri):
        self.gets += 1
        return self.inner.get(kuri)


def _built(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    return store, cascade(LEAVES, store)


def test_list_root(tmp_path):
    store, res = _built(tmp_path)
    labels = sorted(c.label for c in list_folder(store, res.root_kuri, "/"))
    assert labels == ["/notes.txt", "/photos"]
    photos = next(c for c in list_folder(store, res.root_kuri, "/") if c.label == "/photos")
    assert photos.is_folder and photos.kuri == res.folder_kuris["/photos"]


def test_list_subfolder(tmp_path):
    store, res = _built(tmp_path)
    kids = list_folder(store, res.root_kuri, "/photos")
    assert sorted(c.label for c in kids) == ["/photos/a.jpg", "/photos/b.jpg"]
    assert all(not c.is_folder for c in kids)
    assert {c.label: c.kuri for c in kids}["/photos/a.jpg"] == K["aa"]


def test_resolve_file_returns_leaf_kuri(tmp_path):
    store, res = _built(tmp_path)
    assert resolve(store, res.root_kuri, "/photos/a.jpg") == K["aa"]


def test_resolve_folder_returns_folder_kuri(tmp_path):
    store, res = _built(tmp_path)
    assert resolve(store, res.root_kuri, "/photos") == res.folder_kuris["/photos"]
    assert resolve(store, res.root_kuri, "/") == res.root_kuri


def test_resolve_missing_path_raises(tmp_path):
    store, res = _built(tmp_path)
    with pytest.raises(NotInTree):
        resolve(store, res.root_kuri, "/photos/missing.jpg")
    with pytest.raises(NotInTree):
        resolve(store, res.root_kuri, "/nope")


def test_resolve_is_o_depth_not_o_tree(tmp_path):
    inner = ContentStore(LocalDirBackend(tmp_path))
    res = cascade(LEAVES, inner)
    store = CountingStore(inner)
    resolve(store, res.root_kuri, "/photos/a.jpg")   # depth 2
    assert store.gets == 2  # one get per level — never enumerates the whole tree


def test_read_non_folder_raises(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    kuri = store.put(b"\x00\x01 not a list yobj")   # non-JSON bytes (stands in for a sealed leaf)
    with pytest.raises(NotInTree):
        children(store, kuri)


def test_walk_leaves_roundtrips_the_cascade(tmp_path):
    store, res = _built(tmp_path)
    got = dict(walk_leaves(store, res.root_kuri))
    assert got == {leaf.path: leaf.kuri for leaf in LEAVES}  # the tree reconstructs the input set


def test_walk_leaf_entries_includes_ytype_and_size(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    res = cascade([
        Leaf("/a.txt", K["aa"], ytype="/ytypes/document/", size=11),
        Leaf("/img.png", K["bb"], ytype="/ytypes/image/", size=4096),
    ], store)
    got = {path: (ytype, size) for path, _kuri, ytype, size in walk_leaf_entries(store, res.root_kuri)}
    # ytype AND logical size round-trip through the tree, so a loaded book recovers the cumulative total
    assert got == {"/a.txt": ("/ytypes/document/", 11), "/img.png": ("/ytypes/image/", 4096)}


# ── the SCOPED walk (perf: efficient ledger reads) ──────────────────────────────────────────────────────

_DEEP = [
    Leaf("/wanted/aa/bb/one.yobj", K["aa"]),
    Leaf("/wanted/aa/bb/two.yobj", K["bb"]),
    Leaf("/other/x/y/z/deep.yobj", K["cc"]),
    Leaf("/noise/a.yobj", K["aa"]),
    Leaf("/noise/b/c.yobj", K["bb"]),
]


def _deep(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    return store, cascade(_DEEP, store)


def test_a_scoped_walk_returns_only_that_subtree(tmp_path):
    store, res = _deep(tmp_path)
    got = sorted(p for p, _k in walk_subtree_leaves(store, res.root_kuri, "/wanted/"))
    assert got == ["/wanted/aa/bb/one.yobj", "/wanted/aa/bb/two.yobj"]


def test_a_scoped_walk_does_NOT_VISIT_the_other_folders(tmp_path):
    """The POINT is the round-trips it does not make — every node is a store get. A ledger reader that
    walked the whole book and filtered by prefix visited folders whose leaves it already knew it did not
    want: 46 folders + 33 leaves ≈ 30s on the live mnembyte ledger, to read a folder holding four records."""
    store, res = _deep(tmp_path)
    counting = CountingStore(store)
    list(walk_subtree_leaves(counting, res.root_kuri, "/wanted/"))
    scoped = counting.gets

    counting.gets = 0
    list(walk_leaves(counting, res.root_kuri))
    whole = counting.gets

    assert scoped < whole, f"the scoped walk was not cheaper ({scoped} vs {whole} gets)"
    # and it is O(depth to the folder) + O(that subtree), never O(the book)
    assert scoped <= 4, f"scoped walk touched {scoped} nodes for a 2-leaf subtree"


def test_an_absent_folder_is_empty_not_an_error(tmp_path):
    """A reader asking for records that do not exist yet wants an empty list, not a raise — the ledger
    folders are created lazily on first write."""
    store, res = _deep(tmp_path)
    assert list(walk_subtree_leaves(store, res.root_kuri, "/never-created/")) == []


def test_scoping_to_the_root_equals_the_unscoped_walk(tmp_path):
    store, res = _deep(tmp_path)
    assert sorted(walk_subtree_leaves(store, res.root_kuri, "/")) == sorted(walk_leaves(store, res.root_kuri))


# ---------------------------------------------------------------------------
# subtree_leaf_entries / pmap — the LEVEL-PARALLEL read a sharded folder wants.
#
# A sharded layout (`/<folder>/<aa>/<bb>/<uuid>.yobj`) spends two whole levels on directories that carry
# no information: they exist to spread uuids. Depth-first, those folder `get`s are strictly serial —
# 46 of them at ~0.4s against a live index is the ~25s `list_books` this replaces. Every folder at one
# level is knowable before any of them is read, so a level is one batch.
# ---------------------------------------------------------------------------

SHARDED = [
    Leaf("/projects/33/07/33075465-p1.yobj", K["aa"]),
    Leaf("/projects/3c/1c/3c1cfc61-p2.yobj", K["bb"]),
    Leaf("/members/active/m1.yobj", K["cc"]),
]


class ConcurrencyStore(CountingStore):
    """Counts gets AND records how many were in flight at once — the only way to tell a parallel read
    from a serial one that happens to return the same answer."""

    def __init__(self, inner):
        super().__init__(inner)
        import threading
        self._lock = threading.Lock()
        self._live = 0
        self.peak = 0

    def get(self, kuri):
        with self._lock:
            self._live += 1
            self.peak = max(self.peak, self._live)
        try:
            import time
            time.sleep(0.01)          # stand in for index latency; without it nothing overlaps
            return super().get(kuri)
        finally:
            with self._lock:
                self._live -= 1


def _sharded(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    return store, cascade(SHARDED, store)


def test_subtree_leaf_entries_returns_only_that_subtrees_leaves(tmp_path):
    from mnem_core.navigate import subtree_leaf_entries
    store, res = _sharded(tmp_path)
    paths = sorted(p for p, _k, _y, _s in subtree_leaf_entries(store, res.root_kuri, "/projects/"))
    assert paths == ["/projects/33/07/33075465-p1.yobj", "/projects/3c/1c/3c1cfc61-p2.yobj"]


def test_subtree_leaf_entries_matches_the_serial_walk_exactly(tmp_path):
    """The equivalence that makes the parallel read substitutable: a caller must not be able to tell
    which one it got. Same leaves, same kuris — only the ORDER of the round-trips differs."""
    from mnem_core.navigate import subtree_leaf_entries
    store, res = _sharded(tmp_path)
    serial = sorted(walk_subtree_leaves(store, res.root_kuri, "/projects/"))
    for workers in (1, 8):
        parallel = sorted((p, k) for p, k, _y, _s in
                          subtree_leaf_entries(store, res.root_kuri, "/projects/", workers=workers))
        assert parallel == serial, f"workers={workers} disagreed with the serial walk"


def test_pmap_preserves_input_order(tmp_path):
    """Results in input order is what lets `zip(entries, blobs)` in `read_subtree` be correct. A pool
    that returned completion order would pair every record with another record's path."""
    from mnem_core.navigate import pmap
    import time
    items = list(range(12))
    # slowest first: completion order would be the exact REVERSE of input order
    assert pmap(lambda i: (time.sleep((12 - i) * 0.002), i)[1], items, workers=8) == items


def test_subtree_read_actually_overlaps_its_round_trips(tmp_path):
    """The claim in the docstring, measured. Serial-by-construction reads peak at one in-flight get."""
    from mnem_core.navigate import subtree_leaf_entries
    inner = ContentStore(LocalDirBackend(tmp_path))
    res = cascade([Leaf(f"/projects/{i:02d}/{i:02d}/p{i}.yobj", K["aa"]) for i in range(6)], inner)

    serial = ConcurrencyStore(inner)
    subtree_leaf_entries(serial, res.root_kuri, "/projects/", workers=1)
    assert serial.peak == 1, "workers=1 must be the plain serial read"

    par = ConcurrencyStore(inner)
    subtree_leaf_entries(par, res.root_kuri, "/projects/", workers=8)
    assert par.peak > 1, "the level-parallel read never overlapped a single get"
    assert par.gets == serial.gets, "parallelism must not change how MANY reads happen, only when"


def test_subtree_leaf_entries_on_an_absent_folder_is_empty_not_an_error(tmp_path):
    from mnem_core.navigate import subtree_leaf_entries
    store, res = _sharded(tmp_path)
    assert subtree_leaf_entries(store, res.root_kuri, "/book_registrations/") == []
