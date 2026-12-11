"""Follow-up (b): TreeBook.resolve resolves a LEAF from the in-memory leaf map (the tree's own index)
instead of walking the store O(depth). Proven equivalent, and proven to NOT walk for a leaf path."""
from mnem_core import navigate
from mnem_core.archiver import Archiver
from mnem_core.store import ContentStore, LocalDirBackend
from mnem_core.treebook import TreeBook

KEY = b"k" * 32


class FakeMnembook:
    def __init__(self):
        self.arikuris = {}

    def add_arikuri(self, kuri, channel_id, *, signer, **_):
        self.arikuris.setdefault(channel_id, []).append(kuri)

    def list_arikuris(self, channel_id):
        return list(self.arikuris.get(channel_id, []))


def _book(tmp_path):
    return TreeBook(Archiver(ContentStore(LocalDirBackend(tmp_path)), FakeMnembook()),
                    channel_id=1, book_uuid="BK")


def test_resolve_leaf_uses_the_in_memory_map_not_a_walk(tmp_path, monkeypatch):
    book = _book(tmp_path)
    kuri = book.file("/docs/a.txt", b"hello", key=KEY, signer="s")
    # the leaf map returns the SAME kuri a store walk would — and does it without walking
    assert book.resolve("/docs/a.txt") == kuri
    monkeypatch.setattr(navigate, "resolve",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("walked the store")))
    assert book.resolve("/docs/a.txt") == kuri                # no walk: served from _leaves
    assert book.retrieve("/docs/a.txt", key=KEY) == b"hello"  # retrieve rides resolve → no walk either


def test_resolve_equivalent_to_the_walk_across_reload(tmp_path):
    book = _book(tmp_path)
    book.file("/a.txt", b"one", key=KEY, signer="s")
    book.file("/deep/nested/b.txt", b"two", key=KEY, signer="s")
    root = book.root_kuri
    # the in-memory fast path agrees with an independent store walk for every leaf
    for path in ("/a.txt", "/deep/nested/b.txt"):
        assert book.resolve(path) == navigate.resolve(book.store, root, path)
    # after a fresh load (leaf map rebuilt from the walk), resolution still matches
    reloaded = _book(tmp_path)
    reloaded.load(root)
    for path in ("/a.txt", "/deep/nested/b.txt"):
        assert reloaded.resolve(path) == navigate.resolve(book.store, root, path)


def test_resolve_folder_path_still_walks(tmp_path):
    book = _book(tmp_path)
    book.file("/docs/a.txt", b"hello", key=KEY, signer="s")
    # a folder path is not in the leaf map, so it falls back to the walk and yields the folder's kuri
    assert book.resolve("/docs") == navigate.resolve(book.store, book.root_kuri, "/docs")
