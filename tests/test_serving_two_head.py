"""Follow-up (a): ContentServer.serve/resolve head selection — serving (freshest) vs finalized
(GRANDPA-anchored). A finalized read never serves a commit the chain could still revoke; it resolves
against the index's two-head `anchored_root_kuri`, falling back to serving when the index is single-head."""
import pytest

from mnem_core.cascade import Leaf, cascade
from mnem_core.serving import ContentServer, NotFound
from mnem_core.store import ContentStore, LocalDirBackend


class TwoHeadIndex:
    """A serving PathIndex WITH the two-head `book_heads` record — models the checkpointing Repository.

    Faithful to the real `Repository.book_heads` (`dict(row) if row else None`): a heads ROW exists as soon
    as a SERVING head is recorded (at ingest), so `book_heads` returns a POPULATED dict — with
    `anchored_root_kuri=None` — throughout the pre-finality window. It returns None ONLY when the book has no
    row at all. (The earlier fake returned None whenever nothing was finalized, which collapsed the
    'not-yet-finalized' case into 'single-head index' and hid the fallback bug this models.)"""

    def __init__(self, *, serving_leaf, anchored_root):
        self._serving_leaf = serving_leaf          # (book,path)->kuri at the serving head
        self._anchored_root = anchored_root         # book->finalized root_kuri (absent = not yet finalized)

    def kuri_for(self, book_uuid, path):
        return self._serving_leaf.get((book_uuid, path.strip("/")))

    def book_heads(self, book_uuid):
        has_row = book_uuid in self._anchored_root or any(b == book_uuid for b, _p in self._serving_leaf)
        if not has_row:
            return None                             # no row at all → the book is unknown to the index
        return {"anchored_root_kuri": self._anchored_root.get(book_uuid), "serving_root_kuri": "serving-root"}


class SingleHeadIndex:
    """A serving PathIndex with NO two-head record (a tree-backed index) — one head only."""

    def __init__(self, mapping):
        self._mapping = mapping

    def kuri_for(self, book_uuid, path):
        return self._mapping.get((book_uuid, path.strip("/")))


def _tree(store, path, data):
    """Cascade a one-leaf tree holding `data` at `path`; return (root_kuri, leaf_kuri)."""
    leaf_kuri = store.put(data)
    result = cascade([Leaf(path=path, kuri=leaf_kuri, ytype="/ytypes/document/", size=len(data))], store)
    return result.root_kuri, leaf_kuri


def test_finalized_serves_the_anchored_root_not_the_pending_tail(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    old_root, old_leaf = _tree(store, "/doc.txt", b"FINALIZED")     # the anchored (finalized) version
    new_root, new_leaf = _tree(store, "/doc.txt", b"PENDING")        # the freshest ingested version
    index = TwoHeadIndex(serving_leaf={("BK", "doc.txt"): new_leaf},
                         anchored_root={"BK": old_root})
    s = ContentServer(store, index)

    assert s.serve("BK", "doc.txt") == b"PENDING"                     # default: serving head (freshest)
    assert s.serve("BK", "doc.txt", head="serving") == b"PENDING"
    assert s.serve("BK", "doc.txt", head="finalized") == b"FINALIZED" # safe read: the anchored root
    assert s.resolve("BK", "doc.txt", head="finalized") == old_leaf   # resolves to the anchored leaf kuri


def test_finalized_does_not_fall_back_to_serving_before_finality(tmp_path):
    # THE REGRESSION: a two-head index with a serving head but NO anchored root yet (the normal
    # pre-finality window). book_heads returns a populated dict with anchored_root_kuri=None (as the real
    # Repository does), so a finalized read must NOT silently serve the revocable serving root — it raises
    # NotFound. The old code conflated this with a single-head index and served the PENDING bytes.
    store = ContentStore(LocalDirBackend(tmp_path))
    _root, leaf = _tree(store, "/doc.txt", b"PENDING")
    index = TwoHeadIndex(serving_leaf={("BK", "doc.txt"): leaf}, anchored_root={})  # serving set, none final
    s = ContentServer(store, index)
    assert s.serve("BK", "doc.txt", head="serving") == b"PENDING"     # serving head still resolves
    with pytest.raises(NotFound):                                     # finalized must NOT fall back to it
        s.serve("BK", "doc.txt", head="finalized")


def test_finalized_falls_back_to_serving_when_index_is_single_head(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    _root, leaf = _tree(store, "/doc.txt", b"ONLY")
    s = ContentServer(store, SingleHeadIndex({("BK", "doc.txt"): leaf}))
    # no book_heads on the index → anchored == serving; finalized transparently reads the serving head
    assert s.serve("BK", "doc.txt", head="finalized") == b"ONLY"
    assert s.serve("BK", "doc.txt", head="serving") == b"ONLY"


def test_finalized_missing_path_is_not_found(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    old_root, _leaf = _tree(store, "/doc.txt", b"X")
    s = ContentServer(store, TwoHeadIndex(serving_leaf={}, anchored_root={"BK": old_root}))
    with pytest.raises(NotFound):
        s.resolve("BK", "absent.txt", head="finalized")


def test_pinned_kuri_and_files_path_are_head_independent(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    old_root, _leaf = _tree(store, "/doc.txt", b"X")
    s = ContentServer(store, TwoHeadIndex(serving_leaf={}, anchored_root={"BK": old_root}))
    kuri = "blake3://" + "a" * 64
    assert s.resolve("BK", kuri, head="finalized") == kuri            # a pinned kuri names its bytes
    files_path = f"files/blake3/aa/bb/{'a' * 64}.ydata"
    assert s.resolve("BK", files_path, head="finalized").startswith("blake3://")  # parsed from the path


def test_unknown_head_is_rejected(tmp_path):
    store = ContentStore(LocalDirBackend(tmp_path))
    s = ContentServer(store, SingleHeadIndex({}))
    with pytest.raises(ValueError, match="unknown head"):
        s.resolve("BK", "doc.txt", head="best")
