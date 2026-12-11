"""kilai: the Merkle tree diff — the change set between any two roots is a pure function of the two
trees, computed O(changed) by pruning on equal kuris (an unchanged subtree is never even read), with
renames as a report-only content-pairing post-pass (the stored vocabulary stays added|modified|removed)."""
import json

import pytest

from mnem_core.cascade import Leaf, cascade
from mnem_core.files import ypath_for
from mnem_core.store import ContentStore, LocalDirBackend
from mnem_core.treediff import content_kuri, diff_trees


@pytest.fixture()
def store(tmp_path):
    return ContentStore(LocalDirBackend(tmp_path))


def _tree(store, files: dict):
    """Cascade a {path: bytes} map into a tree; returns (root_kuri, folder_kuris)."""
    leaves = [Leaf(path=p, kuri=store.put(data), size=len(data)) for p, data in sorted(files.items())]
    result = cascade(leaves, store)
    return result.root_kuri, result.folder_kuris


def test_identical_roots_diff_empty(store):
    root, _ = _tree(store, {"/a.txt": b"one", "/docs/b.txt": b"two"})
    assert diff_trees(store, root, root) == []


def test_added_removed_modified(store):
    base, _ = _tree(store, {"/a.txt": b"one", "/docs/b.txt": b"two"})
    new, _ = _tree(store, {"/a.txt": b"one CHANGED", "/photos/c.jpg": b"three!"})
    by_path = {c.path: c for c in diff_trees(store, base, new)}
    assert set(by_path) == {"/a.txt", "/docs/b.txt", "/photos/c.jpg"}

    a = by_path["/a.txt"]                      # same path, different bytes
    assert a.change == "modified" and a.from_kuri != a.to_kuri
    assert a.size_delta == len(b"one CHANGED") - len(b"one")

    gone = by_path["/docs/b.txt"]              # only in the from-tree
    assert gone.change == "removed" and gone.to_kuri is None and gone.size_delta == -len(b"two")

    born = by_path["/photos/c.jpg"]            # only in the to-tree
    assert born.change == "added" and born.from_kuri is None and born.size_delta == len(b"three!")


def test_first_commit_shape_diffs_from_empty_tree(store):
    empty, _ = _tree(store, {})
    root, _ = _tree(store, {"/a.txt": b"one"})
    (only,) = diff_trees(store, empty, root)
    assert (only.path, only.change) == ("/a.txt", "added")


class _CountingStore:
    """Counts get()s so the Merkle prune is provable, not just believed."""

    def __init__(self, inner):
        self.inner, self.gets = inner, []

    def get(self, kuri):
        self.gets.append(kuri)
        return self.inner.get(kuri)

    def put(self, data):
        return self.inner.put(data)


def test_merkle_prune_never_reads_unchanged_subtrees(store):
    big = {f"/big/f{i}.txt": f"payload {i}".encode() for i in range(20)}
    base, base_folders = _tree(store, {**big, "/docs/x.txt": b"v1"})
    new, _ = _tree(store, {**big, "/docs/x.txt": b"v2"})

    counting = _CountingStore(store)
    (only,) = diff_trees(counting, base, new)
    assert (only.path, only.change) == ("/docs/x.txt", "modified")
    # the untouched /big subtree keeps its exact kuri on both sides → its folder yObj is never read
    assert base_folders["/big"] not in counting.gets


def test_rename_pairs_removed_and_added_by_content(store):
    base, _ = _tree(store, {"/a/old.txt": b"same bytes", "/keep.txt": b"k"})
    new, _ = _tree(store, {"/b/new.txt": b"same bytes", "/keep.txt": b"k"})
    (only,) = diff_trees(store, base, new)
    assert only.change == "renamed"
    assert (only.from_path, only.path) == ("/a/old.txt", "/b/new.txt")
    assert only.from_kuri == only.to_kuri            # raw leaves: identical bytes, identical kuri
    # renames are report-only: the raw vocabulary is still there when asked for
    kinds = {c.change for c in diff_trees(store, base, new, detect_renames=False)}
    assert kinds == {"added", "removed"}


def test_moved_AND_edited_is_not_a_rename(store):
    base, _ = _tree(store, {"/a/old.txt": b"version one"})
    new, _ = _tree(store, {"/b/new.txt": b"version two"})
    kinds = {c.change for c in diff_trees(store, base, new)}
    assert kinds == {"added", "removed"}             # different content: no pairing


def test_folder_leaf_swap_emits_full_subtree(store):
    base, _ = _tree(store, {"/x/a.txt": b"one", "/x/b.txt": b"two"})
    new, _ = _tree(store, {"/x": b"now x is a file"})
    by = {(c.path, c.change) for c in diff_trees(store, base, new, detect_renames=False)}
    assert by == {("/x/a.txt", "removed"), ("/x/b.txt", "removed"), ("/x", "added")}


def test_content_kuri_follows_source_ypath(store):
    """An ingested leaf's identity is its sealed bytes' kuri (source.ypath), so a re-filed copy of
    the same content under a new label still pairs as a rename."""
    bytes_kuri = store.put(b"the actual sealed payload")
    leaf_a = store.put(json.dumps({"label": "/a.txt", "source": {"ypath": ypath_for("bookX", bytes_kuri)}}).encode())
    leaf_b = store.put(json.dumps({"label": "/b.txt", "source": {"ypath": ypath_for("bookX", bytes_kuri)}}).encode())
    assert leaf_a != leaf_b                                  # different yObjs (labels differ)...
    assert content_kuri(store, leaf_a) == content_kuri(store, leaf_b) == bytes_kuri  # ...same content

    base = cascade([Leaf(path="/a.txt", kuri=leaf_a, size=9)], store).root_kuri
    new = cascade([Leaf(path="/b.txt", kuri=leaf_b, size=9)], store).root_kuri
    (only,) = diff_trees(store, base, new)
    assert only.change == "renamed" and only.from_path == "/a.txt" and only.path == "/b.txt"
