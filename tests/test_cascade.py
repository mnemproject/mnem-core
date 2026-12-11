"""Slice T2: the cascade — assemble a content tree from leaf paths→kuris and roll it up to a single
root_kuri, storing each folder yObj content-addressed. Verifies the Merkle properties end to end:
a leaf change moves the root_kuri, an unchanged sibling subtree keeps its exact kuri."""
import pytest

from mnem_core.cascade import Leaf, cascade, folder_yobj_path
from mnem_core.store import ContentStore, LocalDirBackend
from mnem_core.tree import canonical_json, yobj_kuri

K = {c: "blake3://" + c * 32 for c in ("aa", "bb", "cc", "dd")}


def _store(tmp_path):
    return ContentStore(LocalDirBackend(tmp_path))  # blake3 default hasher


def test_single_root_file(tmp_path):
    store = _store(tmp_path)
    res = cascade([Leaf("/a.txt", K["aa"])], store)
    assert res.root_kuri.startswith("blake3://")
    assert set(res.folder_kuris) == {"/"}
    root = canonical_json  # noqa: F841 (readability)
    # the stored root yObj lists the one file with its kuri
    import json
    root_yobj = json.loads(store.get(res.root_kuri).decode("utf-8"))
    assert [i["yobj_label"] for i in root_yobj["items"]] == ["/a.txt"]
    assert root_yobj["items"][0]["kuri"] == K["aa"]


def test_nested_folders_build_the_tree(tmp_path):
    store = _store(tmp_path)
    res = cascade([
        Leaf("/photos/a.jpg", K["aa"]),
        Leaf("/photos/b.jpg", K["bb"]),
        Leaf("/notes.txt", K["cc"]),
    ], store)
    assert set(res.folder_kuris) == {"/", "/photos"}
    import json
    root = json.loads(store.get(res.folder_kuris["/"]).decode("utf-8"))
    labels = {i["yobj_label"]: i for i in root["items"]}
    # root holds the subfolder /photos (carrying its kuri) and the file /notes.txt
    assert labels["/photos"]["ytype"] == "/ytypes/list/"
    assert labels["/photos"]["kuri"] == res.folder_kuris["/photos"]
    assert labels["/photos"]["yobj"] == folder_yobj_path("/photos")
    assert labels["/notes.txt"]["kuri"] == K["cc"]
    photos = json.loads(store.get(res.folder_kuris["/photos"]).decode("utf-8"))
    assert sorted(i["yobj_label"] for i in photos["items"]) == ["/photos/a.jpg", "/photos/b.jpg"]


def test_folder_kuri_equals_yobj_kuri_of_stored_yobj(tmp_path):
    store = _store(tmp_path)
    res = cascade([Leaf("/photos/a.jpg", K["aa"])], store)
    import json
    photos_yobj = json.loads(store.get(res.folder_kuris["/photos"]).decode("utf-8"))
    assert yobj_kuri(photos_yobj) == res.folder_kuris["/photos"]  # store-address == content hash


def test_deterministic(tmp_path):
    leaves = [Leaf("/photos/a.jpg", K["aa"]), Leaf("/notes.txt", K["cc"])]
    assert cascade(leaves, _store(tmp_path / "1")).root_kuri == cascade(leaves, _store(tmp_path / "2")).root_kuri


def test_leaf_change_cascades_to_root(tmp_path):
    base = cascade([Leaf("/photos/a.jpg", K["aa"]), Leaf("/notes.txt", K["cc"])], _store(tmp_path / "1"))
    moved = cascade([Leaf("/photos/a.jpg", K["dd"]), Leaf("/notes.txt", K["cc"])], _store(tmp_path / "2"))
    assert moved.root_kuri != base.root_kuri               # root moved
    assert moved.folder_kuris["/photos"] != base.folder_kuris["/photos"]  # and the changed folder


def test_unrelated_subtree_kuri_is_stable(tmp_path):
    # Merkle locality: editing /photos must NOT change a sibling /docs folder's kuri
    leaves_a = [Leaf("/photos/a.jpg", K["aa"]), Leaf("/docs/x.txt", K["cc"])]
    leaves_b = [Leaf("/photos/a.jpg", K["dd"]), Leaf("/docs/x.txt", K["cc"])]
    a = cascade(leaves_a, _store(tmp_path / "1"))
    b = cascade(leaves_b, _store(tmp_path / "2"))
    assert a.folder_kuris["/docs"] == b.folder_kuris["/docs"]  # sibling untouched
    assert a.folder_kuris["/photos"] != b.folder_kuris["/photos"]
    assert a.root_kuri != b.root_kuri


def test_path_normalization(tmp_path):
    # leading/trailing slashes normalize to the same tree
    assert cascade([Leaf("photos/a.jpg", K["aa"])], _store(tmp_path / "1")).root_kuri == \
           cascade([Leaf("/photos/a.jpg/", K["aa"])], _store(tmp_path / "2")).root_kuri


class _CountingStore:
    """Wraps a ContentStore counting the folder bytes actually (re)written — so a test can prove the
    incremental cascade SKIPS store.put for unchanged folders while staying byte-identical."""

    def __init__(self, inner):
        self.inner, self.puts = inner, []

    def put(self, data, *, shared=False):
        k = self.inner.put(data, shared=shared)
        self.puts.append(k)
        return k

    def get(self, k):
        return self.inner.get(k)

    def has(self, k):
        return self.inner.has(k)


def test_incremental_cascade_is_byte_identical_and_skips_unchanged(tmp_path):
    # spec §11: cascade(prev=...) must produce the SAME root_kuri + folder_kuris as a full build,
    # while re-putting only the folders on the changed path (/photos, /) — not the sibling /docs.
    store = _CountingStore(_store(tmp_path / "s"))
    base_leaves = [Leaf("/photos/a.jpg", K["aa"]), Leaf("/docs/x.txt", K["cc"])]
    base = cascade(base_leaves, store)                       # full build (prev=None)
    docs_kuri = base.folder_kuris["/docs"]

    store.puts.clear()
    changed = [Leaf("/photos/a.jpg", K["dd"]), Leaf("/docs/x.txt", K["cc"])]   # only /photos changed
    inc = cascade(changed, store, prev=base.folder_kuris)
    full = cascade(changed, _store(tmp_path / "oracle"))     # independent full build = the oracle

    assert inc.root_kuri == full.root_kuri                   # byte-identical root
    assert inc.folder_kuris == full.folder_kuris             # byte-identical every folder
    assert docs_kuri not in store.puts                       # the unchanged sibling was NOT re-put
    assert inc.folder_kuris["/docs"] == docs_kuri            # ...and its kuri is reused verbatim
    assert set(store.puts) == {inc.root_kuri, inc.folder_kuris["/photos"]}  # only the changed path


def test_walk_folder_kuris_matches_cascade(tmp_path):
    from mnem_core import navigate
    store = _store(tmp_path)
    res = cascade([Leaf("/photos/a.jpg", K["aa"]), Leaf("/photos/deep/b.jpg", K["bb"]),
                   Leaf("/notes.txt", K["cc"])], store)
    assert navigate.walk_folder_kuris(store, res.root_kuri) == res.folder_kuris  # verbatim == cascade


def test_walk_tree_entries_covers_folders_and_leaves(tmp_path):
    from mnem_core import navigate
    store = _store(tmp_path)
    res = cascade([Leaf("/photos/a.jpg", K["aa"]), Leaf("/notes.txt", K["cc"])], store)
    entries = list(navigate.walk_tree_entries(store, res.root_kuri))
    folders = {p: k for kind, p, k, _t, _s in entries if kind == "folder"}
    leaves = {p: k for kind, p, k, _t, _s in entries if kind == "leaf"}
    assert folders == res.folder_kuris                       # folders (incl. "/") verbatim
    assert leaves == {"/photos/a.jpg": K["aa"], "/notes.txt": K["cc"]}


# --- cascade_delta: incremental commit — touch only changed paths, carry siblings, no orphan ----------
from mnem_core.cascade import cascade_delta          # noqa: E402
from mnem_core import navigate                        # noqa: E402

_BASE = [
    Leaf("/events/e/checkins/f2/c1.yobj", K["aa"]),
    Leaf("/events/e/checkins/f2/c2.yobj", K["bb"]),   # sibling of c1 in the SAME shard
    Leaf("/events/e/checkins/a3/c3.yobj", K["cc"]),   # a DIFFERENT shard (untouched)
    Leaf("/events/e/event.yobj", K["dd"]),            # sibling of checkins/ (untouched)
    Leaf("/actants/x.yobj", K["aa"]),                 # a whole untouched top-level subtree
]


def _full(tmp, leaves):
    return cascade(leaves, _store(tmp))


def test_cascade_delta_modify_equals_full_and_carries_siblings(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    delta = cascade_delta(base.root_kuri, store, changed=[Leaf("/events/e/checkins/f2/c1.yobj", K["dd"])])
    final = [Leaf("/events/e/checkins/f2/c1.yobj", K["dd"])] + _BASE[1:]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri     # byte-identical Merkle root
    assert delta.root_kuri != base.root_kuri
    # touched shard moved; untouched subtrees carried VERBATIM (resolved from the NEW root — not orphaned)
    assert navigate.resolve(store, delta.root_kuri, "/events/e/checkins/f2/c1.yobj") == K["dd"]  # updated
    assert navigate.resolve(store, delta.root_kuri, "/events/e/checkins/f2/c2.yobj") == K["bb"]  # sibling kept
    assert navigate.resolve(store, delta.root_kuri, "/events/e/checkins/a3/c3.yobj") == K["cc"]  # other shard kept
    assert navigate.resolve(store, delta.root_kuri, "/actants/x.yobj") == K["aa"]                # subtree kept
    assert navigate.resolve(store, delta.root_kuri, "/events/e/event.yobj") == K["dd"]           # sibling kept
    # the untouched shard is NOT rebuilt (absent from the delta's folder_kuris) yet still reachable at its
    # ORIGINAL kuri from the new root — carried, not orphaned, not re-walked
    assert "/events/e/checkins/a3" not in delta.folder_kuris
    assert navigate.resolve(store, delta.root_kuri, "/events/e/checkins/a3") == base.folder_kuris["/events/e/checkins/a3"]


def test_cascade_delta_add_new_shard(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    delta = cascade_delta(base.root_kuri, store, changed=[Leaf("/events/e/checkins/9f/c9.yobj", K["bb"])])
    final = _BASE + [Leaf("/events/e/checkins/9f/c9.yobj", K["bb"])]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri
    assert navigate.resolve(store, delta.root_kuri, "/events/e/checkins/9f/c9.yobj") == K["bb"]   # new shard
    assert navigate.resolve(store, delta.root_kuri, "/events/e/checkins/f2/c1.yobj") == K["aa"]   # old shards kept


def test_cascade_delta_remove(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    delta = cascade_delta(base.root_kuri, store, removed=["/events/e/checkins/f2/c2.yobj"])
    final = [l for l in _BASE if l.path != "/events/e/checkins/f2/c2.yobj"]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri
    assert navigate.resolve(store, delta.root_kuri, "/events/e/checkins/f2/c1.yobj") == K["aa"]   # sibling kept
    with pytest.raises(navigate.NotInTree):
        navigate.resolve(store, delta.root_kuri, "/events/e/checkins/f2/c2.yobj")                 # gone


def test_cascade_delta_multi_change_one_pass(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    delta = cascade_delta(base.root_kuri, store, changed=[
        Leaf("/events/e/checkins/f2/c1.yobj", K["dd"]),
        Leaf("/events/e/checkins/a3/c3.yobj", K["dd"]),   # a different shard, same commit
    ], removed=["/actants/x.yobj"])
    final = [Leaf("/events/e/checkins/f2/c1.yobj", K["dd"]),
             Leaf("/events/e/checkins/f2/c2.yobj", K["bb"]),
             Leaf("/events/e/checkins/a3/c3.yobj", K["dd"]),
             Leaf("/events/e/event.yobj", K["dd"])]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri


# --- size_delta: the STAT rides the same carry-over — prev_total + delta, never sum the unchanged --------
_SIZED = [
    Leaf("/events/e/checkins/f2/c1.yobj", K["aa"], size=100),
    Leaf("/events/e/checkins/f2/c2.yobj", K["bb"], size=200),
    Leaf("/events/e/checkins/a3/c3.yobj", K["cc"], size=300),   # untouched shard
    Leaf("/actants/x.yobj", K["aa"], size=50),                  # untouched subtree
]


def _prev_total(leaves):
    return sum(l.size for l in leaves)                          # what a full cascade + Σleaf.size reports


def _assert_stat(base_leaves, delta, final_leaves):
    # the whole contract: carrying the prior total + the delta == the absolute total of the resulting tree,
    # WITHOUT ever summing the unchanged leaves
    assert _prev_total(base_leaves) + delta.size_delta == _prev_total(final_leaves)


def test_cascade_delta_size_replace(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_SIZED, store)
    delta = cascade_delta(base.root_kuri, store,
                          changed=[Leaf("/events/e/checkins/f2/c1.yobj", K["dd"], size=175)])  # 100 → 175
    assert delta.size_delta == 75
    _assert_stat(_SIZED, delta, [Leaf("/events/e/checkins/f2/c1.yobj", K["dd"], size=175)] + _SIZED[1:])


def test_cascade_delta_size_add_new(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_SIZED, store)
    delta = cascade_delta(base.root_kuri, store,
                          changed=[Leaf("/events/e/checkins/9f/c9.yobj", K["bb"], size=42)])  # net-new leaf
    assert delta.size_delta == 42
    _assert_stat(_SIZED, delta, _SIZED + [Leaf("/events/e/checkins/9f/c9.yobj", K["bb"], size=42)])


def test_cascade_delta_size_remove(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_SIZED, store)
    delta = cascade_delta(base.root_kuri, store, removed=["/events/e/checkins/f2/c2.yobj"])  # −200
    assert delta.size_delta == -200
    _assert_stat(_SIZED, delta, [l for l in _SIZED if l.path != "/events/e/checkins/f2/c2.yobj"])


def test_cascade_delta_size_multi(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade(_SIZED, store)
    delta = cascade_delta(base.root_kuri, store,
                          changed=[Leaf("/events/e/checkins/f2/c1.yobj", K["dd"], size=150),   # 100 → 150 (+50)
                                   Leaf("/events/e/checkins/9f/c9.yobj", K["dd"], size=10)],    # net-new (+10)
                          removed=["/actants/x.yobj"])                                          # −50
    assert delta.size_delta == 50 + 10 - 50
    final = [Leaf("/events/e/checkins/f2/c1.yobj", K["dd"], size=150)] + _SIZED[1:3] + \
            [Leaf("/events/e/checkins/9f/c9.yobj", K["dd"], size=10)]
    _assert_stat(_SIZED, delta, final)


def test_cascade_delta_size_full_cascade_reports_zero(tmp_path):
    # a full cascade computes the ABSOLUTE total, not a delta — its size_delta stays 0 (contract boundary)
    assert cascade(_SIZED, _store(tmp_path)).size_delta == 0


# --- cascade_delta: edge semantics + read cost — the audit's §3 pins (session-commit audit) -----------
from mnem_core.tree import Entry, build_list_yobj    # noqa: E402


class _GetCountingStore:
    """Counts store.get calls — proves the delta reads each touched folder exactly ONCE (one walk
    down from the root), not a per-folder re-descent (which cost (d+1)(d+2)/2 gets for one leaf)."""

    def __init__(self, inner):
        self.inner, self.gets = inner, 0

    def put(self, data, *, shared=False):
        return self.inner.put(data, shared=shared)

    def get(self, k):
        self.gets += 1
        return self.inner.get(k)

    def has(self, k):
        return self.inner.has(k)


def test_cascade_delta_reads_each_touched_folder_once(tmp_path):
    # one changed leaf 4 folders deep touches 5 folders (/ + 4 ancestors) → exactly 5 gets.
    # (The pre-fix per-folder resolve-from-root shape cost 15 here.)
    store = _GetCountingStore(_store(tmp_path / "s"))
    base = cascade([Leaf("/d1/d2/d3/d4/leaf.txt", K["aa"]), Leaf("/other.txt", K["bb"])], store)
    store.gets = 0
    delta = cascade_delta(base.root_kuri, store, changed=[Leaf("/d1/d2/d3/d4/leaf.txt", K["dd"])])
    assert store.gets == 5
    final = [Leaf("/d1/d2/d3/d4/leaf.txt", K["dd"]), Leaf("/other.txt", K["bb"])]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri


def test_cascade_delta_add_beneath_existing_file_is_refused(tmp_path):
    # a changed path THROUGH an existing FILE leaf is a path collision — refused loudly. (Before the
    # fix this crashed with an uncaught ContentError when the leaf blob was absent, and silently
    # shadowed the leaf with a duplicate-label folder when it was resident.)
    store = _store(tmp_path / "s")
    base = cascade([Leaf("/a", K["aa"]), Leaf("/z.txt", K["bb"])], store)
    with pytest.raises(ValueError, match="path collision at '/a'"):
        cascade_delta(base.root_kuri, store, changed=[Leaf("/a/b.txt", K["cc"])])


def test_cascade_delta_remove_file_then_add_beneath_is_a_replace(tmp_path):
    # the SAME changeset removing the blocking file frees the path — one writer's legitimate replace
    store = _store(tmp_path / "s")
    base = cascade([Leaf("/a", K["aa"]), Leaf("/z.txt", K["bb"])], store)
    delta = cascade_delta(base.root_kuri, store, changed=[Leaf("/a/b.txt", K["cc"])], removed=["/a"])
    final = [Leaf("/a/b.txt", K["cc"]), Leaf("/z.txt", K["bb"])]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri


def test_cascade_delta_leaf_at_surviving_folder_path_is_refused(tmp_path):
    store = _store(tmp_path / "s")
    base = cascade([Leaf("/a/x.txt", K["aa"]), Leaf("/z.txt", K["bb"])], store)
    with pytest.raises(ValueError, match="path collision at '/a'"):
        cascade_delta(base.root_kuri, store, changed=[Leaf("/a", K["cc"])])


def test_cascade_delta_leaf_at_emptied_folder_path_lands(tmp_path):
    # emptying the folder in the SAME changeset frees its path for a leaf (oracle-consistent)
    store = _store(tmp_path / "s")
    base = cascade([Leaf("/a/x.txt", K["aa"]), Leaf("/z.txt", K["bb"])], store)
    delta = cascade_delta(base.root_kuri, store, changed=[Leaf("/a", K["cc"])], removed=["/a/x.txt"])
    final = [Leaf("/a", K["cc"]), Leaf("/z.txt", K["bb"])]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri


def test_cascade_delta_folder_remove_is_refused_not_silent(tmp_path):
    # remove is leaf-oriented (the TreeBook.apply_leaves contract): a folder path raises instead of
    # silently retaining the whole subtree (the audit's silent-data-retention trap)
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    with pytest.raises(ValueError, match="removing a folder path is unsupported"):
        cascade_delta(base.root_kuri, store, removed=["/events/e/checkins/f2"])
    # …while a NONEXISTENT path stays a converged no-op (both writers deleted it)
    delta = cascade_delta(base.root_kuri, store, removed=["/events/e/checkins/f2/ghost.yobj"])
    assert delta.root_kuri == base.root_kuri


def test_cascade_delta_removed_wins_over_changed_on_one_path(tmp_path):
    # a path in BOTH changed and removed: the equivalence oracle's leaf set drops it — removed wins
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    p = "/events/e/checkins/f2/c1.yobj"
    delta = cascade_delta(base.root_kuri, store, changed=[Leaf(p, K["dd"], size=500)], removed=[p])
    final = [l for l in _BASE if l.path != p]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri
    assert delta.size_delta == 0                            # only the OLD bytes left (size 0 in _BASE)


def test_cascade_delta_duplicate_changed_leaves_last_wins(tmp_path):
    # duplicate changed leaves at one path are path-keyed (last wins) — like TreeBook._leaves; a raw
    # full cascade over a duplicate-bearing ITERABLE would emit both (no real caller can produce one)
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    p = "/events/e/checkins/f2/c1.yobj"
    delta = cascade_delta(base.root_kuri, store, changed=[Leaf(p, K["cc"]), Leaf(p, K["dd"])])
    final = [Leaf(p, K["dd"])] + _BASE[1:]
    assert delta.root_kuri == _full(tmp_path / "f", final).root_kuri


def test_cascade_delta_reports_prior_kuris_and_pruned(tmp_path):
    # the commit-wiring surface: every touched folder's PRIOR kuri (None = didn't exist) + the pruned
    # set ride the result — the `changed`/removed-folder diff needs no extra walk
    store = _store(tmp_path / "s")
    base = cascade(_BASE, store)
    delta = cascade_delta(base.root_kuri, store,
                          changed=[Leaf("/events/e/checkins/9f/c9.yobj", K["bb"])],   # fresh shard
                          removed=["/events/e/checkins/a3/c3.yobj"])                  # empties a3 → prune
    assert delta.prior_folder_kuris["/"] == base.root_kuri
    assert delta.prior_folder_kuris["/events/e/checkins"] == base.folder_kuris["/events/e/checkins"]
    assert delta.prior_folder_kuris["/events/e/checkins/9f"] is None                  # brand-new shard
    assert delta.prior_folder_kuris["/events/e/checkins/a3"] == base.folder_kuris["/events/e/checkins/a3"]
    assert delta.pruned == {"/events/e/checkins/a3"}
    assert "/events/e/checkins/a3" not in delta.folder_kuris
    # a full cascade keeps the fields empty (contract boundary, like size_delta)
    full = cascade(_BASE, _store(tmp_path / "f"))
    assert full.prior_folder_kuris == {} and full.pruned == set()


def test_cascade_delta_pre_size_tree_diverges_from_full_KNOWN_LIMIT(tmp_path):
    # §3.1 (audit, 3-lens confirmed): a tree whose folder yObjs predate the `size` field (591cac2)
    # carries UNTOUCHED folders VERBATIM (size-less bytes) while a full re-cascade rewrites them with
    # size:0 → the roots diverge. Live books all post-date the field (probe 2026-07-10: chain
    # regenesised 2026-07-05, NO_BOOK_AT_RISK).
    #
    # **WHAT CHANGED, AND WHY THIS IS STILL DELIBERATE.** `Stack._delta_safe` used to avoid this
    # divergence by walking the WHOLE book before every commit and sending any book with a legacy
    # folder ANYWHERE down the full path — 194 round trips and 94s of a 134s commit on a live book.
    # The check now lives where `size` is consumed: a TOUCHED legacy folder refuses
    # (`test_cascade_delta_REFUSES_a_touched_folder_written_before_size`) and takes the full path. An
    # UNTOUCHED one is carried by kuri, and a full re-cascade would REWRITE it — changing bytes nobody
    # touched, which is what the delta exists not to do. So `/photos` below is post-size and touched,
    # `/docs` is pre-size and untouched, and the divergence this pins is the one we choose to keep.
    store = _store(tmp_path / "s")
    docs = build_list_yobj("/docs", [Entry(name="c_txt", ytype="/ytypes/document/", yobj="/docs/c.txt",
                                           kuri=K["cc"], label="/docs/c.txt", size=None)])   # size-less
    photos = build_list_yobj("/photos", [Entry(name="b_jpg", ytype="/ytypes/document/",
                                               yobj="/photos/b.jpg", kuri=K["bb"],
                                               label="/photos/b.jpg", size=1)])      # post-size, touched
    dk = store.put(canonical_json(docs).encode("utf-8"))
    pk = store.put(canonical_json(photos).encode("utf-8"))
    root = build_list_yobj("/", [
        Entry(name="docs", ytype="/ytypes/list/", yobj=folder_yobj_path("/docs"), kuri=dk, label="/docs"),
        Entry(name="photos", ytype="/ytypes/list/", yobj=folder_yobj_path("/photos"), kuri=pk, label="/photos"),
    ])
    rk = store.put(canonical_json(root).encode("utf-8"))

    delta = cascade_delta(rk, store, changed=[Leaf("/photos/b.jpg", K["dd"])])
    final = [Leaf("/photos/b.jpg", K["dd"]), Leaf("/docs/c.txt", K["cc"])]     # sizes coerce to 0
    full = _full(tmp_path / "f", final)
    assert delta.root_kuri != full.root_kuri                # the KNOWN divergence (untouched /docs kept
    #                                                         verbatim, size-less; full rewrites size:0)
    assert navigate.resolve(store, delta.root_kuri, "/docs") == dk             # carried verbatim


def test_cascade_delta_on_an_UNBORN_book_builds_the_first_tree_like_the_full_cascade(tmp_path):
    # nothing anchored yet → root_kuri is None. The first push through the O(commit) lane (a shallow
    # worktree on a book the custodian just created) reached `store.get(None)` and crashed with an
    # AttributeError — the Reading Room's very first Sign-and-store on a new project's data book.
    store = _store(tmp_path / "s")
    first = [Leaf("/pictures/a.yobj", K["aa"], size=7), Leaf("/notes/n.yobj", K["bb"], size=3)]
    delta = cascade_delta(None, store, changed=first)
    assert delta.root_kuri == _full(tmp_path / "f", first).root_kuri      # byte-identical first root
    assert navigate.resolve(store, delta.root_kuri, "/pictures/a.yobj") == K["aa"]
    assert delta.size_delta == 10                                          # every leaf is net-new
    assert delta.prior_folder_kuris["/"] is None and delta.pruned == set()
    # a remove against nothing is a converged no-op, not a crash; an empty first tree still has a root
    empty = cascade_delta(None, store, removed=["/never/there.yobj"])
    assert empty.root_kuri is not None


# --- the legacy-tree check, where `size` is consumed ----------------------------------------------
#
# `Stack._delta_safe` used to walk EVERY folder in a book before every delta commit to prove none
# predated `size` — measured live at 194 gateway round trips, 94s of a 134s commit, on a 109-folder
# book. The check now lives in `cascade_delta`, on the folders it reads. These build real legacy bytes
# (a manifest with its `size` fields stripped and re-stored under its new kuri) rather than mocking the
# reader, so they pin the property on the same bytes a restored pre-591cac2 tree would carry.

def _strip_size(store, folder_kuri):
    """Re-store `folder_kuri`'s manifest with every FILE item's `size` removed. Returns the new kuri."""
    import json

    y = json.loads(store.get(folder_kuri).decode("utf-8"))
    for item in y.get("items", []):
        if item.get("ytype") != navigate.LIST_YTYPE:
            item.pop("size", None)
    out = canonical_json(y)
    return store.put(out.encode('utf-8') if isinstance(out, str) else out)


def _repoint(store, parent_kuri, label, new_kuri):
    """Re-store `parent_kuri`'s manifest with the child at `label` pointing at `new_kuri`."""
    import json

    y = json.loads(store.get(parent_kuri).decode("utf-8"))
    for item in y["items"]:
        if item["yobj_label"] == label:
            item["kuri"] = new_kuri
    out = canonical_json(y)
    return store.put(out.encode('utf-8') if isinstance(out, str) else out)


def test_cascade_delta_REFUSES_a_touched_folder_written_before_size(tmp_path):
    """A replaced leaf's old bytes come out of its folder's manifest, and a pre-size manifest reads them
    as 0 — so replacing or removing a legacy leaf drifts the book's size total (the root itself agrees:
    carried siblings are re-emitted with `size: 0`, as a full cascade writes them). The check is
    conservative and refuses any touched legacy folder, as a `ValueError`, so `anchor_actions_delta`'s
    existing fallback takes the full path, which rewrites and repairs the tree in one commit."""
    from mnem_core.cascade import LegacyTreeError

    store = _store(tmp_path / "s")
    base = cascade([Leaf("/a.txt", K["aa"], size=3), Leaf("/b.txt", K["bb"], size=5)], store)
    legacy_root = _strip_size(store, base.root_kuri)
    assert legacy_root != base.root_kuri, "stripping size changed nothing — the fixture is void"

    with pytest.raises(LegacyTreeError) as raised:
        cascade_delta(legacy_root, store, changed=[Leaf("/a.txt", K["cc"], size=4)])
    assert isinstance(raised.value, ValueError), "the fallback catches ValueError; this must be one"


def test_cascade_delta_CARRIES_an_untouched_legacy_folder_verbatim(tmp_path):
    """**THE HALF THAT MAKES THE OLD WALK UNNECESSARY.** An untouched folder is never read, so its
    manifest cannot influence the new root — it rides along by kuri. A legacy folder elsewhere in the
    book must therefore neither refuse the delta nor be rewritten by it. Under the old gate this book
    could never take the delta path at all, because one pre-size folder ANYWHERE sent every commit
    down the O(book) route."""
    store = _store(tmp_path / "s")
    base = cascade([Leaf("/old/x.txt", K["aa"], size=2), Leaf("/new/y.txt", K["bb"], size=2)], store)
    legacy_old = _strip_size(store, base.folder_kuris["/old"])
    root = _repoint(store, base.root_kuri, "/old", legacy_old)

    delta = cascade_delta(root, store, changed=[Leaf("/new/z.txt", K["cc"], size=7)])
    assert navigate.resolve(store, delta.root_kuri, "/old") == legacy_old, (
        "the untouched legacy folder was rewritten — the delta read a folder it had no reason to")
    assert "/old" not in delta.folder_kuris
    assert navigate.resolve(store, delta.root_kuri, "/new/z.txt") == K["cc"]
