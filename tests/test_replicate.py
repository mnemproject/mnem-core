"""Replication + completeness: copy a book's content between storage nodes with the assurance nothing is
missing (content-addressed → integrity is automatic, completeness is the closure of root_kuri)."""
import json
import threading

import pytest

from mnem_core.cascade import Leaf, cascade
from mnem_core.commit import build_commit, canonical_json
from mnem_core.replicate import (ReplicationReport, SyncReport, copy_missing, history_closure, replicate,
                                sync_tree, tree_closure, verify_present)
from mnem_core.store import ContentError, ContentStore, LocalDirBackend

K = lambda c: "blake3://" + (c * 64)[:64]


def _store(tmp_path, name):
    return ContentStore(LocalDirBackend(tmp_path / name))


def _book(store, leaves):
    """Cascade a set of (path, bytes) leaves into `store`; return the root_kuri."""
    entries = []
    for path, data in leaves:
        entries.append(Leaf(path=path, kuri=store.put(data), ytype="/ytypes/document/", size=len(data)))
    return cascade(entries, store).root_kuri


def test_tree_closure_is_root_plus_folders_plus_leaves(tmp_path):
    src = _store(tmp_path, "src")
    root = _book(src, [("/a.txt", b"aaa"), ("/docs/b.txt", b"bbb"), ("/docs/c.txt", b"ccc")])
    closure = tree_closure(src, root)
    # root + /docs folder yObj + 3 leaf blobs = 5 distinct kuris, all present in src
    assert root in closure and len(closure) == 5
    assert verify_present(src, closure) == set()


def test_replicate_by_root_makes_the_destination_complete(tmp_path):
    src = _store(tmp_path, "src")
    dest = _store(tmp_path, "dest")
    root = _book(src, [("/a.txt", b"aaa"), ("/docs/b.txt", b"bbb")])
    report = replicate(src, dest, root_kuri=root)
    assert isinstance(report, ReplicationReport)
    assert report.complete and report.missing == []          # the assurance: nothing missing
    assert report.copied == report.expected                  # dest started empty
    # dest can now serve independently: every closure kuri is present + intact
    assert verify_present(dest, tree_closure(src, root)) == set()


def test_replication_is_idempotent(tmp_path):
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _book(src, [("/a.txt", b"aaa")])
    replicate(src, dest, root_kuri=root)
    again = replicate(src, dest, root_kuri=root)             # re-run: everything already present
    assert again.copied == 0 and again.complete


def test_incomplete_destination_is_detected(tmp_path):
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _book(src, [("/a.txt", b"aaa"), ("/b.txt", b"bbb")])
    closure = tree_closure(src, root)
    # copy all-but-one, then verify flags the gap (no false "complete")
    partial = list(closure)[:-1]
    copy_missing(src, dest, partial)
    missing = verify_present(dest, closure)
    assert len(missing) == 1 and missing.issubset(closure)


def test_copy_detects_a_corrupt_destination_blob(tmp_path):
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _book(src, [("/a.txt", b"aaa")])
    closure = tree_closure(src, root)
    copy_missing(src, dest, closure)
    # corrupt one blob at rest in dest → verify (re-hash) flags it as missing/intact-failed
    a_leaf = src.put(b"aaa")
    path = dest.backend._path(a_leaf)
    path.write_bytes(b"tampered")
    assert a_leaf in verify_present(dest, closure)


def test_history_closure_covers_every_commit_and_past_root(tmp_path):
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    # two stacked versions, chained as commits
    r1 = _book(src, [("/a.txt", b"v1")])
    c1 = build_commit(seq=0, from_root=None, to_root=r1, previous_commit_kuri=None, book="bk",
                      documents=[{"path": "/a.txt", "kuri": K("a"), "change": "added"}], changed=[],
                      committed_at="t0", size_bytes=2, size_delta_bytes=2)
    c1k = src.put(canonical_json(c1).encode())
    r2 = _book(src, [("/a.txt", b"v1"), ("/b.txt", b"v2")])
    c2 = build_commit(seq=1, from_root=r1, to_root=r2, previous_commit_kuri=c1k, book="bk",
                      documents=[{"path": "/b.txt", "kuri": K("b"), "change": "added"}], changed=[],
                      committed_at="t1", size_bytes=4, size_delta_bytes=2)
    c2k = src.put(canonical_json(c2).encode())
    hist = history_closure(src, c2k)
    assert {c1k, c2k, r1, r2}.issubset(hist)                 # both commits + both roots' trees
    report = replicate(src, dest, history_head=c2k)
    assert report.complete                                    # full history replicated + verified


def test_sync_tree_is_incremental_pruning_unchanged_subtrees(tmp_path):
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    # a nested book: two independent subtrees /a/* and /b/*
    leaves = [("/a/1.txt", b"a1"), ("/a/2.txt", b"a2"), ("/b/3.txt", b"b3"), ("/b/4.txt", b"b4")]
    root1 = _book(src, leaves)
    full = sync_tree(src, dest, root1, concurrency=1)         # the SERIAL walk is what this pins
    assert isinstance(full, SyncReport)
    assert verify_present(dest, tree_closure(src, root1)) == set()      # first sync: complete
    assert full.copied == len(tree_closure(src, root1)) and full.pruned == 0

    # change ONE leaf under /a -> a new root; /b's subtree is byte-identical (same kuris)
    root2 = _book(src, [("/a/1.txt", b"a1-EDITED"), ("/a/2.txt", b"a2"),
                        ("/b/3.txt", b"b3"), ("/b/4.txt", b"b4")])
    inc = sync_tree(src, dest, root2, concurrency=1)
    # only the changed path is copied (new leaf + /a folder + new root = 3); /b is PRUNED, not re-copied —
    # and the serial walk prunes it as ONE subtree (a single `has()`), never descending into it. That
    # short-circuit is why an incremental caller still asks for `concurrency=1` (concurrency_for_delta).
    assert inc.copied == 3 and inc.pruned == 2                 # /b (a whole subtree) + /a/2.txt
    assert verify_present(dest, tree_closure(src, root2)) == set()      # still complete after the delta


def test_sync_tree_writes_child_before_parent(tmp_path):
    # crash-safety invariant: a present node implies a present subtree (so the prune is always valid)
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _book(src, [("/docs/a.txt", b"aaa")])
    sync_tree(src, dest, root)
    # the root (parent) is present only because its children were written first -> closure intact
    assert dest.has(root) and verify_present(dest, tree_closure(src, root)) == set()


def test_replicate_requires_a_manifest(tmp_path):
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    with pytest.raises(ValueError, match="empty manifest"):
        replicate(src, dest)


def test_verify_present_meta_heads_the_closure_and_catches_preoccupation(tmp_path):
    """The §6 presence gate, metadata-only: absent objects and pre-occupied names (stored size/crc32c
    ≠ the values recorded at push) are flagged with NO byte reads; a stat-less backend falls back to
    its exists check."""
    from mnem_core.cloud_store import CloudObjectStoreBackend, InMemoryObjectStore, object_key
    from mnem_core.replicate import copy_missing, verify_present_meta
    from mnem_core.store import ContentStore

    src = _store(tmp_path, "src")
    client = InMemoryObjectStore()
    dest = ContentStore(CloudObjectStoreBackend(client))
    k_ok = src.put(b"good bytes")
    k_gone = src.put(b"never pushed")
    expectations: dict = {}
    copy_missing(src, dest, [k_ok], expectations=expectations)
    assert expectations[k_ok]["size"] == len(b"good bytes")          # recorded at push (§6)
    assert verify_present_meta(dest, [k_ok], expectations=expectations) == set()
    assert verify_present_meta(dest, [k_ok, k_gone], expectations=expectations) == {k_gone}
    # PRE-OCCUPATION: the name now holds different bytes than the writer pushed → flagged (no read)
    client._objs[object_key(k_ok)] = b"attacker bytes"
    assert verify_present_meta(dest, [k_ok], expectations=expectations) == {k_ok}
    # a stat-less backend (local dir) still gates on existence
    assert verify_present_meta(src, [k_ok, k_gone]) == set()         # both exist locally


# ---- the batched sibling pre-read: one request a LEVEL, not one a node --------------------------------

class _CountingSrc:
    """A `ContentStore` wrapper that RECORDS what the walk asked of it, and can be built with or without a
    `read_batch` seam so the two paths are comparable on the same tree.

    Deliberately a wrapper over a real store rather than a fake: the walk's correctness depends on real
    content-addressed bytes (`_as_yobj`, the folder ytype, the integrity re-hash), and a double that
    invented bytes would make every one of those checks vacuous.
    """

    def __init__(self, inner, *, batching: bool, ghost=None, serve=True, serve_only=None):
        self.inner = inner
        self.gets: list = []
        self.coordinator_gets: list = []   # the subset `plan` read itself, on the coordinator thread
        self.batches: list = []          # each entry is the list of kuris asked for in ONE batch
        self.prefetches: list = []       # each entry is the list of kuris authorized in ONE trip
        self.served: list = []           # every kuri a batch actually answered with
        self.batched: list = []          # every kuri a batch was ASKED for, across all calls
        self._batching = batching
        self._ghost = ghost              # (kuri, bytes) to answer with that nobody asked for
        self._serve = serve              # False → the batch answers nothing (the degrade path)
        self._serve_only = serve_only    # int → answer only the first N of each batch (a partial gateway)
        if batching:
            self.read_batch = self._read_batch

    def get(self, kuri):
        self.gets.append(kuri)
        # WHICH THREAD asked matters, and is the only way to tell a pre-read from `plan`'s own read: both
        # go through `get`, so the COUNT is identical either way. `_pre_read` reads on the `rx` pool;
        # `plan` reads on the coordinator, which is the main thread in these tests.
        if threading.current_thread() is threading.main_thread():
            self.coordinator_gets.append(kuri)
        return self.inner.get(kuri)

    def has(self, kuri):
        return self.inner.has(kuri)

    def put(self, data):
        return self.inner.put(data)

    def prefetch(self, kuris):
        self.prefetches.append(list(kuris))
        return len(list(kuris))

    def _read_batch(self, kuris):
        kuris = list(kuris)
        self.batches.append(kuris)
        self.batched += kuris
        if not self._serve:
            answer = []
        elif self._serve_only is not None:
            answer = kuris[:self._serve_only]
        else:
            answer = kuris
        out = {k: self.inner.get(k) for k in answer}
        self.served += answer
        if self._ghost is not None:
            out[self._ghost[0]] = self._ghost[1]
        return out


def _wide_book(store, n=6):
    """`n` siblings under /docs AND a file at the root, so BOTH levels are wide enough to batch.

    The root-level file is not decoration. With only `/docs` beneath it the root has a single child, the
    pre-read declines it (one child is not worth a request) and `/docs` is read individually — correct, and
    it makes "every level came in a batch" untestable at the root.
    """
    leaves = [(f"/docs/f{i}.txt", f"body-{i}".encode()) for i in range(n)]
    return _book(store, leaves + [("/top.txt", b"at-the-root")])


def test_the_parallel_walk_fetches_a_LEVEL_in_one_request(tmp_path):
    """The clone parallelized its PUTs and then queued behind its own reads: every folder and leaf yObj was
    a serial `src.get` on the coordinator thread. Reading them in parallel removes the waiting but not the
    trips — a batch removes the trips."""
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _wide_book(inner, 6)
    src = _CountingSrc(inner, batching=True)

    rep = sync_tree(src, dest, root, concurrency=4)

    assert verify_present(dest, tree_closure(inner, root)) == set(), "the clone must still be complete"
    assert rep.copied > 0
    assert src.batches, "the walk never used the batch seam — read_batch is unreachable from the clone"
    # two levels (the root's children, then /docs's), each ONE request
    assert len(src.batches) == 2, f"expected one request a level, got {len(src.batches)}: {src.batches}"
    assert all(len(b) >= 2 for b in src.batches), src.batches
    # ONLY the root is fetched individually — nothing else in the tree costs its own trip. Before this the
    # count was 8 for the same tree: every node a serial `src.get` on the coordinator thread.
    assert src.gets == [root], f"expected only the root read singly, got {len(src.gets)}: {src.gets}"


def test_a_single_child_is_not_worth_a_request(tmp_path):
    """The bound at the other end. `/docs` alone under the root is one child, and a batch for one object is
    a request that saves nothing — so the pre-read declines and `plan` reads it directly."""
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _book(inner, [("/docs/only.txt", b"just-one")])
    src = _CountingSrc(inner, batching=True)

    sync_tree(src, dest, root, concurrency=4)

    assert verify_present(dest, tree_closure(inner, root)) == set()
    assert src.batches == [], f"batched a level of one: {src.batches}"
    assert len(src.gets) >= 2, "the single children must still be read individually"


def test_a_level_the_batch_serves_WHOLE_pays_no_authorization_at_all(tmp_path):
    """Order, and the whole reason for it: a capability minted for an object the batch already served is a
    round trip bought for nothing. On a level the batch serves whole, the authorization cost is zero.

    RENAMED and de-vacuumed. It was called "authorizes only what it did not already serve" and asserted
    `all(p == [] for p in src.prefetches)` over a list that is EMPTY — trivially true, and it survived
    both mutations of the line it was named for, because `_pre_read` returns before reaching the
    authorization at all when the batch serves everything. The property that IS falsifiable here is that
    the list is empty (moving the prefetch ahead of the batch fills it); the "only the remainder" claim
    needs a level the batch serves PARTLY, which is its own test."""
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _wide_book(inner, 6)
    src = _CountingSrc(inner, batching=True)

    sync_tree(src, dest, root, concurrency=4)

    assert src.batches, "no batch happened — the rest of this test would be vacuous"
    assert src.prefetches == [], \
        f"authorized objects the batch had already served: {src.prefetches}"


def test_a_PARTLY_served_level_authorizes_only_the_remainder(tmp_path):
    """The case that makes `prefetch(want)` load-bearing, and the reason the first version of this pin was
    vacuous: its batch served every level WHOLE, so `_pre_read` returned before reaching the authorization
    at all. Passing the full sibling set instead of the remainder was therefore invisible — an unreached
    line, not a correct one. A gateway that holds only part of a level is the ordinary case.
    """
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _wide_book(inner, 6)
    src = _CountingSrc(inner, batching=True, serve_only=2)

    sync_tree(src, dest, root, concurrency=4)

    assert verify_present(dest, tree_closure(inner, root)) == set(), "a partial batch broke the clone"
    wide = [b for b in src.batches if len(b) >= 3]
    assert wide, f"no wide level was batched: {src.batches}"
    asked, served = wide[0], set(src.served)
    remainder = [k for k in asked if k not in served]
    assert remainder, "the fixture served the whole level — this test would be vacuous again"
    matching = [p for p in src.prefetches if set(p) == set(remainder)]
    assert matching, (
        f"authorized {src.prefetches} for a level whose batch already served {sorted(served & set(asked))}"
        f" — expected exactly the remainder {sorted(remainder)}")


def test_without_a_batch_seam_the_walk_still_authorizes_the_whole_level(tmp_path):
    """The control for the test above. A store with no `read_batch` — every local one — must still get the
    one-trip authorization for the level, or this change would have moved the saving rather than added it."""
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _wide_book(inner, 6)
    src = _CountingSrc(inner, batching=False)

    sync_tree(src, dest, root, concurrency=4)

    assert src.batches == []
    assert any(len(p) >= 2 for p in src.prefetches), \
        f"the level was not authorized in one trip: {src.prefetches}"


def test_a_batch_that_serves_NOTHING_degrades_to_the_per_object_reads(tmp_path):
    """A gateway that holds none of a level answers absent for all of it, and the clone must complete
    anyway — the batch is a transport optimisation and never a dependency."""
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _wide_book(inner, 6)
    src = _CountingSrc(inner, batching=True, serve=False)

    rep = sync_tree(src, dest, root, concurrency=4)

    assert verify_present(dest, tree_closure(inner, root)) == set(), "an empty batch broke the clone"
    assert src.batches, "the batch was not attempted"
    assert len(src.gets) > 1, "nothing fell back to a per-object read"
    assert any(len(p) >= 2 for p in src.prefetches), \
        f"the remainder was not authorized in one trip: {src.prefetches}"
    assert rep.copied > 0


def test_an_object_the_walk_never_planned_cannot_reach_the_destination(tmp_path):
    """RENAMED, because the first name claimed a filter this code does not have. It said the batch "cannot
    widen the set the walk asked for" and pinned it by checking the destination — but dropping the filter
    that was there left the suite green, because `fetched` is consumed ONLY by `plan(kuri)` for kuris
    reached by walking the tree. An unsolicited entry is never read, so the walk's structure is what holds
    this, and the filter was an inert guard reading as the thing that protected the invariant.

    The property is worth pinning even so — it is the one that matters — and this is where it is visible.
    Rejecting an unsolicited RESPONSE belongs at the transport, and lives in
    `HttpGatewayBackend._parse_batch` with its own test."""
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _wide_book(inner, 6)
    ghost_bytes = b"nobody-asked-for-this"
    ghost = inner.put(ghost_bytes)
    src = _CountingSrc(inner, batching=True, ghost=(ghost, ghost_bytes))

    sync_tree(src, dest, root, concurrency=4)

    assert src.batches, "no batch happened — the rest of this test would be vacuous"
    assert not dest.has(ghost), "an unrequested object was copied into the destination"


def test_the_batched_walk_copies_EXACTLY_what_the_unbatched_one_does(tmp_path):
    """The equivalence that makes the optimisation safe to take. If the two paths disagree about the
    closure, adding a `read_batch` to a store silently changes what a clone produces."""
    inner = _store(tmp_path, "src")
    root = _book(inner, [("/a.txt", b"aaa"), ("/docs/b.txt", b"bbb"), ("/docs/c.txt", b"ccc"),
                         ("/docs/deep/d.txt", b"ddd"), ("/e.txt", b"eee")])
    expected = tree_closure(inner, root)

    plain_dest, batched_dest = _store(tmp_path, "d1"), _store(tmp_path, "d2")
    plain = sync_tree(_CountingSrc(inner, batching=False), plain_dest, root, concurrency=4)
    batched_src = _CountingSrc(inner, batching=True)
    batched = sync_tree(batched_src, batched_dest, root, concurrency=4)

    assert batched_src.batches, "the batched run did not batch — this would compare two identical paths"
    assert verify_present(plain_dest, expected) == set()
    assert verify_present(batched_dest, expected) == set()
    assert (batched.folders, batched.leaves, batched.blobs, batched.bytes) == \
           (plain.folders, plain.leaves, plain.blobs, plain.bytes), f"{batched} != {plain}"


def test_a_leaf_whose_FILE_is_large_is_still_batched(tmp_path):
    """THE REGRESSION THE REVIEW FOUND, and the reason the bound moved off the manifest.

    A folder item's `size` is "the leaf's logical (plaintext) byte size" (`tree.py`) — the FILE — while
    its `kuri` names the leaf yObj DESCRIBING that file. `treebook._stage_leaf` builds
    `Leaf(kuri=leaf_kuri, size=len(data))`, so a ~130-byte yObj routinely declares 3MB. Gating the
    pre-read on that field therefore excluded every media leaf and switched the whole optimisation off
    for the book shape it matters most for — measured on the real code as `batches: []`, every child read
    serially on the coordinator.
    """
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    entries = []
    for i in range(6):
        # the production shape: the item's kuri is a SMALL yObj, its `size` is the BIG file it describes
        yobj = json.dumps({"ytype": "/ytypes/document/", "source": {"ypath": f"/f{i}"}}).encode()
        # a declared size ABOVE `_PRE_READ_MAX_BYTES` — a video, say. It has to exceed the budget or the
        # bound this test exists to reject would not have excluded it anyway, and the test would pass
        # against the very filter it is written to catch.
        entries.append(Leaf(path=f"/d/f{i}.bin", kuri=inner.put(yobj),
                            ytype="/ytypes/document/", size=200 * (1 << 20)))
    entries.append(Leaf(path="/top.txt", kuri=inner.put(b"root-file"),
                        ytype="/ytypes/document/", size=9))
    root = cascade(entries, inner).root_kuri
    src = _CountingSrc(inner, batching=True)

    sync_tree(src, dest, root, concurrency=4)

    assert verify_present(dest, tree_closure(inner, root)) == set(), "the clone must still be complete"
    assert src.batches, "a folder of leaves declaring large FILES was not batched at all"
    batched = {k for b in src.batches for k in b}
    assert sum(1 for e in entries[:6] if e.kuri in batched) == 6, \
        f"only {sum(1 for e in entries[:6] if e.kuri in batched)} of 6 media leaves were batched"


def test_the_coordinator_stops_pre_reading_once_it_HOLDS_enough(tmp_path, monkeypatch):
    """The bound that replaced it — measured bytes rather than a declared field, because the pre-read now
    HOLDS what the walk used to re-read (`_put_blob(kuri, held)`), so a wide folder of large children
    would otherwise sit in the coordinator all at once.

    Over the budget the remainder is simply left to `plan`, which reads it exactly as it always did — so
    the assertion is that those children are read INDIVIDUALLY, not that they are lost."""
    import mnem_core.replicate as rep
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    chunk = b"Z" * 4096
    entries = [Leaf(path=f"/d/b{i}.bin", kuri=inner.put(chunk + str(i).encode()),
                    ytype="/ytypes/document/", size=len(chunk)) for i in range(8)]
    entries.append(Leaf(path="/top.txt", kuri=inner.put(b"root"), ytype="/ytypes/document/", size=4))
    root = cascade(entries, inner).root_kuri
    monkeypatch.setattr(rep, "_PRE_READ_MAX_BYTES", 8192)      # ~2 children's worth
    src = _CountingSrc(inner, batching=False)                  # the rx path, which the budget gates

    sync_tree(src, dest, root, concurrency=2)

    assert verify_present(dest, tree_closure(inner, root)) == set(), "the budget lost part of the tree"
    big = {e.kuri for e in entries[:8]}
    # The read COUNT is identical with and without the budget — the same objects are read either way,
    # just by a different thread. What the budget changes is how many the coordinator holds at once, and
    # a child the budget declined is one `plan` reads ITSELF, on the coordinator thread.
    declined = big & set(src.coordinator_gets)
    pre_read = big - declined
    assert declined, "the budget never engaged — every large child was pre-read and held"
    assert pre_read, "the budget stopped everything; nothing was pre-read at all"


def test_the_budget_bounds_the_BATCH_path_too_not_only_the_fallback(tmp_path, monkeypatch):
    """The blocker the review found, and the reason the previous test could not see it: `held` was
    incremented by the batch and READ only inside the wave loop, so one `batch(want)` over a whole level
    stored everything it returned however much that was. The budget bounded the fallback and not the path
    this function exists to add — measured at a scaled-down budget, 4x the bound, never engaged.

    The sibling test builds its `src` with `batching=False`, which is exactly why the gap survived it.
    This one is the same shape with `batching=True`.
    """
    import mnem_core.replicate as rep
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    chunk = b"Z" * 4096
    entries = [Leaf(path=f"/d/b{i}.bin", kuri=inner.put(chunk + str(i).encode()),
                    ytype="/ytypes/document/", size=len(chunk)) for i in range(8)]
    entries.append(Leaf(path="/top.txt", kuri=inner.put(b"root"), ytype="/ytypes/document/", size=4))
    root = cascade(entries, inner).root_kuri
    monkeypatch.setattr(rep, "_PRE_READ_MAX_BYTES", 8192)      # ~2 children's worth
    monkeypatch.setattr(rep, "_PRE_READ_BATCH_KURIS", 2)       # so the budget has boundaries to act on
    src = _CountingSrc(inner, batching=True)

    sync_tree(src, dest, root, concurrency=2)

    assert verify_present(dest, tree_closure(inner, root)) == set(), "the budget lost part of the tree"
    big = {e.kuri for e in entries[:8]}
    asked = big & set(src.batched)
    assert asked, "no large child was batched at all — the fixture does not exercise the batch path"
    assert len(asked) < len(big), \
        f"the batch asked for {len(asked)} of {len(big)} children — the budget never stopped the asking"
    # …and the ones it stopped asking for still arrive, by the ordinary path
    assert (big - asked) <= set(src.gets), "children the budget declined were never fetched at all"


def test_a_kuri_that_is_both_a_folder_item_and_a_ypath_target_is_read_once(tmp_path):
    """`plan_blob` never consumed the pre-read, so a kuri reachable BOTH as a folder item and as some
    leaf's `source.ypath` was fetched twice — the same double read `plan` was fixed for, one branch over.

    `home_book_uuid` is REQUIRED for this: without it `_native_content_kuri` returns None, the ypath hop
    never happens, `plan_blob` is never reached and the test passes against the bug. Its first writing
    omitted it and did exactly that.
    """
    from mnem_core.files import ypath_for
    BOOK = "book-under-test"
    inner, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    shared = b"referenced-two-ways"
    shared_kuri = inner.put(shared)
    ypath = ypath_for(BOOK, shared_kuri)
    yobj = json.dumps({"ytype": "/ytypes/document/", "source": {"ypath": ypath}}).encode()
    entries = [Leaf(path="/d/leaf.json", kuri=inner.put(yobj), ytype="/ytypes/document/", size=len(yobj)),
               Leaf(path="/d/raw.bin", kuri=shared_kuri, ytype="/ytypes/document/", size=len(shared)),
               Leaf(path="/top.txt", kuri=inner.put(b"root"), ytype="/ytypes/document/", size=4)]
    root = cascade(entries, inner).root_kuri
    src = _CountingSrc(inner, batching=True)

    # the premise, asserted rather than assumed: the ypath hop really does resolve to the shared object
    from mnem_core.replicate import _native_content_kuri
    assert _native_content_kuri(json.loads(yobj.decode()), BOOK) == shared_kuri

    sync_tree(src, dest, root, home_book_uuid=BOOK, concurrency=4)

    assert verify_present(dest, tree_closure(inner, root, home_book_uuid=BOOK)) == set()
    assert src.gets.count(shared_kuri) == 0, \
        f"the shared object was re-read {src.gets.count(shared_kuri)}x after the pre-read already held it"


# ---- the attested pass (`sync_tree(arikuris=...)`) ---------------------------------------------------

def test_attested_pass_copies_unreachable_blobs_and_walks_an_attested_folder_child_first(tmp_path):
    """An attested kuri no tree edge reaches (bytes a sealed record names by address) is copied; an
    attested FOLDER (a historical root) is walked bottom-up like any subtree, so it never lands at the
    destination without its closure — a present folder must keep implying a present subtree."""
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    old = _book(src, [("/a/1.txt", b"one"), ("/b/2.txt", b"two")])
    new = _book(src, [("/a/1.txt", b"ONE"), ("/b/2.txt", b"two")])
    loose = src.put(b"\x00\xffsealed media named only inside a sealed record")
    rep = sync_tree(src, dest, new, concurrency=1, arikuris=[old, loose, new])
    assert dest.has(new) and dest.has(loose)
    assert verify_present(dest, tree_closure(src, old)) == set()      # the old root came WITH its closure
    assert rep.unavailable == ()
    again = sync_tree(src, dest, new, concurrency=1, arikuris=[old, loose, new])
    assert again.copied == 0


def test_attested_pass_without_arikuris_is_the_old_walk(tmp_path):
    src, dest = _store(tmp_path, "src"), _store(tmp_path, "dest")
    root = _book(src, [("/a.txt", b"aaa")])
    loose = src.put(b"\x00\xffunreachable")
    rep = sync_tree(src, dest, root, concurrency=1)
    assert dest.has(root) and not dest.has(loose) and rep.unavailable == ()
