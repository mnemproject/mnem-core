"""kilai: merge base over a parents[] commit DAG (generation-pruned paint-down-to-common) and the
three-way tree merge on kuris — one side changed takes it, identical changes converge, divergence is
a conflict TRIPLE (never an auto-merge over sealed bytes), and the merged leaf set cascades to the
same root a direct build of the expected state would produce (history-independent convergence)."""
import json

import pytest

from mnem_core.cascade import Leaf, cascade
from mnem_core.merge import is_ancestor, merge_base, merge_trees
from mnem_core.store import ContentStore, LocalDirBackend


@pytest.fixture()
def store(tmp_path):
    return ContentStore(LocalDirBackend(tmp_path))


def _commit(store, msg, *, parents, generation, tree="blake3://" + "00" * 32):
    """A minimal parents[]-bearing commit object in the store (the vcs_commit contract). `msg`
    distinguishes commits that would otherwise be byte-identical — content-addressing dedups
    identical objects into ONE kuri (real vcs_commits always differ via author/message/time)."""
    return store.put(json.dumps({"tree_kuri": tree, "parents": parents,
                                 "generation": generation, "message": msg}).encode())


def _tree(store, files: dict):
    leaves = [Leaf(path=p, kuri=store.put(data), size=len(data)) for p, data in sorted(files.items())]
    return cascade(leaves, store).root_kuri


# --- ancestry + merge base (the DAG layer) --------------------------------------------


def test_is_ancestor_walks_parents(store):
    root = _commit(store, "root", parents=[], generation=1)
    mid = _commit(store, "mid", parents=[root], generation=2)
    head = _commit(store, "head", parents=[mid], generation=3)
    assert is_ancestor(store, root, head)          # reachable
    assert is_ancestor(store, head, head)          # a commit is its own ancestor
    assert not is_ancestor(store, head, root)      # never downward


def test_merge_base_fast_forward_is_the_older_head(store):
    root = _commit(store, "root", parents=[], generation=1)
    a = _commit(store, "a", parents=[root], generation=2)
    b = _commit(store, "b", parents=[a], generation=3)   # b descends from a
    assert merge_base(store, a, b) == [a]           # ⇒ a→b is a fast-forward
    assert merge_base(store, b, a) == [a]


def test_merge_base_of_a_fork_is_the_fork_point(store):
    root = _commit(store, "root", parents=[], generation=1)
    fork = _commit(store, "fork", parents=[root], generation=2)
    ours = _commit(store, "ours", parents=[fork], generation=3)
    theirs = _commit(store, "theirs", parents=[fork], generation=3)
    assert merge_base(store, ours, theirs) == [fork]   # root is an ancestor of fork → not "best"


def test_merge_base_after_a_merge_commit(store):
    root = _commit(store, "root", parents=[], generation=1)
    a = _commit(store, "a", parents=[root], generation=2)
    b = _commit(store, "b", parents=[root], generation=2)
    merged = _commit(store, "merged", parents=[a, b], generation=3)   # a merged b
    later = _commit(store, "later", parents=[b], generation=3)
    assert merge_base(store, merged, later) == [b]          # b reached via the merge's 2nd parent


def test_criss_cross_returns_all_best_ancestors(store):
    root = _commit(store, "root", parents=[], generation=1)
    x = _commit(store, "x", parents=[root], generation=2)
    y = _commit(store, "y", parents=[root], generation=2)
    ours = _commit(store, "ours", parents=[x, y], generation=3)     # each side merged the other once
    theirs = _commit(store, "theirs", parents=[y, x], generation=3)
    bases = merge_base(store, ours, theirs)
    assert sorted(bases) == sorted([x, y])                  # both are best — the criss-cross case
    assert bases[0] == min(x, y)                            # deterministic pick: gen desc, kuri asc


def test_unrelated_histories_have_no_base(store):
    a = _commit(store, "history-A", parents=[], generation=1)
    b = _commit(store, "history-B", parents=[], generation=1)
    assert merge_base(store, a, b) == []


def test_merge_base_fuzz_matches_bruteforce(store):
    """The incremental non-stale counter must return EXACTLY the brute-force best-common-ancestor set
    over arbitrary DAGs (criss-crosses, multi-parent merges, re-merges). Pins the O(F^2)->O(E log E)
    termination rewrite against a reference oracle across many random DAGs."""
    import random
    from mnem_core.merge import read_commit

    def ancestors(kuri):
        seen, stack = set(), [kuri]
        while stack:
            k = stack.pop()
            if k in seen:
                continue
            seen.add(k)
            stack.extend(read_commit(store, k).get("parents", []))
        return seen                                     # includes kuri itself

    def bruteforce_bases(a, b):
        common = ancestors(a) & ancestors(b)
        # a best common ancestor is one that is NOT a proper ancestor of another common ancestor
        return {c for c in common
                if not any(d != c and c in (ancestors(d) - {d}) for d in common)}

    rng = random.Random(1234)
    for trial in range(60):
        n = rng.randint(2, 16)
        kuris, gens = [], []
        for i in range(n):
            k = rng.randint(0, min(i, 2))               # 0..2 parents from earlier commits
            parents = rng.sample(range(i), k) if i and k else []
            gen = 1 + max((gens[p] for p in parents), default=0)
            kuris.append(_commit(store, f"t{trial}-c{i}", parents=[kuris[p] for p in parents],
                                 generation=gen))
            gens.append(gen)
        for _ in range(6):
            a, b = rng.choice(kuris), rng.choice(kuris)
            assert set(merge_base(store, a, b)) == bruteforce_bases(a, b), (trial, a, b)


# --- three-way tree merge (the content layer) -----------------------------------------


def test_clean_merge_takes_each_sides_change_and_converges(store):
    base = _tree(store, {"/a.txt": b"A0", "/b.txt": b"B0", "/same.txt": b"S"})
    ours = _tree(store, {"/a.txt": b"A1", "/b.txt": b"B0", "/same.txt": b"S"})          # we edited a
    theirs = _tree(store, {"/a.txt": b"A0", "/b.txt": b"B1", "/same.txt": b"S",
                           "/new.txt": b"N"})                                           # they edited b, added new
    result = merge_trees(store, base, ours, theirs)
    assert result.clean
    # the merged leaf set cascades to EXACTLY the root a direct build of the merged state produces
    merged_root = cascade(result.leaves, store).root_kuri
    expected = _tree(store, {"/a.txt": b"A1", "/b.txt": b"B1", "/same.txt": b"S", "/new.txt": b"N"})
    assert merged_root == expected


def test_both_sides_divergent_edit_is_a_conflict_triple(store):
    base = _tree(store, {"/a.txt": b"A0"})
    ours = _tree(store, {"/a.txt": b"ours"})
    theirs = _tree(store, {"/a.txt": b"theirs"})
    result = merge_trees(store, base, ours, theirs)
    (c,) = result.conflicts
    assert c.path == "/a.txt"
    assert c.base_kuri is not None and c.ours_kuri != c.theirs_kuri     # the full stage-1/2/3 triple
    # report-first: the merged set still carries ours' version for the caller to resolve against
    assert any(l.path == "/a.txt" and l.kuri == c.ours_kuri for l in result.leaves)


def test_identical_change_on_both_sides_is_not_a_conflict(store):
    base = _tree(store, {"/a.txt": b"A0"})
    same = _tree(store, {"/a.txt": b"SAME EDIT"})
    result = merge_trees(store, base, same, same)
    assert result.clean
    assert cascade(result.leaves, store).root_kuri == same


def test_delete_vs_modify_is_a_conflict(store):
    base = _tree(store, {"/a.txt": b"A0", "/keep.txt": b"k"})
    ours = _tree(store, {"/keep.txt": b"k"})                    # we deleted a.txt
    theirs = _tree(store, {"/a.txt": b"A1", "/keep.txt": b"k"})  # they modified it
    (c,) = merge_trees(store, base, ours, theirs).conflicts
    assert (c.path, c.ours_kuri) == ("/a.txt", None) and c.theirs_kuri is not None


def test_their_clean_delete_is_applied(store):
    base = _tree(store, {"/a.txt": b"A0", "/b.txt": b"B0"})
    ours = _tree(store, {"/a.txt": b"A1", "/b.txt": b"B0"})     # we edited a
    theirs = _tree(store, {"/a.txt": b"A0"})                    # they deleted b
    result = merge_trees(store, base, ours, theirs)
    assert result.clean
    assert cascade(result.leaves, store).root_kuri == _tree(store, {"/a.txt": b"A1"})
