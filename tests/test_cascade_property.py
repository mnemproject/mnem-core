"""Randomized equivalence fuzzing: cascade_delta vs the full-cascade oracle.

For each seed 0..N-1 (deterministic):
  1. build a random base tree (depth<=4, 5-40 leaves, shard-like folders, sizes a MIX of 0 and
     1..50000 — nonzero sizes on CARRIED siblings is the critical case the unit tests never hit),
  2. full-cascade it into a store (the "live" store the delta will read),
  3. generate a random op set (replaces / adds incl. multi-level-new shards / removes incl.
     folder-pruning removes and removes of a nonexistent path),
  4. run cascade_delta against the live store,
  5. oracle: apply the same ops to the leaf list in plain Python, full-cascade into a FRESH store,
  6. assert:
     (1) delta.root_kuri == oracle.root_kuri                       (byte-identical Merkle root)
     (2) prev_total + delta.size_delta == sum(final leaf sizes)    (stat carry-over is exact)
     (3) every folder kuri the delta computed matches the oracle's (and exists in the oracle)
     (4) navigate.resolve from the delta root: 3 random surviving leaves resolve to their kuris,
         and a genuinely-removed path raises NotInTree.

Run:  cd <worktree>/services/content && python3 -m pytest <this file> -q
Coverage counters are appended to fuzz_coverage.json next to this file.
"""
from __future__ import annotations

import json
import random
import tempfile
from pathlib import Path

import pytest

from mnem_core.cascade import Leaf, cascade, cascade_delta
from mnem_core import navigate
from mnem_core.store import ContentStore, LocalDirBackend

N_ITERATIONS = 300
YTYPES = ["/ytypes/document/", "/ytypes/checkin/", "/ytypes/note/"]
SEG_WORDS = ["events", "cards", "checkins", "notes", "media", "e"]

COVERAGE = {
    "iterations": 0,
    "replaces": 0,
    "adds": 0,
    "adds_multilevel_new": 0,
    "removes": 0,
    "removes_nonexistent": 0,
    "folders_pruned": 0,          # iterations where >=1 base folder vanished from the oracle tree
    "emptied_kept_subfolder": 0,  # iterations where a folder lost ALL direct leaves but survived (has subfolder)
    "carried_nonzero_sibling": 0, # iterations where an untouched sibling leaf with size>0 was carried
    "all_leaves_removed": 0,
}


def _rand_kuri(rng: random.Random) -> str:
    return "blake3://" + "".join(rng.choices("0123456789abcdef", k=64))


def _rand_size(rng: random.Random) -> int:
    return 0 if rng.random() < 0.3 else rng.randint(1, 50000)


def _rand_folder(rng: random.Random, pool: list[str]) -> str:
    """A folder path, depth 0..3 (leaves land at depth<=4). Folder segments NEVER contain '.'."""
    if pool and rng.random() < 0.6:
        return rng.choice(pool)  # reuse: makes shared-folder replaces/removes likely
    depth = rng.randint(0, 3)
    segs = []
    for _ in range(depth):
        if rng.random() < 0.5:
            segs.append(f"{rng.randrange(256):02x}")  # 2-hex shard
        else:
            segs.append(rng.choice(SEG_WORDS))
    return "/" + "/".join(segs) if segs else "/"


def _leaf_name(rng: random.Random) -> str:
    return f"{rng.getrandbits(48):012x}.yobj"  # always contains '.', so never shadows a folder segment


def _join(folder: str, name: str) -> str:
    return ("/" + name) if folder == "/" else (folder.rstrip("/") + "/" + name)


def _parent(path: str) -> str:
    head = path.rsplit("/", 1)[0]
    return head or "/"


def _build_base(rng: random.Random) -> dict[str, Leaf]:
    n = rng.randint(5, 40)
    leaves: dict[str, Leaf] = {}
    pool: list[str] = []
    while len(leaves) < n:
        folder = _rand_folder(rng, pool)
        if folder not in pool:
            pool.append(folder)
        path = _join(folder, _leaf_name(rng))
        if path in leaves:
            continue
        leaves[path] = Leaf(path, _rand_kuri(rng), rng.choice(YTYPES), _rand_size(rng))
    return leaves


def _gen_ops(rng: random.Random, base: dict[str, Leaf]):
    """Returns (changed: list[Leaf], removed: list[str], removed_existing: list[str])."""
    paths = list(base)
    folder_pool = sorted({_parent(p) for p in paths})
    # count direct leaves per folder (to bias removes toward prune-triggering last-leaf cases)
    leaves_per_folder: dict[str, int] = {}
    for p in paths:
        leaves_per_folder[_parent(p)] = leaves_per_folder.get(_parent(p), 0) + 1
    # folders that also have subfolders beneath them (the must-NOT-prune case)
    folders_with_sub = {f for f in folder_pool
                        if any(g != f and g.startswith(f.rstrip("/") + "/") for g in folder_pool)}

    n_rep = rng.randint(0, 5)
    n_add = rng.randint(0, 3)
    n_rem = rng.randint(0, 3)
    if n_rep + n_add + n_rem == 0:
        n_rep = 1

    taken: set[str] = set()  # paths already used by an op (keep ops non-overlapping → oracle unambiguous)
    changed: list[Leaf] = []

    rep_paths = rng.sample(paths, min(n_rep, len(paths)))
    for p in rep_paths:
        taken.add(p)
        changed.append(Leaf(p, _rand_kuri(rng), rng.choice(YTYPES), _rand_size(rng)))
    COVERAGE["replaces"] += len(rep_paths)

    for _ in range(n_add):
        if rng.random() < 0.4:  # brand-new (possibly multi-level) shard folder
            depth = rng.randint(1, 2)
            folder = rng.choice(folder_pool)
            for _ in range(depth):
                folder = _join(folder, f"{rng.getrandbits(20):05x}")  # fresh 5-hex segment, no '.'
            COVERAGE["adds_multilevel_new"] += 1
        else:
            folder = rng.choice(folder_pool)
        path = _join(folder, _leaf_name(rng))
        if path in base or path in taken:
            continue
        taken.add(path)
        changed.append(Leaf(path, _rand_kuri(rng), rng.choice(YTYPES), _rand_size(rng)))
        COVERAGE["adds"] += 1

    removed: list[str] = []
    removed_existing: list[str] = []
    removable = [p for p in paths if p not in taken]
    for _ in range(n_rem):
        r = rng.random()
        if r < 0.15:  # a nonexistent path — must be a no-op
            folder = rng.choice(folder_pool)
            path = _join(folder, _leaf_name(rng))
            if path in base or path in taken:
                continue
            taken.add(path)
            removed.append(path)
            COVERAGE["removes_nonexistent"] += 1
            continue
        # bias toward prune-relevant picks
        candidates = removable
        if r < 0.55:
            last_leaves = [p for p in removable if leaves_per_folder[_parent(p)] == 1]
            if last_leaves:
                candidates = last_leaves
        elif r < 0.75:
            with_sub = [p for p in removable if _parent(p) in folders_with_sub]
            if with_sub:
                candidates = with_sub
        if not candidates:
            break
        p = rng.choice(candidates)
        removable.remove(p)
        taken.add(p)
        removed.append(p)
        removed_existing.append(p)
        COVERAGE["removes"] += 1
    return changed, removed, removed_existing


@pytest.mark.parametrize("seed", range(N_ITERATIONS))
def test_cascade_delta_equivalence(seed, tmp_path):
    rng = random.Random(seed)
    base = _build_base(rng)
    live_store = ContentStore(LocalDirBackend(tmp_path / "live"))
    base_res = cascade(base.values(), live_store)
    prev_total = sum(l.size for l in base.values())  # what the chain's channel_commit_size would carry

    changed, removed, removed_existing = _gen_ops(rng, base)

    # --- the system under test: incremental recompute against the live store ---
    delta = cascade_delta(base_res.root_kuri, live_store, changed=changed, removed=removed)

    # --- the oracle: plain-Python leaf-list edit + full cascade into a FRESH store ---
    final: dict[str, Leaf] = dict(base)
    for lf in changed:
        final[lf.path] = lf
    for p in removed:
        final.pop(p, None)
    oracle_store = ContentStore(LocalDirBackend(tmp_path / "oracle"))
    oracle = cascade(final.values(), oracle_store)

    # (1) byte-identical root
    assert delta.root_kuri == oracle.root_kuri, (
        f"seed={seed}: root mismatch\n delta={delta.root_kuri}\n oracle={oracle.root_kuri}\n"
        f" changed={[(l.path, l.size) for l in changed]}\n removed={removed}")

    # (2) exact stat carry-over
    final_total = sum(l.size for l in final.values())
    assert prev_total + delta.size_delta == final_total, (
        f"seed={seed}: size mismatch prev_total={prev_total} size_delta={delta.size_delta} "
        f"expected_final={final_total} (off by {prev_total + delta.size_delta - final_total})\n"
        f" changed={[(l.path, l.size) for l in changed]}\n removed={removed}")

    # (3) every folder the delta computed exists in the oracle with the SAME kuri
    for folder, kuri in delta.folder_kuris.items():
        assert folder in oracle.folder_kuris, f"seed={seed}: delta kept folder {folder} the oracle pruned"
        assert kuri == oracle.folder_kuris[folder], (
            f"seed={seed}: folder {folder} kuri mismatch\n delta={kuri}\n oracle={oracle.folder_kuris[folder]}")

    # (4) navigability of the delta-produced tree from its root, in the LIVE store
    survivors = sorted(final)
    for p in (rng.sample(survivors, min(3, len(survivors))) if survivors else []):
        assert navigate.resolve(live_store, delta.root_kuri, p) == final[p].kuri, (
            f"seed={seed}: surviving leaf {p} does not resolve to its kuri from the delta root")
    for p in removed_existing:
        if p in final:  # (never happens: ops are non-overlapping) guard anyway
            continue
        with pytest.raises(navigate.NotInTree):
            navigate.resolve(live_store, delta.root_kuri, p)

    # --- coverage accounting ---
    COVERAGE["iterations"] += 1
    base_folders = set(base_res.folder_kuris)
    if base_folders - set(oracle.folder_kuris):
        COVERAGE["folders_pruned"] += 1
    final_leaf_folders = {_parent(p) for p in final}
    for f in base_folders & set(oracle.folder_kuris):
        had = any(_parent(p) == f for p in base)
        has = f in final_leaf_folders
        touched_by_op = any(_parent(l.path) == f for l in changed) or any(_parent(p) == f for p in removed)
        if had and not has and touched_by_op:
            COVERAGE["emptied_kept_subfolder"] += 1
            break
    touched_folders = {_parent(l.path) for l in changed} | {_parent(p) for p in removed}
    if any(_parent(p) in touched_folders and p in final and base.get(p) is final.get(p)
           and final[p].size > 0 for p in base):
        COVERAGE["carried_nonzero_sibling"] += 1
    if not final:
        COVERAGE["all_leaves_removed"] += 1
    if not survivors and not final:
        pass


@pytest.mark.parametrize("seed", range(1000, 1020))
def test_remove_every_leaf(seed, tmp_path):
    """Directed edge case the random fuzz never hit: EVERY leaf removed → empty tree.
    The delta must equal the oracle's cascade over ZERO leaves (an empty root list yObj)."""
    rng = random.Random(seed)
    # keep it small so 0-3 removes can't be the limiter — remove them ALL explicitly
    base = dict(list(_build_base(rng).items())[:rng.randint(1, 4)])
    live_store = ContentStore(LocalDirBackend(tmp_path / "live"))
    base_res = cascade(base.values(), live_store)
    prev_total = sum(l.size for l in base.values())

    delta = cascade_delta(base_res.root_kuri, live_store, removed=list(base))
    oracle = cascade([], ContentStore(LocalDirBackend(tmp_path / "oracle")))

    assert delta.root_kuri == oracle.root_kuri, f"seed={seed}: empty-tree root mismatch"
    assert prev_total + delta.size_delta == 0, f"seed={seed}: empty-tree size mismatch"
    assert set(delta.folder_kuris) == {"/"}
    for p in base:
        with pytest.raises(navigate.NotInTree):
            navigate.resolve(live_store, delta.root_kuri, p)
    COVERAGE["all_leaves_removed"] += 1


def teardown_module(module):
    # coverage counters are advisory (they prove which structural cases the run exercised); write them to a
    # temp dir, never into the repo tree, so a CI run leaves no untracked artifact behind.
    out = Path(tempfile.gettempdir()) / "cascade_fuzz_coverage.json"
    out.write_text(json.dumps(COVERAGE, indent=2))
