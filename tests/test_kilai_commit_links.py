"""A kilai commit record can carry `graph` links (the approved plan, the build record).

Pinned here: a commit WITHOUT links is byte-for-byte what it was before `graph` existed; a bad edge is
refused before anything is written; links survive a clone, a push and a merge; and they are readable
without the book key, which is why the docstrings say so.

The clone/push stacks are doubles over real stores and real `TreeBook`s: the chain is one compare-and-swap
root. The full stack over the faithful chain double is exercised in the archivist's kilai suites.
"""
import copy
import json
from types import SimpleNamespace

import pytest

from mnem_core import schema
from mnem_core.archiver import Archiver
from mnem_core.crypto import generate_key
from mnem_core.gitbook import GitBook
from mnem_core.kilai import KilaiLocal
from mnem_core.kilai_types import (COMMITS_PREFIX, VCS_COMMIT_TYPE_DOC, VCS_COMMIT_YTYPE, build_vcs_commit,
                                   commit_link)
from mnem_core.merge import read_commit
from mnem_core.ops import kilai as cli
from mnem_core.predicates import UnknownPredicate
from mnem_core.replicate import tree_closure
from mnem_core.schema import YObjValidationError
from mnem_core.store import ContentStore, LocalDirBackend
from mnem_core.tree import canonical_json, yobj_kuri
from mnem_core.treebook import TreeBook

T1, T2, T3 = "2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z", "2026-01-01T02:00:00Z"
AUTHOR = {"address": "5TestAuthor", "authored_at": T1}
KEY = generate_key()
PLAN, BUILD = "blake3://" + "1" * 64, "blake3://" + "2" * 64
LINKS = [commit_link("intent:achieves", PLAN, yobj_label="plan-v2.md"),
         commit_link("rel:references", BUILD, yobj_label="build.json")]


def _load(name):
    return VCS_COMMIT_TYPE_DOC if name == "vcs_commit" else schema._load(name)


def _build(**kw):
    return build_vcs_commit("BK", load=_load, tree_kuri="blake3://" + "a" * 64,
                            parents=["blake3://" + "b" * 64], generation=2, author=AUTHOR,
                            message="fix it\n\nbecause", committed_at=T2, **kw)


# ---- doubles ------------------------------------------------------------------------------------------

class _Chain:
    """One channel's root, moved only by compare-and-swap."""
    root = None

    def channel_custodian_metadata(self, _cid):
        return self.root

    def channel_functional_metadata(self, _cid):
        return None

    def channel_for_book(self, _name):
        return None


class _Stack:
    def __init__(self, chain, root_dir):
        self.mnembook, self.store = chain, ContentStore(LocalDirBackend(str(root_dir)))
        self.book = TreeBook(Archiver(self.store, chain), channel_id=1, book_uuid="BK")

    def book_store(self, _uuid):
        return self.store

    def _book(self, _uuid, _cid):
        return self.book

    def anchor_book(self, _uuid, _cid, *, from_root, **_kw):
        landed = (self.mnembook.root or "") == from_root
        if landed:
            self.mnembook.root = self.book.root_kuri
        return SimpleNamespace(landed=landed, root_kuri=self.book.root_kuri, commit_kuri=None)


def _put(stack_or_kl, path, text):
    """File PLAIN bytes in the main worktree, so roots are deterministic (sealing is randomized)."""
    book = stack_or_kl.book
    data = text.encode()
    book.apply_leaves(add=[(f"/worktrees/main/{path}", book.store.put(data), "/ytypes/document/", len(data))])


def _origin(tmp_path):
    s = _Stack(_Chain(), tmp_path / "origin")
    git = GitBook(s.book, key=KEY)
    git.init(key=KEY, signer=None, file_arikuri=False)
    _put(s, "a.txt", "alpha")
    git.commit("main", "c1", author=AUTHOR, committed_at=T1)
    s.mnembook.root = s.book.root_kuri
    return s


def _clone(origin, tmp_path, name):
    return KilaiLocal.clone(origin_book_uuid="BK", origin_channel_id=1, origin_stack=origin,
                            local_stack=_Stack(origin.mnembook, tmp_path / name), key=KEY,
                            project_path="", signer=None)


def _blobs(root):
    return sorted(str(p) for p in root.rglob("*") if p.is_file())


# ---- without links: unchanged bytes --------------------------------------------------------------------

BASELINE_KURI = "blake3://f0dc4a50c75152ccf40db33b9cdf69d3697aa4aac9275d5f1646a610b2de317b"
BASELINE_OID = "blake3://fcbe1ac558a65534363867526ef10ebaf06a2876a197e38d65616720262b7b0a"


@pytest.mark.parametrize("kw", [{}, {"graph": None}, {"graph": []}])
def test_a_commit_without_links_keeps_its_bytes_and_address(kw):
    """The address was computed with the code as it stood before `graph` existed (0.25.0)."""
    rec = _build(**kw)
    assert rec["graph"] == []
    assert yobj_kuri(rec) == BASELINE_KURI


def test_a_gitbook_commit_without_links_keeps_its_oid(tmp_path):
    s = _origin(tmp_path)
    assert GitBook(s.book, key=KEY).head("main")["commit_kuri"] == BASELINE_OID


# ---- the edges -----------------------------------------------------------------------------------------

def test_links_are_the_base_types_edge_shape():
    assert LINKS[0] == {"predicate": "intent:achieves", "ytype": "/ytypes/document/", "ytype_label": "Document",
                        "yobj": PLAN, "yobj_label": "plan-v2.md"}
    assert commit_link("rel:references", "/worktrees/main/docs/build.yobj")["yobj_label"] == "build"
    assert _build(graph=LINKS)["graph"] == LINKS                       # order kept


def test_links_change_the_address_but_not_the_uuid():
    plain, linked = _build(), _build(graph=LINKS)
    assert plain["uuid"] == linked["uuid"] and yobj_kuri(plain) != yobj_kuri(linked)
    assert {k: v for k, v in linked.items() if k != "graph"} == {k: v for k, v in plain.items() if k != "graph"}


def test_the_record_does_not_share_the_callers_edges():
    mine = copy.deepcopy(LINKS)
    rec = _build(graph=mine)
    mine[0]["yobj"] = "changed"
    assert rec["graph"] == LINKS


def _edge(**kw):
    return {**LINKS[0], **kw}


BAD = [
    ([_edge(predicate="intent:acheives")], UnknownPredicate),
    ([LINKS[0], _edge(predicate="plan")], UnknownPredicate),
    ([{k: v for k, v in LINKS[0].items() if k != "ytype_label"}], YObjValidationError),
    ([_edge(yobj="")], YObjValidationError),
    ([_edge(yobj=None)], YObjValidationError),
    ([_edge(predicate=["intent:achieves"])], YObjValidationError),
    ([_edge(target=PLAN)], YObjValidationError),
    ([_edge(valid_from=T1)], YObjValidationError),                     # well formed, still not taken
    ([_edge(valid_until=T2)], YObjValidationError),
    ([_edge(valid_from="next tuesday")], YObjValidationError),
    ([_edge(valid_from=T2, valid_until=T1)], YObjValidationError),
    ([("intent:achieves", PLAN)], YObjValidationError),
    (LINKS[0], YObjValidationError),
    ("intent:achieves", YObjValidationError),
]


@pytest.mark.parametrize("graph,err", BAD)
def test_a_bad_edge_is_refused(graph, err):
    with pytest.raises(err):
        _build(graph=graph)


@pytest.mark.parametrize("graph,err", BAD)
def test_a_refused_commit_writes_nothing(tmp_path, graph, err):
    s = _origin(tmp_path)
    _put(s, "b.txt", "beta")
    root, blobs = s.book.root_kuri, _blobs(tmp_path)
    with pytest.raises(err):
        GitBook(s.book, key=KEY).commit("main", "c2", author=AUTHOR, committed_at=T2, graph=graph)
    assert s.book.root_kuri == root and _blobs(tmp_path) == blobs      # not even the snapshot's folders


# ---- storage, reading, log -----------------------------------------------------------------------------

def test_links_are_stored_unencrypted_and_targets_are_not_followed(tmp_path):
    s = _origin(tmp_path)
    _put(s, "b.txt", "beta")
    oid = GitBook(s.book, key=KEY).commit("main", "c2", author=AUTHOR, committed_at=T2, graph=LINKS)
    raw = bytes(s.store.get(oid))                                      # no key anywhere on this path
    assert raw == canonical_json(json.loads(raw)).encode() and PLAN.encode() in raw
    assert read_commit(s.store, oid)["graph"] == LINKS
    closure = tree_closure(s.store, s.book.root_kuri, home_book_uuid="BK")
    assert oid in closure and PLAN not in closure and BUILD not in closure


def test_the_same_tree_can_be_committed_again_with_links(tmp_path):
    """Same tree + author + time gives the same uuid; the two records still file side by side."""
    s = _origin(tmp_path)
    git = GitBook(s.book, key=KEY)
    first = git.head("main")["commit_kuri"]
    second = git.commit("main", "c1", author=AUTHOR, committed_at=T1, allow_empty=True, graph=LINKS)
    log = dict(git.log("main"))
    assert list(log) == [second, first]
    assert log[first]["uuid"] == log[second]["uuid"]
    assert [log[k]["graph"] for k in (second, first)] == [LINKS, []]
    assert len([p for p in s.book.leaf_map() if p.startswith(COMMITS_PREFIX)]) == 2


# ---- push, clone, merge --------------------------------------------------------------------------------

def test_links_survive_a_push_and_a_fresh_clone(tmp_path):
    origin = _origin(tmp_path)
    kl = _clone(origin, tmp_path, "one")
    _put(kl, "b.txt", "beta")
    oid = kl.commit("main", "c2", author=AUTHOR, committed_at=T2, graph=LINKS)
    assert kl.push("main", signer=None, author=AUTHOR, committed_at=T2).kind == "fast_forward"
    assert read_commit(origin.store, oid)["graph"] == LINKS            # origin's own store
    again = _clone(origin, tmp_path, "two")
    assert again.head("main")["commit_kuri"] == oid
    assert dict(again.log("main"))[oid]["graph"] == LINKS


def test_links_survive_a_push_that_merges_a_moved_origin(tmp_path):
    origin = _origin(tmp_path)
    mine, theirs = _clone(origin, tmp_path, "mine"), _clone(origin, tmp_path, "theirs")
    _put(theirs, "t.txt", "theirs")
    their_oid = theirs.commit("main", "theirs", author=AUTHOR, committed_at=T2, graph=LINKS[1:])
    assert theirs.push("main", signer=None, author=AUTHOR, committed_at=T2).kind == "fast_forward"
    _put(mine, "m.txt", "mine")
    my_oid = mine.commit("main", "mine", author=AUTHOR, committed_at=T2, graph=LINKS[:1])
    assert mine.push("main", signer=None, author=AUTHOR, committed_at=T3).kind == "merged"

    fresh = _clone(origin, tmp_path, "fresh")
    log = dict(fresh.log("main"))
    head = fresh.head("main")["commit_kuri"]
    assert log[head]["parents"] == [my_oid, their_oid]
    assert log[head]["graph"] == []                                    # links stay on the commits that made them
    assert log[my_oid]["graph"] == LINKS[:1] and log[their_oid]["graph"] == LINKS[1:]


# ---- the CLI -------------------------------------------------------------------------------------------

def _run_commit(monkeypatch, tmp_path, *argv, shallow=False):
    calls, buffered = [], []
    kl = SimpleNamespace(shallow=shallow, commit=lambda *a, **kw: calls.append(kw) or "blake3://oid")
    monkeypatch.setattr(cli, "_open", lambda dep: (kl, "SIGNER"))
    monkeypatch.setattr(cli, "_author", lambda signer: AUTHOR)
    monkeypatch.setattr(cli, "save_worktree", lambda *a: None)
    monkeypatch.setattr(cli, "save_pending_message", lambda dep, m: buffered.append(m))
    try:
        cli.main(["commit", "--as", str(tmp_path), "-m", "msg", *argv])
    except SystemExit as e:
        return calls, buffered, str(e)
    return calls, buffered, None


def test_the_cli_takes_repeated_links(monkeypatch, tmp_path):
    calls, _, err = _run_commit(monkeypatch, tmp_path, "--link", "intent:achieves", PLAN,
                                "--link", "rel:references", BUILD)
    assert err is None
    assert calls[0]["graph"] == [commit_link("intent:achieves", PLAN), commit_link("rel:references", BUILD)]


def test_the_cli_without_links_commits_as_before(monkeypatch, tmp_path):
    calls, _, err = _run_commit(monkeypatch, tmp_path)
    assert err is None and not calls[0]["graph"]


def test_the_cli_refuses_an_unknown_predicate(monkeypatch, tmp_path):
    calls, _, err = _run_commit(monkeypatch, tmp_path, "--link", "achieves", PLAN)
    assert calls == [] and "nothing committed" in err and "achieves" in err


def test_the_cli_refuses_links_on_a_shallow_worktree(monkeypatch, tmp_path):
    calls, buffered, err = _run_commit(monkeypatch, tmp_path, "--link", "intent:achieves", PLAN, shallow=True)
    assert calls == [] and buffered == [] and "shallow" in err
    assert _run_commit(monkeypatch, tmp_path, shallow=True)[1] == ["msg"]        # without links, buffered as before


def test_the_vcs_commit_type_is_unchanged():
    """`graph` is the base type's field, so no book needs a new `vcs_commit` type doc to read a link."""
    assert VCS_COMMIT_TYPE_DOC["$version"] == "1.0.0"
    assert "graph" not in VCS_COMMIT_TYPE_DOC["schema"]["properties"]
    assert _build()["ytype"] == VCS_COMMIT_YTYPE
