"""B11 wave d: the archivist's `ops/` flows (join-request, register-join, file-request-kilai, read-correspondence,
_vault_cli, kilai) moved to `mnem_core.ops`; the four edges of `kilai` to code that stays in the archivist are
injected, and core refuses when nothing is (mnem-archivist docs/b11-split-plan.md, wave d)."""
from __future__ import annotations

import ast
import os
import sys
import types

import pytest

from mnem_core import ops
from mnem_core.ops import file_request_kilai, join_request, kilai, read_correspondence, register_join, vault_cli

MOVED = [join_request, register_join, file_request_kilai, read_correspondence, vault_cli, kilai]
ARCHIVIST_ONLY = {"content", "physical", "bootstrap", "index", "mnembook", "_vault_cli", "kilai"}


@pytest.fixture(autouse=True)
def _nothing_registered():
    ops.clear_ops_edges()
    yield
    ops.clear_ops_edges()


def _imports(mod) -> list:
    """Every module name `mod` imports, at module level AND inside functions, plus `__import__("x")` strings."""
    tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out += [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            out.append(("." * n.level) + (n.module or ""))
        elif isinstance(n, ast.Call) and getattr(n.func, "id", None) == "__import__" and n.args \
                and isinstance(n.args[0], ast.Constant):
            out.append(n.args[0].value)
    return out


@pytest.mark.parametrize("mod", MOVED, ids=lambda m: m.__name__)
def test_the_moved_flows_import_no_archivist_code(mod):
    """Core imports no archivist package, anywhere in the file: what stays there is injected."""
    assert [x for x in _imports(mod) if x.split(".")[0] in ARCHIVIST_ONLY] == []


@pytest.mark.parametrize("mod", MOVED, ids=lambda m: m.__name__)
def test_the_moved_flows_import_only_the_stdlib_and_core_at_module_level(mod):
    """Importing them stays cheap and offline: substrate, cryptography and the network are imported in function bodies."""
    tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
    top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    names = [a.name for n in top if isinstance(n, ast.Import) for a in n.names] + \
        [(n.module or "") for n in top if isinstance(n, ast.ImportFrom)]
    assert [x for x in names if x != "__future__" and x.split(".")[0] not in sys.stdlib_module_names
            and x.split(".")[0] != "mnem_core"] == []


@pytest.mark.parametrize("mod", MOVED, ids=lambda m: m.__name__)
def test_the_moved_flows_touch_no_sys_path(mod):
    """The scripts put `services/*` and `ops/` on `sys.path`; the core modules do not (the archivist's wrappers do)."""
    src = open(mod.__file__, encoding="utf-8").read()
    assert "sys.path.insert" not in src and "__file__" not in src


def test_each_flow_keeps_its_main():
    for mod in (join_request, register_join, file_request_kilai, read_correspondence, kilai):
        assert callable(mod.main), mod.__name__
    assert not hasattr(vault_cli, "main")   # a library for the flows, never a script


def test_the_flows_share_one_vault_door():
    """Every flow binds through the same `vault_cli` module object (a patch on it is seen by all of them)."""
    for mod in (join_request, register_join, file_request_kilai, read_correspondence):
        assert mod.vcli is vault_cli
    from mnem_core import operator_vault
    assert vault_cli.ov is operator_vault and join_request.ov is operator_vault


# -- the injected edges -----------------------------------------------------------------------------------------

def test_ops_edge_refuses_until_registered():
    for name in ops.OPS_EDGES:
        with pytest.raises(ValueError, match=f"no '{name}' is registered"):
            ops.ops_edge(name)


def test_register_ops_edges_checks_names_and_callables():
    with pytest.raises(TypeError, match="unknown ops edge"):
        ops.register_ops_edges(principal_bok=lambda: None)
    with pytest.raises(TypeError, match="must be callable"):
        ops.register_ops_edges(pr_surface="bootstrap.pr_surface")
    with pytest.raises(KeyError):
        ops.ops_edge("nope")
    f = lambda: "x"   # noqa: E731
    ops.register_ops_edges(pr_surface=f)
    assert ops.ops_edge("pr_surface") is f
    ops.clear_ops_edges()
    with pytest.raises(ValueError):
        ops.ops_edge("pr_surface")


def _args(tmp_path, **kw):
    a = dict(dep_dir=str(tmp_path / "dep"), pr_book="PB", pr_channel=7)
    a.update(kw)
    return types.SimpleNamespace(**a)


def _fake_stack():
    return types.SimpleNamespace(make_store=lambda book: f"store:{book}", mnembook="MB", repository="REPO")


def test_request_book_refuses_without_a_principal_book(tmp_path, monkeypatch):
    monkeypatch.setattr(kilai, "build_stacks", lambda dep, book, ch: (_fake_stack(), None, b"k", "SIGNER"))
    with pytest.raises(ValueError, match="principal_book"):
        kilai._request_book(_args(tmp_path))


def test_request_book_and_pr_filer_go_through_the_injected_edges(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(kilai, "build_stacks", lambda dep, book, ch: (_fake_stack(), None, b"k" * 32, "SIGNER"))

    def principal_book(archiver, *, channel_id, book_uuid, key, repository):
        seen["book"] = (type(archiver).__name__, channel_id, book_uuid, key, repository)
        return "BOOK"

    def pull_request_filer(book, *, requester, signer):
        seen["filer"] = (book, requester, signer)
        return "FILER"

    ops.register_ops_edges(principal_book=principal_book, pull_request_filer=pull_request_filer)
    assert kilai._request_book(_args(tmp_path)) == ("BOOK", "SIGNER")
    assert seen["book"] == ("Archiver", 7, "PB", b"k" * 32, "REPO")
    signer = types.SimpleNamespace(ss58_address="5Fsigner")
    assert kilai._pr_filer(_args(tmp_path), signer) == "FILER"
    assert seen["filer"] == ("BOOK", "5Fsigner", signer)
    assert kilai._pr_filer(_args(tmp_path, pr_book=None, pr_channel=None), signer) is None   # no PR book named


def test_serve_execs_the_registered_script(tmp_path, monkeypatch):
    calls = []

    class _Execd(Exception):
        pass

    def execvp(prog, argv):   # the real one never returns
        calls.append((prog, argv))
        raise _Execd

    monkeypatch.setattr(os, "execvp", execvp)
    with pytest.raises(ValueError, match="kilai_serve_script"):
        kilai.main(["serve", "--as", str(tmp_path)])
    ops.register_ops_edges(kilai_serve_script=lambda: "/archivist/ops/kilai-serve.sh")
    with pytest.raises(_Execd):
        kilai.main(["serve", "--as", str(tmp_path)])
    assert calls == [("bash", ["bash", "/archivist/ops/kilai-serve.sh", str(tmp_path)])]


def test_pr_command_reads_the_injected_pr_surface(tmp_path, monkeypatch):
    rows = [{"status": "pending", "target": "T", "requester": "5Freq", "params": {"pr_number": 3}}]
    book = types.SimpleNamespace(list_pull_requests=lambda **kw: rows)
    monkeypatch.setattr(kilai, "_request_book", lambda a: (book, "SIGNER"))
    with pytest.raises(ValueError, match="pr_surface"):
        kilai._pr_command(types.SimpleNamespace(pr_cmd="list", target_book="T", status=None))
    ops.register_ops_edges(pr_surface=lambda: types.SimpleNamespace())
    assert kilai._pr_command(types.SimpleNamespace(pr_cmd="list", target_book="T", status=None)) == 0


# -- file_request_kilai reads the record from core --------------------------------------------------------------

def test_file_request_kilai_reads_the_record_from_core():
    from mnem_core import request_record
    assert file_request_kilai.DECIDED_STATUSES == tuple(s for s in request_record.REQUEST_STATUSES if s != "pending")
    req = {"kind": "grant_role", "created_at": "2026-12-10T08:00:00Z", "uuid": "u-1"}
    assert file_request_kilai.request_shard_path(req) == request_record.shard_path(req["created_at"], "u-1")
    assert file_request_kilai._request_type_resolver()("request") is request_record.REQUEST_LOCAL_TYPE
