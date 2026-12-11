"""B11 wave c: `bootstrap_plan`, `kilai_window` and `kilai_stacks` moved from the archivist's `bootstrap`; the
`Stack` surface and the edges to code that stays (the stack builder, the index, the window committer) are injected,
and core refuses when nothing is (mnem-archivist docs/b11-split-plan.md, wave c)."""
from __future__ import annotations

import types

import pytest

from mnem_core import bootstrap_plan, kilai_stacks, kilai_window, stack_surface
from mnem_core.app_session import FileSessionStore

MNEMONIC = "bottom drive obey lake curtain smoke basket hold race lonely fit walk"   # a public test phrase
KEY = bytes(range(32))


@pytest.fixture(autouse=True)
def _nothing_registered(monkeypatch):
    stack_surface.clear_stack_wiring()
    monkeypatch.setattr(kilai_window, "_COMMITTER", {})
    yield
    stack_surface.clear_stack_wiring()


# -- bootstrap_plan ---------------------------------------------------------------------------------------------

def test_default_config_per_mode_and_overrides(monkeypatch):
    monkeypatch.setenv("MNEM_CHAIN_NAME", "demo")
    local = bootstrap_plan.default_config("local")
    assert (local.mode, local.chain_url, local.storage_dir, local.cloud_store_ref) == \
        ("local", bootstrap_plan.LOCAL_CHAIN, "~/.mnem-archivist/store", None)
    assert local.chain_name == "demo"
    cloud = bootstrap_plan.default_config("cloud", cloud_store_ref="gs://b/p", inventory_channel_id=3)
    assert (cloud.mode, cloud.storage_dir, cloud.cloud_store_ref, cloud.inventory_channel_id) == \
        ("cloud", None, "gs://b/p", 3)
    assert bootstrap_plan.default_config("local", chain_name="x").chain_name == "x"
    with pytest.raises(ValueError, match="unknown config overrides"):
        bootstrap_plan.default_config("local", nope=1)
    with pytest.raises(ValueError, match="mode must be"):
        bootstrap_plan.default_config("moon")


# -- stack_surface ----------------------------------------------------------------------------------------------

class _Stack:
    mnembook = keyring = repository = None

    def book_store(self, book_uuid): ...
    def conversation_book(self, book_uuid, channel_id, *, key=None): ...
    def open_book(self, book_uuid, channel_id, *, key=None): ...
    def provision_principal(self, addr, **kw): ...
    def commit(self, *a, **kw): ...
    def anchor_book(self, *a, **kw): ...
    def vcs_init(self, *a, **kw): ...
    def vcs_commit(self, *a, **kw): ...


class _Factories:
    def __init__(self):
        self.namespaces = []

    def memory_index(self): return ("repo", "outbox", "heads")
    def sqlite_index(self, path): return ("repo", "outbox", "heads")
    def datastore_index(self, client, *, read_only): return ("repo", "outbox", "heads")

    def datastore_client(self, namespace=None):
        self.namespaces.append(namespace)
        return ("ds", namespace)

    def principal_book(self, archiver, **kw): return "inventory"


def test_the_stack_protocol_is_the_measured_surface():
    assert isinstance(_Stack(), stack_surface.Stack)
    for gone in ("book_store", "mnembook", "provision_principal"):
        partial = type("Partial", (), {k: v for k, v in vars(_Stack).items() if k != gone})
        assert not isinstance(partial(), stack_surface.Stack), gone
    members = {n for n in vars(stack_surface.Stack) if not n.startswith("_")} | \
        set(stack_surface.Stack.__annotations__)
    assert members == {"mnembook", "keyring", "repository", "book_store", "conversation_book", "open_book",
                       "provision_principal", "commit", "anchor_book", "vcs_init", "vcs_commit"}


def test_stack_wiring_refuses_until_registered_and_checks_the_factories():
    with pytest.raises(ValueError, match="no stack builder is registered"):
        stack_surface.stack_wiring()
    with pytest.raises(TypeError):
        stack_surface.register_stack_wiring(lambda c, **kw: _Stack(), object())
    with pytest.raises(TypeError):
        stack_surface.register_stack_wiring("not callable", _Factories())
    build, factories = (lambda c, **kw: _Stack()), _Factories()
    stack_surface.register_stack_wiring(build, factories)
    assert stack_surface.stack_wiring() == (build, factories)


# -- kilai_stacks -----------------------------------------------------------------------------------------------

def _env(monkeypatch, **values):
    for k in ("MNEM_RPC", "MNEM_RELAY_URL", "MNEM_RELAY_TOKEN", "MNEM_CLOUD_STORE_REF", "MNEM_INDEX_URL",
              "MNEM_INDEX_DB", "MNEM_STORE_DIR", "MNEM_KEYRING_PATH", "MNEM_CONTENT_KEY_HEX",
              "MNEM_INDEX_DATASTORE_NAMESPACE", "MNEM_INDEX_BACKEND", "MNEM_OPERATOR_MNEMONIC", "MNEM_CHAIN_NAME"):
        monkeypatch.delenv(k, raising=False)
    for k, v in values.items():
        monkeypatch.setenv(k, v)


def test_build_stacks_refuses_without_a_registered_builder(tmp_path, monkeypatch):
    _env(monkeypatch, MNEM_RELAY_URL="https://relay.test", MNEM_OPERATOR_MNEMONIC=MNEMONIC,
         MNEM_CONTENT_KEY_HEX=KEY.hex())
    with pytest.raises(ValueError, match="no stack builder is registered"):
        kilai_stacks.build_stacks(str(tmp_path), "BK", 1)


def test_build_stacks_builds_through_the_injected_builder_and_index_factories(tmp_path, monkeypatch):
    """The relay anchors, the content is a bucket, and the origin reads the tenant's shared Datastore index:
    the namespace reaches the INJECTED `datastore_client` factory, and both stacks come from the injected builder."""
    pytest.importorskip("substrateinterface")
    from mnem_core.mnembook.relay_client import RelayMnembook

    _env(monkeypatch, MNEM_RELAY_URL="https://relay.test", MNEM_RELAY_TOKEN="tok", MNEM_OPERATOR_MNEMONIC=MNEMONIC,
         MNEM_CONTENT_KEY_HEX=KEY.hex(), MNEM_CLOUD_STORE_REF="gs://tenant-content",
         MNEM_INDEX_DATASTORE_NAMESPACE="tenant-ns")
    calls, factories = [], _Factories()
    stack_surface.register_stack_wiring(lambda config, **kw: calls.append((config, kw)) or _Stack(), factories)

    origin, local, key, signer = kilai_stacks.build_stacks(str(tmp_path / "wt"), "BK", 1)

    assert key == KEY and signer.ss58_address
    assert isinstance(origin, _Stack) and isinstance(local, _Stack)
    assert factories.namespaces == ["tenant-ns"]
    (ocfg, okw), (lcfg, lkw) = calls
    assert ocfg.mode == "cloud" and ocfg.cloud_store_ref == "gs://tenant-content"
    assert okw["datastore_client"] == ("ds", "tenant-ns") and okw["index_read_only"] is True
    assert lcfg.storage_dir == str(tmp_path / "wt" / "store") and "datastore_client" not in lkw
    assert isinstance(okw["mnembook"], RelayMnembook) and okw["mnembook"] is lkw["mnembook"]
    assert okw["chain_client"] is None


def test_state_file_round_trip(tmp_path):
    kilai_stacks._write_state(str(tmp_path), {"shallow": True})
    assert kilai_stacks.STATE_FILE == "kilai.json"
    assert kilai_stacks.is_shallow(str(tmp_path)) is True


@pytest.mark.parametrize("mod", [kilai_stacks, kilai_window, bootstrap_plan])
def test_the_moved_modules_import_only_the_stdlib_at_module_level(mod):
    """Importing them stays cheap and offline (the archivist's `live_kilai` guard relies on it): every chain,
    store and core import is inside a function body."""
    import ast
    import sys
    tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
    top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    names = [a.name for n in top if isinstance(n, ast.Import) for a in n.names] + \
        [("." * n.level) + (n.module or "") for n in top if isinstance(n, ast.ImportFrom)]
    assert [x for x in names if x != "__future__" and x.split(".")[0] not in sys.stdlib_module_names] == []


# -- kilai_window -----------------------------------------------------------------------------------------------

class _NoTasks:
    def create_task(self, *a, **kw): return {"task_created": False}


def _window(tmp_path):
    kl = types.SimpleNamespace(local_stack="LOCAL", origin=types.SimpleNamespace(book_uuid="BK", channel_id=4))
    return kilai_window.KilaiWindow(kl, store=FileSessionStore(str(tmp_path / "s")), signer="SIGNER",
                                    tasks=_NoTasks(), now=lambda: 1_000_000.0)


def test_window_commit_refuses_without_a_committer(tmp_path):
    w = _window(tmp_path)
    with pytest.raises(ValueError, match="no window committer is registered"):
        w.commit(5)


def test_window_commit_delegates_to_the_registered_committer(tmp_path):
    seen = []

    def committer(local_stack, book_uuid, channel_id, window, **kw):
        seen.append((local_stack, book_uuid, channel_id, window, kw["signer"]))
        return {"done": True}

    kilai_window.register_window_committer(committer)
    assert kilai_window.window_committer() is committer
    w = _window(tmp_path)
    assert w.commit(5) == {"done": True}
    assert seen == [("LOCAL", "BK", 4, 5, "SIGNER")] and w.min_window == 6
    with pytest.raises(TypeError):
        kilai_window.register_window_committer(None)
