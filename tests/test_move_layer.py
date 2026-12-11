"""scripts/move_layer.py: the helpers the layer moves rely on (shim text, held-back test detection, private names)."""
import importlib.util
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("move_layer", ROOT / "scripts" / "move_layer.py")
ml = importlib.util.module_from_spec(spec)
sys.modules["move_layer"] = ml
spec.loader.exec_module(ml)

UNIVERSE = {"content": ["keyring", "operator_vault", "files"], "mnembook": ["client"]}


def test_named_modules_sees_plain_dotted_and_from_imports_including_as():
    src = ("from content.keyring import x\n"
           "import mnembook.client\n"
           "from content import operator_vault as ov\n"
           "from content import (files,\n    other)\n"
           "'content.nope'\n")
    assert ml.named_modules(src, UNIVERSE) == {"content.keyring", "mnembook.client", "content.operator_vault", "content.files"}


def _fake_core(monkeypatch, name, **attrs):
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    monkeypatch.setitem(sys.modules, name, mod)
    return mod


def test_a_copy_shim_reexports_all_and_public_names_left_out_of_all_and_the_privates(monkeypatch):
    def hidden():
        """defined in the core module but not in its __all__"""
    hidden.__module__ = "mnem_core.sample"
    _fake_core(monkeypatch, "mnem_core.sample", __all__=["shown"], shown=1, hidden=hidden, _priv=2, _other=3)
    ns = {"__name__": "content.sample"}
    exec(ml.shim_text("content", "sample", ["_priv"], False), ns)
    assert ns["shown"] == 1 and ns["hidden"] is hidden and ns["_priv"] == 2
    assert "_other" not in ns and "_m" not in ns


def test_an_alias_shim_makes_the_old_name_the_core_module_itself(monkeypatch):
    core = _fake_core(monkeypatch, "mnem_core.sample", x=1)
    monkeypatch.setitem(sys.modules, "content.sample", None)
    exec(ml.shim_text("content", "sample", [], True), {"__name__": "content.sample"})
    assert sys.modules["content.sample"] is core


def test_a_mnembook_shim_targets_the_mnembook_subpackage():
    assert "mnem_core.mnembook.client" in ml.shim_text("mnembook", "client", [], False)


def test_private_names_used_finds_imports_aliases_and_drops_comment_only_names(tmp_path):
    (tmp_path / "services/content/content").mkdir(parents=True)
    (tmp_path / "services/content/content/keyring.py").write_text("def _a(): pass\ndef _b(): pass\n_c = 1\n# _d\n")
    (tmp_path / "services/content/content/user.py").write_text(
        "from content.keyring import _a\nfrom content import keyring as k\nx = k._b\ny = getattr(k, '_c')\n# _d is only a comment\n")
    names, patched = ml.private_names_used(tmp_path, "content", "keyring")
    assert names == ["_a", "_b", "_c"] and patched == []


def test_a_test_that_climbs_out_of_its_service_dir_is_held_back():
    assert ml.reaches_outside_service("_REPO = pathlib.Path(__file__).resolve().parents[3]\n")
    assert not ml.reaches_outside_service("HERE = Path(__file__).resolve().parent\nX = Path(__file__).parents[1]\n")


def test_nested_dirname_of_file_is_held_back_too():
    assert ml.reaches_outside_service("_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))\n")
    assert not ml.reaches_outside_service("HERE = os.path.dirname(os.path.abspath(__file__))\n")
