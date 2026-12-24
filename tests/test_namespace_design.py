"""The `design_namespaces` request: its frozen vectors, its digests and its place in the request record."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

import jsonschema
import pytest

from mnem_core import namespace_design as nd
from mnem_core import request_record as r

CONTRACTS = Path(__file__).resolve().parent.parent / "contracts"
FILE = CONTRACTS / "design-namespaces-v1.json"
REQUESTER = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"      # a public development account
V = json.loads(FILE.read_text(encoding="utf-8"))


def _generator():
    spec = importlib.util.spec_from_file_location("make_design_namespaces_v1",
                                                  CONTRACTS / "make_design_namespaces_v1.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _named(key):
    return pytest.mark.parametrize("v", V[key], ids=[v["name"] for v in V[key]])


def _valid(name="every op"):
    return copy.deepcopy(next(v for v in V["valid"] if v["name"] == name)["params"])


# --- the frozen file ---------------------------------------------------------------------------------------

def test_the_vector_file_is_frozen():
    gen = _generator()
    assert gen.dump(gen.build()) == FILE.read_text(encoding="utf-8")


def test_vector_names_are_unique():
    for key in ("trees", "invalid_trees", "valid", "invalid"):
        names = [v["name"] for v in V[key]]
        assert len(names) == len(set(names)), key


@pytest.mark.parametrize("v", V["canonical_json"], ids=range(len(V["canonical_json"])))
def test_canonical_json(v):
    assert nd.canonical_json(v["value"]) == v["text"].encode("ascii")


@_named("trees")
def test_tree_digest(v):
    assert nd.tree_digest(v["base"], v["nodes"]) == v["seen"]


@_named("invalid_trees")
def test_tree_digest_refuses(v):
    with pytest.raises(ValueError) as e:
        nd.tree_digest(v["base"], v["nodes"])
    assert v["error"] in str(e.value)


@_named("valid")
def test_valid(v):
    p = v["params"]
    nd.validate_design(p, v["target"])
    assert nd.design_digest(p["design"], p["base"], p["ops"]) == p["digest"]


@_named("invalid")
def test_invalid(v):
    with pytest.raises(ValueError) as e:
        nd.validate_design(v["params"], v["target"])
    assert v["error"] in str(e.value)


# --- the digests, beyond the vectors -----------------------------------------------------------------------

def _reversed_keys(v):
    if isinstance(v, dict):
        return {k: _reversed_keys(v[k]) for k in reversed(v)}
    return [_reversed_keys(x) for x in v] if isinstance(v, list) else v


def test_key_order_does_not_change_the_digest_but_op_order_does():
    p = _valid()
    q = _reversed_keys(p)
    assert list(q) != list(p)
    nd.validate_design(q, "/acme")
    assert nd.design_digest(q["design"], q["base"], q["ops"]) == p["digest"]
    assert nd.design_digest(p["design"], p["base"], p["ops"][::-1]) != p["digest"]


def test_every_part_of_a_design_is_under_its_digest():
    p = _valid()
    for change in (lambda q: q["design"].update(note="x"), lambda q: q["base"].update(seen="0" * 64),
                   lambda q: q["ops"].pop(), lambda q: q["ops"][-1].update(tier="listener")):
        q = copy.deepcopy(p)
        change(q)
        with pytest.raises(ValueError, match="digest does not match"):
            nd.validate_design(q, "/acme")


@pytest.mark.parametrize("bad, words", [
    (1.0, "float"), ({"a": [1, 2.5]}, r"value\.a\[1\] is a float"), (float("nan"), "float"),
    ({1: "a"}, "key that is not a string"), ((1, 2), "tuple"), (b"x", "bytes"), ({"a": {1}}, "set")])
def test_canonical_json_refuses_what_json_would_coerce(bad, words):
    with pytest.raises(ValueError, match=words):
        nd.canonical_json(bad)


def test_the_digests_change_nothing_they_are_given():
    tree = next(t for t in V["trees"] if "not in channel order" in t["name"])
    nodes = copy.deepcopy(tree["nodes"])
    nd.tree_digest("/acme", nodes)
    assert nodes == tree["nodes"]
    p = _valid()
    nd.validate_design(p, "/acme")
    assert p == _valid()


def test_tree_digest_checks_its_base_and_its_list():
    for base in ("acme", "/system", None):
        with pytest.raises(ValueError, match="^base"):
            nd.tree_digest(base, [])
    with pytest.raises(ValueError, match="nodes must be a list"):
        nd.tree_digest("/acme", None)
    with pytest.raises(ValueError, match=r"nodes\[0\] must be an object"):
        nd.tree_digest("/acme", ["x"])


# --- values the vector file leaves out --------------------------------------------------------------------

@pytest.mark.parametrize("path, value, words", [
    (("design", "version"), 1.0, "design.version must be 1"),
    (("ops", 5, "channel"), 57.0, "must be a channel number"),
    (("ops", 5, "channel"), float("inf"), "must be a channel number"),
    (("ops",), (), "ops must be a list")])
def test_values_the_vectors_leave_out(path, value, words):
    p = _valid()
    at = p
    for k in path[:-1]:
        at = at[k]
    at[path[-1]] = value
    with pytest.raises(ValueError, match=words):
        nd.validate_design(p, "/acme")


@pytest.mark.parametrize("params", [None, [], "x", {1: 2, "a": 3}])
def test_params_that_are_no_object(params):
    with pytest.raises(ValueError, match="^params"):
        nd.validate_design(params)


def test_the_address_check_agrees_with_the_chain_library():
    ss58 = pytest.importorskip("scalecodec.utils.ss58")
    for i in range(200):
        key = hashlib.sha256(bytes([i])).digest() if i > 1 else bytes([255 * i]) * 32
        assert nd._is_address(ss58.ss58_encode(key, ss58_format=42))
        for other in (0, 41, 43, 255):
            assert not nd._is_address(ss58.ss58_encode(key, ss58_format=other))


def test_any_one_character_typo_in_an_address_is_refused():
    for i in range(len(REQUESTER)):
        for c in "5zA":
            if c != REQUESTER[i]:
                assert not nd._is_address(REQUESTER[:i] + c + REQUESTER[i + 1:])


def test_a_huge_nested_value_is_refused_in_words():
    deep = []
    for _ in range(100_000):
        deep = [deep]
    for name, at in (("one op: retire_namespace (rm)", ("ops", 0, "channel")), ("every op", ("ops", 0, "path")),
                     ("every op", ("ops", 3, "namespace")), ("every op", ("ops", 5, "to")), ("every op", ("base", "path")),
                     ("every op", ("ops", 8, "on", "path")), ("every op", ("ops", 9, "on", "book", "namespace"))):
        p = _valid(name)
        spot = p
        for k in at[:-1]:
            spot = spot[k]
        spot[at[-1]] = deep
        with pytest.raises(ValueError, match="got list"):
            nd.validate_design(p)
    with pytest.raises(ValueError, match="got list"):
        nd.tree_digest(deep, [])
    with pytest.raises(ValueError, match="nested too deeply"):
        nd.design_digest({}, {}, deep)


def test_the_vectors_cover_every_op():
    assert {op["op"] for op in _valid()["ops"]} == set(nd.OP_FIELDS)


def test_which_characters_are_hidden_and_which_show_nothing():
    hidden = {*range(0x20), *range(0x7f, 0xa0), 0x2028, 0x2029, *range(0x202a, 0x202f), *range(0x2066, 0x206a)}
    assert {c for c in range(0x110000) if nd._HIDDEN_RE.match(chr(c))} == hidden
    unseen = {c for c in range(0x110000) if not nd._is_visible(chr(c))}
    assert {0x20, 0xa0, 0xad, 0x115f, 0x1160, 0x200b, 0x2800, 0x3164, 0xfeff, 0xffa0, 0xe0041} <= unseen
    assert hidden <= unseen and {c for c in range(0x110000) if chr(c).isspace()} <= unseen
    assert not unseen & {*range(0x21, 0x7f), 0x0b95, 0x05d0, 0x1f331}


# --- the request kind --------------------------------------------------------------------------------------

def _build(params, target="/acme", **kw):
    return r.build_request("design_namespaces", target, REQUESTER, created_at="2026-12-22T00:00:00Z", params=params, **kw)


def test_the_kind_is_in_the_vocabulary_and_the_type():
    assert nd.DESIGN_KIND == "design_namespaces" and nd.DESIGN_KIND in r.REQUEST_KINDS
    assert nd.DESIGN_KIND in r.REQUEST_LOCAL_TYPE["schema"]["properties"]["kind"]["x:enum"]
    assert "`design_namespaces`" in r.REQUEST_LOCAL_TYPE["description"]


@_named("valid")
def test_build_request_takes_every_valid_design(v):
    y = _build(v["params"], v["target"])
    assert (y["kind"], y["target"], y["status"], y["params"]) == (nd.DESIGN_KIND, v["target"], "pending", v["params"])


@_named("invalid")
def test_build_request_refuses_every_invalid_one(v):
    with pytest.raises(ValueError) as e:
        _build(v["params"], v["target"])
    assert str(e.value).startswith("design_namespaces ") and v["error"] in str(e.value)


def test_the_wall_stands_at_every_status_and_without_params():
    p = _valid()
    assert _build(p, status="done")["status"] == "done"
    p["extra"] = 1
    for status in ("pending", "in_progress", "done"):
        with pytest.raises(ValueError, match="unknown field"):
            _build(p, status=status)
    with pytest.raises(ValueError, match="params must be an object"):
        _build(None)


def test_a_built_request_validates_against_its_own_type():
    y = _build(_valid("a non-ASCII title and note"))
    jsonschema.validate(y, r.REQUEST_LOCAL_TYPE["schema"])
    assert json.loads(json.dumps(y))["params"] == y["params"]
