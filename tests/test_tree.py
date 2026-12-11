"""Slice T1: the /ytypes/list/ yObj + folder-kuri primitive — the atom of the tree model
(the reference mnem app's cascade). A folder is a `/ytypes/list/` yObj whose `items` carry child kuris, and the
folder's OWN kuri is blake3://<canonical-JSON hash>, so a child change cascades into the parent hash.
Canonical JSON + kuri formatting match the reference mnem app (content_hash.py) so both systems hash a yObj alike."""
import re

import pytest

from mnem_core.tree import Entry, build_list_yobj, canonical_json, yobj_kuri

REQUIRED = {"ytype", "ytype_label", "name", "label", "description", "items", "graph"}
ITEM_REQUIRED = {"yobj_name", "ytype", "ytype_name", "ytype_label", "yobj", "yobj_label"}


def _entries():
    return [
        Entry(name="photos", ytype="/ytypes/list/", yobj="/photos.list.yobj",
              kuri="blake3://" + "aa" * 32, label="photos"),
        Entry(name="notes.txt", ytype="/ytypes/document/", yobj="/notes.txt",
              kuri="blake3://" + "bb" * 32, label="notes.txt"),
    ]


def test_build_list_yobj_has_all_required_schema_fields():
    y = build_list_yobj("/", _entries())
    assert REQUIRED <= set(y)
    assert y["ytype"] == "/ytypes/list/" and y["ytype_label"] == "List"
    assert y["graph"] == []
    for item in y["items"]:
        assert ITEM_REQUIRED <= set(item)


def test_build_list_yobj_is_strictly_validated_at_construction():
    """The folder yObj is the book's structural skeleton (it cascades into every commit's root_kuri), so it
    is validated strictly — closed predicates + the bundled /ytypes/list/ schema + a closed top level — when
    built. A clean folder validates; a malformed one cannot be constructed (fails fast, not at cascade)."""
    from mnem_core.schema import YObjValidationError

    build_list_yobj("/docs", _entries())                   # clean → constructs

    # a folder yObj can only go wrong via the builder; simulate the gate the builder runs:
    from mnem_core.schema import validate_yobj
    good = build_list_yobj("/", _entries())
    with pytest.raises(YObjValidationError):
        validate_yobj({**good, "itemz": good["items"]}, strict=True)   # typo'd top-level field is rejected
    with pytest.raises(YObjValidationError):
        validate_yobj({**good, "items": "not-a-list"}, require_schema=True)   # wrong type for items


def test_name_matches_list_schema_pattern():
    # /ytypes/list/ schema: name must match ^[a-zA-Z0-9_-]+$
    assert re.fullmatch(r"[a-zA-Z0-9_-]+", build_list_yobj("/my docs/", [])["name"])
    assert build_list_yobj("/", [])["name"] == "root"


def test_item_carries_child_kuri_when_present_else_omitted():
    y = build_list_yobj("/", [
        Entry(name="a", ytype="/ytypes/list/", yobj="/a", kuri="blake3://" + "cc" * 32),
        Entry(name="b", ytype="/ytypes/list/", yobj="/b"),  # no kuri computed yet
    ])
    assert y["items"][0]["kuri"] == "blake3://" + "cc" * 32
    assert "kuri" not in y["items"][1]  # omitted, never a null


def test_ytype_name_and_label_derived_from_ytype():
    y = build_list_yobj("/", _entries())
    assert y["items"][0]["ytype_name"] == "list" and y["items"][0]["ytype_label"] == "List"
    assert y["items"][1]["ytype_name"] == "document" and y["items"][1]["ytype_label"] == "Document"


def test_canonical_json_is_sorted_and_compact():
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_folder_kuri_is_blake3_of_canonical_json():
    blake3 = pytest.importorskip("blake3")
    y = build_list_yobj("/", _entries())
    expected = "blake3://" + blake3.blake3(canonical_json(y).encode("utf-8")).hexdigest()
    assert yobj_kuri(y) == expected
    assert yobj_kuri(y).startswith("blake3://")


def test_kuri_is_deterministic():
    assert yobj_kuri(build_list_yobj("/", _entries())) == yobj_kuri(build_list_yobj("/", _entries()))


def test_child_kuri_change_cascades_into_folder_kuri():
    # the Merkle property: change ONE child's content address -> the parent's hash moves
    base = yobj_kuri(build_list_yobj("/", _entries()))
    moved = yobj_kuri(build_list_yobj("/", [
        Entry(name="photos", ytype="/ytypes/list/", yobj="/photos.list.yobj",
              kuri="blake3://" + "dd" * 32, label="photos"),  # different child kuri
        Entry(name="notes.txt", ytype="/ytypes/document/", yobj="/notes.txt",
              kuri="blake3://" + "bb" * 32, label="notes.txt"),
    ]))
    assert moved != base


def test_build_list_yobj_MATERIALIZES_a_generator_before_folding_it():
    """The one place absent-vs-zero is reachable in the wrong direction, pinned.

    `entries` is consumed twice — building `items`, then folding. Handed a GENERATOR, the second pass sees
    an exhausted iterator and `fold_leaf_count` returns 0, not None: `build_list_yobj` then writes a real,
    KNOWN `leaf_count: 0` onto a folder that plainly is not empty. A wrong number that claims to be right
    is worse than the unknown the whole design is built to preserve.

    No caller passes a generator today, which is exactly why this needs a test rather than an argument."""
    from mnem_core.tree import build_list_yobj, Entry, LIST_YTYPE

    def gen():
        yield Entry(name="a", ytype="/ytypes/post/", yobj="/a.yobj", kuri="blake3://aa", label="/a.yobj")
        yield Entry(name="sub", ytype=LIST_YTYPE, yobj="/sub/", kuri="blake3://bb", label="/sub",
                    leaf_count=41)

    y = build_list_yobj("/", gen())
    assert len(y["items"]) == 2, "the generator was consumed before the items were built"
    assert y["leaf_count"] == 42, (
        f"leaf_count is {y.get('leaf_count')} — a generator was folded after being exhausted")


def test_build_list_yobj_says_ZERO_only_when_the_folder_really_is_empty():
    """The positive control: 0 is a legitimate answer, so the test above must not be read as 'never 0'."""
    from mnem_core.tree import build_list_yobj
    assert build_list_yobj("/empty", [])["leaf_count"] == 0
