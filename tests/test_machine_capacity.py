"""`machine_capacity` 1.0.0 (machine-agents design step MC1): the person's typed token budgets for a machine.

What is pinned: the record carries exactly the typed budgets (a 5-hour and a 7-day budget in whole tokens), a buffer
percent, who set it and when it was approved, and NOTHING else; no default, no plan's number is in the code; every
number is a whole integer in range (never a bool, a float or a string) and the week holds at least the 5-hour
budget; it is filed beside the machine's record (`.../machines/<m>/capacity.yobj`, both paths for a handle-owned
machine) only for an ACTIVE machine, a refile supersedes in place (a new approval), an unchanged one writes nothing,
and a read fails closed (two copies that disagree, or a hand-edited one, read as NO capacity). The directory's other
readers are unmoved by the extra record. Everything here is invented.
"""
from __future__ import annotations

import copy
import inspect

import pytest

from mnem_core import directory_machine as dm

ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
CAROL = "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeYum3PTXFy"
NOW = "2026-12-14T09:00:00Z"
LATER = "2026-12-20T09:00:00Z"
H = "abcdefgh"
FP = "a" * 64


def cap(**over):
    kw = dict(budget_5h_tokens=1_000_000, budget_week_tokens=12_000_000, buffer_percent=20, set_by=ALICE,
              approved_at=NOW)
    kw.update(over)
    return dm.build_machine_capacity(ALICE, "laptop", **kw)


class Book:
    def __init__(self):
        self.recs, self.anchors = {}, 0

    def define_type(self, *a, **k):
        return None

    def file_record(self, rec, path, *, ytype, signer, anchor, committed_at):
        self.recs[path] = copy.deepcopy(rec)

    def anchor(self, *, signer, committed_at, **k):
        self.anchors += 1
        return "root"

    def has_path(self, path):
        return path in self.recs

    def read_record(self, path):
        return self.recs[path]

    def list_records(self, folder, *, where=None):
        pre = f"/{folder}/"
        return [r for p, r in sorted(self.recs.items()) if p.startswith(pre) and (where is None or where(r))]


def _book(*, handle=None, status="active"):
    book = Book()
    kw = dict(owner={"handle": handle}, kind="unclassified", fingerprint=None) if handle else dict(fingerprint=FP)
    m = dm.build_machine(ALICE, "laptop", addresses=[BOB], spec={}, joined_at=NOW, **kw)
    dm.file_machine(book, m, signer=None, committed_at=NOW, anchor=False)
    if status == "retired":
        dm.retire_machine(book, ALICE, "laptop", retired_at=NOW, signer=None, committed_at=NOW)
    return book


# ---- the type and the builder ----------------------------------------------------------------------------------

def test_the_type_is_registered_with_the_directory_and_has_exactly_the_typed_fields():
    t = dm.MACHINE_CAPACITY_LOCAL_TYPE
    assert t["name"] == "machine_capacity" and t["$version"] == "1.0.0"
    assert t in dm.LOCAL_TYPES
    assert set(t["schema"]["required"]) == {"person", "machine", *dm.MACHINE_CAPACITY_KEYS[:3], "set_by",
                                           "approved_at"}
    assert set(t["schema"]["properties"]) == {"person", "machine", *dm.MACHINE_CAPACITY_KEYS}
    props = t["schema"]["properties"]
    assert props["budget_5h_tokens"]["type"] == props["budget_week_tokens"]["type"] == "integer"
    assert props["buffer_percent"]["maximum"] == dm.BUFFER_PERCENT_MAX == 50


def test_the_record_holds_the_typed_values_and_nothing_else():
    r = cap()
    assert r["ytype"] == dm.MACHINE_CAPACITY_YTYPE
    assert (r["budget_5h_tokens"], r["budget_week_tokens"], r["buffer_percent"]) == (1_000_000, 12_000_000, 20)
    assert r["set_by"] == ALICE and r["approved_at"] == NOW
    assert set(r) - {"ytype", "ytype_label", "name", "label", "description", "uuid", "graph"} == \
        {"person", "machine", *dm.MACHINE_CAPACITY_KEYS}
    assert dm._rebuilt(r) == r
    assert r["uuid"] == cap(budget_5h_tokens=5, budget_week_tokens=50)["uuid"]    # identity: person + machine only


def test_no_plan_number_is_in_the_code_the_builder_has_no_defaults():
    sig = inspect.signature(dm.build_machine_capacity)
    for name in ("budget_5h_tokens", "budget_week_tokens", "buffer_percent", "set_by", "approved_at"):
        assert sig.parameters[name].default is inspect.Parameter.empty, name
    with pytest.raises(TypeError):
        dm.build_machine_capacity(ALICE, "laptop")            # nothing typed, nothing built


@pytest.mark.parametrize("field,bad", [
    ("budget_5h_tokens", 0), ("budget_5h_tokens", -1), ("budget_5h_tokens", 1.5), ("budget_5h_tokens", "1000"),
    ("budget_5h_tokens", True), ("budget_5h_tokens", None), ("budget_5h_tokens", float("inf")),
    ("budget_5h_tokens", float("nan")), ("budget_5h_tokens", dm.BUDGET_TOKENS_MAX + 1),
    ("budget_week_tokens", 0), ("budget_week_tokens", -5), ("budget_week_tokens", 2.0), ("budget_week_tokens", "x"),
    ("budget_week_tokens", False), ("budget_week_tokens", dm.BUDGET_TOKENS_MAX + 1),
    ("buffer_percent", -1), ("buffer_percent", 51), ("buffer_percent", 12.5), ("buffer_percent", "20"),
    ("buffer_percent", True), ("buffer_percent", None),
    ("set_by", ""), ("set_by", "someone"), ("set_by", None), ("set_by", 5), ("set_by", "ABCDEFGH"),
    ("set_by", "5" + "x" * 80), ("set_by", ALICE[:-1] + ("a" if ALICE[-1] != "a" else "b")),
    ("approved_at", "yesterday"), ("approved_at", "2026-13-45T99:99:99Z"), ("approved_at", None),
    ("approved_at", "2026-12-14"),
])
def test_every_number_is_a_whole_integer_in_range_and_every_field_is_checked(field, bad):
    with pytest.raises(ValueError):
        cap(**{field: bad})


def test_the_edges_of_every_range_are_accepted():
    assert cap(budget_5h_tokens=1, budget_week_tokens=1)["budget_week_tokens"] == 1
    assert cap(budget_5h_tokens=dm.BUDGET_TOKENS_MAX, budget_week_tokens=dm.BUDGET_TOKENS_MAX)
    assert cap(buffer_percent=0)["buffer_percent"] == 0
    assert cap(buffer_percent=50)["buffer_percent"] == 50
    assert cap(set_by=H)["set_by"] == H                          # an ss58 or a handle both name the person


def test_the_week_holds_at_least_the_5_hour_budget():
    assert cap(budget_5h_tokens=100, budget_week_tokens=100)
    with pytest.raises(ValueError, match="at least budget_5h_tokens"):
        cap(budget_5h_tokens=101, budget_week_tokens=100)


def test_the_person_and_machine_are_checked_like_every_directory_record():
    with pytest.raises(ValueError):
        dm.build_machine_capacity("nobody", "laptop", budget_5h_tokens=1, budget_week_tokens=1, buffer_percent=0,
                                  set_by=H, approved_at=NOW)
    with pytest.raises(ValueError):
        dm.build_machine_capacity(ALICE, "Not A Name", budget_5h_tokens=1, budget_week_tokens=1, buffer_percent=0,
                                  set_by=H, approved_at=NOW)


@pytest.mark.parametrize("edit", [{"budget_5h_tokens": 0}, {"budget_week_tokens": 1}, {"buffer_percent": 99},
                                  {"approved_at": "soon"}, {"plan": "max"}, {"budget_5h_tokens": 1.0},
                                  {"set_by": "x"}])
def test_a_hand_edited_record_is_refused_on_re_check(edit):
    r = cap()
    r.update(edit)
    with pytest.raises(ValueError):
        dm._rebuilt(r)


# ---- where it lives and how it is filed ---------------------------------------------------------------------------

def test_the_path_is_beside_the_machine_record():
    assert dm.machine_capacity_path(ALICE, "laptop") == dm.machine_path(ALICE, "laptop").replace("machine.yobj",
                                                                                                   "capacity.yobj")
    assert dm.people_machine_capacity_path(H, "laptop") == dm.people_machine_path(H, "laptop").replace(
        "machine.yobj", "capacity.yobj")
    assert dm.machine_capacity_path(ALICE, "laptop").endswith("/machines/laptop/capacity.yobj")


def test_filing_writes_one_leaf_beside_the_machine_and_a_refile_is_the_new_approval():
    book = _book()
    assert dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW, anchor=False) == dm.STAGED
    path = dm.machine_capacity_path(ALICE, "laptop")
    assert book.recs[path]["buffer_percent"] == 20
    assert dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW, anchor=False) is None   # unchanged
    new = cap(budget_5h_tokens=2_000_000, approved_at=LATER)
    assert new["uuid"] == cap()["uuid"]
    assert dm.file_machine_capacity(book, new, signer=None, committed_at=LATER, anchor=False) == dm.STAGED
    assert book.recs[path]["budget_5h_tokens"] == 2_000_000 and book.recs[path]["approved_at"] == LATER
    assert [p for p in book.recs if p.endswith("capacity.yobj")] == [path]                              # one file


def test_filing_anchors_once_when_asked_to():
    book = _book()
    before = book.anchors
    assert dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW) == "root"
    assert book.anchors == before + 1


def test_a_handle_owned_machine_gets_both_copies_in_one_batch():
    book = _book(handle=H)
    dm.file_machine_capacity(book, cap(set_by=H), signer=None, committed_at=NOW, anchor=False)
    old, new = dm.machine_capacity_path(ALICE, "laptop"), dm.people_machine_capacity_path(H, "laptop")
    assert book.recs[old] == book.recs[new]
    assert dm.read_machine_capacity(book, ALICE, "laptop") == cap(set_by=H)


def test_a_retired_or_unknown_machine_takes_no_capacity():
    with pytest.raises(ValueError, match="no active machine"):
        dm.file_machine_capacity(_book(status="retired"), cap(), signer=None, committed_at=NOW, anchor=False)
    with pytest.raises(ValueError, match="no active machine"):
        dm.file_machine_capacity(Book(), cap(), signer=None, committed_at=NOW, anchor=False)


def test_filing_refuses_a_record_the_builder_would_not_make_and_a_foreign_ytype():
    book = _book()
    bad = cap()
    bad["budget_5h_tokens"] = 0
    with pytest.raises(ValueError):
        dm.file_machine_capacity(book, bad, signer=None, committed_at=NOW, anchor=False)
    with pytest.raises(ValueError, match="not a machine_capacity"):
        dm.file_machine_capacity(book, {"ytype": dm.MACHINE_YTYPE}, signer=None, committed_at=NOW, anchor=False)
    with pytest.raises(ValueError, match="not a machine_capacity"):
        dm.file_machine_capacity(book, "x", signer=None, committed_at=NOW, anchor=False)
    assert not [p for p in book.recs if p.endswith("capacity.yobj")]


def test_the_rebuild_is_what_is_filed_not_the_callers_dict():
    book = _book()
    r = cap()
    dm.file_machine_capacity(book, r, signer=None, committed_at=NOW, anchor=False)
    r["buffer_percent"] = 1                                    # the caller's later edit moves nothing filed
    assert book.recs[dm.machine_capacity_path(ALICE, "laptop")]["buffer_percent"] == 20


# ---- reading fails closed ----------------------------------------------------------------------------------------

def test_a_read_gives_the_record_or_nothing():
    book = _book()
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None                       # none filed
    dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW, anchor=False)
    assert dm.read_machine_capacity(book, ALICE, "laptop") == cap()
    assert dm.read_machine_capacity(book, ALICE, "other") is None


def test_a_hand_edited_leaf_reads_as_no_capacity():
    book = _book()
    dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW, anchor=False)
    path = dm.machine_capacity_path(ALICE, "laptop")
    book.recs[path]["budget_5h_tokens"] = 10 ** 15
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None
    book.recs[path] = dict(cap(), budget_5h_tokens=7, plan="max")
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None


def test_two_copies_that_disagree_or_one_missing_read_as_no_capacity():
    book = _book(handle=H)
    dm.file_machine_capacity(book, cap(set_by=H), signer=None, committed_at=NOW, anchor=False)
    new = dm.people_machine_capacity_path(H, "laptop")
    saved = book.recs[new]
    book.recs[new] = cap(set_by=H, budget_5h_tokens=3)
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None
    del book.recs[new]
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None
    book.recs[new] = saved
    assert dm.read_machine_capacity(book, ALICE, "laptop") == cap(set_by=H)


def test_a_leaf_for_another_machine_filed_at_this_path_is_not_returned():
    book = _book()
    other = dm.build_machine_capacity(ALICE, "desk", budget_5h_tokens=5, budget_week_tokens=50, buffer_percent=1,
                                      set_by=ALICE, approved_at=NOW)
    book.recs[dm.machine_capacity_path(ALICE, "laptop")] = other             # a valid record, the wrong machine
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None
    other = dm.build_machine_capacity(BOB, "laptop", budget_5h_tokens=5, budget_week_tokens=50, buffer_percent=1,
                                      set_by=BOB, approved_at=NOW)
    book.recs[dm.machine_capacity_path(ALICE, "laptop")] = other             # the wrong person
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None


def test_a_strangers_set_by_filed_directly_does_not_read_back():
    book = _book()
    book.recs[dm.machine_capacity_path(ALICE, "laptop")] = cap(set_by=BOB)       # a valid record, not the owner's
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None
    book.recs[dm.machine_capacity_path(ALICE, "laptop")] = cap(set_by="zzzzzzzz")
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None
    hb = _book(handle=H)
    for p in (dm.machine_capacity_path(ALICE, "laptop"), dm.people_machine_capacity_path(H, "laptop")):
        hb.recs[p] = cap(set_by=H)
    assert dm.read_machine_capacity(hb, ALICE, "laptop") == cap(set_by=H)
    for p in (dm.machine_capacity_path(ALICE, "laptop"), dm.people_machine_capacity_path(H, "laptop")):
        hb.recs[p] = cap(set_by=BOB)
    assert dm.read_machine_capacity(hb, ALICE, "laptop") is None


def test_capacity_of_a_machine_that_is_not_active_or_not_there_is_not_read():
    book = _book()
    dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW, anchor=False)
    dm.retire_machine(book, ALICE, "laptop", retired_at=LATER, signer=None, committed_at=NOW)
    assert dm.read_machine_capacity(book, ALICE, "laptop") is None
    stray = Book()
    stray.recs[dm.machine_capacity_path(ALICE, "laptop")] = cap()            # a leaf with no machine record
    assert dm.read_machine_capacity(stray, ALICE, "laptop") is None


def test_set_by_must_be_the_machines_owner():
    book = _book()
    for who in (BOB, CAROL, H, "zzzzzzzz"):                                   # not the person; no handle on this one
        with pytest.raises(ValueError, match="set_by"):
            dm.file_machine_capacity(book, cap(set_by=who), signer=None, committed_at=NOW, anchor=False)
    assert dm.file_machine_capacity(book, cap(set_by=ALICE), signer=None, committed_at=NOW, anchor=False)
    hb = _book(handle=H)
    for who in (BOB, "zzzzzzzz", "bcdfghjk"):
        with pytest.raises(ValueError, match="set_by"):
            dm.file_machine_capacity(hb, cap(set_by=who), signer=None, committed_at=NOW, anchor=False)
    assert dm.file_machine_capacity(hb, cap(set_by=H), signer=None, committed_at=NOW, anchor=False)
    assert dm.file_machine_capacity(hb, cap(set_by=ALICE), signer=None, committed_at=NOW, anchor=False)


# ---- the directory's other readers are unmoved ---------------------------------------------------------------------

def test_a_capacity_leaf_in_the_machine_folder_changes_nothing_the_directory_reads():
    book = _book()
    before = dm.directory_records(book)
    dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW, anchor=False)
    after = dm.directory_records(book)
    assert [r for r in after if r.get("ytype") == dm.MACHINE_YTYPE] == \
        [r for r in before if r.get("ytype") == dm.MACHINE_YTYPE]
    machines = [r for r in after if r.get("ytype") == dm.MACHINE_YTYPE]
    assert dm.identities_of(after) == dm.identities_of(before) == [BOB]
    assert dm.machine_addresses_of(machines[0]) == [BOB]
    # and a new machine of the same person still passes the name and address walls
    dm.check_new_machine(after, dm.build_machine(ALICE, "desk", addresses=[CAROL], spec={}, fingerprint=FP,
                                                 joined_at=NOW))


def test_retiring_the_machine_does_not_touch_its_capacity_and_a_retired_machine_cannot_be_refiled_into():
    book = _book()
    dm.file_machine_capacity(book, cap(), signer=None, committed_at=NOW, anchor=False)
    dm.retire_machine(book, ALICE, "laptop", retired_at=LATER, signer=None, committed_at=NOW)
    assert book.recs[dm.machine_capacity_path(ALICE, "laptop")] == cap()     # history kept, nothing rewritten
    with pytest.raises(ValueError, match="no active machine"):
        dm.file_machine_capacity(book, cap(budget_5h_tokens=9), signer=None, committed_at=NOW, anchor=False)


# ---- golden: the property sets at their versions (the archivist's golden table moves with these) -------------------

def test_the_golden_property_sets_at_their_versions():
    machine = dm.MACHINE_LOCAL_TYPE
    assert machine["$version"] == "1.4.0"
    assert sorted(machine["schema"]["properties"]) == sorted(
        ["person", "machine", "addresses", "holds_root", "machine_address", "owner", "kind", "spec", "fingerprint",
         "status", "joined_at", "retired_at", "good_at"])
    capacity = dm.MACHINE_CAPACITY_LOCAL_TYPE
    assert capacity["$version"] == "1.0.0"
    assert sorted(capacity["schema"]["properties"]) == sorted(
        ["person", "machine", "budget_5h_tokens", "budget_week_tokens", "buffer_percent", "set_by", "approved_at"])
