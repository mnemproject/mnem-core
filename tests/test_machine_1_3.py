"""`machine` 1.3.0 (docs/actants-and-invites-design.md §3 and §7.7, PR B): owner by handle, `unclassified`, both paths.

What is pinned: a handle-owned record names its old-path key in `person` and is filed at BOTH the old path and the
`/people/` path, the same record, in one batch; its kind is required; `unclassified`, headless kinds and unknown
values are never interactive, and an absent kind still reads as `workstation` (records filed before); a
handle-owned record makes no root claim and its person's own address entry does not count against it, while any
other claim still does; the two copies are one record to every reader.
"""
from __future__ import annotations

import pytest

from mnem_core import directory_machine as dm

ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
CAROL = "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeYum3PTXFy"
NOW = "2026-12-10T09:00:00Z"
H = "abcdefgh"
OTHER = "zyxwvtsr"


class Book:
    def __init__(self):
        self.recs, self.anchors, self.staged = {}, [], []

    def define_type(self, *a, **k):
        return None

    def file_record(self, rec, path, *, ytype, signer, anchor, committed_at):
        assert anchor is False
        self.recs[path] = rec
        self.staged.append(path)

    def anchor(self, *, signer, committed_at, **k):
        self.anchors.append(len(self.staged))
        return "root"

    def has_path(self, path):
        return path in self.recs

    def read_record(self, path):
        return self.recs[path]

    def list_records(self, folder, *, where=None):
        pre = f"/{folder}/"
        return [r for p, r in sorted(self.recs.items()) if p.startswith(pre) and (where is None or where(r))]


def _m(name="m-1", addresses=(ALICE,), kind="unclassified", person=ALICE, handle=H, **kw):
    return dm.build_machine(person, name, addresses=list(addresses), spec={}, fingerprint=kw.pop("fingerprint", None),
                            joined_at=NOW, owner={"handle": handle}, kind=kind, **kw)


def test_the_type_is_1_4_0_with_handle_and_unclassified():
    t = dm.MACHINE_LOCAL_TYPE
    assert t["$version"] == "1.4.0"                  # 1.3.0 added handle and unclassified; 1.4.0 added `good_at` (MC1)
    props = t["schema"]["properties"]
    assert "handle" in props["owner"]["properties"]
    assert "unclassified" in props["kind"]["enum"]
    assert "fingerprint" not in t["schema"]["required"]


def test_a_handle_owned_record_names_its_old_path_key_and_requires_a_kind():
    rec = _m()
    assert rec["owner"] == {"handle": H} and rec["person"] == ALICE and rec["kind"] == "unclassified"
    assert "fingerprint" not in rec and "holds_root" not in rec
    assert dm.owner_of(rec) == ("handle", H) and dm.handle_of_machine(rec) == H
    with pytest.raises(ValueError, match="kind"):
        _m(kind=None)
    with pytest.raises(ValueError, match="old-path key"):
        dm.build_machine(None, "m-1", addresses=[ALICE], spec={}, fingerprint=None, joined_at=NOW,
                         owner={"handle": H}, kind="unclassified")
    with pytest.raises(ValueError, match="no root"):
        _m(holds_root=True)
    with pytest.raises(ValueError, match="handle"):
        _m(handle="NOT-A-HANDLE")
    # a person-owned record still needs its fingerprint, as before
    with pytest.raises(ValueError, match="fingerprint"):
        dm.build_machine(ALICE, "m-1", addresses=[BOB], spec={}, fingerprint=None, joined_at=NOW)


def test_the_same_machine_has_one_uuid_at_both_paths():
    rec = _m()
    assert dm.machine_paths_of(rec) == [dm.machine_path(ALICE, "m-1"), dm.people_machine_path(H, "m-1")]
    person_owned = dm.build_machine(ALICE, "laptop", addresses=[BOB], spec={}, fingerprint="a" * 64, joined_at=NOW)
    assert dm.machine_paths_of(person_owned) == [dm.machine_path(ALICE, "laptop")]


def test_kind_as_read_and_who_is_interactive():
    assert dm.kind_of({"ytype": dm.MACHINE_YTYPE}) == "workstation"          # filed before 1.3.0
    assert dm.kind_of({"ytype": dm.MACHINE_YTYPE, "kind": "teapot"}) == "unclassified"
    assert dm.is_interactive(_m(kind="workstation"))
    for k in ("unclassified", "cloud_vm", "cloud_run"):
        assert not dm.is_interactive(_m(kind=k)), k
    assert not dm.is_interactive(dict(_m(kind="workstation"), kind="teapot"))
    assert not dm.is_interactive(dict(_m(kind="workstation"), owner_disagrees=True))
    retired = dm.build_machine(ALICE, "m-1", addresses=[{"address": ALICE, "status": "retired", "added_at": NOW}],
                               spec={}, fingerprint=None, joined_at=NOW, status="retired", retired_at=NOW,
                               owner={"handle": H}, kind="workstation")
    assert not dm.is_interactive(retired)
    assert not dm.is_interactive({"ytype": dm.MACHINE_YTYPE, "status": "active", "kind": "workstation",
                                  "owner_disagrees": True})


def test_file_machine_writes_both_copies_in_one_batch_and_reads_back_as_one():
    book = Book()
    rec = _m()
    assert dm.file_machine(book, rec, signer=None, committed_at=NOW, anchor=False) == dm.STAGED
    assert book.staged == dm.machine_paths_of(rec) and book.anchors == []
    assert book.recs[book.staged[0]] == book.recs[book.staged[1]]
    found = [r for r in dm.directory_records(book) if r.get("ytype") == dm.MACHINE_YTYPE]
    assert len(found) == 1 and dm.owner_of(found[0]) == ("handle", H)
    assert dm.file_machine(book, rec, signer=None, committed_at=NOW, anchor=False) is None   # unchanged
    # a missing copy (a half-written world) is written again, and only it
    del book.recs[dm.people_machine_path(H, "m-1")]
    book.staged.clear()
    assert dm.file_machine(book, rec, signer=None, committed_at=NOW, anchor=None) == "root"
    assert book.staged == [dm.people_machine_path(H, "m-1")]
    # the tick: the same machine re-filed as a workstation lands at both paths
    book.staged.clear()
    dm.file_machine(book, dict(rec, kind="workstation"), signer=None, committed_at=NOW, anchor=False)
    assert book.staged == dm.machine_paths_of(rec)
    assert all(dm.is_interactive(book.recs[p]) for p in book.staged)


def test_a_handle_owned_machine_makes_no_root_claim_and_its_own_address_entry_passes():
    book = Book()
    entry = {"ytype": dm.ADDRESS_YTYPE, "address": BOB, "actant": f"/actants/a/b/c/d/e/f/{H}.yobj",
             "person": f"/people/a/b/c/d/e/f/{H}.yobj"}
    book.recs["/" + "/".join(BOB[:4]) + f"/{BOB}.yobj"] = entry
    dm.file_machine(book, _m(), signer=None, committed_at=NOW)                    # first machine, keyed by ALICE
    dm.file_machine(book, _m("m-2", addresses=[BOB]), signer=None, committed_at=NOW)   # BOB: the person's own entry
    # another person's address entry still refuses
    other = {"ytype": dm.ADDRESS_YTYPE, "address": CAROL, "actant": f"/actants/z/y/x/w/v/t/{OTHER}.yobj"}
    book.recs["/" + "/".join(CAROL[:4]) + f"/{CAROL}.yobj"] = other
    with pytest.raises(ValueError, match="already claimed"):
        dm.file_machine(book, _m("m-3", addresses=[CAROL]), signer=None, committed_at=NOW)
    # and an address already on another machine still refuses
    with pytest.raises(ValueError, match="already claimed"):
        dm.file_machine(book, _m("m-4", addresses=[BOB]), signer=None, committed_at=NOW)
    # a machine name is still unique per person
    with pytest.raises(ValueError, match="already has a machine"):
        dm.file_machine(book, _m("m-2", addresses=[CAROL]), signer=None, committed_at=NOW)


def test_file_machine_address_on_a_handle_owned_machine_writes_both_copies():
    book = Book()
    dm.file_machine(book, _m(), signer=None, committed_at=NOW)
    book.staged.clear()
    dm.file_machine_address(book, ALICE, "m-1", BOB, added_at=NOW, signer=None, committed_at=NOW)
    assert book.staged == dm.machine_paths_of(_m())
    assert book.recs[book.staged[0]] == book.recs[book.staged[1]]


# ---- review round 1 (core#19) -----------------------------------------------------------------------------------

def test_retire_machine_retires_both_copies_of_a_handle_owned_machine_and_its_agents_in_one_batch():
    b = Book()
    m = _m(addresses=[BOB], kind="workstation")
    dm.file_machine(b, m, signer="s", committed_at=NOW)
    agent = dm.build_agent_identity(ALICE, "m-1", "sup", address=CAROL, environment="claude-code",
                                    responsible=ALICE, created_at=NOW)
    dm.file_agent_identity(b, agent, signer="s", committed_at=NOW)
    old, new = dm.machine_paths_of(m)
    a_old, a_new = dm.agent_path(ALICE, "m-1", "sup"), dm.people_agent_path(H, "m-1", "sup")
    assert b.has_path(a_old) and b.has_path(a_new)                       # the agent follows its machine
    b.staged.clear(); b.anchors.clear()
    dm.retire_machine(b, ALICE, "m-1", retired_at=NOW, signer="s", committed_at=NOW)
    assert b.staged == [old, new, a_old, a_new] and b.anchors == [4]     # old copy first, ONE anchor
    for p in (old, new, a_old, a_new):
        assert b.recs[p]["status"] == "retired", p
    assert all(e["status"] == "retired" for e in b.recs[new]["addresses"])
    assert dm.retire_machine(b, ALICE, "m-1", retired_at=NOW, signer="s", committed_at=NOW) is None


def test_retire_machine_repairs_a_people_copy_left_active():
    b = Book()
    m = _m(addresses=[BOB], kind="workstation")
    dm.file_machine(b, m, signer="s", committed_at=NOW)
    old, new = dm.machine_paths_of(m)
    retired = dm._rebuilt(dict(m, status="retired", retired_at=NOW,
                               addresses=[dict(e, status="retired") for e in m["addresses"]]))
    b.recs[old] = retired                                               # a crash after the first write
    b.staged.clear()
    dm.retire_machine(b, ALICE, "m-1", retired_at=NOW, signer="s", committed_at=NOW)
    assert b.staged == [new] and b.recs[new]["status"] == "retired"


def test_a_handle_owned_record_with_no_kind_reads_unclassified_and_an_old_one_workstation():
    m = _m(kind="workstation")
    bare = {k: v for k, v in m.items() if k != "kind"}                  # hand-filed or a bad copy
    assert dm.kind_of(bare) == dm.UNCLASSIFIED_KIND and not dm.is_interactive(bare)
    old = dm.build_machine(ALICE, "studio", addresses=[BOB], spec={}, fingerprint="9f" * 32, joined_at=NOW)
    assert "kind" not in old and dm.kind_of(old) == "workstation" and dm.is_interactive(old)
    # and a merge of the two copies takes the stricter reading
    [merged] = dm.merge_record_copies([m, bare])
    assert dm.kind_of(merged) == dm.UNCLASSIFIED_KIND


def test_the_schema_no_longer_calls_person_the_root_on_a_handle_owned_record():
    d = dm.MACHINE_LOCAL_TYPE["schema"]["properties"]["person"]["description"]
    assert "OLD-PATH KEY" in d


def test_availability_is_filed_at_both_paths_when_its_main_machine_is_handle_owned():
    b = Book()
    dm.file_machine(b, _m(addresses=[BOB], kind="workstation"), signer="s", committed_at=NOW)
    rec = dm.build_availability(ALICE, main="m-1", updated_at=NOW)
    b.staged.clear()
    dm.file_availability(b, rec, signer="s", committed_at=NOW)
    assert b.staged == [dm.availability_path(ALICE), dm.people_availability_path(H)]
    assert dm.file_availability(b, rec, signer="s", committed_at=NOW) is None
    # a person-owned (pre-1.3.0) main machine: the old path only, as before
    b2 = Book()
    dm.file_machine(b2, dm.build_machine(ALICE, "studio", addresses=[BOB], spec={}, fingerprint="9f" * 32,
                                         joined_at=NOW), signer="s", committed_at=NOW)
    b2.staged.clear()
    dm.file_availability(b2, dm.build_availability(ALICE, main="studio", updated_at=NOW), signer="s",
                         committed_at=NOW)
    assert b2.staged == [dm.availability_path(ALICE)]


def test_the_two_agent_copies_read_as_one_agent_and_retired_wins():
    b = Book()
    dm.file_machine(b, _m(addresses=[BOB], kind="workstation"), signer="s", committed_at=NOW)
    agent = dm.build_agent_identity(ALICE, "m-1", "sup", address=CAROL, environment="claude-code",
                                    responsible=ALICE, created_at=NOW)
    dm.file_agent_identity(b, agent, signer="s", committed_at=NOW)
    agents = [r for r in dm.directory_records(b) if r.get("ytype") == dm.AGENT_IDENTITY_YTYPE]
    assert len(agents) == 1
    b.recs[dm.people_agent_path(H, "m-1", "sup")] = dict(agent, status="retired", retired_at=NOW)
    findings: list = []
    [a] = [r for r in dm.directory_records(b, findings=findings) if r.get("ytype") == dm.AGENT_IDENTITY_YTYPE]
    assert a["status"] == "retired" and findings and findings[0]["kind"] == "agent_differs"
