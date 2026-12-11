"""The `/actants/` + `/people/` overlap (docs/actants-and-invites-design.md §3, "The rename", PR A).

What is pinned: every writer writes BOTH families and both address fields; every reader reads both and, where the
copies differ, takes the most restrictive value; the write order across batches fails closed for a reader that
knows only the legacy copy (a crash after ANY write of a revoke, a suspend or a restore leaves old and new readers
agreeing and never looser than the tighter state); a machine record found in both families is one record; the four
machine writers take the caller's anchor; `person` 1.0.0 and `address` 2.3.0 (YIP-0043) are the registry's files.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from mnem_core import directory_identity as di
from mnem_core import directory_machine as dm

G = "0x" + "a1" * 32
KEY = b"k" * 32
ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
CUSTODIAN = "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeYum3PTXFy"
NOW, LATER = "2026-12-09T09:00:00Z", "2026-12-10T09:00:00Z"
GOLDEN = Path(__file__).parent / "golden"


class Crash(RuntimeError):
    pass


class Fake:
    """Leaves by path, blobs by kuri; `fail_after=N` raises on the (N+1)th LEAF write (a blob put is not one)."""

    def __init__(self):
        self.leaves, self.blobs, self.writes, self.fail_after = {}, {}, [], None

    def transport(self) -> di.Transport:
        def write(path, data, ytype, derivative_kuris=()):
            if self.fail_after is not None and len(self.writes) >= self.fail_after:
                raise Crash("dropped")
            self.writes.append(path)
            self.leaves[path] = data

        def put_blob(data):
            kuri = "blake3://" + hashlib.blake2b(data, digest_size=32).hexdigest()
            self.blobs[kuri] = data
            return kuri

        return di.Transport(read=self.leaves.get, write=write, put_blob=put_blob, read_kuri=lambda k: self.blobs[k])


def _dir(fake=None):
    fake = fake or Fake()
    return fake, di.IdentityDirectory(fake.transport(), key=KEY, genesis=G, deployment="example")


def _asha(d, **over):
    kw = dict(address=ALICE, actor=CUSTODIAN, now=NOW, first_name="Asha", full_name="Asha Raman",
              email="asha@example.org", email_confirmed=True, device="laptop",
              actant_fields={"namespace": "/eng"})
    kw.update(over)
    return d.create(**kw)


def _old_resolve(fake, address):
    """What a 2.2.0 `resolve()` does, from the leaves alone: the address entry's `actant` link (the exact legacy
    path), the LEGACY pointer, its identity, the address's row. Knows nothing of /people/ or `person`."""
    entry = json.loads(fake.leaves[di.address_path(address)]) if di.address_path(address) in fake.leaves else None
    if not entry or not entry.get("actant"):
        return None
    handle = entry["actant"].rsplit("/", 1)[-1].removesuffix(".yobj")
    if di.actant_path(handle) != entry["actant"]:
        return None
    ptr = json.loads(fake.leaves[entry["actant"]])
    doc = json.loads(fake.blobs[ptr["identity"]["kuri"]])
    row = next((a for a in doc["addresses"] if a["address"] == address), None)
    return None if row is None else {"handle": handle, "status": row["status"], "person_status": doc.get("status", "active")}


# ---- dual-write ---------------------------------------------------------------------------------------------

def test_create_writes_both_families_and_both_address_fields_and_both_indexes():
    fake, d = _dir()
    h = _asha(d)
    assert {di.actant_path(h), di.person_path(h), di.address_path(ALICE), di.EMAIL_INDEX_PATH,
            di.PEOPLE_EMAIL_INDEX_PATH} <= set(fake.leaves)
    legacy, people = json.loads(fake.leaves[di.actant_path(h)]), json.loads(fake.leaves[di.person_path(h)])
    assert legacy["ytype"] == di.ACTANT_YTYPE and people["ytype"] == di.PERSON_YTYPE
    assert legacy["namespace"] == "/eng" and "namespace" not in people          # nothing is placed on a person
    assert legacy["identity"] == people["identity"]
    entry = json.loads(fake.leaves[di.address_path(ALICE)])
    assert entry["actant"] == di.actant_path(h) and entry["person"] == di.person_path(h)
    assert json.loads(fake.leaves[di.EMAIL_INDEX_PATH])["emails"] == json.loads(fake.leaves[di.PEOPLE_EMAIL_INDEX_PATH])["emails"]


def test_create_person_writes_both_slug_indexes_and_both_pointers():
    fake, d = _dir()
    out = d.create_person(person_id="0" * 32, actor=CUSTODIAN, now=NOW, full_name="Ada Lovelace")
    assert json.loads(fake.leaves[di.SLUG_INDEX_PATH])["slugs"] == json.loads(fake.leaves[di.PEOPLE_SLUG_INDEX_PATH])["slugs"]
    assert di.actant_path(out["handle"]) in fake.leaves and di.person_path(out["handle"]) in fake.leaves


def test_one_update_is_one_new_blob_and_both_pointers_repointed():
    fake, d = _dir()
    h = _asha(d)
    before, blobs = dict(fake.leaves), len(fake.blobs)
    d.update(h, actor=CUSTODIAN, now=LATER, last_name="Raman-Iyer")
    assert len(fake.blobs) == blobs + 1
    assert {p for p, b in fake.leaves.items() if before.get(p) != b} == {di.actant_path(h), di.person_path(h)}


def test_a_new_person_is_seen_by_an_old_reader_only_when_complete():
    fake, d = _dir()
    _asha(d)
    # the legacy pointer is the LAST write: until it lands an old reader finds no one
    assert fake.writes.index(di.person_path(di.derive_handle(KEY, ALICE))) < fake.writes.index(
        di.actant_path(di.derive_handle(KEY, ALICE)))


# ---- read-both ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("fields", [("actant",), ("person",), ("actant", "person")])
def test_an_address_entry_with_either_link_or_both_resolves_the_same(fields):
    fake, d = _dir()
    h = _asha(d)
    entry = json.loads(fake.leaves[di.address_path(ALICE)])
    for f in {"actant", "person"} - set(fields):
        entry.pop(f)
    fake.leaves[di.address_path(ALICE)] = json.dumps(entry).encode()
    got = d.resolve(ALICE)
    assert got["handle"] == h and got["status"] == "active"


def test_an_address_entry_whose_two_links_name_different_people_resolves_to_no_one():
    fake, d = _dir()
    h = _asha(d)
    other = di.derive_handle(KEY, BOB)
    entry = json.loads(fake.leaves[di.address_path(ALICE)])
    entry["person"] = di.person_path(other)
    fake.leaves[di.address_path(ALICE)] = json.dumps(entry).encode()
    assert d.resolve(ALICE) is None and h != other


def test_either_pointer_alone_names_the_person_and_a_missing_legacy_copy_is_a_finding():
    fake, d = _dir()
    h = _asha(d)
    del fake.leaves[di.actant_path(h)]
    assert d.identity(h)["handle"] == h and d.actant(h)["handle"] == h
    assert {"kind": "legacy_copy_missing", "handle": h} in d.drain_findings()
    fake2, d2 = _dir()
    h2 = _asha(d2)
    del fake2.leaves[di.person_path(h2)]                    # state (b): only the legacy family exists
    assert d2.identity(h2)["handle"] == h2 and d2.drain_findings() == []   # expected during the overlap: no finding


def test_the_most_restrictive_status_wins_when_the_copies_differ():
    fake, d = _dir()
    h = _asha(d)
    d.add_address(h, BOB, actor=CUSTODIAN, now=NOW, via="custodian")
    legacy_before, people_before = fake.leaves[di.actant_path(h)], fake.leaves[di.person_path(h)]
    d.update(h, actor=CUSTODIAN, now=LATER, status="suspended")
    d.set_address_status(h, BOB, "revoked", actor=CUSTODIAN, now=LATER)
    legacy_after, people_after = fake.leaves[di.actant_path(h)], fake.leaves[di.person_path(h)]
    fake.leaves[di.person_path(h)] = people_before            # the /people/ copy lags: still active
    doc = d.identity(h)
    assert doc["status"] == "suspended" and next(a for a in doc["addresses"] if a["address"] == BOB)["status"] == "revoked"
    assert {f["kind"] for f in d.drain_findings()} >= {"identity_copies_differ"}
    # the other way round: the legacy copy lags, the people copy is ahead: still the stricter value
    fake.leaves[di.person_path(h)], fake.leaves[di.actant_path(h)] = people_after, legacy_before
    assert d.identity(h)["status"] == "suspended"
    assert legacy_after != legacy_before


def test_an_address_row_only_one_copy_lists_reads_as_pending_for_a_reader_but_is_kept_by_a_writer():
    fake, d = _dir()
    h = _asha(d)
    older = fake.leaves[di.person_path(h)]
    d.add_address(h, BOB, actor=CUSTODIAN, now=LATER, via="custodian")
    fake.leaves[di.person_path(h)] = older                    # the people copy has not heard of BOB
    row = next(a for a in d.identity(h)["addresses"] if a["address"] == BOB)
    assert row["status"] == "pending"
    d.update(h, actor=CUSTODIAN, now=LATER, bio="x")          # a rewrite after the half-finished add...
    assert next(a for a in d.identity(h)["addresses"] if a["address"] == BOB)["status"] == "active"   # ...drops nothing


def test_a_slug_or_email_claim_in_either_index_copy_holds():
    fake, d = _dir()
    out = d.create_person(person_id="0" * 32, actor=CUSTODIAN, now=NOW, full_name="Ada Lovelace")
    del fake.leaves[di.SLUG_INDEX_PATH]                       # the legacy index is gone: the people copy still claims
    assert d.lookup_slug("ada-lovelace") == out["handle"]
    h = _asha(d)
    del fake.leaves[di.PEOPLE_EMAIL_INDEX_PATH]
    assert d.lookup_email("ASHA@example.org") == h


def test_handles_in_lists_either_family():
    fake, d = _dir()
    h = _asha(d)
    assert di.handles_in([di.actant_path(h)]) == [h] == di.handles_in([di.person_path(h)])
    assert di.handles_in(list(fake.leaves)) == [h]


def test_a_half_made_person_is_finished_by_a_retry():
    fake, d = _dir()
    fake.fail_after = 3         # slug index x2, the pointer in /people/, then the legacy pointer fails
    with pytest.raises(Crash):
        d.create_person(person_id="0" * 32, actor=CUSTODIAN, now=NOW, full_name="Ada Lovelace", namespace="/eng")
    handle = di.derive_person_handle(KEY, "0" * 32)
    assert di.person_path(handle) in fake.leaves and di.actant_path(handle) not in fake.leaves
    fake.fail_after = None
    out = d.create_person(person_id="0" * 32, actor=CUSTODIAN, now=NOW, full_name="Ada Lovelace", namespace="/eng")
    assert out["handle"] == handle
    assert json.loads(fake.leaves[di.actant_path(handle)])["namespace"] == "/eng"


@pytest.mark.parametrize("change", [
    lambda d, h: d.update(h, actor=CUSTODIAN, now=LATER, status="suspended"),
    lambda d, h: d.set_actant_fields(h, status="retired", now=LATER),
    lambda d, h: d.update(h, actor=CUSTODIAN, now=LATER, first_name="Asha"),
])
def test_a_person_with_only_the_people_pointer_gets_a_legacy_pointer_in_the_legacy_shape(change):
    """The `/people/` copy is a `person` record. A rewrite that starts from it must still file an `actant` record
    at the legacy path, or every old reader loses the person for good."""
    fake, d = _dir()
    h = _asha(d)
    del fake.leaves[di.actant_path(h)]                     # only the /people/ pointer is left
    change(d, h)
    legacy = json.loads(fake.leaves[di.actant_path(h)])
    assert legacy["ytype"] == di.ACTANT_YTYPE and legacy["label"] == f"actant {h}"
    assert json.loads(fake.leaves[di.person_path(h)])["ytype"] == di.PERSON_YTYPE
    assert _old_resolve(fake, ALICE)["handle"] == h        # an old reader still finds them


# ---- the crash test: every write of a revoke, a suspend and a restore -----------------------------------------

def _ops():
    """(name, setup, change, strict_after) — `strict_after` is whether the change TIGHTENS."""
    return [
        ("suspend", lambda d, h: None, lambda d, h: d.update(h, actor=CUSTODIAN, now=LATER, status="suspended"), True),
        ("revoke address", lambda d, h: None,
         lambda d, h: d.set_address_status(h, BOB, "revoked", actor=CUSTODIAN, now=LATER, reason="lost"), True),
        ("revoke person", lambda d, h: None,
         lambda d, h: (d.set_address_status(h, ALICE, "revoked", actor=CUSTODIAN, now=LATER),
                       d.update(h, actor=CUSTODIAN, now=LATER, status="revoked")), True),
        ("retire pointer", lambda d, h: None, lambda d, h: d.set_actant_fields(h, status="retired", now=LATER), True),
        ("restore", lambda d, h: d.update(h, actor=CUSTODIAN, now=NOW, status="suspended"),
         lambda d, h: d.update(h, actor=CUSTODIAN, now=LATER, status="active"), False),
        ("restore address", lambda d, h: d.set_address_status(h, BOB, "revoked", actor=CUSTODIAN, now=NOW),
         lambda d, h: d.set_address_status(h, BOB, "active", actor=CUSTODIAN, now=LATER), False),
    ]


def _views(fake, d, h):
    """(old reader, new reader) as (person status, ALICE's status, BOB's status, pointer status)."""
    old_ptr = json.loads(fake.leaves[di.actant_path(h)])
    old_doc = json.loads(fake.blobs[old_ptr["identity"]["kuri"]])
    new_doc, new_ptr = d.identity(h), d.actant(h)

    def view(doc, ptr):
        row = {a["address"]: a["status"] for a in doc["addresses"]}
        return (doc.get("status", "active"), row[ALICE], row[BOB], ptr.get("status", "active"))
    return view(old_doc, old_ptr), view(new_doc, new_ptr)


def _strict(view):
    """The view as ranks: higher is stricter (person status, ALICE's row, BOB's row, the pointer)."""
    return (di._rank(di._PERSON_RANK, view[0]), di._rank(di._ADDRESS_RANK, view[1]),
            di._rank(di._ADDRESS_RANK, view[2]), di._rank(di._POINTER_RANK, view[3]))


@pytest.mark.parametrize("name,setup,change,tightens", _ops(), ids=[o[0] for o in _ops()])
def test_a_crash_after_any_write_leaves_old_and_new_readers_agreeing_and_never_looser(name, setup, change, tightens):
    def world():
        fake, d = _dir()
        h = _asha(d)
        d.add_address(h, BOB, actor=CUSTODIAN, now=NOW, via="custodian")
        setup(d, h)
        return fake, d, h

    fake, d, h = world()                    # a reference run: the states before and after, and the write count
    before = _views(fake, d, h)[0]
    n0 = len(fake.writes)
    change(d, h)
    total = len(fake.writes) - n0
    after = _views(fake, d, h)[0]
    assert total >= 2 and before != after
    for k in range(total):                  # a crash after k of the change's leaf writes
        fake, d, h = world()
        fake.fail_after = len(fake.writes) + k
        with pytest.raises(Crash):
            change(d, h)
        old, new = _views(fake, d, h)
        assert old == new, f"{name}: after {k} writes an old and a new reader disagree ({old} vs {new})"
        if tightens:                        # never looser than before; and the legacy copy leads
            assert all(x >= y for x, y in zip(_strict(old), _strict(before))), (name, k, old)
            if k >= 1:
                assert _strict(old) != _strict(before), f"{name}: the legacy write (the first) did not tighten"
        else:                               # a restore shows through only when its LAST write lands
            assert old == before, f"{name}: a restore showed through after {k} of {total} writes"
    fake, d, h = world()                    # the order itself: tighten legacy first, loosen legacy last
    n = len(fake.writes)
    change(d, h)
    pointer_writes = [w for w in fake.writes[n:] if w in (di.actant_path(h), di.person_path(h))]
    assert pointer_writes[0] == (di.actant_path(h) if tightens else di.person_path(h))
    assert pointer_writes[-1] == (di.person_path(h) if tightens else di.actant_path(h))


# ---- machines: both families, merged; the caller's anchor --------------------------------------------------------

SPEC = {"os": "macOS"}
FP = "a" * 64
PERSON = ALICE


class Book:
    """A Databook-like double: records by path; every `anchor` call recorded."""

    def __init__(self):
        self.recs, self.anchors, self.staged = {}, [], []

    def define_type(self, *a, **k):
        return None

    def file_record(self, rec, path, *, ytype, signer, anchor, committed_at):
        assert anchor is False
        self.recs[path] = rec
        self.staged.append(path)

    def anchor(self, *, signer, committed_at, **k):
        self.anchors.append(("book", len(self.staged)))
        return "root-1"

    def has_path(self, path):
        return path in self.recs

    def read_record(self, path):
        return self.recs[path]

    def list_records(self, folder, *, where=None):
        pre = f"/{folder}/"
        return [r for p, r in sorted(self.recs.items()) if p.startswith(pre) and (where is None or where(r))]


def _machine(**kw):
    return dm.build_machine(PERSON, "laptop", addresses=[BOB], spec=SPEC, fingerprint=FP, joined_at=NOW, **kw)


def test_the_machine_writers_take_the_callers_anchor():
    for mode, expect in ((None, "root-1"), (False, dm.STAGED)):
        book = Book()
        assert dm.file_machine(book, _machine(), signer=None, committed_at=NOW, anchor=mode) == expect
        assert len(book.anchors) == (1 if mode is None else 0)
    book, seen = Book(), []
    assert dm.file_machine(book, _machine(), signer=None, committed_at=NOW, anchor=lambda: seen.append(1) or "pinned") == "pinned"
    assert seen == [1] and book.anchors == []                       # the caller's anchor, not the book's
    # an unchanged re-file files and anchors nothing, whatever the mode
    assert dm.file_machine(book, _machine(), signer=None, committed_at=NOW, anchor=False) is None
    with pytest.raises(ValueError):
        dm.file_machine(Book(), _machine(), signer=None, committed_at=NOW, anchor="now")


def test_all_four_writers_stage_into_one_batch():
    book = Book()
    steps = [dm.file_machine(book, _machine(), signer=None, committed_at=NOW, anchor=False)]
    steps.append(dm.file_availability(book, dm.build_availability(PERSON, main="laptop", updated_at=NOW),
                                      signer=None, committed_at=NOW, anchor=False))
    assert steps == [dm.STAGED, dm.STAGED] and book.anchors == []


def test_a_machine_in_both_families_is_one_record_and_the_stricter_reading_wins():
    legacy = _machine()
    people = dict(legacy, kind="cloud_run", status="retired")
    findings: list = []
    merged = dm.merge_record_copies([legacy, people], findings)
    assert len(merged) == 1 and merged[0]["status"] == "retired" and merged[0]["kind"] == "cloud_run"
    assert {f["kind"] for f in findings} >= {"machine_status_differs", "machine_kind_differs"}


def test_an_owner_the_copies_disagree_on_is_no_owner():
    legacy = _machine()
    people = dict(legacy, person=BOB, owner={"person": BOB})
    findings: list = []
    (merged,) = dm.merge_record_copies([legacy, people], findings)
    assert dm.owner_of(merged) is None and merged["owner_disagrees"] is True
    assert any(f["kind"] == "machine_owner_differs" for f in findings)


def test_an_address_only_one_copy_lists_stays_claimed_but_is_never_active():
    legacy = _machine()
    people = dict(legacy, addresses=legacy["addresses"] + [{"address": CUSTODIAN, "status": "active", "added_at": NOW}])
    (merged,) = dm.merge_record_copies([legacy, people])
    assert dm.machine_addresses_of(merged, active_only=True) == [BOB]
    assert CUSTODIAN in dm.machine_addresses_of(merged)


def test_directory_records_walks_both_families_and_merges():
    book = Book()
    m = _machine()
    book.recs[dm.machine_path(PERSON, "laptop")] = m
    book.recs["/people/a/b/c/d/e/f/abcdefgh/machines/laptop/machine.yobj"] = dict(m, kind="cloud_vm")
    book.recs["/people/a/b/c/d/e/f/abcdefgh.yobj"] = {"ytype": di.PERSON_YTYPE, "handle": "abcdefgh"}
    findings: list = []
    got = dm.directory_records(book, findings=findings)
    assert [r["ytype"] for r in got] == [dm.MACHINE_YTYPE] and got[0]["kind"] == "cloud_vm"
    assert dm.directory_records(Book()) == []


# ---- schemas: the published documents (YIP-0043, yettagam 6.16.0) -------------------------------------------------

def test_the_person_and_address_types_are_the_registry_files():
    """`person` 1.0.0 and `address` 2.3.0 come from the bundled yettagam snapshot (YIP-0043), byte-identical to
    the registry's `ytypes/person/1.0.0/person.ytype` and `ytypes/address/2.3.0/address.ytype`, whose copies in
    tests/golden are the registry's files at yettagam-net-website 1c917ab2."""
    from mnem_core.schema import _BUNDLE
    for name, version in (("person", "1.0.0"), ("address", "2.3.0")):
        golden = (GOLDEN / f"{name}-{version}.ytype").read_bytes()
        assert (Path(_BUNDLE) / f"{name}.ytype").read_bytes() == golden, f"{name} drifted from YIP-0043's file"
        assert json.loads(golden)["$version"] == version


def test_person_is_the_actant_pointer_without_namespace_and_address_gains_only_person():
    from mnem_core.schema import _load
    actant, person = _load("actant")["schema"]["properties"], _load("person")["schema"]["properties"]
    assert set(actant) - set(person) == {"namespace"} and set(person) <= set(actant)
    new = _load("address")["schema"]["properties"]
    assert "person" in new and "actant" in new
    assert di.YIP_0034_VERSIONS == {"identity": "1.2.0", "actant": "2.1.0"}
    assert di.YIP_0043_VERSIONS == {"person": "1.0.0", "address": "2.3.0"}
    assert _load("person")["$version"] == "1.0.0" and _load("address")["$version"] == "2.3.0"


def test_the_people_family_paths():
    assert dm.people_root("abcdefgh") == "/people/a/b/c/d/e/f/abcdefgh"
    assert dm.people_machine_path("abcdefgh", "laptop") == "/people/a/b/c/d/e/f/abcdefgh/machines/laptop/machine.yobj"
    assert dm.people_availability_path("abcdefgh") == "/people/a/b/c/d/e/f/abcdefgh/availability.yobj"
    assert dm.people_machines_folder("abcdefgh") == "people/a/b/c/d/e/f/abcdefgh/machines"
    for bad in ("short", "ABCDEFGH", "abcdefgi", None):
        with pytest.raises(ValueError):
            dm.people_root(bad)
