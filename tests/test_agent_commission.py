"""`agent_identity` 1.2.0 (machine-agents design, PT1): the commission fields the custodian writes.

What is pinned: the type is 1.2.0 with five OPTIONAL properties; the capability list is closed and the builder refuses
anything outside it (and anything a role may not hold); an author never also reviews; the five fields are all or none;
a 1.1.0 record (none of them) still builds, round-trips and files exactly as before; a record with a field the builder
would not write is refused on re-check; filing the commission onto an existing agent re-files it. Addresses invented.
"""
from __future__ import annotations

import copy

import pytest

from mnem_core import directory_machine as dm

ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
CAROL = "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeYum3PTXFy"
NOW = "2026-12-14T09:00:00Z"
HANDLE = "abcdefgh"
BOOK_A = "11111111-2222-4333-8444-555555555555"
BOOK_B = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


class Book:
    def __init__(self):
        self.recs = {}

    def define_type(self, *a, **k):
        return None

    def file_record(self, rec, path, *, ytype, signer, anchor, committed_at):
        self.recs[path] = copy.deepcopy(rec)

    def anchor(self, *, signer, committed_at, **k):
        return "root"

    def has_path(self, path):
        return path in self.recs

    def read_record(self, path):
        return self.recs[path]

    def list_records(self, folder, *, where=None):
        pre = f"/{folder}/"
        return [r for p, r in sorted(self.recs.items()) if p.startswith(pre) and (where is None or where(r))]


def commission(**over):
    kw = dict(role="machine_agent", purpose="Works the mnembyte-net codebook and opens pull requests.",
              scope={"namespaces": ["/kilai/mnembyte"], "books": [BOOK_A]},
              capabilities=["work_codebook", "open_pr", "post_report"], commissioned_by=HANDLE)
    kw.update(over)
    return kw


def agent(**over):
    return dm.build_agent_identity(ALICE, "laptop", "scribe", address=CAROL, environment="claude-code",
                                   responsible=ALICE, created_at=NOW, **over)


# ---- the type -------------------------------------------------------------------------------------------------------

def test_the_type_is_1_2_0_and_the_five_fields_are_optional():
    t = dm.AGENT_IDENTITY_LOCAL_TYPE
    assert t["$version"] == "1.2.0"
    props = t["schema"]["properties"]
    for k in ("role", "purpose", "scope", "capabilities", "commissioned_by"):
        assert k in props and k not in t["schema"]["required"]
    assert set(t["schema"]["required"]) == {"person", "machine", "agent", "address", "environment", "responsible",
                                            "status", "created_at"}                      # exactly as in 1.1.0
    assert props["role"]["enum"] == ["machine_agent", "duet"]
    assert props["capabilities"]["items"]["enum"] == list(dm.AGENT_CAPABILITIES)


def test_the_capability_list_is_closed_and_buys_nothing_that_spends():
    assert set(dm.AGENT_CAPABILITIES) == {"work_codebook", "open_pr", "post_report", "message_agents", "review_pr",
                                          "land_pr", "read_inbox", "draft_assignment", "draft_rule"}
    for banned in ("spend", "deploy", "create_namespace", "grant_balance", "sudo", "seat", "revoke_address",
                   "approve", "decline", "answer_request"):
        assert banned not in dm.AGENT_CAPABILITIES


# ---- the builder ----------------------------------------------------------------------------------------------------

def test_a_commissioned_agent_builds_with_all_five_fields():
    r = agent(**commission())
    assert r["role"] == "machine_agent" and r["commissioned_by"] == HANDLE
    assert r["capabilities"] == ["work_codebook", "open_pr", "post_report"]
    assert r["scope"] == {"namespaces": ["/kilai/mnembyte"], "books": [BOOK_A]}


def test_a_record_without_the_fields_is_the_1_1_0_record():
    r = agent()
    assert not set(r) & set(dm.AGENT_COMMISSION_KEYS)
    assert dm._rebuilt(r) == r


@pytest.mark.parametrize("drop", list(dm.AGENT_COMMISSION_KEYS))
def test_the_five_fields_are_all_or_none(drop):
    kw = commission()
    del kw[drop]
    with pytest.raises(ValueError, match="all of .* or none"):
        agent(**kw)


@pytest.mark.parametrize("cap", ["spend", "deploy_service", "create_namespace", "grant_balance", "sudo", "", "WORK_CODEBOOK",
                                 "work_codebook "])
def test_a_capability_outside_the_closed_list_is_refused(cap):
    with pytest.raises(ValueError, match="closed list"):
        agent(**commission(capabilities=["post_report", cap]))


@pytest.mark.parametrize("caps", [["work_codebook", "review_pr"], ["open_pr", "land_pr"],
                                  ["work_codebook", "open_pr", "review_pr", "land_pr"]])
def test_an_author_never_also_reviews(caps):
    with pytest.raises(ValueError, match="never also reviews"):
        agent(**commission(capabilities=caps))


def test_an_author_and_a_reviewer_are_each_fine_alone():
    assert agent(**commission(capabilities=["work_codebook", "open_pr"]))["capabilities"] == ["work_codebook", "open_pr"]
    assert agent(**commission(capabilities=["review_pr", "land_pr"]))["capabilities"] == ["review_pr", "land_pr"]
    assert agent(**commission(capabilities=["post_report", "message_agents"]))["role"] == "machine_agent"


def test_a_role_holds_only_its_own_capabilities():
    duet = commission(role="duet", capabilities=["read_inbox", "draft_assignment", "draft_rule"], scope={})
    assert agent(**duet)["role"] == "duet"
    with pytest.raises(ValueError, match="may hold"):
        agent(**commission(role="duet", capabilities=["read_inbox", "land_pr"], scope={}))
    with pytest.raises(ValueError, match="may hold"):
        agent(**commission(capabilities=["draft_rule"]))


@pytest.mark.parametrize("over,why", [
    ({"role": "admin"}, "role"), ({"role": ""}, "role"), ({"capabilities": []}, "non-empty"),
    ({"capabilities": "open_pr"}, "non-empty"), ({"capabilities": ["open_pr", "open_pr"]}, "without repeats"),
    ({"purpose": ""}, "purpose"), ({"purpose": " padded "}, "purpose"), ({"purpose": "x" * 281}, "280"),
    ({"purpose": "line\nbreak"}, "control"), ({"purpose": 5}, "purpose"),
    ({"commissioned_by": "NOT-A-HANDLE"}, "handle"), ({"commissioned_by": ALICE}, "handle"),
    ({"scope": []}, "scope"), ({"scope": {"seats": ["x"]}}, "nothing else"), ({"scope": {"books": "x"}}, "scope.books"),
    ({"scope": {"books": [BOOK_A, BOOK_A]}}, "different"), ({"scope": {"books": ["not-a-uuid"]}}, "book uuid"),
    ({"scope": {"books": [BOOK_B.upper()]}}, "book uuid"), ({"scope": {"namespaces": ["/"]}}, "namespace"),
    ({"scope": {"namespaces": ["kilai"]}}, "namespace"), ({"scope": {"namespaces": ["/Kilai"]}}, "namespace"),
    ({"scope": {"namespaces": ["/a/../b"]}}, "namespace"), ({"scope": {"namespaces": [5]}}, "namespace"),
    ({"scope": {"books": [BOOK_A] * 1 + [f"{i:08x}-2222-4333-8444-555555555555" for i in range(40)]}}, "at most 32"),
])
def test_the_builder_refuses_outside_the_closed_shapes(over, why):
    with pytest.raises(ValueError, match=why):
        agent(**commission(**over))


def test_an_empty_scope_names_no_seat_and_is_fine():
    assert agent(**commission(scope={}))["scope"] == {}


def test_the_old_walls_still_run():
    with pytest.raises(ValueError, match="never the person's"):
        dm.build_agent_identity(ALICE, "laptop", "scribe", address=ALICE, environment="claude-code",
                                responsible=ALICE, created_at=NOW, **commission())
    with pytest.raises(ValueError, match="responsible"):
        dm.build_agent_identity(ALICE, "laptop", "scribe", address=CAROL, environment="claude-code",
                                responsible=BOB, created_at=NOW, **commission())


# ---- re-check, golden shape, filing ---------------------------------------------------------------------------------

def test_a_commissioned_record_round_trips_through_the_builder():
    r = agent(**commission())
    assert dm._rebuilt(r) == r


@pytest.mark.parametrize("field,value", [("capabilities", ["work_codebook", "review_pr"]), ("role", "admin"),
                                         ("capabilities", ["spend"]), ("scope", {"books": ["x"]}),
                                         ("commissioned_by", "x"), ("purpose", "x" * 300)])
def test_a_hand_edited_record_is_refused_on_re_check(field, value):
    r = agent(**commission())
    r[field] = value
    with pytest.raises(ValueError):
        dm._rebuilt(r)


def test_a_field_the_builder_never_writes_is_refused():
    for extra in ({"ends_at": "2027-01-01T00:00:00Z"}, {"may": ["create_namespace"]}, {"commissioned_by": None}):
        r = agent(**commission())
        r.update(extra)
        with pytest.raises(ValueError, match="not one the builder makes|all of"):
            dm._rebuilt(r)
    half = agent()
    half["role"] = "machine_agent"                       # a role with no other field
    with pytest.raises(ValueError):
        dm._rebuilt(half)


def test_the_golden_shape_of_a_commissioned_record():
    r = agent(**commission())
    assert set(r) == set(agent()) | set(dm.AGENT_COMMISSION_KEYS)
    assert r["uuid"] == agent()["uuid"]                  # the commission does not move the record's identity


def _filed_book():
    book = Book()
    machine = dm.build_machine(ALICE, "laptop", addresses=[BOB], spec={}, fingerprint="a" * 64, joined_at=NOW)
    dm.file_machine(book, machine, signer=None, committed_at=NOW, anchor=False)
    return book


def test_a_1_1_0_record_files_and_the_commission_is_then_a_re_file_of_the_same_leaf():
    book = _filed_book()
    old = agent()
    assert dm.file_agent_identity(book, old, signer=None, committed_at=NOW, anchor=False) == dm.STAGED
    assert dm.file_agent_identity(book, old, signer=None, committed_at=NOW, anchor=False) is None      # unchanged
    new = agent(**commission())
    assert new["uuid"] == old["uuid"]
    assert dm.file_agent_identity(book, new, signer=None, committed_at=NOW, anchor=False) == dm.STAGED
    found = [r for r in dm.directory_records(book) if r.get("ytype") == dm.AGENT_IDENTITY_YTYPE]
    assert len(found) == 1 and found[0]["capabilities"] == ["work_codebook", "open_pr", "post_report"]
    assert dm.file_agent_identity(book, new, signer=None, committed_at=NOW, anchor=False) is None


def test_filing_refuses_a_bad_commission():
    book = _filed_book()
    bad = agent(**commission())
    bad["capabilities"] = ["work_codebook", "land_pr"]
    with pytest.raises(ValueError, match="never also reviews"):
        dm.file_agent_identity(book, bad, signer=None, committed_at=NOW, anchor=False)


def test_the_commission_does_not_change_who_counts_as_a_person_or_an_agent():
    """A directory, never a permission: identities_of and the supervision walls read the same fields as before."""
    recs = [dm.build_machine(ALICE, "laptop", addresses=[BOB], spec={}, fingerprint="a" * 64, joined_at=NOW),
            agent(**commission())]
    assert dm.identities_of(recs) == [BOB, CAROL]


# ---- review follow-ups --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [[["work_codebook"]], [{}], [["a"], ["a"]], [None, None], [3, 3]])
def test_an_unhashable_or_non_string_capability_is_a_refusal_not_a_crash(bad):
    with pytest.raises(ValueError, match="non-empty list|closed list"):
        agent(**commission(capabilities=bad))


def test_the_scope_boundary_is_exactly_the_cap():
    ok = [f"{i:08x}-2222-4333-8444-555555555555" for i in range(dm.SCOPE_LIST_MAX)]
    assert agent(**commission(scope={"books": ok}))["scope"]["books"] == ok
    with pytest.raises(ValueError, match="at most 32"):
        agent(**commission(scope={"books": ok + [BOOK_A]}))
    names = [f"/ns{chr(97 + i % 26)}{chr(97 + i // 26)}" for i in range(dm.SCOPE_LIST_MAX)]
    assert len(agent(**commission(scope={"namespaces": names}))["scope"]["namespaces"]) == dm.SCOPE_LIST_MAX
    with pytest.raises(ValueError, match="at most 32"):
        agent(**commission(scope={"namespaces": names + ["/one-more"]}))


def test_the_builder_copies_what_the_caller_passed():
    caps, books, spaces = ["work_codebook", "open_pr"], [BOOK_A], ["/kilai/mnembyte"]
    r = agent(**commission(capabilities=caps, scope={"books": books, "namespaces": spaces}))
    caps.append("land_pr")
    books.append(BOOK_B)
    spaces.append("/other")
    assert r["capabilities"] == ["work_codebook", "open_pr"]
    assert r["scope"] == {"namespaces": ["/kilai/mnembyte"], "books": [BOOK_A]}
    assert dm._rebuilt(r) == r
