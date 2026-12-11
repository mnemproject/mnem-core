"""`mnem_core.residents_jobs` — the job / submission / review records and the walled machine (residents R3)."""
from __future__ import annotations

import copy

import pytest

from mnem_core import residents_jobs as rj
from mnem_core.shard_audit import classify_path

A, B, C, D, X = ("res-" + c * 12 for c in "abcdf")
BOOK = "4b0c8e2a-1d3f-4a5b-9c6d-7e8f9a0b1c2d"
T0, T1, T2, T3 = "2026-11-10T02:00:00Z", "2026-11-10T03:00:00Z", "2026-11-10T04:00:00Z", "2026-11-10T05:00:00Z"
SUBJECT = {"source_book": "2f1e7a7c-0f3d-4d8e-9c61-5b2a3e4f6a7b", "source_path": "/videos/2026-11/talk.mp4.yobj",
           "title": "A talk", "files": [{"name": "talk.mp4", "role": "media", "cid": None}]}
FILES = [{"name": "talk.en.vtt", "lang": "en", "cid": "blake3:" + "b" * 64, "cues": 40, "unclear": 0}]
COUNTS = {"cues": 40, "unclear_before": 6, "unclear_after": 0}


def _job(**over):
    kw = dict(assigned_by=A, assigned_to=[B], reviewers=[C], kind="subtitle_review", subject=SUBJECT,
              created_at=T0, enabled_kinds=["subtitle_review"])
    kw.update(over)
    return rj.build_job(**kw)


def _at(job, status):
    """`job` walked along the happy path to `status` (by the right people)."""
    path = {"assigned": [("assigned", rj.SYSTEM)], "in_progress": [("assigned", rj.SYSTEM), ("in_progress", B)],
            "submitted": [("assigned", rj.SYSTEM), ("in_progress", B), ("submitted", B)],
            "changes_requested": [("assigned", rj.SYSTEM), ("in_progress", B), ("submitted", B),
                                  ("changes_requested", C)],
            "approved": [("assigned", rj.SYSTEM), ("in_progress", B), ("submitted", B), ("approved", C)],
            "accepted": [("assigned", rj.SYSTEM), ("in_progress", B), ("submitted", B), ("approved", C),
                         ("accepted", A)],
            "withdrawn": [("withdrawn", A)], "awaiting_book": [], "awaiting_copy": [("awaiting_copy", rj.SYSTEM)]}[status]
    if job.get("needs_copy") and path and path[0] == ("assigned", rj.SYSTEM):
        path = [("awaiting_copy", rj.SYSTEM)] + path
    for to, who in path:
        wb = BOOK if (job["status"], to) in (("awaiting_book", "assigned"), ("awaiting_book", "awaiting_copy")) else None
        job = rj.transition(job, to, by=who, at=T1, work_book=wb)
    return job


# ---- creation ---------------------------------------------------------------------------------------------------

def test_a_new_set_starts_awaiting_book_and_a_known_set_starts_assigned():
    j = _job()
    assert j["status"] == "awaiting_book" and j["work_book"] is None
    assert j["history"] == [{"from": "", "to": "awaiting_book", "by": A, "at": T0, "note": "created"}]
    assert j["by"] == {"resident": A, "at": T0}
    k = _job(work_book=BOOK)
    assert k["status"] == "assigned" and k["work_book"] == BOOK


def test_the_kind_is_walled_and_must_be_enabled():
    with pytest.raises(ValueError, match="not enabled"):
        _job(kind="translation")
    with pytest.raises(ValueError, match="code change"):
        _job(kind="knitting", enabled_kinds=["knitting"])
    assert _job(kind="translation", enabled_kinds=["translation"])["kind"] == "translation"


@pytest.mark.parametrize("over, match", [
    ({"assigned_to": []}, "assigned_to"),
    ({"reviewers": []}, "reviewers"),
    ({"assigned_to": [B, B]}, "repeats"),
    ({"assigned_to": ["bob"]}, "directory id"),
    ({"reviewers": [B]}, "own work"),
    ({"subject": {**SUBJECT, "files": [{"name": "a/b.mp4", "role": "media", "cid": None}]}}, "not a path"),
    ({"subject": {**SUBJECT, "files": [{"name": "a.mp4", "role": "poster", "cid": None}]}}, "role"),
    ({"subject": {**SUBJECT, "extra": 1}}, "unknown fields"),
    ({"subject": {**SUBJECT, "source_path": "../etc"}}, "."),
    ({"due": "tomorrow"}, "YYYY-MM-DD"),
    ({"work_book": "not-a-uuid"}, "uuid"),
])
def test_creation_walls(over, match):
    with pytest.raises(ValueError, match=match):
        _job(**over)


def test_members_key_is_the_set_whoever_plays_which_part():
    k = rj.members_key(A, [B], [C])
    assert k == rj.members_key(C, [B], [A]) == rj.members_key(B, [A, C], [C])
    assert len(k) == 64 and k != rj.members_key(A, [B], [D])
    assert _job()["members_key"] == k


# ---- the machine ------------------------------------------------------------------------------------------------

def test_the_machine_is_exactly_the_plan():
    assert {f: dict(t) for f, t in rj.MACHINE.items()} == {
        "awaiting_book": {"assigned": "system", "awaiting_copy": "system", "withdrawn": ("assigner", "system")},
        "awaiting_copy": {"assigned": "system", "awaiting_book": "system", "withdrawn": ("assigner", "system"),
                          "awaiting_copy": "system"},
        "assigned": {"in_progress": "assignee", "withdrawn": "assigner", "awaiting_book": "system"},
        "in_progress": {"submitted": "assignee", "withdrawn": "assigner"},
        "submitted": {"changes_requested": "reviewer", "approved": "reviewer", "withdrawn": "assigner"},
        "changes_requested": {"submitted": "assignee", "withdrawn": "assigner"},
        "approved": {"accepted": "assigner", "withdrawn": "assigner"},
        "accepted": {}, "withdrawn": {}}


PEOPLE = {"system": rj.SYSTEM, "assigner": A, "assignee": B, "reviewer": C, "outsider": X}


@pytest.mark.parametrize("copy_job", [False, True])
@pytest.mark.parametrize("frm", rj.STATUSES)
@pytest.mark.parametrize("to", rj.STATUSES)
def test_every_move_outside_the_machine_or_by_the_wrong_role_is_refused(frm, to, copy_job):
    if frm == "awaiting_copy" and not copy_job:
        return                                         # a job made without a copy never waits for one
    job = _at(_job(needs_copy=copy_job), frm)
    need = rj.MACHINE[frm].get(to)
    walled = (copy_job and (frm, to) == ("awaiting_book", "assigned")) or (not copy_job and to == "awaiting_copy")
    for role, who in PEOPLE.items():
        wb = BOOK if (frm, to) in (("awaiting_book", "assigned"), ("awaiting_book", "awaiting_copy")) else None
        if need is not None and not walled and rj.may_move(need, {role}):
            moved = rj.transition(job, to, by=who, at=T2, work_book=wb)
            assert moved["status"] == to and moved["history"][-1]["by"] == who
            assert rj.from_job_record(moved) == moved
        else:
            with pytest.raises(ValueError):
                rj.transition(job, to, by=who, at=T2, work_book=wb)


def test_awaiting_book_moves_to_assigned_only_with_the_book():
    with pytest.raises(ValueError, match="book"):
        rj.transition(_job(), "assigned", by=rj.SYSTEM, at=T1)
    with pytest.raises(ValueError, match="awaiting_book → assigned \\(or awaiting_copy\\) only"):
        rj.transition(_at(_job(), "assigned"), "in_progress", by=B, at=T1, work_book=BOOK)


def test_transition_never_mutates_and_refuses_time_going_back():
    j = _job()
    before = copy.deepcopy(j)
    rj.transition(j, "assigned", by=rj.SYSTEM, at=T1, work_book=BOOK)
    assert j == before
    with pytest.raises(ValueError, match="back in time"):
        rj.transition(j, "assigned", by=rj.SYSTEM, at="2026-11-09T00:00:00Z", work_book=BOOK)


def test_job_accepts_copy_only_while_a_copy_job_awaits_its_copy():
    assert rj.job_accepts_copy(_job()) is False                               # awaiting_book
    assert rj.job_accepts_copy(_job(needs_copy=True)) is False               # its book is still owed
    assert rj.job_accepts_copy(_at(_job(needs_copy=True), "awaiting_copy")) is True
    for s in ("assigned", "in_progress", "submitted", "changes_requested", "approved", "accepted", "withdrawn"):
        assert rj.job_accepts_copy(_at(_job(), s)) is False, s                # a portal job never takes one
        assert rj.job_accepts_copy(_at(_job(needs_copy=True), s)) is False, s  # nor a copy job once it moved on
    assert rj.job_accepts_copy({"status": "awaiting_copy", "work_book": BOOK, "needs_copy": True}) is False
    assert rj.job_accepts_copy(None) is False


# ---- the read-back walls ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("tamper", [
    lambda j: j.update(status="approved"),                                     # a status its history never reached
    lambda j: j["history"].append({"from": "in_progress", "to": "approved", "by": C, "at": T2, "note": ""}),
    lambda j: j["history"][-1].update(by=X),                                   # a move by someone not on the job
    lambda j: j.update(assigned_to=[B, D]),                                    # people changed: key no longer fits
    lambda j: j.update(extra="x"),
    lambda j: j.update(kind="knitting"),
    lambda j: j.update(work_book=None),                                        # in_progress without a book
])
def test_a_tampered_job_is_not_read_back(tamper):
    j = _at(_job(), "in_progress")
    assert rj.from_job_record(j) == j
    bad = copy.deepcopy(j)
    tamper(bad)
    with pytest.raises(ValueError):
        rj.from_job_record(bad)


# ---- submissions and reviews -----------------------------------------------------------------------------------

def test_submission_and_review_round_trip_and_walls():
    j = _job()
    s = rj.build_submission(job_id=j["job_id"], n=1, by=B, at=T2, files=FILES, counts=COUNTS, notes="ok")
    assert s["by"] == {"resident": B, "at": T2} and rj.from_submission_record(s) == s
    assert rj.same_submission(s, by=B, files=FILES, counts=COUNTS, notes="ok")
    assert not rj.same_submission(s, by=B, files=FILES, counts=COUNTS, notes="other")
    for over, match in (({"n": 0}, "n"), ({"files": []}, "files"), ({"counts": {"cues": -1}}, "counts"),
                        ({"files": [{**FILES[0], "lang": "English"}]}, "lang"),
                        ({"files": [{**FILES[0], "cid": None}]}, "cid"), ({"by": rj.SYSTEM}, "resident")):
        kw = dict(job_id=j["job_id"], n=1, by=B, at=T2, files=FILES, counts=COUNTS)
        kw.update(over)
        with pytest.raises(ValueError, match=match):
            rj.build_submission(**kw)
    r = rj.build_review(job_id=j["job_id"], submission=1, by=C, at=T3, verdict="return",
                        line_comments=[{"cue": 4, "lang": "spoken", "comment": "mishear"}])
    assert rj.from_review_record(r) == r and r["by"] == {"resident": C, "at": T3}
    with pytest.raises(ValueError, match="per-line"):
        rj.build_review(job_id=j["job_id"], submission=1, by=C, at=T3, verdict="return")
    with pytest.raises(ValueError, match="verdict"):
        rj.build_review(job_id=j["job_id"], submission=1, by=C, at=T3, verdict="maybe")
    bad = copy.deepcopy(r)
    bad["verdict"] = "approve"
    bad["line_comments"].append({"cue": 1, "lang": "en", "comment": "x", "extra": 1})
    with pytest.raises(ValueError):
        rj.from_review_record(bad)


def test_the_verdicts_move_a_submitted_job():
    assert rj.VERDICT_MOVES == {"approve": "approved", "changes": "changes_requested", "return": "changes_requested"}
    for v in rj.VERDICTS:
        assert rj.MACHINE["submitted"][rj.VERDICT_MOVES[v]] == "reviewer"


def test_every_leaf_sits_in_a_shard_bucket():
    j = _job()
    paths = [rj.job_path(j["created_at"], j["job_id"]), rj.submission_path(j, 1), rj.submission_path(j, 20),
             rj.review_path(j, 3, C)]
    assert paths[0] == f"/jobs/2026-11/{j['job_id']}.yobj"
    assert paths[1] == f"/jobs/2026-11/{j['job_id']}/1/submission.yobj"
    assert paths[3] == f"/jobs/2026-11/{j['job_id']}/3/review-{C}.yobj"
    for p in paths:
        assert classify_path(p)["sharded"], p
    with pytest.raises(ValueError):
        rj.submission_path(j, rj.MAX_SUBMISSIONS + 1)


# ---- attribution (plan §1.4) and the unbind move --------------------------------------------------------------

ATT = {"email": "ann@example.org", "session": "e" * 64}


def test_every_record_carries_the_portal_attestation():
    j = _job(attest=ATT)
    assert j["by"] == {"resident": A, "at": T0, **ATT} and j["history"][0]["email"] == ATT["email"]
    j = rj.transition(j, "assigned", by=rj.SYSTEM, at=T1, work_book=BOOK)
    assert j["by"] == {"resident": rj.SYSTEM, "at": T1}                     # the concierge's own move
    j = rj.transition(j, "in_progress", by=B, at=T2, attest={"email": "bob@example.org", "session": "f" * 64})
    assert j["by"]["session"] == "f" * 64 and rj.from_job_record(j) == j
    s = rj.build_submission(job_id=j["job_id"], n=1, by=B, at=T2, files=FILES, counts=COUNTS, attest=ATT)
    assert s["by"] == {"resident": B, "at": T2, **ATT} and rj.from_submission_record(s) == s
    assert not rj.same_submission(s, by=B, files=FILES, counts=COUNTS, attest={**ATT, "session": "0" * 64})
    r = rj.build_review(job_id=j["job_id"], submission=1, by=C, at=T3, verdict="approve", attest=ATT)
    assert r["by"]["email"] == ATT["email"] and rj.from_review_record(r) == r
    for bad in ({"session": "RAW-SESSION-ID"}, {"email": "not an address"}, {"other": 1}):
        with pytest.raises(ValueError):
            _job(attest=bad)
    with pytest.raises(ValueError, match="no portal attestation"):
        rj.transition(_job(), "assigned", by=rj.SYSTEM, at=T1, work_book=BOOK, attest=ATT)


def test_unbinding_a_mistaken_book_sends_an_assigned_job_back_to_wait():
    j = _at(_job(), "assigned")
    back = rj.transition(j, "awaiting_book", by=rj.SYSTEM, at=T2, note="book unbound")
    assert back["status"] == "awaiting_book" and back["work_book"] is None
    assert rj.job_accepts_copy(back) is False and rj.from_job_record(back) == back
    again = rj.transition(back, "assigned", by=rj.SYSTEM, at=T3, work_book=BOOK)
    assert again["work_book"] == BOOK and rj.from_job_record(again) == again
    with pytest.raises(ValueError):                                          # never once work has begun
        rj.transition(_at(_job(), "in_progress"), "awaiting_book", by=rj.SYSTEM, at=T2)
    with pytest.raises(ValueError):                                          # and never by a person
        rj.transition(j, "awaiting_book", by=A, at=T2)
    tampered = copy.deepcopy(back)
    tampered["work_book"] = BOOK                                             # waiting, yet holding a book
    with pytest.raises(ValueError):
        rj.from_job_record(tampered)


# ---- a job made with a copy (R4) ---------------------------------------------------------------------------------

def test_a_job_made_with_a_copy_is_assigned_only_after_awaiting_copy():
    j = _job(needs_copy=True)
    assert j["status"] == "awaiting_book" and j["needs_copy"] is True and rj.job_accepts_copy(j) is False
    with pytest.raises(ValueError, match="once its copy has landed"):
        rj.transition(j, "assigned", by=rj.SYSTEM, at=T1, work_book=BOOK)
    w = rj.transition(j, "awaiting_copy", by=rj.SYSTEM, at=T1, work_book=BOOK)
    assert w["work_book"] == BOOK and rj.job_accepts_copy(w) is True and rj.from_job_record(w) == w
    a = rj.transition(w, "assigned", by=rj.SYSTEM, at=T2, note="the copy landed")
    assert a["status"] == "assigned" and rj.job_accepts_copy(a) is False
    k = _job(needs_copy=True, work_book=BOOK)
    assert k["status"] == "awaiting_copy"
    back = rj.transition(k, "awaiting_book", by=rj.SYSTEM, at=T1)
    assert back["work_book"] is None
    gone = rj.transition(k, "withdrawn", by=rj.SYSTEM, at=T1, note="the copy's upload expired")
    assert gone["history"][-1]["by"] == rj.SYSTEM and gone["history"][-1]["note"] == "the copy's upload expired"
    with pytest.raises(ValueError, match="waits for one"):
        rj.transition(_job(), "awaiting_copy", by=rj.SYSTEM, at=T1, work_book=BOOK)
    assert "needs_copy" not in _job() and "needs_copy" not in rj.public_job(_job())
    assert rj.public_job(k)["needs_copy"] is True


def test_a_job_written_at_1_0_0_still_reads_back_and_keeps_its_version():
    old = _job(work_book=BOOK)
    old = dict(old, ytype_version="1.0.0")
    assert rj.from_job_record(old)["ytype_version"] == "1.0.0"
    assert rj.transition(old, "in_progress", by=B, at=T1)["ytype_version"] == "1.0.0"
    assert _job()["ytype_version"] == "1.1.1"
