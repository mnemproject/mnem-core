"""Jobs, submissions and reviews — the residents' work records.

Three book-local types, filed by the concierge in its directory (social) book, each built by ONE factory here and
re-checked on read by `from_*_record` (the factory re-run, digest equality — as `content.concierge_chores`):

  - `job`: one piece of owed work — its kind, a DESCRIPTIVE subject (the bytes arrive with the copy, R4), the common
    book of its set (`work_book`, null until the custodian has created it), the people (assigner, assignees,
    reviewers), and its status on a CLOSED machine with a replayable history;
  - `submission`: an assignee's n-th hand-in (n = 1, 2, …): files, counts, notes;
  - `review`: a reviewer's verdict on submission n, with per-line comments.

THE MACHINE (who may make each move is part of it; anything else is refused):

    awaiting_book     → assigned (the concierge, once the set's book exists) | withdrawn (assigner, or the concierge)
                      → awaiting_copy (the concierge: a job made with a copy, R4, gets its book)
    awaiting_copy     → assigned (the concierge, once the copy has LANDED)  | withdrawn (assigner, or the concierge
                                                                               when the copy's upload expired)
                      → awaiting_book (the concierge: the custodian unbound a mistaken book)
                      → awaiting_copy (the concierge, noting in the history that the copy's seal keeps failing)
    assigned          → in_progress (an assignee)                            | withdrawn (assigner)
                      → awaiting_book (the concierge: the custodian unbound a mistaken book, before any work)
    in_progress       → submitted (an assignee)                              | withdrawn (assigner)
    submitted         → changes_requested | approved (a reviewer)           | withdrawn (assigner)
    changes_requested → submitted (an assignee)                              | withdrawn (assigner)
    approved          → accepted (the assigner; R4's accept-back)            | withdrawn (assigner)
    accepted, withdrawn                                                       terminal

A job made with a COPY (R4: an actant's room sends the subject's bytes; `needs_copy`) is never `assigned` — and so
never mailed — before its copy has landed: from `awaiting_book` it can only go to `awaiting_copy`, and only the
concierge moves it on to `assigned`. A job made without one (the portal's) never enters `awaiting_copy`.

A job's people never change after creation, so its roles are read from the record itself; whether the person is
STILL an active resident with the right is the caller's check against the current settings (the concierge service).

THE LAYOUT, in the directory book. What grows is the set of jobs (by month) and, within one job, its rounds; each
leaf's IMMEDIATE parent is a shard bucket (yettagam-software-design, "the leaf's immediate parent is a shard
bucket"):

    /jobs/<YYYY-MM>/<job_id>.yobj                         the job       (parent: the month bucket, YFF-2)
    /jobs/<YYYY-MM>/<job_id>/<n>/submission.yobj          round n's hand-in
    /jobs/<YYYY-MM>/<job_id>/<n>/review-<reviewer>.yobj   one reviewer's verdict on round n

A round folder `<n>/` (numeric bucket) holds one submission and at most one review per reviewer — bounded by
MAX_REVIEWERS + 1; a job holds at most MAX_SUBMISSIONS rounds. No counter is stored: n is the next free round
folder, found by reading.

`members_key` names the SET of people (assigner + assignees + reviewers): the same set → the same common book.
`job_accepts_copy` is the predicate R4's copy obeys: never while the job waits for its book.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from typing import Any, Optional
from uuid import UUID, uuid4, uuid5

from . import project_folder as pf
from .instants import parse_instant
from .residents_settings import JOB_KINDS, check_email, check_holder_id
from .schema import validate_yobj_strict

JOB_YTYPE = "/ytypes/job/"
SUBMISSION_YTYPE = "/ytypes/submission/"
REVIEW_YTYPE = "/ytypes/review/"
JOBS_FOLDER = "jobs"

#: The concierge itself — the only actor of awaiting_book → assigned.
SYSTEM = "concierge"

STATUSES: tuple = ("awaiting_book", "awaiting_copy", "assigned", "in_progress", "submitted", "changes_requested", "approved",
                   "accepted", "withdrawn")
TERMINAL: tuple = ("accepted", "withdrawn")
ROLES: tuple = ("system", "assigner", "assignee", "reviewer")
#: from → {to: the role (or roles) that may make the move}. Closed: a move not here is refused.
MACHINE: dict = {
    "awaiting_book": {"assigned": "system", "awaiting_copy": "system", "withdrawn": ("assigner", "system")},
    "awaiting_copy": {"assigned": "system", "awaiting_book": "system", "withdrawn": ("assigner", "system"),
                      "awaiting_copy": "system"},
    "assigned": {"in_progress": "assignee", "withdrawn": "assigner", "awaiting_book": "system"},
    "in_progress": {"submitted": "assignee", "withdrawn": "assigner"},
    "submitted": {"changes_requested": "reviewer", "approved": "reviewer", "withdrawn": "assigner"},
    "changes_requested": {"submitted": "assignee", "withdrawn": "assigner"},
    "approved": {"accepted": "assigner", "withdrawn": "assigner"},
    "accepted": {},
    "withdrawn": {},
}
def may_move(need, roles) -> bool:
    """Whether someone playing `roles` may make a move the machine names `need` for (a role or a tuple of roles)."""
    return need is not None and bool(set((need,) if isinstance(need, str) else need) & set(roles))


def need_text(need) -> str:
    return need if isinstance(need, str) else " or the ".join(need)


#: A job may be posted a submission in these states (the move it makes is → submitted).
SUBMITTABLE: tuple = ("in_progress", "changes_requested")

FILE_ROLES: tuple = ("media", "subtitle", "record", "bookmark", "attachment")
VERDICTS: tuple = ("approve", "changes", "return")
#: what each verdict moves a submitted job to: `changes` asks for changes; `return` sends it back with per-line notes
VERDICT_MOVES: dict = {"approve": "approved", "changes": "changes_requested", "return": "changes_requested"}

MAX_ASSIGNEES = 10
MAX_REVIEWERS = 10
MAX_SUBJECT_FILES = 50
MAX_SUBMISSION_FILES = 20
MAX_SUBMISSIONS = 20
MAX_HISTORY = 200
MAX_LINE_COMMENTS = 500
MAX_CUES = 1_000_000
TITLE_CHARS = 200
NAME_CHARS = 255
NOTE_CHARS = 2000
INSTRUCTIONS_CHARS = 4000
COMMENT_CHARS = 1000

_UUID_NS = UUID("9a4e2c71-5b3d-4f8e-a1c6-0d7b3e5f9a28")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CID = re.compile(r"[A-Za-z0-9:_.-]{8,200}")
_LANG = re.compile(r"spoken|[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*")
_MONTH = re.compile(r"\d{4}-\d{2}")

_s, _obj = pf._s, pf._obj
_INT = {"type": "integer", "minimum": 0}
_ATTEST = {"email": _s("the resident's confirmed address the portal session was opened with", 254),
           "session": _s("sha256 hex of the portal session id (never the id itself)", 64)}
_BY = _obj({"resident": _s("the holder id (resident id or ss58) who acted, or `concierge`", 64),
            "at": _s("ISO 8601"), **_ATTEST}, ["resident", "at"])
_IDS = {"type": "array", "items": _s("a holder id: res-<12 hex> or an ss58", 64)}


def _doc(name: str, label: str, description: str, properties: dict, required: list) -> dict:
    return pf._doc(name, label, description, properties, required)


JOB_LOCAL_TYPE: dict = _doc(
    "job", "Job",
    "One piece of work a resident is asked to do (first kind: subtitle review): its kind, a descriptive subject, the "
    "common book of its set, the people, and its status on a closed machine with its history. Filed by the "
    "concierge in its directory book; superseded in place. Book-local.",
    {"job_id": _s("uuid — stable for the job's life", 36),
     "kind": {"type": "string", "x:enum": list(JOB_KINDS), "description": "the work"},
     "subject": _obj({"source_book": _s("the book the work comes from (uuid)", 36),
                      "source_path": _s("the record in it the work is about", 4096),
                      "title": _s("what it is", TITLE_CHARS),
                      "files": {"type": "array", "maxItems": MAX_SUBJECT_FILES, "items": _obj(
                          {"name": _s("the file's name", NAME_CHARS),
                           "role": {"type": "string", "x:enum": list(FILE_ROLES)},
                           "cid": {"type": ["string", "null"], "description": "its content id, once copied"}},
                          ["name", "role", "cid"])}},
                     ["source_book", "source_path", "title", "files"]),
     "work_book": {"type": ["string", "null"],
                   "description": "the set's common book (uuid), or null while it waits for the custodian"},
     "members_key": _s("sha256 hex of the sorted set of assigner, assignees and reviewers", 64),
     "assigned_to": {**_IDS, "maxItems": MAX_ASSIGNEES, "description": "the assignees"},
     "reviewers": {**_IDS, "maxItems": MAX_REVIEWERS, "description": "the reviewers"},
     "assigned_by": _s("the assigner's holder id", 64),
     "instructions": _s("what the assigner asks for", INSTRUCTIONS_CHARS),
     "due": {"type": ["string", "null"], "description": "YYYY-MM-DD, or null"},
     "needs_copy": {"type": "boolean", "description": "true when the job was made with a copy of its subject: "
                                                       "it is assigned only once the copy has landed"},
     "status": {"type": "string", "x:enum": list(STATUSES)},
     "history": {"type": "array", "maxItems": MAX_HISTORY, "items": _obj(
         {"from": {"type": "string", "x:enum": [""] + list(STATUSES)},
          "to": {"type": "string", "x:enum": list(STATUSES)},
          "by": _s("who made the move (a holder id, or `concierge`)", 64),
          "at": _s("ISO 8601"), "note": _s("why, in their words", NOTE_CHARS), **_ATTEST},
         ["from", "to", "by", "at", "note"])},
     "created_at": _s("ISO 8601"),
     "by": _BY},
    ["job_id", "kind", "subject", "work_book", "members_key", "assigned_to", "reviewers", "assigned_by",
     "instructions", "due", "status", "history", "created_at", "by"])

# 1.0.0 → 1.1.0: `needs_copy` and the `awaiting_copy` status. A job written at 1.0.0 keeps that version when
# it is re-checked or moved (it can use neither addition), so no stored record stops reading back.
JOB_LOCAL_TYPE["$version"] = "1.1.1"   # 1.1.1: descriptions only
_JOB_OLD_VERSIONS: tuple = ("1.0.0",)

SUBMISSION_LOCAL_TYPE: dict = _doc(
    "submission", "Submission",
    "An assignee's n-th hand-in on a job: the files it produced, the counts, and notes. Written once by the "
    "concierge, attributed to the resident. Book-local.",
    {"job_id": _s("the job", 36),
     "n": {"type": "integer", "minimum": 1, "maximum": MAX_SUBMISSIONS},
     "files": {"type": "array", "maxItems": MAX_SUBMISSION_FILES, "items": _obj(
         {"name": _s("the file's name", NAME_CHARS), "lang": _s("spoken, or a BCP-47 tag", 35),
          "cid": _s("its content id", 200), "cues": _INT, "unclear": _INT}, ["name", "cid"])},
     "counts": _obj({"cues": _INT, "unclear_before": _INT, "unclear_after": _INT},
                    ["cues", "unclear_before", "unclear_after"]),
     "notes": _s("the assignee's notes", NOTE_CHARS),
     "by": _BY},
    ["job_id", "n", "files", "counts", "notes", "by"])

REVIEW_LOCAL_TYPE: dict = _doc(
    "review", "Review",
    "A reviewer's verdict on one submission of a job (approve | changes | return), with notes and per-line "
    "comments. Written once by the concierge, attributed to the reviewer. Book-local.",
    {"job_id": _s("the job", 36),
     "submission": {"type": "integer", "minimum": 1, "maximum": MAX_SUBMISSIONS},
     "verdict": {"type": "string", "x:enum": list(VERDICTS)},
     "notes": _s("the reviewer's notes", NOTE_CHARS),
     "line_comments": {"type": "array", "maxItems": MAX_LINE_COMMENTS, "items": _obj(
         {"cue": _INT, "lang": _s("spoken, or a BCP-47 tag", 35), "comment": _s("the comment", COMMENT_CHARS)},
         ["cue", "lang", "comment"])},
     "by": _BY},
    ["job_id", "submission", "verdict", "notes", "line_comments", "by"])

LOCAL_TYPES: tuple = (JOB_LOCAL_TYPE, SUBMISSION_LOCAL_TYPE, REVIEW_LOCAL_TYPE)


def resolver(fallback=None):
    from .schema import _load as _load_global, ytype_name
    own = {d["name"]: d for d in LOCAL_TYPES}

    def load(name: str) -> dict:
        doc = own.get(ytype_name(name))
        if doc is not None:
            return doc
        return fallback(name) if fallback is not None else _load_global(ytype_name(name))
    return load


def _validated(rec: dict) -> dict:
    validate_yobj_strict(rec, load=resolver(), stamp=False)
    return rec


def digest(rec: dict) -> str:
    canon = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


# ---- small walls ----------------------------------------------------------------------------------------------

def check_job_id(v: Any) -> str:
    return pf.canonical_uuid(v, "job_id")


def _ids(v: Any, what: str, *, lo: int, hi: int) -> list:
    if not isinstance(v, list):
        raise ValueError(f"{what} is a list of directory ids")
    if not lo <= len(v) <= hi:
        raise ValueError(f"{what} holds {lo}–{hi} ids")
    out = [check_holder_id(x, what) for x in v]
    if len(set(out)) != len(out):
        raise ValueError(f"{what} repeats an id")
    return sorted(out)


def _note(v: Any, what: str, limit: int = NOTE_CHARS) -> str:
    """Free text (may span lines), at most `limit` characters; no control characters but newline and tab."""
    if v is None:
        return ""
    if not isinstance(v, str):
        raise ValueError(f"{what} is text")
    t = v.strip()
    if len(t) > limit:
        raise ValueError(f"{what} is {len(t)} characters; at most {limit}")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", t):
        raise ValueError(f"{what} may not hold control characters")
    return t


def _file_name(v: Any, what: str) -> str:
    n = pf.chars(v, NAME_CHARS, what)
    if "/" in n or "\\" in n or n in (".", ".."):
        raise ValueError(f"{what} is a file name, not a path")
    return n


def _cid(v: Any, what: str, *, required: bool) -> Optional[str]:
    if v is None and not required:
        return None
    if not isinstance(v, str) or not _CID.fullmatch(v):
        raise ValueError(f"{what} is a content id")
    return v


def _lang(v: Any, what: str) -> str:
    if not isinstance(v, str) or not _LANG.fullmatch(v) or len(v) > 35:
        raise ValueError(f"{what} is `spoken` or a BCP-47 tag")
    return v


def _count(v: Any, what: str) -> int:
    return pf.integer(v, what, lo=0, hi=MAX_CUES)


def check_attest(attest: Any) -> dict:
    """The portal's attestation of who acted: `{email, session}` — the confirmed address the session
    was opened with and sha256 hex of the session id. `{}` when there is none (the concierge's own moves, or an
    actant acting through its own signed route)."""
    if attest is None:
        return {}
    pf.known_keys(attest, ("email", "session"), "attest")
    out = {}
    if attest.get("email") is not None:
        out["email"] = check_email(attest["email"], "attest.email")
    if attest.get("session") is not None:
        if not isinstance(attest["session"], str) or not _HEX64.fullmatch(attest["session"]):
            raise ValueError("attest.session is sha256 hex of the portal session id (64 lower-case hex)")
        out["session"] = attest["session"]
    return out


def _by(resident: Any, at: Any, attest: Any = None) -> dict:
    if resident != SYSTEM:
        check_holder_id(resident, "by.resident")
    att = check_attest(attest)
    if resident == SYSTEM and att:
        raise ValueError("the concierge's own move carries no portal attestation")
    return {"resident": resident, "at": pf.instant(at, "by.at"), **att}


def members_key(assigned_by: str, assigned_to, reviewers) -> str:
    """sha256 hex of the sorted SET of the people on a job (assigner, assignees, reviewers): one common book per
    set, whoever plays which part."""
    people = sorted({check_holder_id(assigned_by, "assigned_by"), *(check_holder_id(x, "assigned_to")
                                                                     for x in assigned_to),
                     *(check_holder_id(x, "reviewers") for x in reviewers)})
    return hashlib.sha256("\n".join(people).encode("utf-8")).hexdigest()


def roles_of(job: dict, who: Any) -> frozenset:
    """The parts `who` plays on `job`: assigner / assignee / reviewer (several at once is possible only for the
    assigner, who may also review), or {system} for the concierge."""
    if who == SYSTEM:
        return frozenset({"system"})
    out = set()
    if who == job.get("assigned_by"):
        out.add("assigner")
    if who in (job.get("assigned_to") or ()):
        out.add("assignee")
    if who in (job.get("reviewers") or ()):
        out.add("reviewer")
    return frozenset(out)


def is_member(job: dict, who: Any) -> bool:
    return bool(roles_of(job, who) - {"system"})


# ---- paths ----------------------------------------------------------------------------------------------------

def _month(created_at: str) -> str:
    return f"{parse_instant(pf.instant(created_at, 'created_at')):%Y-%m}"


def job_path(created_at: str, job_id: str) -> str:
    return f"/{JOBS_FOLDER}/{_month(created_at)}/{check_job_id(job_id)}.yobj"


def job_folder(job: dict) -> str:
    return job_path(job["created_at"], job["job_id"])[: -len(".yobj")]


def submission_path(job: dict, n: int) -> str:
    return f"{job_folder(job)}/{pf.integer(n, 'n', lo=1, hi=MAX_SUBMISSIONS)}/submission.yobj"


def review_path(job: dict, n: int, reviewer: str) -> str:
    return (f"{job_folder(job)}/{pf.integer(n, 'submission', lo=1, hi=MAX_SUBMISSIONS)}/"
            f"review-{check_holder_id(reviewer, 'reviewer')}.yobj")


# ---- the job --------------------------------------------------------------------------------------------------

def _subject(v: Any) -> dict:
    pf.known_keys(v, ("source_book", "source_path", "title", "files"), "subject")
    files = v.get("files")
    if not isinstance(files, list) or len(files) > MAX_SUBJECT_FILES:
        raise ValueError(f"subject.files is a list of at most {MAX_SUBJECT_FILES}")
    out_files, seen = [], set()
    for f in files:
        pf.known_keys(f, ("name", "role", "cid"), "a subject file")
        name = _file_name(f.get("name"), "a subject file's name")
        if name in seen:
            raise ValueError(f"subject.files repeats {name!r}")
        seen.add(name)
        out_files.append({"name": name, "role": pf.choice(f.get("role"), FILE_ROLES, "a subject file's role"),
                          "cid": _cid(f.get("cid"), "a subject file's cid", required=False)})
    return {"source_book": pf.canonical_uuid(v.get("source_book"), "subject.source_book"),
            "source_path": pf.folder_path(v.get("source_path")),
            "title": pf.chars(v.get("title"), TITLE_CHARS, "subject.title"), "files": out_files}


def _assemble_job(f: dict) -> dict:
    """Every wall of a job record, over its full field set — the ONE place a job is put together (creation,
    every transition, and the read-back check). The history must REPLAY on the machine: each move legal from the
    one before, by the role the machine names, in time order, ending at `status`."""
    jid = check_job_id(f.get("job_id"))
    kind = pf.choice(f.get("kind"), JOB_KINDS, "kind")
    assigner = check_holder_id(f.get("assigned_by"), "assigned_by")
    assignees = _ids(f.get("assigned_to"), "assigned_to", lo=1, hi=MAX_ASSIGNEES)
    reviewers = _ids(f.get("reviewers"), "reviewers", lo=1, hi=MAX_REVIEWERS)
    if set(assignees) & set(reviewers):
        raise ValueError("an assignee cannot review their own work")
    key = members_key(assigner, assignees, reviewers)
    if f.get("members_key") is not None and f.get("members_key") != key:
        raise ValueError("members_key is not the set's key")
    wb = f.get("work_book")
    work_book = None if wb is None else pf.canonical_uuid(wb, "work_book")
    due = f.get("due")
    due = None if due is None else pf.day(due, "due")
    created_at = pf.instant(f.get("created_at"), "created_at")
    status = pf.choice(f.get("status"), STATUSES, "status")
    needs_copy = f.get("needs_copy") is True
    if f.get("needs_copy") not in (None, True, False):
        raise ValueError("needs_copy is true or absent")
    version = JOB_LOCAL_TYPE["$version"]
    if f.get("ytype_version") in _JOB_OLD_VERSIONS and not needs_copy:
        version = f["ytype_version"]
    rec = {"ytype": JOB_YTYPE, "ytype_label": "Job", "ytype_version": version,
           "name": jid, "label": None, "description": f"a {kind} job", "uuid": jid, "graph": [],
           "job_id": jid, "kind": kind, "subject": _subject(f.get("subject")), "work_book": work_book,
           "members_key": key, "assigned_to": assignees, "reviewers": reviewers, "assigned_by": assigner,
           "instructions": _note(f.get("instructions"), "instructions", INSTRUCTIONS_CHARS), "due": due,
           "status": status, "history": [], "created_at": created_at, "by": None}
    if needs_copy:
        rec["needs_copy"] = True
    rec["label"] = rec["subject"]["title"]
    hist = f.get("history")
    if not isinstance(hist, list) or not 1 <= len(hist) <= MAX_HISTORY:
        raise ValueError(f"history holds 1–{MAX_HISTORY} moves")
    prev, prev_at = "", created_at
    for i, h in enumerate(hist):
        pf.known_keys(h, ("from", "to", "by", "at", "note", "email", "session"), "a history entry")
        frm, to, who = h.get("from"), pf.choice(h.get("to"), STATUSES, "history.to"), h.get("by")
        at = pf.instant(h.get("at"), "history.at")
        if frm != prev:
            raise ValueError(f"history[{i}] moves from {frm!r}, but the job was {prev or 'new'}")
        if i == 0:
            first = ("awaiting_book", "awaiting_copy") if needs_copy else ("awaiting_book", "assigned")
            if to not in first or who != assigner or at != created_at:
                raise ValueError(f"a job starts {' or '.join(first)}, by its assigner, at created_at")
        else:
            need = MACHINE[prev].get(to)
            if need is None:
                raise ValueError(f"a job does not move from {prev} to {to}")
            if not may_move(need, roles_of(rec, who)):
                raise ValueError(f"{prev} → {to} is the {need_text(need)}'s move")
            if needs_copy and (prev, to) == ("awaiting_book", "assigned"):
                raise ValueError("a job made with a copy is assigned only once its copy has landed (awaiting_copy)")
            if not needs_copy and to == "awaiting_copy":
                raise ValueError("only a job made with a copy waits for one")
        if parse_instant(at) < parse_instant(prev_at):
            raise ValueError("history goes back in time")
        att = _by(who, at, {k: h.get(k) for k in ("email", "session") if h.get(k) is not None})
        rec["history"].append({"from": frm, "to": to, "by": who, "at": at, "note": _note(h.get("note"), "note"),
                               **{k: v for k, v in att.items() if k in ("email", "session")}})
        prev, prev_at = to, at
    if prev != status:
        raise ValueError(f"the history ends at {prev}, not at the status {status}")
    if work_book is None and status not in ("awaiting_book", "withdrawn"):
        raise ValueError(f"a {status} job has its set's book")
    if work_book is not None and status == "awaiting_book":
        raise ValueError("a job awaiting its book has none")
    last = rec["history"][-1]
    rec["by"] = _by(last["by"], last["at"], {k: last[k] for k in ("email", "session") if k in last})
    return _validated(rec)


def build_job(*, assigned_by: str, assigned_to, reviewers, kind: str, subject: dict, created_at: str,
              enabled_kinds, work_book: Optional[str] = None, instructions: str = "", due: Optional[str] = None,
              job_id: Optional[str] = None, attest: Optional[dict] = None, needs_copy: bool = False) -> dict:
    """A NEW job: `assigned` when the set's book is known (`work_book`), else `awaiting_book` — or, for a job made
    with a copy (`needs_copy`, R4), `awaiting_copy` when the book is known. `enabled_kinds` is the CURRENT settings'
    `job_kinds_enabled`: a kind the custodian has not enabled is refused."""
    if kind not in JOB_KINDS:
        raise ValueError(f"kind is one of {list(JOB_KINDS)}; a new kind is a code change")
    if kind not in (enabled_kinds or ()):
        raise ValueError(f"the job kind {kind} is not enabled in the residents settings")
    status = ("awaiting_copy" if needs_copy else "assigned") if work_book is not None else "awaiting_book"
    jid = job_id if job_id is not None else str(uuid4())
    return _assemble_job({"job_id": jid, "kind": kind, "subject": subject, "work_book": work_book,
                          **({"needs_copy": True} if needs_copy else {}),
                          "assigned_to": assigned_to, "reviewers": reviewers, "assigned_by": assigned_by,
                          "instructions": instructions, "due": due, "status": status, "created_at": created_at,
                          "history": [{"from": "", "to": status, "by": assigned_by, "at": created_at,
                                       "note": "created", **check_attest(attest)}]})


def _fields(job: dict) -> dict:
    return {k: copy.deepcopy(job.get(k)) for k in ("job_id", "kind", "subject", "work_book", "members_key",
                                                   "assigned_to", "reviewers", "assigned_by", "instructions",
                                                   "due", "status", "created_at", "history", "needs_copy",
                                                   "ytype_version")}


def transition(job: dict, to: str, *, by: str, at: str, note: str = "", work_book: Optional[str] = None,
               attest: Optional[dict] = None) -> dict:
    """`job` moved to `to` by `by`, as a NEW record — or ValueError: a move outside the machine, a move by someone
    without the role the machine names, a time before the last move, or awaiting_book → assigned without the
    set's book (`work_book`, given on that move only)."""
    if not isinstance(job, dict) or job.get("ytype") != JOB_YTYPE:
        raise ValueError("transition takes a job (build_job)")
    frm = job.get("status")
    pf.choice(to, STATUSES, "the new status")
    if frm not in MACHINE:
        raise ValueError(f"the job's status {frm!r} is not a status")
    need = MACHINE[frm].get(to)
    if need is None:
        raise ValueError(f"a job does not move from {frm} to {to}" + (f" ({frm} is terminal)" if frm in TERMINAL
                                                                      else ""))
    if not may_move(need, roles_of(job, by)):
        raise ValueError(f"{frm} → {to} is the {need_text(need)}'s move")
    f = _fields(job)
    if work_book is not None:
        if (frm, to) not in (("awaiting_book", "assigned"), ("awaiting_book", "awaiting_copy")):
            raise ValueError("the set's book is given on awaiting_book → assigned (or awaiting_copy) only")
        f["work_book"] = work_book
    if to == "awaiting_book":
        f["work_book"] = None
    f["status"] = to
    f["history"].append({"from": frm, "to": to, "by": by, "at": at, "note": note, **check_attest(attest)})
    return _assemble_job(f)


def from_job_record(rec: Any) -> dict:
    """The stored job re-run through the walls; ValueError (only) if it would not have been written."""
    if not isinstance(rec, dict) or rec.get("ytype") != JOB_YTYPE:
        raise ValueError("not a job record")
    try:
        rebuilt = _assemble_job(_fields(rec))
    except ValueError:
        raise
    except Exception as e:  # noqa: BLE001 — any other shape problem is still "not a valid record"
        raise ValueError(f"the job has a malformed field ({type(e).__name__})") from e
    if digest(rebuilt) != digest(rec):
        raise ValueError("the job carries fields or values the factory would not have written")
    return rebuilt


def job_accepts_copy(job: Any) -> bool:
    """Whether R4's copy of the subject may land for `job`: a job made with a copy, whose set's book exists, that is
    waiting for exactly that (`awaiting_copy`). Never while it waits for its book, never once it is assigned."""
    return (isinstance(job, dict) and job.get("ytype") == JOB_YTYPE and job.get("needs_copy") is True
            and job.get("work_book") is not None and job.get("status") == "awaiting_copy")


ATTESTATION_KEYS: tuple = ("email", "session")


def _unattested(d: dict) -> dict:
    return {k: v for k, v in d.items() if k not in ATTESTATION_KEYS}


def public_job(job: dict) -> dict:
    """The fields a member of the job is shown. The portal's attestation (`email`, `session`) stays in the stored
    record for the custodian's audit and is NEVER shown to members: co-members do not learn each other's
    addresses or sessions (the residents directory reveals nobody to anybody)."""
    out = {k: copy.deepcopy(job[k]) for k in ("job_id", "kind", "subject", "work_book", "assigned_to",
                                              "reviewers", "assigned_by", "instructions", "due", "status",
                                              "history", "created_at", "by")}
    if job.get("needs_copy") is True:
        out["needs_copy"] = True
    out["by"] = _unattested(out["by"])
    out["history"] = [_unattested(h) for h in out["history"]]
    return out


def public_record(rec: dict) -> dict:
    """A submission or review as a member is shown it: the attestation stripped from `by`."""
    out = copy.deepcopy(rec)
    if isinstance(out.get("by"), dict):
        out["by"] = _unattested(out["by"])
    return out


# ---- submissions ----------------------------------------------------------------------------------------------

def _counts(v: Any) -> dict:
    pf.known_keys(v, ("cues", "unclear_before", "unclear_after"), "counts")
    return {k: _count(v.get(k), f"counts.{k}") for k in ("cues", "unclear_before", "unclear_after")}


def _sub_files(v: Any) -> list:
    if not isinstance(v, list) or not 1 <= len(v) <= MAX_SUBMISSION_FILES:
        raise ValueError(f"files holds 1–{MAX_SUBMISSION_FILES} files")
    out, seen = [], set()
    for f in v:
        pf.known_keys(f, ("name", "lang", "cid", "cues", "unclear"), "a submitted file")
        row = {"name": _file_name(f.get("name"), "a submitted file's name"),
               "cid": _cid(f.get("cid"), "a submitted file's cid", required=True)}
        if row["name"] in seen:
            raise ValueError(f"files repeats {row['name']!r}")
        seen.add(row["name"])
        if f.get("lang") is not None:
            row["lang"] = _lang(f["lang"], "a submitted file's lang")
        for k in ("cues", "unclear"):
            if f.get(k) is not None:
                row[k] = _count(f[k], f"a submitted file's {k}")
        out.append(row)
    return out


def build_submission(*, job_id: str, n: int, by: str, at: str, files, counts, notes: str = "",
                     attest: Optional[dict] = None) -> dict:
    jid = check_job_id(job_id)
    n = pf.integer(n, "n", lo=1, hi=MAX_SUBMISSIONS)
    rec = {"ytype": SUBMISSION_YTYPE, "ytype_label": "Submission", "ytype_version": SUBMISSION_LOCAL_TYPE["$version"],
           "name": f"{jid}-{n}", "label": f"submission {n}", "description": f"submission {n} on job {jid}",
           "uuid": str(uuid5(_UUID_NS, f"submission:{jid}:{n}")), "graph": [],
           "job_id": jid, "n": n, "files": _sub_files(files), "counts": _counts(counts),
           "notes": _note(notes, "notes"), "by": _by(by, at, attest)}
    if by == SYSTEM:
        raise ValueError("a submission is a resident's")
    return _validated(rec)


def from_submission_record(rec: Any) -> dict:
    if not isinstance(rec, dict) or rec.get("ytype") != SUBMISSION_YTYPE:
        raise ValueError("not a submission record")
    try:
        by = rec.get("by") or {}
        rebuilt = build_submission(job_id=rec.get("job_id"), n=rec.get("n"), by=by.get("resident"),
                                   at=by.get("at"), files=rec.get("files"), counts=rec.get("counts"),
                                   notes=rec.get("notes"), attest=_attest_of(by))
    except ValueError:
        raise
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"the submission has a malformed field ({type(e).__name__})") from e
    if digest(rebuilt) != digest(rec):
        raise ValueError("the submission carries fields or values the factory would not have written")
    return rebuilt


def _attest_of(by: Any) -> dict:
    return {k: by[k] for k in ("email", "session") if isinstance(by, dict) and k in by}


def same_submission(a: dict, *, by: str, files, counts, notes: str = "", attest: Optional[dict] = None) -> bool:
    """Whether a post would build exactly the stored submission `a` (the same person, files, counts and notes) —
    the idempotency test: a repeat of one hand-in is not a second round."""
    try:
        b = build_submission(job_id=a["job_id"], n=a["n"], by=by, at=a["by"]["at"], files=files, counts=counts,
                             notes=notes, attest=attest)
    except (ValueError, KeyError, TypeError):
        return False
    return digest(a) == digest(b)


# ---- reviews --------------------------------------------------------------------------------------------------

def _line_comments(v: Any) -> list:
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > MAX_LINE_COMMENTS:
        raise ValueError(f"line_comments is a list of at most {MAX_LINE_COMMENTS}")
    out = []
    for c in v:
        pf.known_keys(c, ("cue", "lang", "comment"), "a line comment")
        text = _note(c.get("comment"), "a line comment", COMMENT_CHARS)
        if not text:
            raise ValueError("a line comment says something")
        out.append({"cue": _count(c.get("cue"), "a line comment's cue"),
                    "lang": _lang(c.get("lang"), "a line comment's lang"), "comment": text})
    return out


def build_review(*, job_id: str, submission: int, by: str, at: str, verdict: str, notes: str = "",
                 line_comments=None, attest: Optional[dict] = None) -> dict:
    """A reviewer's verdict. `return` sends the work back WITH per-line notes (at least one line comment)."""
    jid = check_job_id(job_id)
    n = pf.integer(submission, "submission", lo=1, hi=MAX_SUBMISSIONS)
    v = pf.choice(verdict, VERDICTS, "verdict")
    if by == SYSTEM:
        raise ValueError("a review is a reviewer's")
    comments = _line_comments(line_comments)
    if v == "return" and not comments:
        raise ValueError("a return carries its per-line notes (line_comments)")
    rec = {"ytype": REVIEW_YTYPE, "ytype_label": "Review", "ytype_version": REVIEW_LOCAL_TYPE["$version"],
           "name": f"{jid}-{n}-{by}", "label": f"review of submission {n}",
           "description": f"a review of submission {n} on job {jid}",
           "uuid": str(uuid5(_UUID_NS, f"review:{jid}:{n}:{by}")), "graph": [],
           "job_id": jid, "submission": n, "verdict": v, "notes": _note(notes, "notes"),
           "line_comments": comments, "by": _by(by, at, attest)}
    return _validated(rec)


def from_review_record(rec: Any) -> dict:
    if not isinstance(rec, dict) or rec.get("ytype") != REVIEW_YTYPE:
        raise ValueError("not a review record")
    try:
        by = rec.get("by") or {}
        rebuilt = build_review(job_id=rec.get("job_id"), submission=rec.get("submission"), by=by.get("resident"),
                               at=by.get("at"), verdict=rec.get("verdict"), notes=rec.get("notes"),
                               line_comments=rec.get("line_comments"), attest=_attest_of(by))
    except ValueError:
        raise
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"the review has a malformed field ({type(e).__name__})") from e
    if digest(rebuilt) != digest(rec):
        raise ValueError("the review carries fields or values the factory would not have written")
    return rebuilt


def same_review(a: dict, *, verdict: str, notes: str = "", line_comments=None,
                attest: Optional[dict] = None) -> bool:
    try:
        b = build_review(job_id=a["job_id"], submission=a["submission"], by=a["by"]["resident"], at=a["by"]["at"],
                         verdict=verdict, notes=notes, line_comments=line_comments, attest=attest)
    except (ValueError, KeyError, TypeError):
        return False
    return digest(a) == digest(b)
