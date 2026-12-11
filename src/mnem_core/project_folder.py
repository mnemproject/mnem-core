"""A project as a folder in its team's databook — the overview, the learned archive rules, the archived mail and
the projects index the hourly run reads first.

One databook per team; inside it a project is an ordinary LBFS folder under a programme:

    /exhibitions/example-show/
      project-overview.yobj                                        project_overview — status, phase, dates, people,
                                                                   activity, where the rules are
      CONCIERGE.md                                                 this project's rules for the concierge, written
                                                                   only by the concierge service's
                                                                   approve_processing (C11; the
                                                                   legacy PROCESSING.md is read when it is absent)
      concierge/rules.yobj                                         archive_rule — every rule confirmed by the owner
      requests/<YYYY-MM>/<uuid>.yobj                               concierge_request (content.concierge_request)
      correspondence/<YYYY-MM>/<DD>/<thread>/<gmail>.yobj          mail_record — one per archived message
      legal/contracts/<slug>.yobj                                  contract (content.contract)
      finance/quotes/ · finance/invoices/ · media/launch-pictures/ · media/media-kit/ · planning/ · milestones/

and, in the DIRECTORY databook (the concierge's own book), one row per project:

    /.memory/projects/index.yobj                                   projects_index — superseded in place; one read,
                                                                   not a walk

The limits are the design: a summary is words AND characters, a list has a ceiling, and every value is checked
strictly — a dict where a string belongs is refused, never coerced; an unknown field is refused by the type.
A rule that does not name who confirmed it (the address AND the Gmail id of the confirming reply) is refused:
"a rule never changes silently".

Pure builders and pure index queries; filing is the caller's (`DirectoryBook._file`, the concierge service).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Iterable, Optional
from uuid import UUID, uuid5

from .addresses import is_ss58, normalize_email
from .book_paths import check_book_folder
from .instants import parse_instant
from .drive_link import within_scope
from .schema import validate_yobj_strict

OVERVIEW_YTYPE = "/ytypes/project_overview/"
RULES_YTYPE = "/ytypes/archive_rule/"
MAIL_RECORD_YTYPE = "/ytypes/mail_record/"
FOLDER_IMPORT_YTYPE = "/ytypes/folder_import/"
IMPORTED_FILE_YTYPE = "/ytypes/imported_file/"
PROJECTS_INDEX_YTYPE = "/ytypes/projects_index/"

INDEX_PATH = "/.memory/projects/index.yobj"
OVERVIEW_LEAF = "project-overview.yobj"
RULES_LEAF = "concierge/rules.yobj"
PROCESSING_LEAF = "CONCIERGE.md"                    # C11: the concierge's file for a project's rules
LEGACY_PROCESSING_LEAF = "PROCESSING.md"            # read when CONCIERGE.md is absent, never written again
PROJECT_FOLDERS = ("requests", "correspondence", "legal/contracts", "finance/quotes", "finance/invoices",
                   "media/launch-pictures", "media/media-kit", "planning", "milestones", "concierge")
PROJECT_LEAVES = (OVERVIEW_LEAF, RULES_LEAF, PROCESSING_LEAF)
PROJECT_TEMPLATE: dict = {"folders": PROJECT_FOLDERS, "leaves": PROJECT_LEAVES}

KINDS = ("exhibition", "publication", "event", "other")
STATUSES = ("idle", "active", "closed")
RULE_ACTIONS = ("archive", "ignore")

SUMMARY_WORDS = 120
MAIL_SUMMARY_WORDS = 200
EVIDENCE_WORDS = 60
CHARS_PER_WORD = 12                # a character cap beside every word cap: one 2 MB "word" is not one word
TITLE_CHARS = 200
PHASE_CHARS = 60
ROLE_CHARS = 40
SUBJECT_CHARS = 200
PEOPLE = 50
CONTACTS = 50                      # people without a seat the concierge may mail about this project
NAME_CHARS = 120
RULES = 100
MATCH_ITEMS = 30
RECIPIENTS = 100
ATTACHMENTS = 50
INDEX_ROWS = 500
STALL_DAYS = 5
IDLE_DAYS = 14

_SLUG_SEG = r"[a-z0-9][a-z0-9-]{0,62}"
_PROJECT_ID_RE = re.compile(rf"{_SLUG_SEG}(/{_SLUG_SEG}){{0,7}}")         # fullmatch only
_SLUG_RE = re.compile(_SLUG_SEG)                                           # fullmatch only
_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")                                # gmail / thread ids; fullmatch only
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")                                 # fullmatch only
_UUID_NS = UUID("b6f2c9d1-3e47-4a8b-9c15-2d7e0f6a8b43")


# ---- the types ------------------------------------------------------------------------------------------

def _s(desc: str, max_length: Optional[int] = None) -> dict:
    out = {"type": "string", "description": desc}
    if max_length is not None:
        out["maxLength"] = max_length
    return out


def _strings(desc: str, max_items: int, max_length: int = 300) -> dict:
    return {"type": "array", "items": {"type": "string", "maxLength": max_length}, "maxItems": max_items,
            "description": desc}


def _obj(properties: dict, required: list) -> dict:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


def _doc(name: str, label: str, description: str, properties: dict, required: list) -> dict:
    return {"$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.0.0",
            "$role": "type-definition", "name": name, "label": label, "description": description,
            "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
            "definition": {"predicateGroups": {}},
            "schema": {"type": "object", "properties": properties, "required": required}}


_BOOK = _obj({"uuid": _s("the book's uuid"), "channel": {"type": "integer", "minimum": 0}}, ["uuid", "channel"])

OVERVIEW_LOCAL_TYPE: dict = _doc(
    "project_overview", "Project overview",
    "One project in its team's book: what it is, where it stands, who is on it, and when the concierge last "
    "saw activity, last nudged and checks next. Superseded in place. Book-local, in the team book.",
    {"project_id": _s("the project path as a slug, e.g. exhibitions/example-show", 512),
     "title": _s("the project's name", TITLE_CHARS), "team": _s("the team's slug", 63),
     "kind": {"type": "string", "enum": list(KINDS)},
     "status": {"type": "string", "enum": list(STATUSES)},
     "phase": _s("free text: planning → installing → open → closing → archived", PHASE_CHARS),
     "dates": _obj({"opens": _s("YYYY-MM-DD or empty", 10), "closes": _s("YYYY-MM-DD or empty", 10)}, []),
     "people": {"type": "array", "maxItems": PEOPLE, "items": _obj(
         {"address": _s("the actant's ss58 address", 64), "role": _s("their role on the project", ROLE_CHARS)},
         ["address", "role"])},
     "contacts": {"type": "array", "maxItems": CONTACTS, "items": _obj(
         {"email": _s("the contact's address", 320), "name": _s("their name", NAME_CHARS),
          "org": _s("their organisation, or empty", NAME_CHARS), "role": _s("their role on the project", ROLE_CHARS),
          "added_at": _s("ISO 8601"), "confirmed_gmail": _s("the Gmail id of the owner's add command", 128)},
         ["email", "name", "org", "role", "added_at", "confirmed_gmail"])},
     "summary": _s(f"the project in at most {SUMMARY_WORDS} words", SUMMARY_WORDS * CHARS_PER_WORD),
     "stall_after_days": {"type": "integer", "minimum": 1, "maximum": 60},
     "last_activity_at": _s("ISO 8601 or empty"), "last_nudged_at": _s("ISO 8601 or empty"),
     "next_check_at": _s("ISO 8601 or empty"),
     "rules_path": _s("where the project's archive rules are", 1024),
     "created_at": _s("ISO 8601"), "updated_at": _s("ISO 8601")},
    ["project_id", "title", "team", "kind", "status", "phase", "dates", "people", "summary", "stall_after_days",
     "last_activity_at", "last_nudged_at", "next_check_at", "rules_path", "created_at", "updated_at"])

# 1.1.0 — `contacts`: people without a seat, each added by the owner's own command; attribution and a
# mailing permission for THIS project, never chain access. Optional, so a 1.0.0 overview still validates.
OVERVIEW_LOCAL_TYPE["$version"] = "1.1.1"   # 1.1.1: descriptions only

_RULE = _obj(
    {"match": _obj({"senders": _strings("sender addresses", MATCH_ITEMS, 320),
                    "kinds": _strings("kinds of thing (invoice, floor plan, …)", MATCH_ITEMS, 100),
                    "file_types": _strings("file extensions or mime types", MATCH_ITEMS, 100),
                    "words": _strings("words in the subject or body", MATCH_ITEMS, 100)},
                   ["senders", "kinds", "file_types", "words"]),
     "action": {"type": "string", "enum": list(RULE_ACTIONS)},
     "folder": _s("for archive: the folder inside the project the match is copied to; empty for ignore", 1024),
     "confirmed_by": _s("the address of who confirmed it", 320),
     "confirmed_gmail": _s("the Gmail id of the confirming reply", 128),
     "at": _s("ISO 8601 — when it was confirmed"),
     "evidence": _s(f"why the rule was proposed, at most {EVIDENCE_WORDS} words", EVIDENCE_WORDS * CHARS_PER_WORD)},
    ["match", "action", "folder", "confirmed_by", "confirmed_gmail", "at", "evidence"])

RULES_LOCAL_TYPE: dict = _doc(
    "archive_rule", "Archive rules",
    "A project's learned archive rules: what to archive where, and what to ignore. Every rule names who "
    "confirmed it and the Gmail id of the confirming reply — a rule never changes silently. Book-local.",
    {"project_id": _s("the project", 512),
     "rules": {"type": "array", "maxItems": RULES, "items": _RULE},
     "updated_at": _s("ISO 8601")},
    ["project_id", "rules", "updated_at"])

MAIL_RECORD_LOCAL_TYPE: dict = _doc(
    "mail_record", "Mail record",
    "One archived message of a project's correspondence: who, when, the subject and a short summary — never "
    "the whole body — and where its attachments were filed. Book-local.",
    {"gmail_id": _s("the Gmail message id", 128), "thread_id": _s("the Gmail thread id", 128),
     "from": _s("the sender's address", 320),
     "to": _strings("recipient addresses", RECIPIENTS, 320), "cc": _strings("cc addresses", RECIPIENTS, 320),
     "date": _s("ISO 8601 — when it was sent"),
     "subject": _s("the subject line", SUBJECT_CHARS),
     "summary": _s(f"the message in at most {MAIL_SUMMARY_WORDS} words", MAIL_SUMMARY_WORDS * CHARS_PER_WORD),
     "attachments": {"type": "array", "maxItems": ATTACHMENTS, "items": _obj(
         {"name": _s("the attachment's file name", 255), "path": _s("where it was filed", 1024),
          "size": {"type": "integer", "minimum": 0}, "mime": _s("its media type", 255)},
         ["name", "path", "size", "mime"])},
     "project_id": _s("the project", 512)},
    ["gmail_id", "thread_id", "from", "to", "cc", "date", "subject", "summary", "attachments", "project_id"])

_INDEX_ROW = _obj(
    {"project_id": _s("the project", 512), "team": _s("the team's slug", 63), "book": _BOOK,
     "folder": _s("the project folder in the team book", 1024),
     "status": {"type": "string", "enum": list(STATUSES)}, "phase": _s("the phase", PHASE_CHARS),
     "stall_after_days": {"type": "integer", "minimum": 1, "maximum": 60},
     "last_activity_at": _s("ISO 8601 or empty"), "last_nudged_at": _s("ISO 8601 or empty"),
     "next_check_at": _s("ISO 8601 or empty"),
     "open_requests": {"type": "integer", "minimum": 0}, "overdue": {"type": "integer", "minimum": 0}},
    ["project_id", "team", "book", "folder", "status", "phase", "last_activity_at", "last_nudged_at",
     "next_check_at", "open_requests", "overdue"])

PROJECTS_INDEX_LOCAL_TYPE: dict = _doc(
    "projects_index", "Projects index",
    f"One row per project, at most {INDEX_ROWS}: where it is, where it stands, when it is checked next. What "
    "the hourly run reads first — one read, not a walk. Derived; superseded in place. Book-local, in the "
    "directory databook.",
    {"rows": {"type": "array", "maxItems": INDEX_ROWS, "items": _INDEX_ROW}, "updated_at": _s("ISO 8601")},
    ["rows", "updated_at"])

IMPORT_STATES = ("listing", "copying", "done")
PATH_CHARS = 4096                                        # a source's path, or where its copy is filed
_COUNT = {"type": "integer", "minimum": 0}

IMPORT_SOURCES = ("dropbox", "gdrive")

FOLDER_IMPORT_LOCAL_TYPE: dict = _doc(
    "folder_import", "Folder import",
    "One folder of an outside source (Dropbox, Google Drive) copied into a project: which folder"
    ", from where, on whose word, and how far the copy has got — superseded "
    "with every batch. Each copied file's own record carries where it came from. Book-local, at "
    "<project folder>/imports/<source>/<folder>/.import.yobj.",
    {"project_id": _s("the project", 512), "source": {"type": "string", "enum": list(IMPORT_SOURCES)},
     "folder_id": _s("the folder's id at its source", 128),
     "path_display": _s("the folder as its source shows it", PATH_CHARS),
     "confirmed_gmail": _s("the custodian's reply that confirmed the map row", 128),
     "state": {"type": "string", "enum": list(IMPORT_STATES)},
     "files_total": _COUNT, "files_done": _COUNT, "files_skipped": _COUNT, "files_failed": _COUNT,
     "bytes_done": _COUNT, "rate_bytes_per_second": _COUNT,
     "started_at": _s("ISO 8601"), "updated_at": _s("ISO 8601"), "finished_at": _s("ISO 8601 or empty")},
    ["project_id", "source", "folder_id", "path_display", "confirmed_gmail", "state", "files_total", "files_done",
     "files_skipped", "files_failed", "bytes_done", "rate_bytes_per_second", "started_at", "updated_at",
     "finished_at"])

_SOURCE_PROVENANCE = _obj(
    {"system": {"type": "string", "enum": list(IMPORT_SOURCES)}, "id": _s("the item's id at its source", 128),
     "rev": _s("the revision copied", 128), "path_display": _s("where it was at its source", PATH_CHARS),
     "checksum": {"type": ["object", "null"], "description": "{kind, value} the source gave, or null (an export)"},
     "modified": {"type": ["string", "null"]}, "size": _COUNT,
     "export": {"type": ["string", "null"], "description": "the export format (pdf, docx, …) of a Google document"}},
    ["system", "id", "rev", "path_display", "size"])

IMPORTED_FILE_LOCAL_TYPE: dict = {
    **_doc("imported_file", "Imported file",
           "A file copied from an outside source (Dropbox, Google Drive — Parts 12 and 12b): the document, plus where "
           "it came from, which revision (and the export format of a Google document), and the organization's own "
           "material — non_distributable until the custodian says otherwise. Book-local; inherits the global "
           "document.",
           {"provenance": _obj({"native_path": _s("where it was filed in the book", PATH_CHARS),
                                "source": _SOURCE_PROVENANCE}, ["source"]),
            "extracted_metadata": {"type": "object", "description": "facts about the copy (blake3, size, when)"},
            "non_distributable": {"type": "boolean"}},
           ["provenance", "non_distributable"]),
    "inherits_from": ["/ytypes/document/"]}

FOLDER_IMPORT_LOCAL_TYPE["$version"] = "1.0.1"   # 1.0.1: descriptions only

LOCAL_TYPES: tuple = (OVERVIEW_LOCAL_TYPE, RULES_LOCAL_TYPE, MAIL_RECORD_LOCAL_TYPE, PROJECTS_INDEX_LOCAL_TYPE,
                      FOLDER_IMPORT_LOCAL_TYPE, IMPORTED_FILE_LOCAL_TYPE)


def resolver(fallback=None):
    from .schema import _load as _load_global, ytype_name
    own = {d["name"]: d for d in LOCAL_TYPES}

    def load(name: str) -> dict:
        doc = own.get(ytype_name(name))
        if doc is not None:
            return doc
        return fallback(name) if fallback is not None else _load_global(ytype_name(name))
    return load


# ---- strict values (shared with content.concierge_request and content.contract) -------------------------

def words(text: str) -> int:
    return len(str(text or "").split())


def bounded(text, limit: int, what: str, *, required: bool = True) -> str:
    """Text of at most `limit` words AND `limit * CHARS_PER_WORD` characters, stripped. Never coerced."""
    if not isinstance(text, str):
        raise ValueError(f"{what} is text, got {type(text).__name__}")
    t = text.strip()
    if not t:
        if required:
            raise ValueError(f"{what} is required")
        return ""
    if words(t) > limit:
        raise ValueError(f"{what} is {words(t)} words; at most {limit} — say it shorter")
    if len(t) > limit * CHARS_PER_WORD:
        raise ValueError(f"{what} is {len(t)} characters; at most {limit * CHARS_PER_WORD}")
    return t


def chars(text, limit: int, what: str, *, required: bool = True) -> str:
    """Text of at most `limit` characters, stripped, one line. Never coerced."""
    if not isinstance(text, str):
        raise ValueError(f"{what} is text, got {type(text).__name__}")
    t = text.strip()
    if not t and required:
        raise ValueError(f"{what} is required")
    if len(t) > limit:
        raise ValueError(f"{what} is {len(t)} characters; at most {limit}")
    if any(ord(c) < 32 or ord(c) == 127 for c in t):
        raise ValueError(f"{what} may not hold control characters")
    return t


def string_list(values, what: str, *, max_items: int, max_chars: int) -> list:
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        raise ValueError(f"{what} is a list")
    if len(values) > max_items:                     # the cap before the work: an oversized list is not read
        raise ValueError(f"{what} holds at most {max_items} items")
    out = [chars(v, max_chars, f"an item of {what}") for v in values]
    return [v for v in out if v]


def instant(value, what: str, *, required: bool = True) -> str:
    """An ISO 8601 UTC instant (`…Z`), or "" when not required and empty."""
    if value is None or value == "":
        if required:
            raise ValueError(f"{what} is required")
        return ""
    try:
        parse_instant(value)
    except ValueError:
        raise ValueError(f"{what} is an ISO 8601 UTC instant (YYYY-MM-DDTHH:MM:SSZ), got {value!r}")
    return value


def day(value, what: str, *, required: bool = True) -> str:
    if value is None or value == "":
        if required:
            raise ValueError(f"{what} is required")
        return ""
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        raise ValueError(f"{what} is YYYY-MM-DD, got {value!r}")
    datetime.strptime(value, "%Y-%m-%d")
    return value


def integer(value, what: str, *, lo: int, hi: Optional[int] = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{what} is a whole number, got {value!r}")
    if value < lo or (hi is not None and value > hi):
        raise ValueError(f"{what} is {lo}..{hi if hi is not None else '∞'}, got {value}")
    return value


def choice(value, options: tuple, what: str) -> str:
    if not isinstance(value, str) or value not in options:
        raise ValueError(f"{what} is one of {options}, got {value!r}")
    return value


def canonical_uuid(value, what: str) -> str:
    """A uuid in its canonical form (lower-case, hyphenated). Never coerced."""
    if not isinstance(value, str):
        raise ValueError(f"{what} is a uuid string, got {type(value).__name__}")
    try:
        canon = str(UUID(value))
    except ValueError:
        raise ValueError(f"{what} is a uuid, got {value!r}")
    if canon != value:
        raise ValueError(f"{what} is canonical (lower-case, hyphenated), got {value!r}")
    return canon


def known_keys(d, allowed: Iterable[str], what: str) -> dict:
    if not isinstance(d, dict):
        raise ValueError(f"{what} is an object, got {type(d).__name__}")
    extra = set(d) - set(allowed)
    if extra:
        raise ValueError(f"{what} has unknown fields {sorted(extra)}")
    return d


def valid_gmail_id(value, what: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValueError(f"{what} is a Gmail id ([A-Za-z0-9_-], ≤128), got {value!r}")
    return value


def ss58(value, what: str) -> str:
    if not isinstance(value, str) or not is_ss58(value):
        raise ValueError(f"{what} is an ss58 address, got {value!r}")
    return value


def email(value, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{what} is an email address, got {type(value).__name__}")
    try:
        return normalize_email(value)
    except ValueError as e:
        raise ValueError(f"{what}: {e}")


def valid_project_id(value) -> str:
    if not isinstance(value, str) or not _PROJECT_ID_RE.fullmatch(value):
        raise ValueError(f"project_id is the project path as a slug (a-z0-9-, '/'-separated), got {value!r}")
    return value


def slug(value, what: str) -> str:
    if not isinstance(value, str) or not _SLUG_RE.fullmatch(value):
        raise ValueError(f"{what} is a slug (a-z0-9-, ≤63), got {value!r}")
    return value


def folder_path(path) -> str:
    """A folder (or leaf) path in a book: `content.book_paths.check_book_folder`, the one shared rule —
    absolute, canonical, no empty / `.` / `..` / dot segment, no look-alike dot, no invisible or separator
    character, no backslash or control character. Refused — never repaired."""
    return check_book_folder(path)


def inside(path, folder: str, what: str) -> str:
    """`path` canonical and strictly under `folder` (not the folder itself)."""
    p, f = folder_path(path), folder_path(folder)
    if p == f or not within_scope(p, f):
        raise ValueError(f"{what} {p!r} is not inside the project folder {f!r}")
    return p


def _envelope(ytype: str, label: str, name: str, display: str, description: str, uuid: str) -> dict:
    return {"ytype": ytype, "ytype_label": label, "name": name, "label": display,
            "description": description, "uuid": uuid, "graph": []}


# ---- paths ----------------------------------------------------------------------------------------------

def overview_path(folder: str) -> str:
    return f"{folder_path(folder)}/{OVERVIEW_LEAF}"


def rules_path(folder: str) -> str:
    return f"{folder_path(folder)}/{RULES_LEAF}"


def template_paths(folder: str) -> dict:
    """The template under one project folder: `{"folders": [...], "leaves": [...]}`, absolute paths."""
    f = folder_path(folder)
    return {"folders": [f"{f}/{rel}" for rel in PROJECT_FOLDERS],
            "leaves": [f"{f}/{rel}" for rel in PROJECT_LEAVES]}


def mail_record_path(folder: str, date_iso: str, thread_id: str, gmail: str) -> str:
    """`<folder>/correspondence/<YYYY-MM>/<DD>/<thread_id>/<gmail_id>.yobj` — sharded by the UTC day sent."""
    d = parse_instant(instant(date_iso, "date"))
    return (f"{folder_path(folder)}/correspondence/{d:%Y-%m}/{d:%d}/{valid_gmail_id(thread_id, 'thread_id')}/"
            f"{valid_gmail_id(gmail, 'gmail_id')}.yobj")


# ---- builders -------------------------------------------------------------------------------------------

def _people(values) -> list:
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        raise ValueError("people is a list of {address, role}")
    if len(values) > PEOPLE:
        raise ValueError(f"people holds at most {PEOPLE}")
    out = []
    for p in values:
        known_keys(p, ("address", "role"), "a person")
        out.append({"address": ss58(p.get("address"), "a person's address"),
                    "role": chars(p.get("role"), ROLE_CHARS, "a person's role")})
    if len(out) > PEOPLE:
        raise ValueError(f"people holds at most {PEOPLE}")
    if len({p["address"] for p in out}) != len(out):
        raise ValueError("a person is on the project once")
    return out


def contacts_of(values) -> list:
    """A project's contacts, checked: one entry per email, each named and confirmed by a Gmail id."""
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        raise ValueError("contacts is a list of {email, name, org, role, added_at, confirmed_gmail}")
    if len(values) > CONTACTS:
        raise ValueError(f"contacts holds at most {CONTACTS}")
    out = []
    for c in values:
        known_keys(c, ("email", "name", "org", "role", "added_at", "confirmed_gmail"), "a contact")
        out.append({"email": email(c.get("email"), "a contact's email"),
                    "name": chars(c.get("name"), NAME_CHARS, "a contact's name"),
                    "org": chars(c.get("org", ""), NAME_CHARS, "a contact's org", required=False),
                    "role": chars(c.get("role"), ROLE_CHARS, "a contact's role"),
                    "added_at": instant(c.get("added_at"), "a contact's added_at"),
                    "confirmed_gmail": valid_gmail_id(c.get("confirmed_gmail"), "a contact's confirmed_gmail")})
    if len({c["email"] for c in out}) != len(out):
        raise ValueError("a contact is on the project once")
    return out


def _dates(dates) -> dict:
    if dates is None:
        return {}
    known_keys(dates, ("opens", "closes"), "dates")
    out = {k: day(dates[k], f"dates.{k}", required=False) for k in ("opens", "closes") if k in dates}
    out = {k: v for k, v in out.items() if v}
    if out.get("opens") and out.get("closes") and out["closes"] < out["opens"]:
        raise ValueError(f"a project closes after it opens ({out['closes']} is before {out['opens']})")
    return out


def build_overview(*, project_id: str, title: str, team: str, kind: str, created_at: str,
                   updated_at: Optional[str] = None, folder: Optional[str] = None, status: str = "active",
                   phase: str = "planning", dates=None, people=None, contacts=None, summary: str = "",
                   stall_after_days: int = STALL_DAYS, last_activity_at: str = "", last_nudged_at: str = "",
                   next_check_at: str = "") -> dict:
    """A `project_overview`. `folder` defaults to `/<project_id>` (the project path IS the id); the rules
    path is derived from it. `last_activity_at` defaults to `created_at`: a new project that nobody touches
    goes stale like any other."""
    pid = valid_project_id(project_id)
    f = folder_path(folder if folder is not None else f"/{pid}")
    rec = {**_envelope(OVERVIEW_YTYPE, "Project overview", "project-overview", chars(title, TITLE_CHARS, "title"),
                       f"the overview of {pid}", str(uuid5(_UUID_NS, f"overview|{pid}"))),
           "project_id": pid, "title": chars(title, TITLE_CHARS, "title"), "team": slug(team, "team"),
           "kind": choice(kind, KINDS, "kind"), "status": choice(status, STATUSES, "status"),
           "phase": chars(phase, PHASE_CHARS, "phase"), "dates": _dates(dates), "people": _people(people),
           "contacts": contacts_of(contacts),
           "summary": bounded(summary, SUMMARY_WORDS, "the summary", required=False),
           "stall_after_days": integer(stall_after_days, "stall_after_days", lo=1, hi=60),
           "last_activity_at": instant(last_activity_at or created_at, "last_activity_at"),
           "last_nudged_at": instant(last_nudged_at, "last_nudged_at", required=False),
           "next_check_at": instant(next_check_at, "next_check_at", required=False),
           "rules_path": rules_path(f), "created_at": instant(created_at, "created_at"),
           "updated_at": instant(updated_at or created_at, "updated_at")}
    validate_yobj_strict(rec, load=resolver())
    return rec


def _rule(r, folder: str) -> dict:
    known_keys(r, ("match", "action", "folder", "confirmed_by", "confirmed_gmail", "at", "evidence"), "a rule")
    if not r.get("confirmed_by") or not r.get("confirmed_gmail"):
        raise ValueError("a rule names who confirmed it (confirmed_by) AND the Gmail id of the confirming reply "
                         "(confirmed_gmail) — a rule never changes silently")
    m = known_keys(r.get("match"), ("senders", "kinds", "file_types", "words"), "a rule's match")
    match = {"senders": [email(s, "a matched sender") for s in string_list(m.get("senders"), "senders",
                                                                            max_items=MATCH_ITEMS, max_chars=320)],
             "kinds": string_list(m.get("kinds"), "kinds", max_items=MATCH_ITEMS, max_chars=100),
             "file_types": string_list(m.get("file_types"), "file_types", max_items=MATCH_ITEMS, max_chars=100),
             "words": string_list(m.get("words"), "words", max_items=MATCH_ITEMS, max_chars=100)}
    if not any(match.values()):
        raise ValueError("a rule matches on something — an empty match would take every mail")
    for key, values in match.items():
        for v in values:
            if not v.replace("*", "").replace("?", "").strip():
                raise ValueError(f"{v!r} in {key} is a wildcard that matches everything — a catch-all rule is "
                                 "refused (matching is literal)")
    action = choice(r.get("action"), RULE_ACTIONS, "a rule's action")
    target = r.get("folder", "")
    if action == "archive":
        if isinstance(target, str) and target and not target.startswith("/"):
            target = f"{folder_path(folder)}/{target}"          # a folder named relative to the project
        target = inside(target, folder, "a rule's folder")
    elif target not in ("", None):
        raise ValueError("an ignore rule files nothing, so it names no folder")
    return {"match": match, "action": action, "folder": target or "",
            "confirmed_by": email(r["confirmed_by"], "confirmed_by"),
            "confirmed_gmail": valid_gmail_id(r["confirmed_gmail"], "confirmed_gmail"),
            "at": instant(r.get("at"), "a rule's at"),
            "evidence": bounded(r.get("evidence", ""), EVIDENCE_WORDS, "a rule's evidence")}


def build_rules(*, project_id: str, folder: str, rules, now: str) -> dict:
    """The project's `archive_rule` leaf — every rule confirmed, every archive folder inside the project."""
    pid = valid_project_id(project_id)
    if not isinstance(rules, (list, tuple)):
        raise ValueError("rules is a list")
    if len(rules) > RULES:
        raise ValueError(f"a project holds at most {RULES} rules")
    out = [_rule(r, folder) for r in rules]
    if len(out) > RULES:
        raise ValueError(f"a project holds at most {RULES} rules")
    rec = {**_envelope(RULES_YTYPE, "Archive rules", "rules", f"the archive rules of {pid}",
                       f"what the concierge archives where for {pid}", str(uuid5(_UUID_NS, f"rules|{pid}"))),
           "project_id": pid, "rules": out, "updated_at": instant(now, "now")}
    validate_yobj_strict(rec, load=resolver())
    return rec


def _attachments(values, folder: str) -> list:
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        raise ValueError("attachments is a list of {name, path, size, mime}")
    if len(values) > ATTACHMENTS:
        raise ValueError(f"a message carries at most {ATTACHMENTS} attachments here")
    out = []
    for a in values:
        known_keys(a, ("name", "path", "size", "mime"), "an attachment")
        path = inside(a.get("path"), folder, "an attachment's path")
        out.append({"name": chars(a.get("name"), 255, "an attachment's name"), "path": path,
                    "size": integer(a.get("size"), "an attachment's size", lo=0),
                    "mime": chars(a.get("mime"), 255, "an attachment's mime")})
    if len(out) > ATTACHMENTS:
        raise ValueError(f"a message carries at most {ATTACHMENTS} attachments here")
    return out


def build_mail_record(*, gmail_id: str, thread_id: str, sender: str, date: str, subject: str, summary: str,
                      project_id: str, folder: str, to=None, cc=None, attachments=None) -> dict:
    """A `mail_record`. `summary` is at most MAIL_SUMMARY_WORDS words — never the whole body. `folder` is the
    project folder; every attachment path must lie inside it."""
    folder = folder_path(folder)
    g, t = valid_gmail_id(gmail_id, "gmail_id"), valid_gmail_id(thread_id, "thread_id")
    pid = valid_project_id(project_id)

    def addrs(values, what):
        return [email(v, what) for v in string_list(values, what, max_items=RECIPIENTS, max_chars=320)]
    subj = chars(subject, SUBJECT_CHARS, "subject", required=False)
    rec = {**_envelope(MAIL_RECORD_YTYPE, "Mail record", g, subj or f"message {g}",
                       f"a message of {pid}'s correspondence", str(uuid5(_UUID_NS, f"mail|{g}"))),
           "gmail_id": g, "thread_id": t, "from": email(sender, "from"), "to": addrs(to, "to"),
           "cc": addrs(cc, "cc"), "date": instant(date, "date"), "subject": subj,
           "summary": bounded(summary, MAIL_SUMMARY_WORDS, "the summary"),
           "attachments": _attachments(attachments, folder), "project_id": pid}
    validate_yobj_strict(rec, load=resolver())
    return rec


# ---- a folder import (Parts 12 and 12b) ----------------------------------------------------------------------

def build_folder_import(*, project_id: str, source: str, folder_id: str, path_display: str, confirmed_gmail: str,
                        state: str, files_total: int, files_done: int, files_skipped: int, files_failed: int,
                        bytes_done: int, rate_bytes_per_second: int, started_at: str, updated_at: str,
                        finished_at: str = "") -> dict:
    """A `folder_import`: one source folder's copy into a project, superseded as it moves."""
    pid = valid_project_id(project_id)
    if source not in IMPORT_SOURCES:
        raise ValueError(f"source is one of {', '.join(IMPORT_SOURCES)}")
    if state not in IMPORT_STATES:
        raise ValueError(f"state is one of {', '.join(IMPORT_STATES)}")
    counts = {"files_total": files_total, "files_done": files_done, "files_skipped": files_skipped,
              "files_failed": files_failed, "bytes_done": bytes_done, "rate_bytes_per_second": rate_bytes_per_second}
    for k, v in counts.items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ValueError(f"{k} is a count")
    rec = {**_envelope(FOLDER_IMPORT_YTYPE, "Folder import", "folder-import",
                       chars(path_display, PATH_CHARS, "path_display") or folder_id,
                       f"a {source} folder copied into {pid}",
                       str(uuid5(_UUID_NS, f"folder-import|{pid}|{source}|{folder_id}"))),
           "project_id": pid, "source": source, "folder_id": chars(folder_id, 128, "folder_id"),
           "path_display": chars(path_display, PATH_CHARS, "path_display"),
           "confirmed_gmail": valid_gmail_id(confirmed_gmail, "confirmed_gmail"), "state": state, **counts,
           "started_at": instant(started_at, "started_at"), "updated_at": instant(updated_at, "updated_at"),
           "finished_at": instant(finished_at, "finished_at") if finished_at else ""}
    validate_yobj_strict(rec, load=resolver())
    return rec


# ---- the projects index ---------------------------------------------------------------------------------

_ROW_KEYS = ("project_id", "team", "book", "folder", "status", "phase", "stall_after_days", "last_activity_at",
             "last_nudged_at", "next_check_at", "open_requests", "overdue")


def build_index_row(row) -> dict:
    known_keys(row, _ROW_KEYS, "an index row")
    book = known_keys(row.get("book"), ("uuid", "channel"), "an index row's book")
    out = {"project_id": valid_project_id(row.get("project_id")), "team": slug(row.get("team"), "team"),
           "book": {"uuid": canonical_uuid(book.get("uuid"), "book.uuid"),
                    "channel": integer(book.get("channel"), "book.channel", lo=0)},
           "folder": folder_path(row.get("folder")),
           "status": choice(row.get("status"), STATUSES, "status"),
           "phase": chars(row.get("phase", ""), PHASE_CHARS, "phase", required=False),
           "last_activity_at": instant(row.get("last_activity_at"), "last_activity_at", required=False),
           "last_nudged_at": instant(row.get("last_nudged_at"), "last_nudged_at", required=False),
           "next_check_at": instant(row.get("next_check_at"), "next_check_at", required=False),
           "open_requests": integer(row.get("open_requests", 0), "open_requests", lo=0),
           "overdue": integer(row.get("overdue", 0), "overdue", lo=0)}
    if "stall_after_days" in row:
        out["stall_after_days"] = integer(row["stall_after_days"], "stall_after_days", lo=1, hi=60)
    return out


def build_index(rows, now: str) -> dict:
    if not isinstance(rows, (list, tuple)):
        raise ValueError("rows is a list")
    if len(rows) > INDEX_ROWS:
        raise ValueError(f"the projects index holds at most {INDEX_ROWS} rows")
    out = [build_index_row(r) for r in rows]
    if len({r["project_id"] for r in out}) != len(out):
        raise ValueError("a project has one row in the index")
    if len(out) > INDEX_ROWS:
        raise ValueError(f"the projects index holds at most {INDEX_ROWS} rows")
    out.sort(key=lambda r: r["project_id"])
    rec = {**_envelope(PROJECTS_INDEX_YTYPE, "Projects index", "index", "the projects",
                       "one row per project", str(uuid5(_UUID_NS, "projects-index"))),
           "rows": out, "updated_at": instant(now, "now")}
    validate_yobj_strict(rec, load=resolver())
    return rec


def index_row_of(overview: dict, *, book: dict, folder: str, open_requests: int = 0, overdue: int = 0) -> dict:
    """The index row an overview implies — written together with it (P8 `POST /projects/{id}/overview`)."""
    return build_index_row({"project_id": overview["project_id"], "team": overview["team"], "book": book,
                            "folder": folder, "status": overview["status"], "phase": overview["phase"],
                            "stall_after_days": overview["stall_after_days"],
                            "last_activity_at": overview["last_activity_at"],
                            "last_nudged_at": overview["last_nudged_at"],
                            "next_check_at": overview["next_check_at"],
                            "open_requests": open_requests, "overdue": overdue})


def index_upsert(index_doc: Optional[dict], row, now: str) -> dict:
    """A NEW index with `row` superseding the project's old row (or added). `index_doc` None is empty."""
    new = build_index_row(row)
    old = list((index_doc or {}).get("rows") or [])
    return build_index([r for r in old if r.get("project_id") != new["project_id"]] + [new], now)


def index_due(index_doc: Optional[dict], now: str) -> list:
    """Rows to review now (P6.3): status active AND next_check_at empty or ≤ now — the never-checked first,
    then by next_check_at, oldest first."""
    t = parse_instant(instant(now, "now"))
    due = [r for r in (index_doc or {}).get("rows") or []
           if r.get("status") == "active" and (not r.get("next_check_at") or parse_instant(r["next_check_at"]) <= t)]
    return sorted(due, key=lambda r: (bool(r.get("next_check_at")),
                                      parse_instant(r["next_check_at"]) if r.get("next_check_at") else t,
                                      r["project_id"]))


def _quiet_for(rec: dict, now: str) -> Optional[timedelta]:
    if not rec.get("last_activity_at"):
        return None
    return parse_instant(instant(now, "now")) - parse_instant(rec["last_activity_at"])


def stall_due(rec: dict, now: str) -> bool:
    """One nudge per stall (P6.4): an ACTIVE project quiet for at least `stall_after_days` (default
    STALL_DAYS), not nudged since its last activity. Setting `last_nudged_at` silences it until new activity
    moves `last_activity_at` past it AND a new stall runs its course. No activity ever recorded: no stall."""
    quiet = _quiet_for(rec, now)
    if quiet is None or rec.get("status") != "active":
        return False
    if quiet < timedelta(days=rec.get("stall_after_days") or STALL_DAYS):
        return False
    nudged = rec.get("last_nudged_at")
    return not nudged or parse_instant(nudged) < parse_instant(rec["last_activity_at"])


def idle_due(rec: dict, now: str, days: int = IDLE_DAYS) -> bool:
    """An ACTIVE project quiet for at least `days` becomes idle (said once). Only the owner closes a project."""
    quiet = _quiet_for(rec, now)
    return quiet is not None and rec.get("status") == "active" and quiet >= timedelta(days=days)
