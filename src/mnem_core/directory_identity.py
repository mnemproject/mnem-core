"""The directory's PEOPLE: one sealed identity per person, stored once, pointed to by everything else.

Types: YIP-0034 —
`identity` 1.2.0, `actant` 2.1.0 (the legacy pointer) — and YIP-0043 (yettagam 6.16.0): `person` 1.0.0 (the same
pointer under its right name, at `/people/`) and `address` 2.3.0 (an address entry linking to a person: an optional
field `person` beside `actant`).
YIP-0034 is live (yettagam 6.8.0) and YIP-0040 (yettagam 6.13.0) added an identity with no address yet, the
identity's fixed `slug`, and the actant's `namespace` placement; the three types resolve from the bundled snapshot (`schemas/yettagam/`,
re-mirrored by `ops/mirror-schema.py`; `tests/test_directory_identity.py` pins the versions this module writes).
`identity_email_index` and `identity_slug_index` stay book-local (no YIP), like the 1.x `actant_index`.

Layout in the directory databook (paths are CLEARTEXT folder records; contents are sealed by the transport):

    <content store, by kuri>                     identity document — the ONLY place a name, an email or a
                                                 person's address list exists. Never at a tree path.
    /actants/k/7/q/2/m/x/k7q2mx9f.yobj           actant 2.1.0: the opaque handle + the identity's kuri   (legacy copy)
    /people/k/7/q/2/m/x/k7q2mx9f.yobj            person 1.0.0: the same pointer                         (new copy)
    /5/C/q/4/<address>.yobj                      address 2.3.0: `actant` = the actant's path AND `person` = the
                                                 person's path (both written; a reader takes either)
    /actants/emails.yobj, /people/emails.yobj    identity_email_index: HMAC(email) → handle
    /actants/slugs.yobj, /people/slugs.yobj      identity_slug_index: HMAC(slug) → handle, and
                                                 HMAC(person id) → handle for a person added before any address

THE OVERLAP (PR A of docs/actants-and-invites-design.md; dual-write, kept). Every writer writes BOTH families and
every address entry carries BOTH fields. The caller anchors: all of one change is ONE batch. Across batches (a
crash between two writes) the order fails closed for a reader that knows only the legacy copy: a change that
TIGHTENS (suspend, revoke, an address off, a pointer retired) writes the legacy copy FIRST; one that LOOSENS
(restore, a new person, a new address) writes the `/people/` copy first and the legacy copy LAST. A reader of both
takes the MOST RESTRICTIVE value where the copies differ (`revoked` over `suspended` over `active`; an address
row that only one copy lists reads as `pending`) and records a finding (`drain_findings`: names and handles,
never a value).

RULES THIS MODULE KEEPS
- **No name or email in any yObj or path.** yObj fields are what an index projects; folder names are readable
  by anyone who can read the book's storage. Names and emails live only in the identity document, written as
  a blob through `put_blob` (sealed by content address) and read back with `read_kuri`.
- **Update anywhere, change everywhere.** An update writes ONE new identity document and re-points ONE actant.
  Address entries link to the actant, never to the content, so every address resolves to the new document.
- **Links are stored, never re-derived on read.** `resolve(address)` follows the address entry's `actant`
  path, then the actant's `identity.kuri`. The handle derivation runs only when a person is created.
- **The handle is a keyed hash of the first address**: `crockford32(HMAC(handle_key, "actant:"+address))[:8]`,
  so a guessed name cannot be tested against handles and the two listable folder trees (addresses, handles)
  cannot be paired from their names alone. (An address entry's `actant` field does pair them, inside the
  sealed record; neither side is personal data.) A clash with another person's handle derives again with ":1", ":2" appended.
- **Every identity blob is attested.** The actant that points at it is written with it as a
  `derivative_kuris` entry (the preservation model: a blob put and never pointed at is unreferenced store
  content, and a DATA book must attest every held blob).
- **Tenanted.** A directory is bound to ONE genesis and deployment; a record from another is refused on
  write and ignored on read.
- **Attribution, never permission.** Nothing here grants anything. Revoking an address here MARKS it; taking it
  off a channel's ACL is the custodian's `revoke_access`, which then calls `set_address_status`.

TRANSPORT. Four callables (`Transport`). The adapters over a kilai worktree and a Databook come with A2
(seating), because a transport must read its own STAGED writes back (a shallow read sees only the anchored
root) and must validate with this module's types:

    read(path) -> bytes | None                    plaintext of the leaf at `path`, None when absent
    write(path, data, ytype, derivative_kuris)    stage/file one leaf; `derivative_kuris` rides the add
    put_blob(data) -> kuri                        seal + store bytes by content address (kilai.put_blob)
    read_kuri(kuri) -> bytes                      unsealed bytes of a stored blob (kilai.read_kuri)

ONE WRITER AT A TIME, as for the rest of the directory: the email index and each actant are
read-modify-write leaves with no CAS of their own.

NOT YET LIVE. A directory book's `/.ytypes/actant.ytype` is the 1.x type that `content.directory_actant`
writes. A2/A6 (seating and the migration) flip the book to actant 2.0.0 and re-file every record in one move;
until then this module is not pointed at a live book.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional
from uuid import UUID, uuid5

from .addresses import is_ss58, normalize_email
from .schema import YObjValidationError, _load as _load_global, validate_yobj_strict, ytype_name

IDENTITY_YTYPE = "/ytypes/identity/"
ACTANT_YTYPE = "/ytypes/actant/"
PERSON_YTYPE = "/ytypes/person/"
ADDRESS_YTYPE = "/ytypes/address/"
EMAIL_INDEX_YTYPE = "/ytypes/identity_email_index/"

SLUG_INDEX_YTYPE = "/ytypes/identity_slug_index/"

EMAIL_INDEX_PATH = "/actants/emails.yobj"
SLUG_INDEX_PATH = "/actants/slugs.yobj"
PEOPLE_EMAIL_INDEX_PATH = "/people/emails.yobj"
PEOPLE_SLUG_INDEX_PATH = "/people/slugs.yobj"
SLUG_MAX = 63
MAX_MERGE_HOPS = 8        # a slug follows at most this many merges to the surviving person
MERGED_INTO = "merged into "
MAX_SLUG_SUFFIX = 1000    # `-2` … `-999`: past that a name is not "a clash", it is a bulk import gone wrong
HANDLE_LEN = 8
HANDLE_SHARD = 6          # the handle's first six characters, one folder each
ADDRESS_SHARD = 4         # the address's first four characters, one folder each
MAX_HANDLE_ATTEMPTS = 16  # sixteen clashes in a row is not luck; it is a bug or an attack

CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"     # Crockford base32, lowercase: no i, l, o, u

_NS = UUID("6b1c3f0e-2d4a-4f7b-9e81-5a3c0d9b7e24")
_GENESIS_LEN = 66

ADDRESS_STATUSES = ("pending", "active", "revoked", "rotated")
PERSON_STATUSES = ("active", "suspended", "revoked")
VIA = ("join", "request", "custodian", "backfill", "invite")   # "invite": bound to the person an invite named
NAME_FIELDS = ("first_name", "last_name", "full_name")
PROFILE_FIELDS = ("role", "title", "bio", "statement", "practice", "photo", "links", "location", "timezone",
                  "preferred_contact")
#: What `update` may change. The address list changes only through `add_address` / `set_address_status`, so a
#: caller can never drop an address (a revoked address is marked, never deleted); handle and provenance are
#: this module's.
UPDATABLE = NAME_FIELDS + ("email", "email_confirmed", "status", "projects") + PROFILE_FIELDS

#: The YIP-0034 type versions this module writes. They resolve from the bundled yettagam snapshot. A bundle
#: whose major differs (actant still 1.x, the personal-data record these pointers replace) is refused at
#: import, so a pointer record is never validated against the wrong actant.
YIP_0034_VERSIONS: dict = {"identity": "1.2.0", "actant": "2.1.0"}

#: The types YIP-0043 (yettagam 6.16.0) added: `person` 1.0.0 and `address` 2.3.0 (`address` 2.2.0 is YIP-0034's
#: above). They resolve from the bundled snapshot like the others.
YIP_0043_VERSIONS: dict = {"person": "1.0.0", "address": "2.3.0"}


def _check_bundle() -> None:
    for name, want in {**YIP_0034_VERSIONS, **YIP_0043_VERSIONS}.items():
        have = _load_global(name).get("$version", "")
        if have.split(".")[0] != want.split(".")[0]:
            raise RuntimeError(f"bundled /ytypes/{name}/ is {have or 'unversioned'}; the identity directory "
                               f"needs {want} (YIP-0034, YIP-0043; yettagam 6.16.0) — run ops/mirror-schema.py")


_check_bundle()

#: The email index is book-local working state (no YIP), like `actant_index`.
EMAIL_INDEX_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    "$version": "1.0.0",
    "$role": "type-definition",
    "name": "identity_email_index",
    "label": "Identity email index",
    "description": "The directory's email lookup: HMAC(directory key, normalized email) → the person's handle. "
                   "Keyed digests, so an index read never shows an email. A DERIVED cache of the identity "
                   "documents; rebuildable from them.",
    "kind": "concrete", "final": False, "singleton": True,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {"type": "object", "properties": {
        "emails": {"type": "object", "description": "email digest (hex) → handle",
                   "additionalProperties": {"type": "string"}},
        "updated_at": {"type": "string", "format": "date-time"}},
        "required": ["emails"]},
}


#: The slug index is book-local working state too: who holds each slug, and which handle each add-person id made.
SLUG_INDEX_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    "$version": "1.0.0",
    "$role": "type-definition",
    "name": "identity_slug_index",
    "label": "Identity slug index",
    "description": "The directory's slug lookup: HMAC(directory key, slug) → the person's handle, so an index "
                   "read never shows a slug (a slug is made from a name). A slug, once claimed, is never "
                   "reused. Also HMAC(directory key, person id) → handle for each person added before any "
                   "address, so a retried add-person finishes the same person.",
    "kind": "concrete", "final": False, "singleton": True,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {"type": "object", "properties": {
        "slugs": {"type": "object", "description": "slug digest (hex) → handle",
                  "additionalProperties": {"type": "string"}},
        "person_ids": {"type": "object", "description": "person-id digest (hex) → handle",
                       "additionalProperties": {"type": "string"}},
        "updated_at": {"type": "string", "format": "date-time"}},
        "required": ["slugs"]},
}


def _resolver(name: str) -> dict:
    n = ytype_name(name)
    if n == "identity_email_index":
        return EMAIL_INDEX_LOCAL_TYPE
    if n == "identity_slug_index":
        return SLUG_INDEX_LOCAL_TYPE
    return _load_global(n)


class InvalidRecord(ValueError):
    """A record failed strict validation. Carries the record's type, never its values (they may be personal)."""


def _validate(yobj: dict) -> dict:
    try:
        validate_yobj_strict(yobj, load=_resolver)
    except YObjValidationError:
        raise InvalidRecord(f"a {ytype_name(yobj.get('ytype', '?'))} record failed strict validation") from None
    return yobj


def _dump(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---- keys, handles and paths ------------------------------------------------------------------------------

def _subkey(key: bytes, purpose: str) -> bytes:
    """One purpose-bound key per use, so the handle key and the email key never collide with each other or
    with the book key's own use as a sealing key."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("the directory key must be at least 16 bytes")
    return hmac.new(bytes(key), f"mnem/directory/v1/{purpose}".encode(), hashlib.sha256).digest()


def _crockford(data: bytes) -> str:
    n, bits, out = int.from_bytes(data, "big"), len(data) * 8, []
    for shift in range(bits - 5, -1, -5):
        out.append(CROCKFORD[(n >> shift) & 31])
    return "".join(out)


def derive_handle(key: bytes, address: str, attempt: int = 0) -> str:
    """The opaque handle for a person whose first address is `address`. Deterministic: a retried
    creation derives the same handle. `attempt` > 0 only after a clash with ANOTHER person's handle."""
    if not is_ss58(address):
        raise ValueError(f"not an ss58 address: {address!r}")
    msg = f"actant:{address}" + (f":{attempt}" if attempt else "")
    digest = hmac.new(_subkey(key, "handle"), msg.encode(), hashlib.sha256).digest()
    return _crockford(digest)[:HANDLE_LEN]


_PERSON_ID_RE = re.compile(r"^[0-9a-f]{32}\Z")


def new_person_id() -> str:
    """A fresh random id (128 bits, lowercase hex) for a person added before they have any address."""
    return secrets.token_hex(16)


def derive_person_handle(key: bytes, person_id: str, attempt: int = 0) -> str:
    """The opaque handle for a person added before any address, derived the way `derive_handle` derives one
    from an address but from the random `person_id`. Deterministic, so a retry with the same id gives the
    same handle; `attempt` > 0 only after a clash with ANOTHER person's handle."""
    if not isinstance(person_id, str) or not _PERSON_ID_RE.match(person_id):
        raise ValueError("a person id is 128 random bits, as 32 lowercase hex characters")
    msg = f"person:{person_id}" + (f":{attempt}" if attempt else "")
    digest = hmac.new(_subkey(key, "handle"), msg.encode(), hashlib.sha256).digest()
    return _crockford(digest)[:HANDLE_LEN]


# ---- the person's slug ----------------------------------------------------------------------------------

SLUG_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")


def person_slug(full_name: Optional[str]) -> Optional[str]:
    """The readable slug for a person's full name: NFKD, ASCII only, lowercase, words joined by `-`, at most
    63 characters (cut at a word where it can be). None when the name yields no ASCII letter or digit (a name
    written only in Tamil script, say): that person's slug is typed. Pure; uniqueness is the directory's.

    Not `content.directory_actant.slugify`, which names memory subjects and skills."""
    if not full_name:
        return None
    ascii_ = unicodedata.normalize("NFKD", full_name).encode("ascii", "ignore").decode("ascii").lower()
    words = re.findall(r"[a-z0-9]+", ascii_.replace("'", "").replace("’", ""))
    slug = "-".join(words)
    if len(slug) > SLUG_MAX:
        cut = slug[:SLUG_MAX + 1]
        slug = cut[:cut.rfind("-")] if "-" in cut[1:] else slug[:SLUG_MAX]
        slug = slug.strip("-")
    return slug or None


def valid_slug(slug: Any) -> bool:
    """A well-formed slug: lowercase ASCII letters and digits in runs joined by single hyphens, 1–63 chars."""
    return isinstance(slug, str) and 0 < len(slug) <= SLUG_MAX and bool(SLUG_RE.match(slug))


def slug_candidate(base: str, n: int) -> str:
    """The `n`th slug to try for `base`: `base` itself, then `base-2`, `base-3`, … cut so it stays ≤ 63."""
    if n <= 1:
        return base
    tail = f"-{n}"
    return base[:SLUG_MAX - len(tail)].rstrip("-") + tail


def _handle_shaped(text: str) -> bool:
    return len(text) == HANDLE_LEN and all(c in CROCKFORD for c in text)


#: The actant pointer's non-personal fields a caller may set at creation (the A6 migration carries them over).
#: `namespace` (actant 2.1.0, YIP-0040) is the department the person is placed in: a path, never access.
ACTANT_EXTRA_FIELDS = ("processing_environments", "status", "registered_at", "registered_by", "rpc", "source",
                       "namespace")


def _indexed_email(doc: Optional[dict]) -> Optional[str]:
    """The email that is a LOOKUP KEY for this person — their email when it is confirmed, else None."""
    if not doc or not doc.get("email") or not doc.get("email_confirmed"):
        return None
    return doc["email"]


def email_digest(key: bytes, email: str) -> str:
    try:
        norm = normalize_email(email)
    except Exception:
        raise ValueError("not a single email address") from None      # never echo the value: it is personal
    return hmac.new(_subkey(key, "email"), norm.encode(), hashlib.sha256).hexdigest()


def usable_email(email: Optional[str]) -> Optional[str]:
    """`email` when it normalizes to one address, else None — for a caller that would rather leave a bad
    declared email off than fail the whole write."""
    try:
        return email if email and normalize_email(email) else None
    except Exception:
        return None


def actant_path(handle: str) -> str:
    if len(handle) != HANDLE_LEN or any(c not in CROCKFORD for c in handle):
        raise ValueError(f"not a directory handle: {handle!r}")
    return "/actants/" + "/".join(handle[:HANDLE_SHARD]) + f"/{handle}.yobj"


def person_path(handle: str) -> str:
    """Where the `person` 1.0.0 pointer lives: `/people/` + the handle's six shards (the legacy copy is
    `actant_path`)."""
    if len(handle) != HANDLE_LEN or any(c not in CROCKFORD for c in handle):
        raise ValueError(f"not a directory handle: {handle!r}")
    return "/people/" + "/".join(handle[:HANDLE_SHARD]) + f"/{handle}.yobj"


def address_path(address: str) -> str:
    if not is_ss58(address):
        raise ValueError(f"not an ss58 address: {address!r}")
    return "/" + "/".join(address[:ADDRESS_SHARD]) + f"/{address}.yobj"


# ---- the transport ------------------------------------------------------------------------------------------

@dataclass
class Transport:
    read: Callable[[str], Optional[bytes]]
    write: Callable[..., Any]                  # (path, data, ytype, derivative_kuris) -> Any
    put_blob: Callable[[bytes], str]
    read_kuri: Callable[[str], bytes]


class NotInDirectory(LookupError):
    """The handle or address names no one in this directory."""


class AlreadyInDirectory(ValueError):
    """The address already belongs to someone in this directory."""


class EmailInUse(ValueError):
    """The email already belongs to another person in this directory."""


class PersonIdInUse(ValueError):
    """An add-person id already made a DIFFERENT person. `.handle` names them."""

    def __init__(self, message: str, handle: str):
        super().__init__(message)
        self.handle = handle


class PersonRetired(ValueError):
    """The person was merged into someone else (actant `retired`): no new slug goes on a kept record."""


class SlugAlreadySet(ValueError):
    """The person already has a slug: a slug is fixed once made."""


class SlugInUse(ValueError):
    """The slug already belongs to another person in this directory. `.handle` names them."""

    def __init__(self, message: str, handle: str):
        super().__init__(message)
        self.handle = handle


# ---- the two copies: which value is the more restrictive -----------------------------------------------------

#: Higher is stricter. A status not listed is stricter than every listed one (fail closed). A person's missing
#: `status` is `active`.
_PERSON_RANK = {"active": 0, "suspended": 1, "revoked": 2}
_ADDRESS_RANK = {"active": 0, "pending": 1, "rotated": 2, "revoked": 3}
_POINTER_RANK = {"active": 0, "retired": 1}


def _rank(table: dict, status: Any) -> int:
    return table.get(status, len(table)) if status is not None else 0


def _stricter(table: dict, a: Any, b: Any) -> Any:
    """The stricter of two statuses (ties and equals: `a`)."""
    return b if _rank(table, b) > _rank(table, a) else a


def _updated(rec: Optional[dict]) -> str:
    return str((rec or {}).get("updated_at") or "")


def tightens(before: Optional[dict], after: dict) -> bool:
    """Whether `after` is stricter than `before` anywhere that matters to a reader: the person's status, or the
    status of an address row both list. Decides the write order of the two copies (tighten: legacy first)."""
    if before is None:
        return False
    if _rank(_PERSON_RANK, after.get("status")) > _rank(_PERSON_RANK, before.get("status")):
        return True
    old = {r.get("address"): r for r in before.get("addresses") or []}
    return any(_rank(_ADDRESS_RANK, r.get("status")) > _rank(_ADDRESS_RANK, old[r.get("address")].get("status"))
               for r in after.get("addresses") or [] if r.get("address") in old)


# ---- the directory ------------------------------------------------------------------------------------------

class IdentityDirectory:
    """People in ONE tenant's directory databook. `key` is the directory book's key (from the keyring); the
    module derives purpose-bound subkeys from it and never uses it to seal anything itself — sealing is the
    transport's."""

    def __init__(self, transport: Transport, *, key: bytes, genesis: str, deployment: str):
        if not (isinstance(genesis, str) and len(genesis) == _GENESIS_LEN and genesis.startswith("0x")
                and all(c in "0123456789abcdef" for c in genesis[2:])):
            raise ValueError(f"genesis must be 0x + 64 lowercase hex, got {genesis!r}")
        if not deployment:
            raise ValueError("a directory names its deployment")
        _subkey(key, "check")                  # refuse a short key at construction, not at first use
        self._t, self._key, self.genesis, self.deployment = transport, bytes(key), genesis, deployment
        self._findings: dict = {}

    # -- findings: where the two copies disagree (names and handles, never a value) -----------------------
    def _find(self, kind: str, **ids: Any) -> None:
        self._findings.setdefault((kind, tuple(sorted(ids.items()))), {"kind": kind, **ids})

    def drain_findings(self) -> list:
        """Every disagreement between the legacy and `/people/` copies seen since the last drain, each
        `{kind, handle|address|index, ...}`, then cleared. A reader reports them; none is guessed at."""
        out = list(self._findings.values())
        self._findings.clear()
        return out

    # -- reads --------------------------------------------------------------------------------------------
    def _yobj(self, path: str) -> Optional[dict]:
        raw = self._t.read(path)
        return json.loads(raw) if raw is not None else None

    def _pointer_at(self, path: str, name: str) -> Optional[dict]:
        rec = self._yobj(path)
        if rec is None or rec.get("genesis") != self.genesis or ytype_name(rec.get("ytype", "")) != name:
            return None
        return rec

    def pointers(self, handle: str) -> tuple:
        """`(legacy, person)`: the two copies of the person's pointer as stored (each None when absent, from
        another tenant or of another type), unmerged. For tools that report or repair the overlap."""
        return (self._pointer_at(actant_path(handle), "actant"),
                self._pointer_at(person_path(handle), "person"))

    def actant(self, handle: str) -> Optional[dict]:
        """The person's pointer, read from BOTH families: the legacy `actant` record (it carries `namespace`),
        else the `person` record. Where both exist, `status` is the stricter of the two and `identity` is the
        newer one; a disagreement is a finding. (Named for the legacy type; `person()` is the same answer.)"""
        legacy, person = self.pointers(handle)
        if legacy is None or person is None:
            if legacy is None and person is not None:
                self._find("legacy_copy_missing", handle=handle)
            return legacy or person
        rec = copy.deepcopy(legacy)
        status = _stricter(_POINTER_RANK, legacy.get("status"), person.get("status"))
        if status != legacy.get("status") or legacy.get("status") != person.get("status"):
            self._find("pointer_status_differs", handle=handle)
        if status is not None:
            rec["status"] = status
        l_id, p_id = legacy.get("identity") or {}, person.get("identity") or {}
        if l_id.get("kuri") != p_id.get("kuri"):
            self._find("pointer_identity_differs", handle=handle)
            if _updated(p_id) > _updated(l_id):
                rec["identity"] = copy.deepcopy(p_id)
        return rec

    person = actant

    def _doc_of(self, ptr: Optional[dict], handle: str) -> Optional[dict]:
        kuri = ((ptr or {}).get("identity") or {}).get("kuri")
        if not kuri:
            return None            # absent, or a 1.x actant (no identity pointer): not a person in this model
        doc = json.loads(self._t.read_kuri(kuri))
        if doc.get("genesis") != self.genesis or doc.get("handle") != handle:
            return None            # another tenant's, or a pointer that does not name this person's document
        return doc

    def _merged_identity(self, handle: str, *, for_write: bool) -> Optional[dict]:
        """The identity document behind BOTH pointers. One document (or one pointer) is that document. Two
        different ones merge: the NEWER is the base, and every status that matters is the STRICTER of the two
        (the person's, and each address row's). An address row only one document lists is kept for a writer (a
        rewrite must never drop an address) and reads as `pending` for a reader (not yet in both copies)."""
        legacy, person = self.pointers(handle)
        docs = [(n, self._doc_of(ptr, handle)) for n, ptr in (("legacy", legacy), ("person", person))]
        docs = [(n, d) for n, d in docs if d is not None]
        if not docs:
            return None
        if len(docs) == 1:
            if docs[0][0] == "person":
                self._find("legacy_copy_missing", handle=handle)
            return docs[0][1]
        (_, a), (_, b) = docs                           # legacy first
        if a == b:
            return a
        self._find("identity_copies_differ", handle=handle)
        base, other = (b, a) if _updated(b) > _updated(a) else (a, b)
        base = copy.deepcopy(base)
        if "status" in base or "status" in other:
            base["status"] = _stricter(_PERSON_RANK, base.get("status"), other.get("status"))
        theirs = {r.get("address"): r for r in other.get("addresses") or []}
        for i, row in enumerate(base.get("addresses") or []):
            o = theirs.pop(row.get("address"), None)
            if o is None:
                if not for_write and row.get("status") == "active":
                    self._find("address_row_in_one_copy", handle=handle, address=row.get("address"))
                    base["addresses"][i] = {**row, "status": "pending"}
            elif _rank(_ADDRESS_RANK, o.get("status")) > _rank(_ADDRESS_RANK, row.get("status")):
                base["addresses"][i] = copy.deepcopy(o)
        for row in theirs.values():                      # only in the older copy: never lose it
            row = copy.deepcopy(row)
            if not for_write and row.get("status") == "active":
                row["status"] = "pending"
            base.setdefault("addresses", []).append(row)
        return base

    def identity(self, handle: str) -> Optional[dict]:
        """The person's current identity document, or None when the handle names no one here. Read from both
        pointers; where they differ, the most restrictive value wins (`_merged_identity`)."""
        return self._merged_identity(handle, for_write=False)

    def address_entry(self, address: str) -> Optional[dict]:
        """The address entry, whichever of the two link fields it carries (`person`, `actant`, or both)."""
        rec = self._yobj(address_path(address))
        if rec is None or rec.get("address") != address or not (rec.get("person") or rec.get("actant")):
            return None
        return rec

    def resolve(self, address: str) -> Optional[dict]:
        """Who `address` belongs to: follows the stored links address → actant → identity.

        Returns `{address, handle, status, device, via, identity}` (the address's own row from the identity's
        list, and the whole document), or None when the address is not in this directory."""
        entry = self.address_entry(address)
        if entry is None:
            return None
        handle = self._handle_of(entry)
        if handle is None:
            return None
        doc = self.identity(handle)
        if doc is None:
            return None
        row = next((a for a in doc["addresses"] if a["address"] == address), None)
        if row is None:
            return None            # the entry outlived its row: never treat it as this person's address
        return {"address": address, "handle": handle, "status": row["status"],
                "device": row.get("device"), "via": row.get("via"), "identity": doc}

    @staticmethod
    def _handle_of(entry: dict) -> Optional[str]:
        """The handle an address entry's stored links name: `person` is preferred, `actant` is kept. None when a
        link is malformed or the two name different people (an address with two owners belongs to no one here)."""
        handles = []
        for field, path_of in (("person", person_path), ("actant", actant_path)):
            link = entry.get(field)
            if not link:
                continue
            handle = link.rsplit("/", 1)[-1].removesuffix(".yobj")
            try:
                if path_of(handle) != link:
                    return None
            except ValueError:
                return None
            handles.append(handle)
        return handles[0] if handles and all(h == handles[0] for h in handles) else None

    def lookup_email(self, email: str) -> Optional[str]:
        """The handle of the person whose identity carries `email`, or None. Confirmed against the document:
        the index is a cache, and a stale row must not attribute a mail to the wrong person."""
        try:
            digest = email_digest(self._key, email)
        except Exception:
            return None
        handle = (self._email_index().get("emails") or {}).get(digest)
        if not handle:
            return None
        doc = self.identity(handle)
        if _indexed_email(doc) is None or normalize_email(doc["email"]) != normalize_email(email):
            return None
        return handle

    def planned_handle(self, address: str) -> str:
        """The handle `create` would give a person whose first address is `address` (or the handle it already
        has) — for a dry run. Reads only."""
        known = self.resolve(address)
        if known is not None:
            return known["handle"]
        for attempt in range(MAX_HANDLE_ATTEMPTS):
            candidate = derive_handle(self._key, address, attempt)
            if not self._handle_exists(candidate) and self._slug_claim(candidate) is None:
                return candidate
        raise RuntimeError(f"no free handle for {address}")

    def lookup_slug(self, slug: str) -> Optional[str]:
        """The handle of the person `slug` opens, or None. The index is the authority: a slug is never reused,
        and after a merge the source's slug points at the surviving person (whose document may carry a slug of
        its own). Confirmed only in that the person exists: a claim whose creation never finished opens no one."""
        if not valid_slug(slug):
            return None
        handle = self._slug_claim(slug)
        # NEVER a retired person: a claim that still names a merged-away person follows the record of whom it
        # was merged into, a bounded number of hops; a retired person with no such record opens no one
        for _ in range(MAX_MERGE_HOPS):
            if not handle or self.identity(handle) is None:
                return None
            if (self.actant(handle) or {}).get("status") != "retired":
                return handle
            handle = self.merged_into(handle)
        return None

    def merged_into(self, handle: str) -> Optional[str]:
        """The person a RETIRED `handle` was merged into, from the record `merge` leaves on its rows
        (`reason: "merged into <target>"`), or None (not retired, or retired with no address rows to say so)."""
        if (self.actant(handle) or {}).get("status") != "retired":
            return None
        for row in (self.identity(handle) or {}).get("addresses") or []:
            reason = row.get("reason") or ""
            if reason.startswith(MERGED_INTO):
                target = reason[len(MERGED_INTO):].strip()
                try:
                    actant_path(target)
                except ValueError:
                    continue
                return target
        return None

    def _handle_exists(self, handle: str) -> bool:
        """A pointer for `handle` in EITHER family (a handle taken in one copy is taken)."""
        return self._t.read(actant_path(handle)) is not None or self._t.read(person_path(handle)) is not None

    def _slug_claim(self, slug: str) -> Optional[str]:
        """The handle that claimed `slug` in the index, or None."""
        return (self._slug_index().get("slugs") or {}).get(self._digest("slug", slug))

    def slug_holder(self, slug: str) -> Optional[str]:
        """Who stands in the way of `slug`: the handle that claimed it in the index (a claim is final: a slug
        is never reused), or a person whose HANDLE is spelled `slug` (`/people/<slug>` and `/people/<handle>`
        must never name two people). None when the slug is free."""
        claimed = self._slug_claim(slug)
        if claimed:
            return claimed
        if _handle_shaped(slug) and self._handle_exists(slug):
            return slug
        return None

    def person_id_handle(self, person_id: str) -> Optional[str]:
        """The handle an earlier add-person with `person_id` claimed, or None."""
        return (self._slug_index().get("person_ids") or {}).get(self._digest("person", person_id))

    def plan_person(self, *, person_id: str, full_name: Optional[str] = None,
                    slug: Optional[str] = None) -> dict:
        """What `create_person` would do, read only: `{handle, slug, slug_needed, existing}`. `existing` is
        true when this id already made a person (a retry). Raises `SlugInUse` for a TYPED slug someone else
        holds and ValueError for a malformed one. A derived slug that clashes takes the next free suffix."""
        derive_person_handle(self._key, person_id)              # a well-formed id, or ValueError
        if slug is not None and not valid_slug(slug):
            raise ValueError("a slug is lowercase ASCII letters and digits in runs joined by single hyphens, "
                             f"at most {SLUG_MAX} characters")
        handle = self.person_id_handle(person_id)
        existing = handle is not None
        if existing:
            doc = self.identity(handle)
            if doc is not None:
                have = doc.get("slug")
                return {"handle": handle, "slug": have, "slug_needed": have is None, "existing": True}
        else:
            for attempt in range(MAX_HANDLE_ATTEMPTS):
                candidate = derive_person_handle(self._key, person_id, attempt)
                if not self._handle_exists(candidate) and self.slug_holder(candidate) is None:
                    handle = candidate
                    break
            if handle is None:
                raise RuntimeError(f"no free handle after {MAX_HANDLE_ATTEMPTS} attempts")
        if slug is not None:
            holder = self.slug_holder(slug)
            if holder not in (None, handle):
                raise SlugInUse("that slug already belongs to someone in this directory", holder)
            return {"handle": handle, "slug": slug, "slug_needed": False, "existing": existing}
        base = person_slug(full_name)
        if base is None:
            return {"handle": handle, "slug": None, "slug_needed": True, "existing": existing}
        for n in range(1, MAX_SLUG_SUFFIX):
            candidate = slug_candidate(base, n)
            if self.slug_holder(candidate) in (None, handle):
                return {"handle": handle, "slug": candidate, "slug_needed": False, "existing": existing}
        raise RuntimeError("no free slug for that name")

    def differs_from_request(self, handle: str, *, first_name: Optional[str] = None,
                             last_name: Optional[str] = None, full_name: Optional[str] = None,
                             email: Optional[str] = None, namespace: Optional[str] = None,
                             slug: Optional[str] = None) -> list:
        """The fields in which an add-person REQUEST differs from the person `handle` already is (names, email,
        namespace, and the slug when one is typed), sorted: empty when the request is a retry of this person.
        Names compare with spaces collapsed; an email compares normalized. Names only, never values."""
        doc = self.identity(handle) or {}
        rec = self.pointers(handle)[0] or {}          # `namespace` lives on the legacy copy only
        if self.pointers(handle)[0] is None:
            namespace = rec.get("namespace")          # no legacy copy yet (a half-made person): nothing to compare

        def text(v: Optional[str]) -> Optional[str]:
            return " ".join(v.split()) if isinstance(v, str) and v.strip() else None

        out = [k for k, v in (("first_name", first_name), ("last_name", last_name), ("full_name", full_name))
               if text(v) != text(doc.get(k))]
        have = doc.get("email")
        if bool(email) != bool(have) or (email and normalize_email(email) != normalize_email(have)):
            out.append("email")
        if (namespace or None) != (rec.get("namespace") or None):
            out.append("namespace")
        if slug is not None and slug != doc.get("slug"):
            out.append("slug")
        return sorted(out)

    # -- writes -------------------------------------------------------------------------------------------
    def create_person(self, *, person_id: str, actor: str, now: str, first_name: Optional[str] = None,
                      last_name: Optional[str] = None, full_name: Optional[str] = None,
                      email: Optional[str] = None, slug: Optional[str] = None,
                      namespace: Optional[str] = None, request: Optional[str] = None) -> dict:
        """Add a person BEFORE they have any address (Q8): an identity with no address yet, its fixed slug and
        the actant pointer carrying the `namespace` they are placed in. Grants nothing. Returns
        `{handle, slug, slug_needed, existing}`.

        The handle derives from `person_id` (`new_person_id()`; the caller keeps it to retry). A retry with the
        same id finishes what the first attempt did not write and changes nothing else. The slug is made from
        the full name (or typed, `slug`) once, here; `update` never touches it. Their root address is bound
        later through `add_address` on this handle.

        A REUSED id for a DIFFERENT person (names, email, namespace or typed slug not what is stored) is refused
        with `PersonIdInUse`, never answered as that other person.

        EMAIL: kept on the document UNCONFIRMED (the custodian's word, not the person's proof), so it is not a
        lookup key yet. It is STRICTER than `create`, which never refuses an unconfirmed email: here the email is
        refused (EmailInUse) when someone holds it CONFIRMED, so the custodian never files another person's mail
        on a new person."""
        name = full_name or " ".join(p for p in (first_name, last_name) if p) or None
        if not name:
            raise ValueError("a person needs a name")
        if email and not usable_email(email):
            raise ValueError("email is not a single address")
        if namespace is not None and not (isinstance(namespace, str) and namespace.startswith("/")):
            raise ValueError("a namespace is an absolute path")
        plan = self.plan_person(person_id=person_id, full_name=name, slug=slug)
        handle, made = plan["handle"], plan["slug"]
        if plan["existing"] and self.identity(handle) is not None:
            differ = self.differs_from_request(handle, first_name=first_name, last_name=last_name,
                                               full_name=full_name, email=email, namespace=namespace, slug=slug)
            if differ:
                raise PersonIdInUse(f"that person id already made {handle}, who differs in {', '.join(differ)}",
                                    handle)
            self._finish_pointers(handle, namespace=namespace)   # a retry: write the copy the first attempt missed
            return plan                                          # a retry of a person already made
        if email:
            other = self.lookup_email(email)
            if other not in (None, handle):
                raise EmailInUse(f"that email already belongs to {other}")
        doc = self._identity_doc(handle, addresses=[], actor=actor, now=now, request=request,
                                 first_name=first_name, last_name=last_name, full_name=full_name,
                                 email=email, email_confirmed=False if email else None, status="active",
                                 slug=made)
        _validate(doc)                       # before anything is written
        # ORDER: the slug index FIRST — it claims the id (so a retry finds this handle) and the slug (so no one
        # else takes it) — then the identity blob and the actant that points at it.
        index = self._slug_index()
        index.setdefault("person_ids", {})[self._digest("person", person_id)] = handle
        if made:
            index["slugs"][self._digest("slug", made)] = handle
        index["updated_at"] = now
        _validate(index)
        self._write_index(index, SLUG_INDEX_YTYPE)
        kuri = self._put_identity(doc)
        self._file_actant(handle, kuri, now=now, registered_by=actor, source="custodian",
                          extra={"namespace": namespace} if namespace else None)
        return {**plan, "existing": False}

    def set_slug(self, handle: str, slug: str, *, actor: str, now: str) -> Optional[str]:
        """Give a person who has NO slug the one the custodian typed (a name with no ASCII, or someone seated
        before slugs existed). Fixed once made: refused (SlugAlreadySet) when they have one; a repeat of the
        same slug is a no-op (None). Same validation and uniqueness as `create_person`; claims the index entry
        first, then writes the document. Returns the new kuri. A retired (merged-away) person is refused.

        AN INTERRUPTED set_slug (the claim landed, the document did not) leaves the claim bound to this person.
        A retry finishes it; a later set_slug with a DIFFERENT slug still succeeds, and the first slug stays
        claimed by this person: harmless (it opens them), and that slug is spent, as every claimed slug is."""
        if not valid_slug(slug):
            raise ValueError("a slug is lowercase ASCII letters and digits in runs joined by single hyphens, "
                             f"at most {SLUG_MAX} characters")
        doc = self._require(handle)
        if (self.actant(handle) or {}).get("status") == "retired":
            raise PersonRetired(f"{handle} was merged into {self.merged_into(handle) or 'someone else'}; "
                                "type the slug on the surviving person")
        if doc.get("slug") == slug and self._slug_claim(slug) == handle:
            return None
        if doc.get("slug"):
            raise SlugAlreadySet(f"{handle} already has a slug; a slug is fixed once made")
        holder = self.slug_holder(slug)
        if holder not in (None, handle):
            raise SlugInUse("that slug already belongs to someone in this directory", holder)
        doc["slug"] = slug
        _validate({**doc, "updated_at": now, "updated_by": actor})       # before anything is written
        self._claim_slug(slug, handle, now=now)
        return self._rewrite(handle, doc, actor=actor, now=now, request=None)

    def _repoint_slugs(self, source: str, target: str, *, now: str) -> None:
        """Every slug index entry naming `source` (its own slug, and any slug an EARLIER merge repointed onto it)
        now names `target`. One write, none when nothing names the source."""
        index = self._slug_index()
        moved = {d: target for d, h in (index.get("slugs") or {}).items() if h == source}
        if not moved:
            return
        index["slugs"].update(moved)
        index["updated_at"] = now
        _validate(index)
        self._write_index(index, SLUG_INDEX_YTYPE)

    def _claim_slug(self, slug: str, handle: str, *, now: str) -> None:
        index = self._slug_index()
        if index["slugs"].get(self._digest("slug", slug)) == handle:
            return
        index["slugs"][self._digest("slug", slug)] = handle
        index["updated_at"] = now
        _validate(index)
        self._write_index(index, SLUG_INDEX_YTYPE)

    def create(self, *, address: str, actor: str, now: str, first_name: Optional[str] = None,
               last_name: Optional[str] = None, full_name: Optional[str] = None, email: Optional[str] = None,
               email_confirmed: bool = False, device: Optional[str] = None,
               principal_book: Optional[dict] = None, via: str = "join", source: str = "join",
               request: Optional[str] = None, more_addresses: Iterable[dict] = (),
               profile: Optional[dict] = None, actant_fields: Optional[dict] = None) -> str:
        """Add a person whose first address is `address`. Writes the identity blob, the actant, the address
        entry and (with an email) the email index. Returns the handle.

        Idempotent for a retried creation of the SAME person: the derived handle's actant already pointing at
        an identity that lists `address` is returned as-is. Refused when `address` already belongs to someone
        else here.

        `more_addresses` (rows `{address, status, via, device?, principal_book?}`), `profile` (PROFILE_FIELDS and
        `status`) and `actant_fields` (the pointer's non-personal fields) let a caller that knows everything at
        once — the A6 migration — write the person in ONE identity document instead of one per change.

        EMAILS: only a CONFIRMED email is a lookup key or stands in anyone's way. An unconfirmed one is the
        person's word: it is kept on their document, never indexed, never refused for being someone else's —
        the same rule the 1.x directory keeps for `emails_pending`."""
        if via not in VIA:
            raise ValueError(f"via must be one of {VIA}, got {via!r}")
        entry = self.address_entry(address)
        claimed_by = self._handle_of(entry) if entry else None
        handle = None
        for attempt in range(MAX_HANDLE_ATTEMPTS):
            candidate = derive_handle(self._key, address, attempt)
            doc = self.identity(candidate)
            row = next((a for a in doc["addresses"] if a["address"] == address), None) if doc else None
            if row is not None:
                # A RETRY of this person's creation: finish whatever the first attempt did not write.
                if row["status"] not in ("pending", "active"):
                    raise AlreadyInDirectory(f"{address} is {row['status']} on {candidate}; it cannot start a person")
                if claimed_by not in (None, candidate):
                    raise AlreadyInDirectory(f"{address} already belongs to {claimed_by}")
                if claimed_by is None:                       # only what the first attempt did not write:
                    self._file_address(address, candidate)    # a sealed leaf re-filed is a new kuri and a write
                for extra in more_addresses:
                    if self.address_entry(extra["address"]) is None:
                        self._file_address(extra["address"], candidate)
                if _indexed_email(doc) and self.lookup_email(doc["email"]) != candidate:
                    self._index_email(doc["email"], candidate, now=now)
                return candidate
            # a handle spelled like someone's claimed slug is skipped: /people/<x> must name ONE person
            if doc is None and not self._handle_exists(candidate) and self._slug_claim(candidate) is None:
                handle = candidate
                break
        if handle is None:
            raise RuntimeError(f"no free handle for {address} after {MAX_HANDLE_ATTEMPTS} attempts")
        if claimed_by not in (None, handle):
            raise AlreadyInDirectory(f"{address} already belongs to {claimed_by}")
        extras = [dict(r) for r in more_addresses]
        for extra in extras:
            if extra.get("status") not in ADDRESS_STATUSES or extra.get("via") not in VIA:
                raise ValueError("each further address needs a known status and via")
            e = self.address_entry(extra["address"])
            other = self._handle_of(e) if e else None
            if other not in (None, handle):
                raise AlreadyInDirectory(f"{extra['address']} already belongs to {other}")
        if email and email_confirmed:
            self._refuse_taken_email(email, handle)

        row = {"address": address, "status": "active", "added_at": now, "via": via}
        if device:
            row["device"] = device
        if principal_book:
            row["principal_book"] = {"uuid": principal_book["uuid"], "channel": int(principal_book["channel"])}
        if request:
            row["request"] = request
        doc = self._identity_doc(handle, addresses=[row] + extras, actor=actor, now=now, request=request,
                                 first_name=first_name, last_name=last_name, full_name=full_name,
                                 email=email, email_confirmed=email_confirmed, status="active")
        for k, v in (profile or {}).items():
            if k not in PROFILE_FIELDS + ("status",):
                raise ValueError(f"profile cannot set {k}")
            if v not in (None, "", []):
                doc[k] = v
        _validate(doc)                       # before anything is written
        # ORDER: the address entry FIRST — it is the claim that stops anyone else starting a person on this
        # address — then the identity blob and the actant that points at it, then the email index. Every
        # partial state is finished by a retry (the branch above).
        self._file_address(address, handle)
        for extra in extras:
            self._file_address(extra["address"], handle)
        kuri = self._put_identity(doc)
        self._file_actant(handle, kuri, now=now, registered_by=actor, source=source, extra=actant_fields)
        if _indexed_email(doc):
            self._index_email(email, handle, now=now)
        return handle

    def update(self, handle: str, /, *, actor: str, now: str, request: Optional[str] = None, **changes) -> str:
        """Change the person's details (names, email, confirmation, status, projects, profile). Writes ONE new
        identity document and re-points the actant; returns the new kuri. A key set to None removes it."""
        bad = set(changes) - set(UPDATABLE)
        if bad:
            raise ValueError(f"update cannot change {sorted(bad)}; addresses change through add_address and "
                             f"set_address_status")
        doc = self._require(handle)
        before = _indexed_email(doc)
        for k, v in changes.items():
            if v is None:
                doc.pop(k, None)
            else:
                doc[k] = v
        if doc.get("status") not in PERSON_STATUSES:
            raise ValueError(f"status must be one of {PERSON_STATUSES}, got {doc.get('status')!r}")
        after = _indexed_email(doc)
        if after and (before is None or normalize_email(after) != normalize_email(before)):
            self._refuse_taken_email(after, handle)          # before anything is written
        kuri = self._rewrite(handle, doc, actor=actor, now=now, request=request)
        if before and (after is None or normalize_email(after) != normalize_email(before)):
            self._unindex_email(before, handle, now=now)
        if after and (before is None or normalize_email(after) != normalize_email(before)):
            self._index_email(after, handle, now=now)
        return kuri

    def check_update(self, handle: str, /, *, actor: str, now: str, request: Optional[str] = None, **changes) -> None:
        """Raise exactly what `update` would refuse on SHAPE (an unknown field, a bad status, a document that fails
        strict validation), writing nothing — so a fulfilment can refuse before it records an approval. The email
        index check (`EmailInUse`) is not run here: it reads other people's state and stays at the write."""
        bad = set(changes) - set(UPDATABLE)
        if bad:
            raise ValueError(f"update cannot change {sorted(bad)}; addresses change through add_address and "
                             f"set_address_status")
        doc = self._require(handle)
        for k, v in changes.items():
            if v is None:
                doc.pop(k, None)
            else:
                doc[k] = v
        if doc.get("status") not in PERSON_STATUSES:
            raise ValueError(f"status must be one of {PERSON_STATUSES}, got {doc.get('status')!r}")
        doc.update({"updated_at": now, "updated_by": actor})
        if request:
            doc["request"] = request
        else:
            doc.pop("request", None)
        _validate(doc)

    def add_address(self, handle: str, address: str, *, actor: str, now: str, via: str,
                    device: Optional[str] = None, principal_book: Optional[dict] = None,
                    request: Optional[str] = None, status: str = "active") -> str:
        """Add another address (a new device) to this person: a new row in their identity and an address
        entry linking to their actant. Refused when the address is anyone's already."""
        if via not in VIA:
            raise ValueError(f"via must be one of {VIA}, got {via!r}")
        if status not in ("pending", "active"):
            raise ValueError("a new address starts pending or active")
        entry = self.address_entry(address)
        claimed_by = self._handle_of(entry) if entry else None
        if claimed_by not in (None, handle):
            raise AlreadyInDirectory(f"{address} already belongs to {claimed_by}")
        doc = self._require(handle)
        if any(a["address"] == address for a in doc["addresses"]):
            if claimed_by is None:
                self._file_address(address, handle)     # a retry: the row landed, the entry did not
            return self.actant(handle)["identity"]["kuri"]
        row = {"address": address, "status": status, "added_at": now, "via": via}
        for k, v in (("device", device), ("request", request)):
            if v:
                row[k] = v
        if principal_book:
            row["principal_book"] = {"uuid": principal_book["uuid"], "channel": int(principal_book["channel"])}
        doc["addresses"].append(row)
        _validate({**doc, "updated_at": now, "updated_by": actor})
        self._file_address(address, handle)              # the claim first, as in create
        return self._rewrite(handle, doc, actor=actor, now=now, request=request)

    def set_address_status(self, handle: str, address: str, status: str, *, actor: str, now: str,
                           reason: Optional[str] = None, request: Optional[str] = None) -> str:
        """Mark one of the person's addresses (revoked, rotated, active again). The row is never deleted and
        the address entry stays: it still resolves, to a person showing that address as revoked. This marks;
        it does not touch any chain ACL."""
        if status not in ADDRESS_STATUSES:
            raise ValueError(f"status must be one of {ADDRESS_STATUSES}, got {status!r}")
        doc = self._require(handle)
        row = next((a for a in doc["addresses"] if a["address"] == address), None)
        if row is None:
            raise NotInDirectory(f"{address} is not one of {handle}'s addresses")
        row.update({"status": status, "changed_at": now})
        for k, v in (("reason", reason), ("request", request)):
            if v:
                row[k] = v
            else:
                row.pop(k, None)
        return self._rewrite(handle, doc, actor=actor, now=now, request=request)

    def set_address_fields(self, handle: str, address: str, *, actor: str, now: str,
                           device: Optional[str] = None, principal_book: Optional[dict] = None) -> Optional[str]:
        """Set one address row's LABEL (`device`: what the address is for, e.g. `laptop`, `releaser`) and/or the
        principal book it was seated on. `device=""` removes the label; None leaves either as it is. Returns
        the new kuri, or None when nothing changed (no write)."""
        doc = self._require(handle)
        row = next((a for a in doc["addresses"] if a["address"] == address), None)
        if row is None:
            raise NotInDirectory(f"{address} is not one of {handle}'s addresses")
        before = copy.deepcopy(row)
        if device is not None:
            label = device.strip()
            if label:
                row["device"] = label
            else:
                row.pop("device", None)
        if principal_book is not None:
            row["principal_book"] = {"uuid": str(principal_book["uuid"]), "channel": int(principal_book["channel"])}
        if row == before:
            return None
        return self._rewrite(handle, doc, actor=actor, now=now, request=None)

    def merge(self, source: str, target: str, *, actor: str, now: str,
              labels: Optional[dict] = None) -> dict:
        """Fold person `source` into person `target`: one person, every address. The custodian's act, when one
        person was seated twice (each new address used to start a new handle).

        * every row of `source` is appended to `target` (`via: "custodian"`, keeping its status, principal book,
          `added_at` and label; `labels` = {address: label} sets or replaces a label), and each address entry is
          re-filed to point at `target` — so address → actant and actant → addresses agree;
        * `source` is RETIRED, never deleted (handles never change and never come back): its rows are marked
          `rotated` with `reason: "merged into <target>"`, its identity `suspended`, its actant `retired`, and
          its confirmed email leaves the index. `target`'s names and email are kept.
        * the SLUG: a target with no slug takes the source's; a target with its own keeps it. The source's slug is
          repointed at the target in the index, so `lookup_slug` of either reaches the surviving person. EVERY index
          entry naming the source moves, so a slug an earlier merge pointed at the source follows on.

        ORDER: target first (its rows land while the entries still name `source`, whose rows still list them),
        then the entries, then `source`. Every partial state still resolves each address to a person listing
        it. Returns `{target_kuri, moved: [address…]}`. The caller anchors."""
        if source == target:
            raise ValueError("a person cannot be merged into themselves")
        src, tgt = self._require(source), self._require(target)
        if (self.actant(source) or {}).get("status") == "retired":
            raise ValueError(f"{source} is already retired")
        if src.get("status") == "revoked":
            raise ValueError(f"{source} is revoked; a revoked person is not merged")
        if tgt.get("status", "active") != "active":
            raise ValueError(f"{target} is {tgt.get('status')}; merge only into an active person")
        labels = labels or {}
        have = {a["address"] for a in tgt["addresses"]}
        moved = []
        for row in src["addresses"]:
            addr = row["address"]
            e = self.address_entry(addr)
            other = self._handle_of(e) if e else None
            if other not in (None, source, target):
                raise AlreadyInDirectory(f"{addr} belongs to {other}, not {source}")
            moved.append(addr)
            if addr in have:
                continue
            new = {k: copy.deepcopy(v) for k, v in row.items() if k not in ("request", "reason")}
            new.update({"via": "custodian", "changed_at": now})
            new.setdefault("added_at", now)
            tgt["addresses"].append(new)
        for row in tgt["addresses"]:
            if labels.get(row["address"]) is not None:
                label = str(labels[row["address"]]).strip()
                if label:
                    row["device"] = label
                else:
                    row.pop("device", None)
        # THE SAME EMAIL, CONFIRMED ON THE SOURCE ONLY (the usual duplicate: confirmed on the older person,
        # declared again by the newer one): the confirmation moves with it, so the person's mail still routes.
        before_email = _indexed_email(src)
        carry = bool(before_email and tgt.get("email") and not tgt.get("email_confirmed")
                     and normalize_email(tgt["email"]) == normalize_email(before_email))
        if carry:
            tgt["email_confirmed"] = True
        # THE SLUG: a target with none takes the source's; a target with its own keeps it. Either way the
        # source's slug is repointed at the target, so both URL forms reach the surviving person.
        src_slug = src.get("slug")
        if src_slug and not tgt.get("slug"):
            tgt["slug"] = src_slug
        _validate({**tgt, "updated_at": now, "updated_by": actor})       # before anything is written
        kuri = self._rewrite(target, tgt, actor=actor, now=now, request=None)
        self._repoint_slugs(source, target, now=now)
        for addr in moved:
            self._file_address(addr, target)
        for row in src["addresses"]:
            row.update({"status": "rotated", "changed_at": now, "reason": f"merged into {target}"})
        src["status"] = "suspended"
        src.pop("email_confirmed", None)
        self._rewrite(source, src, actor=actor, now=now, request=None)
        self.set_actant_fields(source, status="retired", now=now)
        if before_email:
            self._unindex_email(before_email, source, now=now)
        if carry:
            self._index_email(tgt["email"], target, now=now)
        # AN INTERRUPTED MERGE is finished by running it again: rows already on the target are skipped and the
        # source is retired. Its preview differs (the source's rows are already marked), so preview it again.
        return {"target_kuri": kuri, "moved": moved, "email_confirmed_carried": carry}

    def set_actant_fields(self, handle: str, *, processing_environments: Optional[list] = None,
                          status: Optional[str] = None, namespace: Optional[str] = None, now: str) -> None:
        """Set the actant's non-personal fields (its processing environments, its directory status, the
        namespace it is placed in; `namespace=""` removes the placement) — the pointer record, never the
        identity. A no-op when nothing changes."""
        rec = self.actant(handle)
        if rec is None:
            raise NotInDirectory(f"no one with handle {handle!r} in this directory")
        new = copy.deepcopy(rec)
        if processing_environments is not None:
            if processing_environments or "processing_environments" in new:     # absent and empty are the same
                new["processing_environments"] = list(processing_environments)
        if status is not None:
            new["status"] = status
        if namespace is not None:
            if namespace == "":
                new.pop("namespace", None)
            elif not namespace.startswith("/"):
                raise ValueError("a namespace is an absolute path")
            else:
                new["namespace"] = namespace
        if new == rec:
            return
        _validate(new)
        tighten = _rank(_POINTER_RANK, new.get("status")) > _rank(_POINTER_RANK, rec.get("status"))
        self._write_pointers(handle, new, tighten=tighten)

    # -- internals ----------------------------------------------------------------------------------------
    def _require(self, handle: str) -> dict:
        """The document a WRITER changes: both pointers' documents merged (the newer is the base, statuses the
        stricter, every address row kept), so a rewrite after a half-finished change never loosens anything and
        never drops an address."""
        doc = self._merged_identity(handle, for_write=True)
        if doc is None:
            raise NotInDirectory(f"no one with handle {handle!r} in this directory")
        return copy.deepcopy(doc)

    def _identity_doc(self, handle: str, *, addresses: list, actor: str, now: str, request: Optional[str],
                      **fields) -> dict:
        doc = {"ytype": IDENTITY_YTYPE, "ytype_label": "Identity", "name": handle,
               "label": f"identity {handle}", "description": "identity document.",
               "uuid": str(uuid5(_NS, f"identity:{self.genesis}:{handle}")),
               "handle": handle, "addresses": addresses, "genesis": self.genesis,
               "deployment": self.deployment, "updated_at": now, "updated_by": actor}
        if request:
            doc["request"] = request
        for k, v in fields.items():
            if v is not None and v != "":
                doc[k] = v
        return doc

    def _rewrite(self, handle: str, doc: dict, *, actor: str, now: str, request: Optional[str]) -> str:
        doc.update({"updated_at": now, "updated_by": actor})
        if request:
            doc["request"] = request
        else:
            doc.pop("request", None)
        before = self._merged_identity(handle, for_write=True)
        kuri = self._put_identity(doc)
        rec = self.actant(handle)
        self._file_actant(handle, kuri, now=now, previous=rec, tighten=tightens(before, doc))
        return kuri

    def _put_identity(self, doc: dict) -> str:
        _validate(doc)                       # strict: a stray field never reaches the sealed blob
        return self._t.put_blob(_dump(doc))

    def _file_actant(self, handle: str, kuri: str, *, now: str, previous: Optional[dict] = None,
                     registered_by: Optional[str] = None, source: Optional[str] = None,
                     extra: Optional[dict] = None, tighten: bool = False) -> None:
        if previous is not None:
            rec = copy.deepcopy(previous)
        else:
            rec = {"ytype": ACTANT_YTYPE, "ytype_label": "Actant", "name": handle, "label": f"actant {handle}",
                   "description": "directory actant.", "uuid": str(uuid5(_NS, f"actant:{self.genesis}:{handle}")),
                   "handle": handle, "status": "active", "genesis": self.genesis,
                   "deployment": self.deployment, "registered_at": now}
            if registered_by:
                rec["registered_by"] = registered_by
            if source:
                rec["source"] = source
            for k, v in (extra or {}).items():
                if k not in ACTANT_EXTRA_FIELDS:
                    raise ValueError(f"the actant pointer has no field {k}")
                if v not in (None, "", []):
                    rec[k] = v
        rec["identity"] = {"kuri": kuri, "ytype": IDENTITY_YTYPE,
                           "ytype_version": _load_global("identity")["$version"], "sealed": True,
                           "updated_at": now}
        self._write_pointers(handle, rec, tighten=tighten)

    def _write_pointers(self, handle: str, rec: dict, *, tighten: bool, only: Optional[str] = None) -> None:
        """Write the person's pointer to BOTH families. `rec` is the legacy `actant` record; the `person` copy is
        the same record without `namespace` (§0: nothing is placed on a person). Both validate before either is
        written. Within one batch the order does not matter; across batches it does: a change that TIGHTENS
        writes the legacy copy first (a reader of the legacy copy only is then never looser than one of both), a
        change that loosens writes `/people/` first and the legacy copy last."""
        # `rec` may have been read from the /people/ copy (a person with no legacy pointer): whatever it is, the
        # legacy copy is written in the legacy shape (an `actant` record), never a `person` record at /actants/.
        rec = {**rec, "ytype": ACTANT_YTYPE, "ytype_label": "Actant", "label": f"actant {handle}",
               "description": "directory actant.", "uuid": str(uuid5(_NS, f"actant:{self.genesis}:{handle}"))}
        kuri = rec["identity"]["kuri"]
        prec = {k: v for k, v in rec.items() if k != "namespace"}
        prec.update({"ytype": PERSON_YTYPE, "ytype_label": "Person", "label": f"person {handle}",
                     "description": "directory person.",
                     "uuid": str(uuid5(_NS, f"person:{self.genesis}:{handle}"))})
        _validate(rec)
        _validate(prec)
        legacy = (actant_path(handle), _dump(rec), ACTANT_YTYPE, [kuri])
        people = (person_path(handle), _dump(prec), PERSON_YTYPE, [kuri])
        for path, data, ytype, derivative in ((legacy, people) if tighten else (people, legacy)):
            if only is None or path == only:
                self._t.write(path, data, ytype, derivative)

    def _finish_pointers(self, handle: str, *, namespace: Optional[str] = None) -> None:
        """A retry's repair: when only one family holds the person's pointer (a creation that stopped between the
        two writes, or a person written before the overlap), write the missing copy from the one that exists and
        nothing else. A person with neither copy is not here."""
        legacy, person = self.pointers(handle)
        if legacy is not None and person is not None:
            return
        have = legacy or person
        if have is None:
            return
        rec = copy.deepcopy(have)
        rec.update({"ytype": ACTANT_YTYPE, "ytype_label": "Actant", "label": f"actant {handle}",
                    "description": "directory actant.", "uuid": str(uuid5(_NS, f"actant:{self.genesis}:{handle}"))})
        if namespace and "namespace" not in rec:
            rec["namespace"] = namespace
        self._write_pointers(handle, rec, tighten=False, only=person_path(handle) if person is None
                             else actant_path(handle))

    def _file_address(self, address: str, handle: str) -> None:
        rec = {"ytype": ADDRESS_YTYPE, "ytype_label": "Address", "name": address, "label": address,
               "description": "directory address entry.",
               "uuid": str(uuid5(_NS, f"address:{self.genesis}:{address}")),
               "address": address, "address_format": "ss58", "actant": actant_path(handle),
               "person": person_path(handle)}
        _validate(rec)
        self._t.write(address_path(address), _dump(rec), ADDRESS_YTYPE, [])

    def _digest(self, purpose: str, value: str) -> str:
        return hmac.new(_subkey(self._key, purpose), value.encode(), hashlib.sha256).hexdigest()

    def _read_index(self, rec_paths: tuple, fresh: dict, maps: tuple, name: str) -> dict:
        """An index read from BOTH families: the union of the digest maps. A digest the two copies map to
        different handles is a finding and keeps the legacy copy's (a claim is never silently moved)."""
        copies = [self._yobj(p) for p in rec_paths]
        present = [c for c in copies if c is not None]
        if not present:
            return fresh
        merged = copy.deepcopy(present[0])
        for other in present[1:]:
            for m in maps:
                mine = merged.setdefault(m, {}) if other.get(m) else merged.get(m, {})
                for digest, handle in (other.get(m) or {}).items():
                    if digest not in mine:
                        mine[digest] = handle
                    elif mine[digest] != handle:
                        self._find("index_row_differs", index=name)
            if _updated(other) > _updated(merged):
                merged["updated_at"] = other["updated_at"]
        return merged

    def _write_index(self, rec: dict, ytype: str) -> None:
        """Write an index to BOTH families (legacy first, then `/people/`; an index grants nothing, so the order
        is only for a tidy crash)."""
        for path in ((EMAIL_INDEX_PATH, PEOPLE_EMAIL_INDEX_PATH) if ytype == EMAIL_INDEX_YTYPE
                     else (SLUG_INDEX_PATH, PEOPLE_SLUG_INDEX_PATH)):
            self._t.write(path, _dump(rec), ytype, [])

    def _slug_index(self) -> dict:
        fresh = {"ytype": SLUG_INDEX_YTYPE, "ytype_label": "Identity slug index", "name": "slugs",
                 "label": "slug index", "description": "slug digest → handle.",
                 "uuid": str(uuid5(_NS, f"slugs:{self.genesis}")), "slugs": {}}
        return self._read_index((SLUG_INDEX_PATH, PEOPLE_SLUG_INDEX_PATH), fresh, ("slugs", "person_ids"), "slugs")

    def _email_index(self) -> dict:
        fresh = {"ytype": EMAIL_INDEX_YTYPE, "ytype_label": "Identity email index", "name": "emails",
                 "label": "email index", "description": "email digest → handle.",
                 "uuid": str(uuid5(_NS, f"emails:{self.genesis}")), "emails": {}}
        return self._read_index((EMAIL_INDEX_PATH, PEOPLE_EMAIL_INDEX_PATH), fresh, ("emails",), "emails")

    def _refuse_taken_email(self, email: str, handle: str) -> None:
        """One email, one person: refused when the index names someone else whose document still carries it."""
        other = (self._email_index().get("emails") or {}).get(email_digest(self._key, email))
        if other and other != handle:
            doc = self.identity(other)
            held = _indexed_email(doc)
            if held and normalize_email(held) == normalize_email(email):
                raise EmailInUse(f"that email already belongs to {other}")

    def _index_email(self, email: str, handle: str, *, now: str) -> None:
        rec = self._email_index()
        rec["emails"][email_digest(self._key, email)] = handle
        rec["updated_at"] = now
        _validate(rec)
        self._write_index(rec, EMAIL_INDEX_YTYPE)

    def _unindex_email(self, email: str, handle: str, *, now: str) -> None:
        rec = self._email_index()
        digest = email_digest(self._key, email)
        if rec["emails"].get(digest) == handle:
            del rec["emails"][digest]
            rec["updated_at"] = now
            _validate(rec)
            self._write_index(rec, EMAIL_INDEX_YTYPE)


_HANDLE_LEAF_RE = re.compile(r"^/(?:actants|people)/(?:[0-9a-hjkmnp-tv-z]/){6}([0-9a-hjkmnp-tv-z]{8})\.yobj\Z")


def handles_in(paths: Iterable[str]) -> list:
    """Every handle with a pointer among `paths` (a directory book's leaf paths), in EITHER family (`/actants/`
    or `/people/`), sorted."""
    return sorted({m.group(1) for p in paths for m in [_HANDLE_LEAF_RE.match(p)] if m})


def same_name(a: Optional[str], b: Optional[str]) -> bool:
    """Two names are the same name: equal once spaces are collapsed and case is folded. Both must be given."""
    if not a or not b:
        return False
    return " ".join(a.split()).casefold() == " ".join(b.split()).casefold()


def person_name(doc: Optional[dict]) -> Optional[str]:
    """A person's name as one string: `full_name`, else first + last, else None."""
    if not doc:
        return None
    if doc.get("full_name"):
        return doc["full_name"]
    name = " ".join(p for p in (doc.get("first_name"), doc.get("last_name")) if p)
    return name or None


def databook_transport(db: Any, *, signer: Any) -> Transport:
    """A `Transport` over a `content.Databook` (the custodian's seat). The caller LOADS the book first
    (`resume()` then `refresh()`): a fresh Databook answers reads from memory, which is empty until loaded,
    and a write the module makes is read back in-process before any anchor (filed leaves cascade at once).

    Identity blobs go through the book's archiver as ARIKURIS (`Archiver.upload`), so every held blob is
    attested on the channel directly; the leaf write therefore has nothing to add for `derivative_kuris`.
    Leaves are filed with `file_leaf` (opaque bytes) because this module has already validated them strictly
    against the YIP-0034 types; the book's own `/.ytypes/actant.ytype` is not consulted (see the module note
    on A6). The caller anchors."""
    def read(path: str) -> Optional[bytes]:
        return db.retrieve(path) if db.has_path(path) else None

    def write(path: str, data: bytes, ytype: str, derivative_kuris=()) -> Any:
        return db.file_leaf(path, data, signer=signer, ytype=ytype)

    def put_blob(data: bytes) -> str:
        return db.archiver.upload(data, db.channel_id, key=db.key, signer=signer)

    def read_kuri(kuri: str) -> bytes:
        return db.archiver.retrieve(kuri, db.channel_id, key=db.key)

    return Transport(read=read, write=write, put_blob=put_blob, read_kuri=read_kuri)


#: Where the person's own copy of their identity sits in THEIR principal book, sealed with that book's key —
#: what the Reading Room shows them when they unwrap their keys. A fixed name: nothing personal in the path.
PRINCIPAL_IDENTITY_PATH = "/identity.json"


def identity_bytes(doc: dict) -> bytes:
    """The canonical bytes of an identity document (for the principal-book copy)."""
    return _dump(doc)


# ---- a person's own change: the proposal (update_whoami) ----------------------------------------

#: Where a person seals their proposed change, in THEIR OWN principal book. The request in the (public) request
#: book carries only the handle and this document's sha256; the custodian reads the proposal from here.
PROPOSAL_PATH = "/identity.proposed.json"
#: What a person may change about themselves. Status, projects and addresses are the custodian's; an address
#: is removed through `remove_address` (with its chain revocation), never by editing the document.
PROPOSABLE = NAME_FIELDS + ("email",) + PROFILE_FIELDS
_PROPOSAL_KEYS = {"handle", "based_on", "changes", "nonce"}
_NONCE_RE = __import__("re").compile(r"^[0-9a-f]{32,64}\Z")


def build_proposal(*, handle: str, based_on: str, changes: dict, nonce: Optional[str] = None) -> dict:
    """A proposed change to the person's identity. `based_on` is the content address of the identity document
    the change was made against, so the custodian can refuse a proposal that another change has overtaken.
    `changes` maps PROPOSABLE fields to a new value, or to None to remove it. Errors name fields, never
    values.

    `nonce` (128 random bits, minted when absent) is what keeps the PUBLIC digest from being a guessing
    oracle: the request leaf carries this document's sha256, and its handle and `based_on` are public, so
    without a secret part anyone could hash a guessed name or email and compare."""
    import secrets  # noqa: PLC0415
    nonce = secrets.token_hex(16) if nonce is None else nonce
    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
        raise ValueError("nonce must be at least 128 random bits, as lowercase hex")
    actant_path(handle)                                   # a real handle, or ValueError
    if not isinstance(based_on, str) or not based_on:
        raise ValueError("based_on names the identity document the change was made against")
    if not isinstance(changes, dict) or not changes:
        raise ValueError("a proposal changes at least one field")
    bad = set(changes) - set(PROPOSABLE)
    if bad:
        raise ValueError(f"a person may not change {sorted(bad)} in their own identity")
    for k, v in changes.items():
        if v is not None and not isinstance(v, (str, list)):
            raise ValueError(f"{k} must be text")
    if changes.get("email"):
        usable = usable_email(changes["email"])
        if not usable:
            raise ValueError("email is not a single address")
    return {"handle": handle, "based_on": based_on, "changes": dict(changes), "nonce": nonce}


def proposal_bytes(doc: dict) -> bytes:
    return _dump(doc)


def proposal_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_proposal(raw: bytes, *, handle: str) -> Optional[dict]:
    """The proposal in `raw` when it is a well-formed proposal for `handle`, else None (never trusted as-is)."""
    try:
        doc = json.loads(raw)
    except Exception:
        return None
    if not isinstance(doc, dict) or set(doc) != _PROPOSAL_KEYS or doc.get("handle") != handle:
        return None
    try:
        return build_proposal(handle=doc["handle"], based_on=doc["based_on"], changes=doc["changes"],
                              nonce=doc["nonce"])
    except (TypeError, ValueError):
        return None
