"""The residents settings as a record — one `residents_settings` yObj per tenant, in the directory databook.

The custodian decides who and how: the portal's domain, the mailboxes the concierge listens to, the finance
contacts (`accounts@`, `admin@` — humans), the job kinds enabled, which residents (or actants) may assign / review /
invite / see accounts / administer, and how many invitations one inviter may send a day. It changes ONLY by a
governance request the custodian approves, which the custodian's tooling fulfils through the concierge
service's `POST /residents/settings`
with compare-and-set — the same shape as the chores record (`content.concierge_chores`), on purpose.

Walls, all enforced HERE at build time, so nothing invalid is ever staged:
- rights and job kinds are WALLED vocabularies (`RIGHTS`, `JOB_KINDS`): an unknown word is refused, never
  carried; a new right or job kind is a code change, not a record edit;
- every id in `rights` is a directory id: a resident id (`res-` + 12 hex) or a canonical ss58;
- every email is one lower-cased address with one `@` and no spaces;
- the domain is `residents.<a host name>`.

`from_record` re-runs the factory over a stored record and refuses anything the factory would not have written
(digest equality), with ValueError only. `effective` is what a reader obeys: with no record, or with a record that
fails the walls, the SAFE defaults — nobody holds any right, no job kind is enabled, nobody is a finance contact.

The invite token (`mint_invite` / `verify_invite`) lives here too: the `v1.<payload>.<HMAC>` framing of
`content.drive_link`, with its own scope (`residents-invite`), so a drive link's token is never an invite and an
invite is never a drive link. So does the job link (`mint_job_link` / `verify_job_link`, R6): its own scope
(`residents-job`) and its own secret; it routes a person to sign-in and then the job, and is never a login.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime
from typing import Any, Optional
from uuid import UUID, uuid5

from .addresses import is_ss58
from .drive_link import _b64u, _check_secret, _unb64u, new_jti  # noqa: F401 — new_jti re-exported for the concierge service
from .schema import validate_yobj_strict

SETTINGS_YTYPE = "/ytypes/residents_settings/"
SETTINGS_PATH = "/.memory/custodian/residents_settings.yobj"
ABSENT = "absent"                                   # the `if_digest` that means "no record yet"

#: The rights a record may grant — the WALL (x:enum). A new right is a code change.
RIGHTS: tuple = ("may_assign", "may_review", "may_invite", "accounts", "admin")
#: The job kinds a record may enable — the WALL (x:enum). A new kind is a code change.
JOB_KINDS: tuple = ("subtitle_review", "transcription", "translation", "data_entry")

DEFAULT_INVITES_PER_DAY = 5
MAX_INVITES_PER_DAY = 100
#: The custodian's own daily invitation cap, unless `invite_limits.custodian_per_day` says otherwise.
DEFAULT_CUSTODIAN_INVITES_PER_DAY = 50
#: The ONE inviter that is not a directory id: the custodian, inviting through its own settings bearer. It
#: is valid only as a resident's `invited_by` (and an invitation job's inviter), never as a holder in `rights` —
#: so it can never be granted a right, and no resident id or ss58 can ever equal it.
CUSTODIAN_INVITER = "custodian"
MAX_EMAILS = 20
MAX_HOLDERS = 1000

RESIDENT_ID_RE = re.compile(r"res-[0-9a-f]{12}")
# matched with fullmatch, never `$` (which also matches before a trailing newline)
_EMAIL = re.compile(r"[^@\s<>,;\"'()\[\]\\]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"residents(?:\.{_LABEL})+\.[a-z]{{2,63}}")
_ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
#: a CIDv1 in base32 (`content.ipfs_cid.cid_of_bytes`): what names the place's logo
_CID = re.compile(r"b[a-z2-7]{20,120}")
LOGO_FOLDER = "/.memory/custodian/residents_logo/"
_UUID_NS = UUID("5d1e2b0c-8f4a-4c6e-9a3b-7e2d1f0c4b81")
_TEXT_MAX = 500
_NAME_MAX = 80


def _s(desc: str) -> dict:
    return {"type": "string", "description": desc}


def _emails_prop(desc: str) -> dict:
    return {"type": "array", "items": {"type": "string"}, "description": desc}


SETTINGS_LOCAL_TYPE: dict = {
    # 1.1.0: + logo_cid (optional) — a MINOR bump, so `DirectoryBook.ensure_types` upgrades a book's stored copy
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.1", "$role": "type-definition",  # 1.1.1: descriptions only
    "name": "residents_settings", "label": "Residents settings",
    "description": "Who and how for the tenant's residents portal: its domain, the mailboxes the concierge "
                   "listens to, the finance contacts, the job kinds enabled, each holder's rights and the invite "
                   "limits. One per tenant; read on every request; changed only by a governance request the "
                   "custodian approves. Book-local.",
    "kind": "concrete", "final": False, "singleton": True, "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {"type": "object", "required": ["tenant_name", "domain", "updated_at"], "properties": {
        "tenant_name": _s("the tenant's short name (e.g. family)"),
        "domain": _s("the portal's host: residents.<the tenant's domain>"),
        "listen_mailboxes": _emails_prop("the mailboxes the concierge listens to"),
        "finance_contacts": _emails_prop("the humans who receive invoices (accounts@, admin@)"),
        "job_kinds_enabled": {"type": "array", "description": "the job kinds the portal offers",
                              "items": {"type": "string", "x:enum": list(JOB_KINDS)}},
        "rights": {"type": "object", "description": "holder id (a resident id or an ss58) → the rights it holds",
                   "additionalProperties": {"type": "array", "items": {"type": "string", "x:enum": list(RIGHTS)}}},
        "invite_limits": {"type": "object", "additionalProperties": False, "properties": {
            "per_inviter_per_day": {"type": "integer", "minimum": 0, "maximum": MAX_INVITES_PER_DAY,
                                    "description": "invitations one inviter may send in a UTC day"},
            "custodian_per_day": {"type": "integer", "minimum": 0, "maximum": MAX_INVITES_PER_DAY,
                                  "description": "invitations the custodian may send in a UTC day (default "
                                                 f"{DEFAULT_CUSTODIAN_INVITES_PER_DAY})"}}},
        "logo_cid": _s("the place's logo, by the CIDv1 of its re-encoded bytes (PNG or WebP), kept beside this "
                       "record under /.memory/custodian/residents_logo/; set only by the logo route"),
        "updated_by": _s("who proposed this version"),
        "approved_by": _s("who approved it (the governance request's approver)"),
        "request": _s("the governance request that carried it"),
        "updated_at": _s("ISO 8601"),
        "reason": _s("why it changed, in the proposer's words")}}}

LOCAL_TYPES: tuple = (SETTINGS_LOCAL_TYPE,)


def resolver(fallback=None):
    from .schema import _load as _load_global, ytype_name

    def load(name: str) -> dict:
        if ytype_name(name) == "residents_settings":
            return SETTINGS_LOCAL_TYPE
        return fallback(name) if fallback is not None else _load_global(ytype_name(name))
    return load


# ---- the walls ----------------------------------------------------------------------------------------------

def check_email(v: Any, what: str = "email") -> str:
    """One address, lower-cased: one `@`, no spaces, no display-name wrapper. ValueError otherwise."""
    if not isinstance(v, str):
        raise ValueError(f"{what} is an email address")
    s = v.strip().lower()
    if not _EMAIL.fullmatch(s) or s.count("@") != 1 or len(s) > 254:
        raise ValueError(f"{what}: {v!r} is not one email address")
    return s


def is_holder_id(v: Any) -> bool:
    """A directory id: a resident id (`res-` + 12 hex) or a canonical ss58."""
    return isinstance(v, str) and (bool(RESIDENT_ID_RE.fullmatch(v)) or is_ss58(v))


def check_holder_id(v: Any, what: str = "id") -> str:
    if not is_holder_id(v):
        raise ValueError(f"{what}: {v!r} is not a directory id (res-<12 hex> or an ss58)")
    return v


def is_inviter_id(v: Any) -> bool:
    """Who may stand in a resident's `invited_by`: a directory id, or EXACTLY the custodian marker."""
    return v == CUSTODIAN_INVITER or is_holder_id(v)


def check_inviter_id(v: Any, what: str = "invited_by") -> str:
    if not is_inviter_id(v):
        raise ValueError(f"{what}: {v!r} is not a directory id (res-<12 hex> or an ss58) or {CUSTODIAN_INVITER!r}")
    return v


def _email_list(v: Any, what: str) -> list:
    if v is None:
        return []
    if not isinstance(v, list):
        raise ValueError(f"{what} is a list of email addresses")
    if len(v) > MAX_EMAILS:
        raise ValueError(f"{what}: at most {MAX_EMAILS}")
    out = [check_email(x, what) for x in v]
    if len(set(out)) != len(out):
        raise ValueError(f"{what} repeats an address")
    return out


def _walled(v: Any, vocab: tuple, what: str) -> list:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError(f"{what} is a list of {list(vocab)}")
    unknown = [x for x in v if x not in vocab]
    if unknown:
        raise ValueError(f"{what}: {unknown} not in {list(vocab)}; a new one is a code change, not a record edit")
    if len(set(v)) != len(v):
        raise ValueError(f"{what} repeats a value")
    return sorted(v, key=vocab.index)


def _rights(v: Any) -> dict:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise ValueError("rights is an object {holder id: [rights]}")
    if len(v) > MAX_HOLDERS:
        raise ValueError(f"rights: at most {MAX_HOLDERS} holders")
    out = {}
    for hid, rs in v.items():
        check_holder_id(hid, "rights")
        got = _walled(rs, RIGHTS, f"rights[{hid}]")
        if not got:
            raise ValueError(f"rights[{hid}] is empty: leave the holder out instead")
        out[hid] = got
    return dict(sorted(out.items()))


_LIMIT_KEYS = ("per_inviter_per_day", "custodian_per_day")


def _invite_limits(v: Any) -> Optional[dict]:
    if v is None:
        return None
    if not isinstance(v, dict) or not v:
        raise ValueError("invite_limits is an object {per_inviter_per_day?, custodian_per_day?} naming at least one")
    extra = sorted(set(v) - set(_LIMIT_KEYS))
    if extra:
        raise ValueError(f"invite_limits takes per_inviter_per_day and custodian_per_day only (not {extra})")
    out = {}
    for k in _LIMIT_KEYS:
        if k not in v:
            continue
        n = v[k]
        if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= MAX_INVITES_PER_DAY:
            raise ValueError(f"invite_limits.{k} is an integer 0–{MAX_INVITES_PER_DAY}")
        out[k] = n
    return out


def _text(v: Any, what: str, required: bool = False, limit: int = _TEXT_MAX) -> Optional[str]:
    if v is None or (isinstance(v, str) and not v.strip()):
        if required:
            raise ValueError(f"{what} is required")
        return None
    if not isinstance(v, str):
        raise ValueError(f"{what} is text")
    if required and (len(v.strip()) > limit or re.search(r"[\x00-\x1f\x7f]", v)):
        raise ValueError(f"{what} is one line of at most {limit} characters")
    return v.strip()[:limit]


def check_domain(v: Any) -> str:
    if not isinstance(v, str) or len(v) > 253 or not _DOMAIN.fullmatch(v):
        raise ValueError("domain is the portal's host: residents.<the tenant's domain>, lower-case")
    return v


def check_logo_cid(v: Any) -> str:
    """A logo's name: one CIDv1 in base32 (`cid_of_bytes`). ValueError otherwise."""
    if not isinstance(v, str) or not _CID.fullmatch(v):
        raise ValueError("logo_cid is the CIDv1 (base32) of the logo's bytes")
    return v


def logo_path(cid: str) -> str:
    """Where the logo named `cid` is kept: beside the settings record, in the same directory databook."""
    return LOGO_FOLDER + check_logo_cid(cid)


def with_logo(rec: dict, *, logo_cid: Optional[str], updated_at: str, updated_by: Optional[str] = None,
              approved_by: Optional[str] = None, request: Optional[str] = None,
              reason: Optional[str] = None) -> dict:
    """`rec` (a valid record) with its logo set to `logo_cid` (None: no logo) — through the ONE factory, so the
    walls are the same. Every other field is kept; the provenance fields are this change's (absent ones dropped)."""
    keep = {k: rec.get(k) for k in _BUILD_KEYS
            if k not in ("updated_at", "updated_by", "approved_by", "request", "reason", "logo_cid")}
    return build_settings(**keep, updated_at=updated_at, updated_by=updated_by, approved_by=approved_by,
                          request=request, reason=reason, logo_cid=logo_cid)


def build_settings(*, tenant_name: str, domain: str, updated_at: str, listen_mailboxes: Optional[list] = None,
                   finance_contacts: Optional[list] = None, job_kinds_enabled: Optional[list] = None,
                   rights: Optional[dict] = None, invite_limits: Optional[dict] = None,
                   updated_by: Optional[str] = None, approved_by: Optional[str] = None,
                   request: Optional[str] = None, reason: Optional[str] = None,
                   logo_cid: Optional[str] = None) -> dict:
    """The ONE factory: a validated `residents_settings` record, or ValueError before anything is staged."""
    name = _text(tenant_name, "tenant_name", required=True, limit=_NAME_MAX)
    dom = check_domain(domain)
    if not isinstance(updated_at, str) or not _ISO.fullmatch(updated_at):
        raise ValueError("updated_at is an ISO 8601 instant ending in Z")
    try:
        datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
    except ValueError as e:
        raise ValueError("updated_at is not a real instant") from e
    rec = {"ytype": SETTINGS_YTYPE, "ytype_label": "Residents settings", "ytype_version": "1.0.0",
           "name": "residents_settings", "label": "the residents settings",
           "description": "who may do what in the residents portal, and where it lives",
           "uuid": str(uuid5(_UUID_NS, "residents_settings")), "graph": [],
           "tenant_name": name, "domain": dom,
           "listen_mailboxes": _email_list(listen_mailboxes, "listen_mailboxes"),
           "finance_contacts": _email_list(finance_contacts, "finance_contacts"),
           "job_kinds_enabled": _walled(job_kinds_enabled if job_kinds_enabled is not None else [], JOB_KINDS,
                                        "job_kinds_enabled"),
           "rights": _rights(rights), "updated_at": updated_at}
    limits = _invite_limits(invite_limits)
    if limits is not None:
        rec["invite_limits"] = limits
    if logo_cid is not None:
        rec["logo_cid"] = check_logo_cid(logo_cid)
        rec["ytype_version"] = "1.1.0"      # the shape that has a logo; a record without one reads as it always did
    for key, v in (("updated_by", updated_by), ("approved_by", approved_by), ("request", request),
                   ("reason", reason)):
        t = _text(v, key)
        if t:
            rec[key] = t
    validate_yobj_strict(rec, load=resolver(), stamp=False)
    return rec


_BUILD_KEYS = ("tenant_name", "domain", "updated_at", "listen_mailboxes", "finance_contacts", "job_kinds_enabled",
               "rights", "invite_limits", "updated_by", "approved_by", "request", "reason", "logo_cid")


def build_from_body(body: dict) -> dict:
    """The factory over a proposal's keys (the concierge service's POST body): only the record's own fields reach it."""
    return build_settings(**{k: body.get(k) for k in _BUILD_KEYS})


def from_record(rec: Any) -> dict:
    """Re-run the factory over a stored record: the same walls on read as on write, and NOTHING the factory would
    not have produced. ValueError if it fails — never any other exception (a bad leaf must not 500 the reader)."""
    if not isinstance(rec, dict) or rec.get("ytype") != SETTINGS_YTYPE:
        raise ValueError("not a residents_settings record")
    try:
        rebuilt = build_from_body(rec)
    except ValueError:
        raise
    except Exception as e:  # noqa: BLE001 — any other shape problem is still "not a valid record"
        raise ValueError(f"the record has a malformed field ({type(e).__name__})") from e
    if digest(rebuilt) != digest(rec):
        raise ValueError("the record carries fields or values the factory would not have written")
    return rebuilt


def leaf_state(raw: Optional[bytes]) -> tuple:
    """(record or None, compare-and-set digest, problem or None) for the stored leaf's bytes — as
    `concierge_chores.leaf_state`: a leaf that is not a JSON object has a digest too, so an approved write can
    replace it; whether a JSON object passes the walls is `from_record`'s question."""
    if raw is None:
        return None, ABSENT, None
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        obj = None
    if not isinstance(obj, dict):
        import blake3
        return None, "blake3:" + blake3.blake3(raw).hexdigest(), "the stored residents settings leaf is not a JSON object"
    return obj, digest(obj), None


def digest(rec: Optional[dict]) -> str:
    """The compare-and-set token: `blake3:<hex>` of the record's canonical JSON, or `absent`."""
    if rec is None:
        return ABSENT
    import blake3
    canon = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "blake3:" + blake3.blake3(canon).hexdigest()


def _defaults() -> dict:
    return {"source": "defaults", "digest": ABSENT, "tenant_name": None, "domain": None, "listen_mailboxes": [],
            "finance_contacts": [], "job_kinds_enabled": [], "rights": {},
            "invite_limits": {"per_inviter_per_day": DEFAULT_INVITES_PER_DAY}, "logo_cid": None, "problem": None}


def effective(stored: Any) -> dict:
    """What every reader obeys. No record → the SAFE defaults: nobody holds a right, no job kind is enabled,
    nobody is a finance contact, the default invite cap. A stored record that fails the walls is NOT obeyed:
    the same defaults, with `problem` saying why (and `digest` the stored one, so an approved write replaces it)."""
    out = _defaults()
    if stored is None:
        return out
    try:
        rec = from_record(stored)
    except ValueError as e:
        out.update(source="invalid", problem=str(e)[:300],
                   digest=digest(stored) if isinstance(stored, dict) else out["digest"])
        return out
    limits = {"per_inviter_per_day": DEFAULT_INVITES_PER_DAY, **(rec.get("invite_limits") or {})}
    out.update(source="record", digest=digest(rec), tenant_name=rec["tenant_name"], domain=rec["domain"],
               listen_mailboxes=list(rec["listen_mailboxes"]), finance_contacts=list(rec["finance_contacts"]),
               job_kinds_enabled=list(rec["job_kinds_enabled"]),
               rights={k: list(v) for k, v in rec["rights"].items()}, invite_limits=dict(limits),
               logo_cid=rec.get("logo_cid"))
    return out


def rights_of(eff: dict, holder_id: str) -> frozenset:
    """The rights `holder_id` holds under an `effective` view — empty when it is not named."""
    return frozenset((eff.get("rights") or {}).get(holder_id) or ())


# ---- the invite token ---------------------------------------------------------------------------------------

INVITE_SCOPE = "residents-invite"
INVITE_TTL_SECONDS = 7 * 24 * 3600
_VERSION = "v1"


class InviteInvalid(ValueError):
    """Forged, malformed, expired, or another scope's token. ONE message for the holder, as drive links."""

    public = "this invitation is not valid"


def email_tag(email: str) -> str:
    """What the token says about the address: a hash, so a token in a log never names the person."""
    return hashlib.sha256(check_email(email).encode("utf-8")).hexdigest()[:32]


def _sign(secret: bytes, body: dict) -> str:
    key = _check_secret(secret)
    payload = _b64u(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing = f"{_VERSION}.{payload}"
    return f"{signing}.{_b64u(hmac.new(key, signing.encode('ascii'), hashlib.sha256).digest())}"


def mint_invite(secret: bytes, *, resident_id: str, email: str, jti: str, exp: int) -> str:
    """`v1.<b64url(payload)>.<b64url(hmac)>`, payload `{"e": email tag, "exp", "j": jti, "r": resident, "s":
    "residents-invite"}`. Single use is the concierge service's record of the jti, not the token's."""
    check_holder_id(resident_id, "resident_id")
    if not RESIDENT_ID_RE.fullmatch(resident_id):
        raise ValueError("an invite is for a resident id")
    if not isinstance(jti, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", jti):
        raise ValueError("jti is 16–64 url-safe characters")
    return _sign(secret, {"e": email_tag(email), "exp": int(exp), "j": jti, "r": resident_id, "s": INVITE_SCOPE})


def verify_invite(secret: bytes, token: Any, *, now: int) -> dict:
    """The verified claim `{resident_id, email_tag, jti, exp}`, or InviteInvalid (forged, malformed, expired,
    another scope). Whether it is unused and whether the address matches is the caller's check."""
    key = _check_secret(secret)
    try:
        if not isinstance(token, str) or len(token) > 2048:
            raise ValueError("not a token")
        version, payload, sig = token.split(".")
        if version != _VERSION:
            raise ValueError("version")
        expect = _b64u(hmac.new(key, f"{version}.{payload}".encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig.encode("ascii"), expect.encode("ascii")):
            raise ValueError("signature")
        body = json.loads(_unb64u(payload))
        if not isinstance(body, dict) or body.get("s") != INVITE_SCOPE:
            raise ValueError("scope")
        claim = {"resident_id": str(body["r"]), "email_tag": str(body["e"]), "jti": str(body["j"]),
                 "exp": int(body["exp"])}
    except InviteInvalid:
        raise
    except Exception as e:  # noqa: BLE001 — every malformation is the same answer to the holder
        raise InviteInvalid(f"invalid invite token ({type(e).__name__}: {e})") from None
    if not RESIDENT_ID_RE.fullmatch(claim["resident_id"]):
        raise InviteInvalid("invalid invite token (resident)")
    if now >= claim["exp"]:
        raise InviteInvalid("the invite token has expired")
    return claim


def invite_url(domain: str, token: str) -> str:
    return f"https://{check_domain(domain)}/invite/{token}"



# ---- the job link ----------------------------------------------------------
#
# The link a job mail carries: `https://<domain>/jobs/<job_id>?t=<token>`, the same `v1.<payload>.<HMAC>` framing,
# its OWN scope (`residents-job`) and its OWN secret (CONCIERGE_RESIDENTS_LINK_SECRET — never the invite secret, the
# drive's, or a bearer), so a job link is never an invite or a drive link and the other way round.
#
# A job link is NOT a login. It only ROUTES the person: the portal verifies it, sends them through the ordinary
# email-code sign-in, and then opens the job — and only if the signed-in resident IS `resident_id` and is still a
# member of the job (the concierge service re-checks membership on every call). A forwarded or leaked link
# therefore opens
# nothing by itself; it names a job and a person, nothing more. `jti` is recorded per mail by the concierge
# service (the queue
# item that sent it) so a link can be traced to the one mail that carried it.

JOB_LINK_SCOPE = "residents-job"
JOB_LINK_TTL_SECONDS = 14 * 24 * 3600


class JobLinkInvalid(ValueError):
    """Forged, malformed, expired, or another scope's token. ONE message for the holder."""

    public = "this job link is not valid"


def _job_id(v: Any) -> str:
    if not isinstance(v, str) or str(UUID(v)) != v:
        raise ValueError("job_id is a canonical uuid")
    return v


def mint_job_link(secret: bytes, *, job_id: str, resident_id: str, jti: str, exp: int) -> str:
    """`v1.<b64url(payload)>.<b64url(hmac)>`, payload `{"exp", "j": jti, "job": job_id, "r": resident,
    "s": "residents-job"}`."""
    _job_id(job_id)
    if not isinstance(resident_id, str) or not RESIDENT_ID_RE.fullmatch(resident_id):
        raise ValueError("a job link is for a resident id")
    if not isinstance(jti, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", jti):
        raise ValueError("jti is 16–64 url-safe characters")
    return _sign(secret, {"exp": int(exp), "j": jti, "job": job_id, "r": resident_id, "s": JOB_LINK_SCOPE})


def verify_job_link(secret: bytes, token: Any, *, now: int, expected_job_id: str) -> dict:
    """The verified claim `{job_id, resident_id, jti, exp}`, or JobLinkInvalid (forged, malformed, expired, another
    scope or secret, or a link for another job than `expected_job_id` — the job the URL names, so a valid link for
    one job never opens another's page). It routes to sign-in, never past it: whether the signed-in resident is
    `resident_id` and still a member of the job is the portal's and the concierge service's check."""
    key = _check_secret(secret)
    try:
        expected = _job_id(expected_job_id)
    except ValueError:
        raise JobLinkInvalid("invalid job link (the expected job is not a job id)") from None
    try:
        if not isinstance(token, str) or len(token) > 2048:
            raise ValueError("not a token")
        version, payload, sig = token.split(".")
        if version != _VERSION:
            raise ValueError("version")
        expect = _b64u(hmac.new(key, f"{version}.{payload}".encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig.encode("ascii"), expect.encode("ascii")):
            raise ValueError("signature")
        body = json.loads(_unb64u(payload))
        if not isinstance(body, dict) or body.get("s") != JOB_LINK_SCOPE:
            raise ValueError("scope")
        claim = {"job_id": _job_id(body["job"]), "resident_id": str(body["r"]), "jti": str(body["j"]),
                 "exp": int(body["exp"])}
    except Exception as e:  # noqa: BLE001 — every malformation is the same answer to the holder
        raise JobLinkInvalid(f"invalid job link ({type(e).__name__}: {e})") from None
    if not RESIDENT_ID_RE.fullmatch(claim["resident_id"]):
        raise JobLinkInvalid("invalid job link (resident)")
    if now >= claim["exp"]:
        raise JobLinkInvalid("the job link has expired")
    if not hmac.compare_digest(claim["job_id"], expected):
        raise JobLinkInvalid("invalid job link (another job)")
    return claim


def job_url(domain: str, job_id: str, token: str) -> str:
    return f"https://{check_domain(domain)}/jobs/{_job_id(job_id)}?t={token}"
