"""The DRIVE LINK — a link that is a folder (the drive).

A drive link is a door into ONE path of ONE book, for ONE mode, until ONE time:

    upload  the holder drops files into the folder (large ones included — the bytes go straight to the
            tenant's draft bucket, and the drive streams them into the book as sealed, anchored content)
    read    the holder lists the folder (or the one file) and downloads what is in it; the drive decrypts
            for them, because it holds the book key and they hold nothing

It is never a seat and never a key. The holder signs nothing; the drive writes as its own seat, and the
holder is ATTRIBUTION on the records it files (`issued_for`), never a signer.

TWO HALVES, AND THE RECORD IS THE AUTHORITY.

- The TOKEN proves possession and names where to look: `v1.<b64url(payload)>.<b64url(hmac)>`, payload the
  compact sorted JSON `{"b": book, "c": channel, "exp": unix, "j": jti, "m": "u"|"r", "p": path}` — the
  index capability's framing (`index.capability`), so a reader of one reads the other. It is minted with
  the tenant's link secret and verified offline.
- The RECORD — a `drive_link` yObj at `/.links/<jj>/<jti>.yobj` in the TARGET book — is what the token
  must agree with. A valid HMAC over a record that is missing, revoked, expired, or names a different
  book/channel/path/mode is refused. Revoking a link is superseding its record with `revoked_at`; nothing
  about the token changes, and nothing needs to. Because the record is anchored like everything else in
  the book, "who has had a door into this folder, and what came through it" is answerable from the archive.

Ceilings live on the record (200 GB per file, 1 TB per link by default) and are checked before any byte moves
and again when the bytes are counted (`check_upload`).
So does the FILE-TYPE filter (`allow_types`): a record that carries it takes only
those `drive_types` categories — the name is judged before any byte moves (`check_upload_name`) and the
bytes before anything is filed (`check_upload_bytes`). A record without it takes any file, as every link
did before. It lives on the record, not in the token: the token must already agree with the record, and
tokens handed out stay byte-identical.

PURE: no I/O, no clock of its own. The drive service reads and writes the records.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID, uuid5

from . import drive_types
from .schema import validate_yobj_strict, ytype_name

DRIVE_LINK_YTYPE = "/ytypes/drive_link/"
LINKS_FOLDER = ".links"

UPLOAD = "upload"
READ = "read"
SITE = "site"          # a draft website: the folder served as a site on its own host
MODES = (UPLOAD, READ, SITE)
_MODE_CODE = {UPLOAD: "u", READ: "r", SITE: "s"}
_CODE_MODE = {v: k for k, v in _MODE_CODE.items()}

TTL_DAYS = (1, 30, 90)
GB = 10 ** 9
TB = 10 ** 12
DEFAULT_MAX_FILE_BYTES = 200 * GB
DEFAULT_MAX_TOTAL_BYTES = 1 * TB
#: The per-file ceiling of a drive whose records file EVERY chunk on chain (no `attest_manifest_only`): its
#: chunk count is bounded by a commit (`chunked.MAX_CHUNKS`), so a larger file would need chunks too large to
#: seal in bounded memory. Such a drive mints and accepts files up to this; the 200 GB default needs the
#: manifest-only switch.
LEGACY_MAX_FILE_BYTES = 20 * GB
LEGACY_MAX_TOTAL_BYTES = 200 * GB     # and per link: its every chunk is a fee on chain, as before phase 6

_VERSION = "v1"
_MIN_SECRET_LEN = 32
_JTI_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_ADDRESS_RE = re.compile(r"[A-Za-z0-9]{2,128}")          # an ss58 address is base58: letters and digits only
_LINK_UUID_NAMESPACE = UUID("3f9b2c71-6a0e-4d5b-9c8e-1b7a2e4f6d90")


class LinkError(Exception):
    """A request about a link that cannot be honoured. `public` is what may be said to the holder."""

    public = "this link is not valid"


class LinkInvalid(LinkError):
    """Forged, malformed, expired, revoked, or disagreeing with its record. Deliberately ONE message for
    the holder: which of those it was is not theirs to learn (a forger learns nothing from the answer)."""


class LinkRefused(LinkError):
    """A valid link asked for something its record does not allow (over a ceiling, wrong mode). The reason
    IS the holder's to read — they hold a real link and need to know why the upload stopped."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.public = reason


class ScopeError(ValueError):
    """A path that can never be a link's scope or a path inside one."""


# ---- the book-local type --------------------------------------------------------------------------------

def _s(desc: str) -> dict:
    return {"type": "string", "description": desc}


def _int(desc: str) -> dict:
    return {"type": "integer", "minimum": 0, "description": desc}


DRIVE_LINK_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    "$version": "1.4.0",
    "$role": "type-definition",
    "name": "drive_link",
    "label": "Drive link",
    "description": ("A drive link: a door into one path of this book, for one mode (upload | read), "
                    "until one time. The record is the authority a link's token must agree with; revoking is "
                    "superseding it with revoked_at. Its counters say what came through. Book-local — the "
                    "drive's own bookkeeping, not a shared vocabulary."),
    "kind": "concrete",
    "final": False,
    "singleton": False,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {
        "type": "object",
        "properties": {
            "jti": _s("the link's id — the token names it, the record's path is sharded on it"),
            "mode": {"type": "string", "enum": list(MODES)},
            "site_label": _s("a site link's host label (`d-` + 100 random bits, sealed with the record): the draft "
                             "is served at <label>.sites.<apex>"),
            "book_uuid": _s("the book this link opens (the book this record is in)"),
            "channel": {"type": "integer"},
            "path": _s("the scope: a folder (everything under it) or one file"),
            "issued_at": _s("ISO 8601"),
            "expires_at": _s("ISO 8601 — the token carries the same instant as unix seconds"),
            "ttl_days": {"type": "integer", "enum": list(TTL_DAYS)},
            "issued_for": _s("who the link was made for — an email or a name; attribution, never a key"),
            "issued_by": _s("what asked for it — the concierge's mail id, a request uuid, an operator"),
            "issued_by_address": _s("the chain address of the writer who asked for it over the SIGNED lane — set "
                                    "by the drive from the verified signature, never from the caller's body"),
            "reason": _s("why, in a line"),
            "revoked_at": _s("ISO 8601 — set when the link is revoked; a revoked link opens nothing"),
            "revoked_reason": _s("why it was revoked"),
            "max_file_bytes": _int("the per-file ceiling (upload links)"),
            "preserve_folders": {"type": "boolean",
                                 "description": "an upload link that keeps the folders a holder sends (assets/img/a.jpg)"},
            "max_total_bytes": _int("the per-link ceiling (upload links)"),
            "allow_types": {"type": "array", "minItems": 1, "uniqueItems": True,
                            "items": {"type": "string", "enum": list(drive_types.CATEGORIES)},
                            "description": "an upload link that takes only these file-type categories "
                                           "(content.drive_types), judged by name AND bytes; absent = any file"},
            "bytes_uploaded": _int("bytes received through this link"),
            "files_uploaded": _int("files received through this link"),
            "downloads": _int("whole-file downloads through this link (a ranged continuation is not one)"),
            "last_used_at": _s("ISO 8601"),
        },
        "required": ["jti", "mode", "book_uuid", "channel", "path", "issued_at", "expires_at",
                     "issued_for"],
    },
}

LOCAL_TYPES: tuple = (DRIVE_LINK_LOCAL_TYPE,)


def resolver(fallback=None):
    """Local-first type loading for `validate_yobj(load=…)`: this module's own docs, then `fallback`
    (the book's `/.ytypes/`, then the bundle — the caller's), so a record validates before the type leaf
    has ever been pushed."""
    from .schema import _load as _load_global
    own = {d["name"]: d for d in LOCAL_TYPES}

    def load(name: str) -> dict:
        doc = own.get(ytype_name(name))
        if doc is not None:
            return doc
        return fallback(name) if fallback is not None else _load_global(ytype_name(name))
    return load


# ---- scope ------------------------------------------------------------------------------------------------

def normalize_scope(path: str) -> str:
    """A link's scope (or a path asked for inside one) as a canonical book path: `/a/b`. Refused — never
    repaired — are: an empty path or the book root (a link to a whole book is a seat by another name),
    empty / `.` / `..` segments, a backslash, control characters, and any DOT-SEGMENT (`/.links`,
    `/.ytypes`, `/.memory`: the book's own bookkeeping is never inside a link)."""
    if not isinstance(path, str):
        raise ScopeError("a path is a string")
    if "\\" in path or any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ScopeError("a path may not hold a backslash or control characters")
    raw = path.strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    raw = raw.rstrip("/")
    segs = raw.split("/")[1:]
    if not segs or segs == [""]:
        raise ScopeError("a link opens a folder or a file, never the whole book")
    for seg in segs:
        if seg in ("", ".", ".."):
            raise ScopeError("a path may not hold empty, '.' or '..' segments")
        if seg.startswith("."):
            raise ScopeError("a path may not enter a dot-folder (the book's own bookkeeping)")
    return "/" + "/".join(segs)


def within_scope(path: str, scope: str) -> bool:
    """Is `path` the scope itself or under it? Both are normalized first; a path that cannot be normalized
    is outside every scope. `/a/b` is not within `/a/bc` (a sibling that shares a prefix)."""
    try:
        p, s = normalize_scope(path), normalize_scope(scope)
    except ScopeError:
        return False
    return p == s or p.startswith(s + "/")


# ---- the token ----------------------------------------------------------------------------------------------

def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _check_secret(secret: bytes) -> bytes:
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < _MIN_SECRET_LEN:
        raise ValueError(f"the link secret must be at least {_MIN_SECRET_LEN} bytes")
    return bytes(secret)


def new_jti() -> str:
    return secrets.token_urlsafe(16)          # 22 url-safe characters, 128 bits


@dataclass(frozen=True)
class LinkClaim:
    """What a verified token says. Proves possession only — `check_record` is the authority."""

    book_uuid: str
    channel: int
    path: str
    mode: str
    exp: int
    jti: str


SITE_LABEL_RE = re.compile(r"^d-[a-z2-7]{20}$")


def new_site_label() -> str:
    """A SITE link's host label: `d-` + 20 base32 characters of 100 RANDOM bits, made at mint and kept only in
    the SEALED record. Never derived from the jti: the jti is the record's file name, and folder listings are
    cleartext — a label computable from the tree would be a capability anyone listing `/.links/` could take."""
    return "d-" + base64.b32encode(secrets.token_bytes(13)).decode("ascii").lower()[:20]


def is_site_label(label) -> bool:
    return isinstance(label, str) and bool(SITE_LABEL_RE.match(label))


def mint_token(secret: bytes, *, book_uuid: str, channel: int, path: str, mode: str, exp: int,
               jti: str) -> str:
    key = _check_secret(secret)
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
    if not _JTI_RE.match(jti or ""):
        raise ValueError("a jti is 16–64 url-safe characters")
    body = {"b": str(book_uuid), "c": int(channel), "exp": int(exp), "j": jti, "m": _MODE_CODE[mode],
            "p": normalize_scope(path)}
    payload = _b64u(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing = f"{_VERSION}.{payload}"
    sig = _b64u(hmac.new(key, signing.encode("ascii"), hashlib.sha256).digest())
    return f"{signing}.{sig}"


def verify_token(secret: bytes, token: str, *, now: int) -> LinkClaim:
    """The claim, or `LinkInvalid`. Constant-time compare; a malformed token, a bad signature and an
    expired one are the same refusal to the holder."""
    key = _check_secret(secret)
    try:
        version, payload, sig = str(token).split(".")
        if version != _VERSION:
            raise ValueError("version")
        expect = _b64u(hmac.new(key, f"{version}.{payload}".encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig.encode("ascii"), expect.encode("ascii")):
            raise ValueError("signature")
        body = json.loads(_unb64u(payload))
        claim = LinkClaim(book_uuid=str(body["b"]), channel=int(body["c"]), path=normalize_scope(body["p"]),
                          mode=_CODE_MODE[body["m"]], exp=int(body["exp"]), jti=str(body["j"]))
    except Exception as e:  # noqa: BLE001 — every malformed shape is one refusal
        raise LinkInvalid("token rejected") from e
    if claim.exp <= int(now):
        raise LinkInvalid("token expired")
    return claim


# ---- the record ----------------------------------------------------------------------------------------------

def link_path(jti: str) -> str:
    if not _JTI_RE.match(jti or ""):
        raise ValueError("a jti is 16–64 url-safe characters")
    return f"/{LINKS_FOLDER}/{jti[:2]}/{jti}.yobj"


def _iso(unix: int) -> str:
    return datetime.fromtimestamp(int(unix), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unix(iso: str) -> int:
    return int(datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def build_drive_link(*, jti: str, mode: str, book_uuid: str, channel: int, path: str, now: int,
                     ttl_days: int, issued_for: str, issued_by: Optional[str] = None,
                     reason: Optional[str] = None, max_file_bytes: Optional[int] = None,
                     max_total_bytes: Optional[int] = None, preserve_folders: bool = False,
                     issued_by_address: Optional[str] = None, allow_types=None) -> dict:
    """A validated `drive_link` record. `allow_types` (upload links only) limits what the link takes to
    those `drive_types` categories; None takes any file. `now` is unix seconds; `expires_at` is `now + ttl_days`. Ceilings
    may be LOWERED from the defaults, never raised past them (an upload link's ceilings are part of what
    the tenant agreed to host)."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
    if isinstance(ttl_days, bool) or ttl_days not in TTL_DAYS:     # True == 1 is not a lifetime
        raise ValueError(f"a link lives {TTL_DAYS} days, not {ttl_days!r}")
    who = (issued_for or "").strip()
    if not who or len(who) > 320 or any(ord(c) < 32 for c in who):
        raise ValueError("issued_for names who the link is for (an email or a name)")
    scope = normalize_scope(path)
    exp = int(now) + int(ttl_days) * 86400
    rec: dict = {
        "ytype": DRIVE_LINK_YTYPE, "ytype_label": "Drive link", "name": jti,
        "label": f"{mode} link — {scope}",
        "description": f"a {ttl_days}-day {mode} link to {scope} for {who}",
        "uuid": str(uuid5(_LINK_UUID_NAMESPACE, f"{book_uuid}|{jti}")), "graph": [],
        "jti": jti, "mode": mode, "book_uuid": str(book_uuid), "channel": int(channel), "path": scope,
        "issued_at": _iso(now), "expires_at": _iso(exp), "ttl_days": int(ttl_days), "issued_for": who,
        "downloads": 0, "bytes_uploaded": 0, "files_uploaded": 0,
    }
    if mode == SITE:
        rec["site_label"] = new_site_label()
    if preserve_folders:
        if mode != UPLOAD or preserve_folders is not True:
            raise ValueError("preserve_folders is true, and only for an upload link")
        rec["preserve_folders"] = True
    if allow_types is not None:
        if mode != UPLOAD:
            raise ValueError("allow_types is for an upload link")
        rec["allow_types"] = drive_types.normalize_types(allow_types)
    if issued_by:
        rec["issued_by"] = str(issued_by)[:500]
    if issued_by_address is not None:
        if not isinstance(issued_by_address, str) or not _ADDRESS_RE.fullmatch(issued_by_address):
            raise ValueError("issued_by_address is a chain address")
        rec["issued_by_address"] = issued_by_address
    if reason:
        rec["reason"] = str(reason)[:500]
    if mode == UPLOAD:
        for field, given, ceiling in (("max_file_bytes", max_file_bytes, DEFAULT_MAX_FILE_BYTES),
                                      ("max_total_bytes", max_total_bytes, DEFAULT_MAX_TOTAL_BYTES)):
            value = ceiling if given is None else int(given)
            if not 0 < value <= ceiling:
                raise ValueError(f"{field} is between 1 and {ceiling} bytes")
            rec[field] = value
        if rec["max_file_bytes"] > rec["max_total_bytes"]:
            rec["max_file_bytes"] = rec["max_total_bytes"]
    validate_yobj_strict(rec, load=resolver())
    return rec


def expires_unix(record: dict) -> int:
    return _unix(record["expires_at"])


def issued_unix(record: dict) -> int:
    return _unix(record["issued_at"])


def check_record(record: Optional[dict], claim: LinkClaim, *, now: int) -> dict:
    """The record, if it opens: present, a drive_link, agreeing with the token on every field the token
    carries, not revoked, not expired. Otherwise `LinkInvalid` — one refusal, whatever the cause."""
    if not record or record.get("ytype") != DRIVE_LINK_YTYPE:
        raise LinkInvalid("no record")
    try:
        agrees = (record["jti"] == claim.jti and record["mode"] == claim.mode
                  and record["book_uuid"] == claim.book_uuid and int(record["channel"]) == claim.channel
                  and record["path"] == claim.path and expires_unix(record) == claim.exp)
    except (KeyError, TypeError, ValueError):
        agrees = False
    if not agrees:
        raise LinkInvalid("record disagrees with the token")
    if record.get("revoked_at"):
        raise LinkInvalid("revoked")
    if expires_unix(record) <= int(now):
        raise LinkInvalid("expired")
    return record


def check_site(record: Optional[dict], *, now: int) -> dict:
    """A SITE link's record, if its draft may be served now: a drive_link in site mode, not revoked, not
    expired. The host label is the capability (there is no token to agree with); otherwise `LinkInvalid`."""
    if not record or record.get("ytype") != DRIVE_LINK_YTYPE or record.get("mode") != SITE:
        raise LinkInvalid("not a site link")
    if record.get("revoked_at"):
        raise LinkInvalid("revoked")
    try:
        if expires_unix(record) <= int(now):
            raise LinkInvalid("expired")
    except (KeyError, TypeError, ValueError):
        raise LinkInvalid("no expiry")
    return record


def extend(record: dict, *, now: int, ttl_days: int) -> dict:
    """The record with a new expiry, `ttl_days` from now — a NEW dict (an expired link may be extended; a
    revoked one may not). The jti (and a site link's host) stay;
    an upload or read link's token carries its expiry, so the caller mints a new token and the old URL stops
    opening (`check_record` requires them equal). A revoked link is not extended."""
    if isinstance(ttl_days, bool) or ttl_days not in TTL_DAYS:     # True == 1 is not a lifetime
        raise ValueError(f"a link lives {TTL_DAYS} days, not {ttl_days!r}")
    if record.get("revoked_at"):
        raise ValueError("a revoked link is not extended — mint a new one")
    out = dict(record)
    out["expires_at"] = _iso(int(now) + int(ttl_days) * 86400)
    out["ttl_days"] = int(ttl_days)
    validate_yobj_strict(out, load=resolver())
    return out


def check_upload(record: dict, size: int, *, reserved: int = 0) -> None:
    """Refuse an upload of `size` bytes the record's ceilings do not admit. `reserved` is what other
    uploads through the same link have been promised but not yet counted. `LinkRefused` carries the reason
    the holder reads."""
    if record.get("mode") != UPLOAD:
        raise LinkRefused("this link is for reading, not uploading")
    if not isinstance(size, int) or size < 0:
        raise LinkRefused("the file's size is required")
    if size > int(record.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)):
        raise LinkRefused(f"this file is {_human(size)}; a file through this link may be at most "
                          f"{_human(int(record.get('max_file_bytes', DEFAULT_MAX_FILE_BYTES)))}")
    left = int(record.get("max_total_bytes", DEFAULT_MAX_TOTAL_BYTES)) - int(record.get("bytes_uploaded", 0)) \
        - int(reserved)
    if size > left:
        raise LinkRefused(f"this link has {_human(max(0, left))} left; the file is {_human(size)}")


def check_upload_name(record: dict, filename: str) -> Optional["drive_types.FileType"]:
    """The file's type when the record filters types and admits this NAME; None when the record takes any
    file; `LinkRefused` (the holder's reason) when it does not admit it."""
    types = record.get("allow_types")
    if not types:
        return None
    try:
        return drive_types.check_name(filename, types)
    except drive_types.TypeRefused as e:
        raise LinkRefused(str(e))


def check_upload_bytes(record: dict, filename: str, head: bytes, *, size: int, read_range=None) -> None:
    """Refuse (`LinkRefused`) a file whose BYTES are not what its name says, when the record filters types.
    `head`: at least `drive_types.SNIFF_BYTES` from the start (or the whole file)."""
    ft = check_upload_name(record, filename)
    if ft is None:
        return
    try:
        drive_types.check_bytes(ft, head, size=size, read_range=read_range)
    except drive_types.TypeRefused as e:
        raise LinkRefused(str(e))


def record_use(record: dict, *, now: int, bytes_added: int = 0, files_added: int = 0,
               downloads: int = 0) -> dict:
    """The record with its counters advanced — a NEW dict (the caller stages it over the old path)."""
    out = dict(record)
    out["bytes_uploaded"] = int(out.get("bytes_uploaded", 0)) + max(0, int(bytes_added))
    out["files_uploaded"] = int(out.get("files_uploaded", 0)) + max(0, int(files_added))
    out["downloads"] = int(out.get("downloads", 0)) + max(0, int(downloads))
    out["last_used_at"] = _iso(now)
    validate_yobj_strict(out, load=resolver())
    return out


def revoke(record: dict, *, now: int, reason: Optional[str] = None) -> dict:
    out = dict(record)
    if not out.get("revoked_at"):
        out["revoked_at"] = _iso(now)
        if reason:
            out["revoked_reason"] = str(reason)[:500]
    validate_yobj_strict(out, load=resolver())
    return out


def public_view(record: dict) -> dict:
    """What the API's status route returns — the record minus the envelope fields."""
    keep = ("jti", "mode", "site_label", "preserve_folders", "book_uuid", "channel", "path", "issued_at", "expires_at", "ttl_days",
            "issued_for", "issued_by", "issued_by_address", "reason", "revoked_at", "revoked_reason", "max_file_bytes",
            "max_total_bytes", "allow_types", "bytes_uploaded", "files_uploaded", "downloads", "last_used_at")
    return {k: record[k] for k in keep if k in record}


def _human(n: int) -> str:
    n = int(n)
    for unit, size in (("TB", TB), ("GB", GB), ("MB", 10 ** 6), ("KB", 10 ** 3)):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{n} bytes"


def human_bytes(n: int) -> str:
    return _human(n)

