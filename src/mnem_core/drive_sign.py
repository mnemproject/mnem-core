"""A drive link asked for by a WRITER of the book, signed with their own key — no API bearer.

`POST /links` on the drive takes the tenant's API bearer: the concierge holds it, a person never does. This is
the second lane. A writer's own reading room signs the ask under the request scheme of `content.reqauth` (the
chain key delegates a short-lived device key; the device key signs each request), the way a residents assign is
signed (`content.residents_copy`). The signed token is BOUND:

  - `token.book` is the TARGET BOOK's uuid, and the body names the same book — a token for one book carries no
    ask about another;
  - `token.kuri` is `<scope>` + sha256 hex of the body's canonical JSON — a token signed for one body cannot
    carry another, and a mint token is never a revoke token (three scopes, none shared with any other route);
  - the body names the DRIVE it is for (its public base) — an ask for one tenant's drive opens nothing on
    another's.

The drive then checks the CHAIN: the signer must be an actant (a writer) on the book's channel.

REPLAY. A minted link's `jti` is DERIVED from the signer and the token's nonce (`jti_for`), and a link's record
lives at a path made from its jti. So an envelope presented again names a record that is already in the book,
and the ask is refused — the spent nonce is the link's own record: durable across restarts, with no store of its
own. The drive reads then writes under its own lock, which is whole because the drive runs as ONE instance; a
second instance racing the very same envelope is not excluded by this (a create-only write in kilai would close
it). Listing is a read and revoking is idempotent; neither needs more than the freshness window.

THE DELEGATION IS SHORT. `content.reqauth`'s delegation names no purpose, so the drive refuses one that lives
longer than this lane's own (`DELEGATION_TTL_SECONDS`, plus the freshness window): a long-lived delegation a
person signed for some other client is not a licence to mint links.

One module for both sides: the room builds the envelope with `signed_envelope`, the drive checks the body with
`check_mint` / `check_list` / `check_revoke`, so the canonical form and the walls are written once.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Callable, Optional

from . import drive_link as dl
from . import drive_types

MINT_SCOPE = "mnembyte-link:mint:"
LIST_SCOPE = "mnembyte-link:list:"
REVOKE_SCOPE = "mnembyte-link:revoke:"
#: held files (the drive's security scan): a writer of the book lists them, and releases or discards one
HELD_LIST_SCOPE = "mnembyte-link:held-list:"
HELD_DECIDE_SCOPE = "mnembyte-link:held-decide:"
#: a writer asks the drive to scan one folder again now, and reads how that is going
SCAN_SCOPE = "mnembyte-link:scan:"
SCOPES: tuple = (MINT_SCOPE, LIST_SCOPE, REVOKE_SCOPE, HELD_LIST_SCOPE, HELD_DECIDE_SCOPE, SCAN_SCOPE)
RELEASE, DISCARD = "release", "discard"

#: the modes a writer may ask for. A site link is a publication, and stays with the bearer.
MODES: tuple = (dl.UPLOAD, dl.READ)
#: what the signed lane writes into `issued_by` — the verified signer is `issued_by_address`
ISSUED_BY = "room"
#: how long a signed request is fresh, and how long the chain key's delegation of the device key lives
MAX_AGE_SECONDS = 300
DELEGATION_TTL_SECONDS = 600
#: a signed JSON request is small: refused before parsing when larger
MAX_JSON_BYTES = 64 * 1024
MAX_HEADER_BYTES = 8192
#: links one signer may make in one book in an hour (counted from the book's own records)
LINKS_PER_SIGNER_PER_HOUR = 10
#: the header a signed READ carries its envelope in (url-safe base64 of the envelope JSON, padding stripped)
HEADER = "X-Mnem-Signed"

_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}")
_JTI_DOMAIN = b"mnembyte-link-jti:"
_MINT_KEYS = ("drive", "book", "channel", "mode", "path", "for", "ttl_days", "reason", "max_file_bytes",
              "max_total_bytes", "preserve_folders", "allow_types")
_MINT_REQUIRED = ("drive", "book", "channel", "mode", "path", "for", "ttl_days")
_LIST_KEYS = ("drive", "book", "channel", "path")
_REVOKE_KEYS = ("drive", "book", "channel", "jti", "reason")
_DECIDE_KEYS = ("drive", "book", "channel", "path", "held_object", "action")
_HELD_OBJECT = re.compile(r"held/[A-Za-z0-9_-]{1,64}/[A-Za-z0-9_-]{1,64}")


def canonical(body: Any) -> bytes:
    from .tree import canonical_json
    return canonical_json(body).encode("utf-8")


def body_digest(body: Any) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()


def scoped(scope: str, body: Any) -> str:
    """What `token.kuri` must be for `body` under `scope`."""
    if scope not in SCOPES:
        raise ValueError(f"scope is one of {list(SCOPES)}")
    return scope + body_digest(body)


def check_nonce(v: Any) -> str:
    if not isinstance(v, str) or not _NONCE.fullmatch(v):
        raise ValueError("nonce is 16–128 url-safe characters")
    return v


def jti_for(address: str, nonce: str) -> str:
    """The jti of the link a signed mint makes: 22 url-safe characters (132 bits) of
    sha256(domain | signer | nonce). The same envelope always names the same record — that is the replay wall."""
    raw = hashlib.sha256(_JTI_DOMAIN + str(address).encode("utf-8") + b":" + check_nonce(nonce).encode("ascii"))
    return base64.urlsafe_b64encode(raw.digest()).decode("ascii")[:22]


# ---- the client side (the reading room) ------------------------------------------------------------------------

def signed_envelope(requester: str, chain_sign: Callable[[bytes], str], scope: str, body: dict, *, now: int,
                    nonce: str, ttl_seconds: int = DELEGATION_TTL_SECONDS, device=None) -> dict:
    """`{token, delegation, body}`: a fresh device key, a chain-key delegation for it (`chain_sign` is the room's
    signing seam; the key never leaves it), and a device-signed token whose `book` is `body["book"]` and whose
    `kuri` binds `body` under `scope`."""
    from .reqauth import device_pub_hex, make_delegation, new_device_key, sign_request
    book = body.get("book") if isinstance(body, dict) else None
    if not isinstance(book, str) or not book:
        raise ValueError("the body names the book")
    device = device or new_device_key()
    delegation = make_delegation(requester, device_pub_hex(device), now + ttl_seconds, chain_sign=chain_sign)
    tok = sign_request(device, book, scoped(scope, body), now, check_nonce(nonce))
    return {"token": {"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                      "signature": tok.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature},
            "body": body}


def to_header(env: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(env, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode()


def from_header(text: Any) -> Any:
    """The envelope a header carries — ValueError when it is absent, too large or not JSON."""
    if not isinstance(text, str) or not text or len(text) > MAX_HEADER_BYTES:
        raise ValueError("no signed request")
    try:
        return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except Exception:  # noqa: BLE001
        raise ValueError("no signed request")


def mint_body(*, drive: str, book: str, channel: int, mode: str, path: str, who: str, ttl_days: int,
              reason: Optional[str] = None, allow_types=None) -> dict:
    """`allow_types`: the upload link takes only these `drive_types` categories (None: any file). A drive
    from before the filter refuses the field (`unknown field(s)`), so a filter is never silently dropped."""
    body = {"drive": drive, "book": book, "channel": int(channel), "mode": mode, "path": path, "for": who,
            "ttl_days": ttl_days}
    if reason:
        body["reason"] = reason
    if allow_types is not None:
        body["allow_types"] = allow_types
    return check_mint(body)


def list_body(*, drive: str, book: str, channel: int, path: str = "/") -> dict:
    return check_list({"drive": drive, "book": book, "channel": int(channel), "path": path})


def revoke_body(*, drive: str, book: str, channel: int, jti: str, reason: Optional[str] = None) -> dict:
    body = {"drive": drive, "book": book, "channel": int(channel), "jti": jti}
    if reason:
        body["reason"] = reason
    return check_revoke(body)


def held_list_body(*, drive: str, book: str, channel: int, path: str = "/") -> dict:
    """The held files at or under one folder — the same body as a link list, under its own scope."""
    return check_list({"drive": drive, "book": book, "channel": int(channel), "path": path})


def scan_body(*, drive: str, book: str, channel: int, path: str = "/") -> dict:
    """Scan one folder (or the whole book) again now — the same body as a list, under its own scope."""
    return check_list({"drive": drive, "book": book, "channel": int(channel), "path": path})


def decide_body(*, drive: str, book: str, channel: int, path: str, held_object: str, action: str) -> dict:
    """Release or discard ONE held file. It names the file AND the quarantined object, so a signature made
    about one held upload can never decide another that later took the same name."""
    return check_decide({"drive": drive, "book": book, "channel": int(channel), "path": path,
                         "held_object": held_object, "action": action})


# ---- the server side (the drive) ---------------------------------------------------------------------------------

def credential(env: Any) -> tuple:
    """`(RequestToken, Delegation, body)` from an envelope — ValueError on any malformation or extra key."""
    from .residents_copy import credential as _credential
    if not isinstance(env, dict) or set(env) != {"token", "delegation", "body"}:
        raise ValueError("the request is {token, delegation, body}")
    tok, deleg = _credential(env)
    if not isinstance(env["body"], dict):
        raise ValueError("body is an object")
    return tok, deleg, env["body"]


def _coords(body: Any, keys: tuple, required: tuple) -> dict:
    if not isinstance(body, dict):
        raise ValueError("body is an object")
    extra = sorted(set(body) - set(keys))
    if extra:
        raise ValueError(f"unknown field(s): {', '.join(extra)}")
    missing = [k for k in required if k not in body]
    if missing:
        raise ValueError(f"missing field(s): {', '.join(missing)}")
    for k in ("drive", "book"):
        if not isinstance(body[k], str) or not body[k] or len(body[k]) > 512:
            raise ValueError(f"{k} is text")
    ch = body["channel"]
    if isinstance(ch, bool) or not isinstance(ch, int) or ch <= 0:
        raise ValueError("channel is a positive integer")
    return body


def check_mint(body: Any) -> dict:
    """A mint body, walled: known keys only, a mode a writer may ask for, a lifetime the drive offers. The path,
    who it is for and the ceilings are checked where every link's are (`drive_link.build_drive_link`)."""
    b = _coords(body, _MINT_KEYS, _MINT_REQUIRED)
    if b["mode"] not in MODES:
        raise ValueError(f"mode is one of {list(MODES)}")
    if isinstance(b["ttl_days"], bool) or b["ttl_days"] not in dl.TTL_DAYS:
        raise ValueError(f"a link lives {dl.TTL_DAYS} days")
    if not isinstance(b["path"], str) or not isinstance(b["for"], str):
        raise ValueError("path and for are text")
    dl.normalize_scope(b["path"])
    if "allow_types" in b:
        if b["mode"] != dl.UPLOAD:
            raise ValueError("allow_types is for an upload link")
        drive_types.normalize_types(b["allow_types"])         # checked, not rewritten: the body is signed
    return b


def check_list(body: Any) -> dict:
    """A list body: `path` is a folder of the book, or `/` for the whole book."""
    b = _coords(body, _LIST_KEYS, _LIST_KEYS)
    if not isinstance(b["path"], str):
        raise ValueError("path is text")
    if b["path"].strip() not in ("", "/"):
        dl.normalize_scope(b["path"])
    return b


def list_scope(body: dict) -> Optional[str]:
    """The folder a checked list body asks about — None for the whole book."""
    return None if body["path"].strip() in ("", "/") else dl.normalize_scope(body["path"])


def check_revoke(body: Any) -> dict:
    b = _coords(body, _REVOKE_KEYS, ("drive", "book", "channel", "jti"))
    if not isinstance(b["jti"], str):
        raise ValueError("jti is text")
    dl.link_path(b["jti"])
    if "reason" in b and not isinstance(b["reason"], str):
        raise ValueError("reason is text")
    return b


def check_decide(body: Any) -> dict:
    b = _coords(body, _DECIDE_KEYS, _DECIDE_KEYS)
    if b["action"] not in (RELEASE, DISCARD):
        raise ValueError(f"action is {RELEASE} or {DISCARD}")
    p = b["path"]
    segs = p.split("/")[1:] if isinstance(p, str) else []
    if not isinstance(p, str) or not p.startswith("/") or not segs or len(p) > 1024 or \
            any(not seg or seg.startswith(".") for seg in segs) or any(ord(c) < 32 for c in p):
        # exactly as the record spells it: no empty, hidden or '..' segment, no control character — the drive
        # also refuses any path that is not the record's own, byte for byte
        raise ValueError("path is a file's path in the book")
    if not isinstance(b["held_object"], str) or not _HELD_OBJECT.fullmatch(b["held_object"]):
        raise ValueError("held_object is the quarantined draft (held/<jti>/<id>)")
    return b


def is_live(record: dict, *, now: int) -> bool:
    """Does this link still open something? Not revoked, not expired."""
    try:
        return not record.get("revoked_at") and dl.expires_unix(record) > int(now)
    except (KeyError, ValueError, TypeError):
        return False


def made_within(records: list, address: str, *, now: int, seconds: int = 3600) -> int:
    """How many of `records` this signer made in the last `seconds` — the rate wall's count. A revoked link
    still counts: revoking is not a way to mint more."""
    n = 0
    for r in records:
        if r.get("issued_by_address") != address:
            continue
        try:
            if dl.issued_unix(r) > int(now) - seconds:
                n += 1
        except (KeyError, ValueError, TypeError):
            continue          # an undated record is not the drive's (it always dates one): a writer who plants
    return n                  # such records in someone's name must not lock that person out
