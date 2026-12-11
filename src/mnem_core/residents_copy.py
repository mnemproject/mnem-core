"""The copy and the accept back — what an actant's OWN reading room signs and sends.

The room is never given the portal's bearer. Each call is signed by the assigner's own identity under the request
signing scheme of `content.reqauth` (the chain key delegates an ephemeral device key; the device key signs each
request), and the signed token is BOUND to the exact body the way `app_runtime.gate.r3_authenticator` binds an
intent: `token.kuri` is `<scope>` + sha256 hex of the body's canonical JSON, and `token.book` is the concierge
service's
AUDIENCE (the tenant's directory book), so

  - a token signed for one body cannot carry another (the concierge service recomputes the digest and compare);
  - a token minted for any other route — an index read (`kuri` = a blake3 kuri), a batch, a book grant — has no
    `residents-…:` scope and is refused;
  - a token for one tenant's concierge service is refused by another's (the audience);
  - an assign token is never an accept token (two scopes).

One module for both sides: the room builds the envelope with `signed_envelope`, the concierge service checks
the body with
`check_assign` / `check_subject`, so the canonical form and the walls are written once.

THE SUBJECT (the copy): only the files a subtitle review needs leave the room — roles `video` and `subtitles` (the
bookmark's own `content[]` roles; a walled vocabulary), each DECLARED with the IPFS CID the bookmark recorded and its
size. The bytes then travel as a RESUMABLE upload: one signed request per chunk (at most `CHUNK_BYTES`, well under a
Cloud Run request), each bound to `(job_id, name, offset, sha256 of the chunk)` under its own scope and nonce. The
concierge service keeps the chunks aside, recompute the WHOLE file's CID while streaming them back (`content.ipfs_cid.CidHasher`),
and seal a file only once every file of the copy is complete and verified.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Callable, Optional

from . import project_folder as pf
from . import residents_jobs as rj

ASSIGN_SCOPE = "residents-assign:"
ACCEPT_SCOPE = "residents-accept:"
UPLOAD_SCOPE = "residents-upload:"
SCOPES: tuple = (ASSIGN_SCOPE, ACCEPT_SCOPE, UPLOAD_SCOPE)

#: the bookmark `content[]` roles a copy may carry → the job record's file role. The WALL: anything else stays home.
COPY_ROLES: dict = {"video": "media", "subtitles": "subtitle"}
MAX_FILES = 8
MAX_FILE_BYTES = 8 * 1024 ** 3
MAX_TOTAL_BYTES = 16 * 1024 ** 3
#: one chunk request's bytes — far under a Cloud Run request (32 MiB). Every chunk but a file's last is a whole multiple
#: of the CID's 256 KiB leaf, so the concierge service fingerprints each chunk as it arrives and never re-read
#: a file to check it.
CHUNK_BYTES = 8 * 1024 * 1024
LEAF_BYTES = 256 * 1024
#: a signed JSON request (assign, accept, a read): small, refused before parsing when larger
MAX_JSON_BYTES = 256 * 1024
#: how long an unfinished upload lives; a COMPLETE copy waiting for its set's book lives HOLD_SECONDS
UPLOAD_SECONDS = 24 * 3600
HOLD_SECONDS = 14 * 24 * 3600
#: how long a signed request is fresh; the concierge service keeps each nonce for twice that, then drop it
MAX_AGE_SECONDS = 300
NONCE_SECONDS = 2 * MAX_AGE_SECONDS
DELEGATION_TTL_SECONDS = 600

_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}")
_CID = re.compile(r"b[a-z2-7]{20,200}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
SUBJECT_FOLDER = "subject"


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


def signed_envelope(requester: str, chain_sign: Callable[[bytes], str], audience: str, scope: str, body: dict, *,
                    now: int, nonce: str, ttl_seconds: int = DELEGATION_TTL_SECONDS, device=None) -> dict:
    """Client side (the reading room): `{token, delegation, body}` — a fresh device key, a chain-key delegation
    for it (`chain_sign` is the room's signing seam; the key never leaves it), and a device-signed token whose
    `kuri` binds `body` under `scope` and whose `book` is the concierge service's `audience`."""
    from .reqauth import device_pub_hex, make_delegation, new_device_key, sign_request
    device = device or new_device_key()
    delegation = make_delegation(requester, device_pub_hex(device), now + ttl_seconds, chain_sign=chain_sign)
    tok = sign_request(device, audience, scoped(scope, body), now, check_nonce(nonce))
    return {"token": {"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                      "signature": tok.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature},
            "body": body}


def credential(env: Any) -> tuple:
    """`(RequestToken, Delegation)` from an envelope's `token` and `delegation` — ValueError on any malformation."""
    from .reqauth import Delegation, RequestToken
    if not isinstance(env, dict):
        raise ValueError("the request is a JSON object")
    t, d = env.get("token"), env.get("delegation")
    if not isinstance(t, dict) or set(t) != {"book", "kuri", "ts", "nonce", "signature"}:
        raise ValueError("token is {book, kuri, ts, nonce, signature}")
    if not isinstance(d, dict) or set(d) != {"address", "device_pub", "expiry", "signature"}:
        raise ValueError("delegation is {address, device_pub, expiry, signature}")
    for k in ("book", "kuri", "nonce", "signature"):
        if not isinstance(t[k], str) or len(t[k]) > 512:
            raise ValueError(f"token.{k} is text")
    for k in ("address", "device_pub", "signature"):
        if not isinstance(d[k], str) or len(d[k]) > 512:
            raise ValueError(f"delegation.{k} is text")
    for k, v in (("token.ts", t["ts"]), ("delegation.expiry", d["expiry"])):
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(f"{k} is an integer")
    check_nonce(t["nonce"])
    return (RequestToken(book=t["book"], kuri=t["kuri"], ts=t["ts"], nonce=t["nonce"], signature=t["signature"]),
            Delegation(address=d["address"], device_pub=d["device_pub"], expiry=d["expiry"],
                       signature=d["signature"]))


# ---- the subject ------------------------------------------------------------------------------------------------

def check_subject(v: Any, *, title: Optional[str] = None) -> tuple:
    """`(job_subject, files)`: the job record's subject (names, roles mapped, the DECLARED cids) and the files the room
    will upload (`[{name, role, cid, size, lang?}]`). ValueError for a role outside the wall, a size over its cap or a
    total over its cap, a repeated name, or a malformed CID."""
    pf.known_keys(v, ("source_book", "source_path", "title", "files"), "subject")
    raw = v.get("files")
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_FILES:
        raise ValueError(f"subject.files holds 1–{MAX_FILES} files")
    files, total, seen = [], 0, set()
    for f in raw:
        pf.known_keys(f, ("name", "role", "lang", "cid", "size"), "a subject file")
        name = rj._file_name(f.get("name"), "a subject file's name")
        if name in seen:
            raise ValueError(f"subject.files repeats {name!r}")
        seen.add(name)
        role = f.get("role")
        if role not in COPY_ROLES:
            raise ValueError(f"a copied file's role is one of {sorted(COPY_ROLES)} — {role!r} stays in the room")
        cid = f.get("cid")
        if not isinstance(cid, str) or not _CID.fullmatch(cid):
            raise ValueError(f"{name}: cid is the IPFS CIDv1 (base32) the bookmark recorded")
        size = pf.integer(f.get("size"), f"{name}: size", lo=1, hi=MAX_FILE_BYTES)      # an empty file is no copy
        total += size
        if total > MAX_TOTAL_BYTES:
            raise ValueError(f"the copy is larger than {MAX_TOTAL_BYTES} bytes in all")
        row = {"name": name, "role": role, "cid": cid, "size": size}
        if f.get("lang") is not None:
            row["lang"] = rj._lang(f["lang"], f"{name}: lang")
        files.append(row)
    if not any(x["role"] == "video" for x in files):
        raise ValueError("a review copy carries its video")
    subject = rj._subject({"source_book": v.get("source_book"), "source_path": v.get("source_path"),
                           "title": v.get("title") or title,
                           "files": [{"name": x["name"], "role": COPY_ROLES[x["role"]], "cid": x["cid"]}
                                     for x in files]})
    return subject, files


def check_assign(body: Any) -> dict:
    """The assign body's shape: `{request_id, job: {kind, title, instructions, due, assignees, reviewers},
    subject: {…, files: [{name, role, lang?, cid, size}]}}` → the parts, the subject checked."""
    pf.known_keys(body, ("request_id", "job", "subject"), "the assign body")
    job = body.get("job")
    pf.known_keys(job, ("kind", "title", "instructions", "due", "assignees", "reviewers"), "job")
    request_id = pf.canonical_uuid(body.get("request_id"), "request_id")
    subject, files = check_subject(body.get("subject"), title=job.get("title"))
    return {"request_id": request_id, "kind": job.get("kind"), "instructions": job.get("instructions") or "",
            "due": job.get("due"), "assignees": job.get("assignees"), "reviewers": job.get("reviewers"),
            "subject": subject, "files": files}


def chunk_body(job_id: str, name: str, offset: int, data: bytes) -> dict:
    """What one chunk's signature binds: the job, the file, where the chunk starts, and the chunk's sha256."""
    return {"job_id": job_id, "name": name, "offset": int(offset), "sha256": hashlib.sha256(data).hexdigest()}


def check_chunk_body(body: Any, *, job_id: str, name: str, data: bytes) -> int:
    """The chunk's signed body against what arrived: the same job and name as the URL, the sha256 of THESE bytes.
    Returns the offset; ValueError otherwise."""
    pf.known_keys(body, ("job_id", "name", "offset", "sha256"), "the chunk body")
    if body.get("job_id") != job_id or body.get("name") != name:
        raise ValueError("the chunk is signed for another job or file")
    sha = body.get("sha256")
    if not isinstance(sha, str) or not _SHA256.fullmatch(sha) or sha != hashlib.sha256(data).hexdigest():
        raise ValueError("the chunk's bytes are not the ones signed")
    return pf.integer(body.get("offset"), "offset", lo=0, hi=MAX_FILE_BYTES)


def subject_path(job: dict, name: str) -> str:
    """Where a copied file is sealed in the set's work book: `/jobs/<YYYY-MM>/<job_id>/subject/<name>`."""
    return f"{rj.job_folder(job)}/{SUBJECT_FOLDER}/{rj._file_name(name, 'name')}"


def submission_file_path(job: dict, n: int, name: str) -> str:
    """Where round n's hand-in file sits in the work book (plan R5b): `/jobs/<YYYY-MM>/<job_id>/<n>/files/<name>` — a
    `files/` subfolder, so no upload can stand in for the round's `submission.yobj` or a `review-*.yobj`."""
    return (f"{rj.job_folder(job)}/{pf.integer(n, 'n', lo=1, hi=rj.MAX_SUBMISSIONS)}/files/"
            f"{rj._file_name(name, 'name')}")


# ---- the hand-in ------------------------------------------------------------------------------------------
# The portal uploads a round's edited subtitle files one at a time (`POST /residents/jobs/<id>/files`); the
# concierge service
# compute each file's CID from the bytes, write it to `submission_file_path(job, n, name)` (n = the round the next
# submission will take) and keep a record of the CIDs THEY wrote for (job, round). A submission may cite only those.

#: one hand-in file: a subtitle track (a feature film's `.vtt` is a few hundred KB)
HANDIN_FILE_BYTES = 2 * 1024 * 1024
#: all the files of one round together (re-uploading a name REPLACES it, so it counts once)
HANDIN_ROUND_BYTES = 8 * 1024 * 1024
#: the JSON request that carries one file (base64 + the attribution): refused before parsing when larger
HANDIN_JSON_BYTES = HANDIN_FILE_BYTES * 4 // 3 + 8 * 1024
HANDIN_SUFFIX = ".vtt"
#: the record names a round's files may never take, whatever their suffix (the round's own records live beside
#: `files/`; the wall is belt and braces with the `files/` subfolder)
_RESERVED = re.compile(r"(?:submission|review-.*)\.yobj", re.IGNORECASE | re.DOTALL)


def check_handin_name(v: Any, subject_names: Any = None) -> str:
    """A hand-in file's name: one plain file name (R4's `rj._file_name` rule — any script, so a Tamil name is a name)
    ending `.vtt` — never a path (`/`, `\\`, `..`), NUL or another control character, never a round's record
    (`submission.yobj`, `review-*.yobj`), and text that is UTF-8 (no lone surrogate). With `subject_names`, it must
    ALSO be exactly one of them (the job's subject subtitle files). ValueError otherwise."""
    if not isinstance(v, str) or not v:
        raise ValueError("name is the file's name")
    if "/" in v or "\\" in v or ".." in v or re.search(r"[\x00-\x1f\x7f]", v):
        raise ValueError("name is a file name, not a path")
    try:
        v.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("name is text") from None
    if _RESERVED.fullmatch(v):
        raise ValueError(f"{v!r} is a round's own record, never a hand-in")
    if not v.endswith(HANDIN_SUFFIX) or len(v) <= len(HANDIN_SUFFIX):
        raise ValueError("a hand-in is a .vtt subtitle file")
    name = rj._file_name(v, "name")
    if subject_names is not None and name not in subject_names:
        raise ValueError("a hand-in is one of the job's subtitle files, by its exact name")
    return name


def check_handin_bytes(data: Any) -> bytes:
    """The bytes of one hand-in: non-empty, at most HANDIN_FILE_BYTES, UTF-8 text that begins `WEBVTT` (a BOM
    allowed). ValueError otherwise."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("the file is empty")
    if len(data) > HANDIN_FILE_BYTES:
        raise ValueError(f"a hand-in file is at most {HANDIN_FILE_BYTES} bytes")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("a .vtt file is UTF-8 text") from None
    if not text.lstrip("\ufeff").startswith("WEBVTT"):
        raise ValueError("a .vtt file begins with WEBVTT")
    return bytes(data)
