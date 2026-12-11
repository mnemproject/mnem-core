"""The release databook: one `release` record per build, date sharded, holding its files
(docs/release-databook-plan.md, R2).

    /<product>/<channel>/<YYYY-MM>/<DD>/<version>.yobj
      e.g. /reading-room/nightly/2026-11/30/2026.11.30-1.yobj

A data book, so every leaf AND every held blob is attested: :func:`file_build` puts the file's bytes, then stages
the record with those bytes' kuri in `derivative_kuris`, and the caller's ONE push files both in one chain call.
The caller pushes (`wt.push_shallow`): this module never signs a chain write and holds no key of its own.

**THE FILE IS HELD PLAINTEXT** (`archive(public=True)`), in the book's own namespace
(`<book_uuid>/blake3/xx/yy/<hash>`). A download is meant for anyone holding a short-lived signed URL, so sealing
it would only make every download decrypt. It stays in the book's namespace (the deployment-wide `public` one is
for public books) because a remote worktree writes through the media gateway, which has no route into `public`,
and the per-book signed-URL minters already look in the book's namespace. The RECORD is sealed like every leaf:
readers hold a listener seat.

**THE SIGNATURE** covers the record's `signed_fields` (written as :data:`SIGNED_FIELDS`), plus that list itself,
as canonical JSON (:func:`signing_payload`): YIP-0036's "signing payload", release 1.1.0. A record without
`signed_fields` (one filed before it existed) is checked under the YIP's default list, which is
:data:`SIGNED_FIELDS`; the fields added since (`expires_at`, `min_host_version`) are absent from such a record, so
its payload is the one it was signed over. Fields the write gate stamps (`ytype_version`) or the base type carries
(`uuid`, labels) are outside it, so stamping a record never invalidates its signature.

**THE DOMAIN** (YIP-0036 "The signing payload", step 5; "The cutover"): a signature covers
:func:`signing_message`, which is :data:`SIGNING_DOMAIN` (`yettagam-release/v1` + LF) followed by that payload, so
a release signature can never be replayed as some other message the same key signs. This change lands in two
phases. PHASE 1 (now): VERIFIERS accept both forms, a signature over the domained message always, and one over the
bare payload only for a record whose signed `released_at` is strictly before :data:`CUTOVER`. SIGNERS do not change
yet: :func:`build_record` and :func:`file_build` still sign the undomained :func:`signing_payload`. PHASE 2 switches
the signers to :func:`signing_message`, once the updaters already installed accept the domain.

**WHAT AN UPDATER NEEDS** rides inside the signature: `expires_at` (a feed frozen on an old record goes stale),
`min_host_version` (the lowest host that may install the payload in place) and `artifacts[].files_sha256` (the
hash of the payload's unpacked file manifest, e.g. its FILES.json). The signer is the caller's (`sign(payload) -> hex signature`): the nightly holds
the download key in its keychain and this module never sees it. :func:`verify_ed25519` is YIP-0036's verifier: the
caller passes the PINNED publisher key, and :func:`load_record` parses a record refusing a repeated member name.

**THE RELEASE BUCKET** (decision of 2026-12-03): get.mnem.com never reads the deployment's content bucket. The filer
ALSO copies each build's file and its sealed record leaf, byte for byte, into a bucket of their own, named by
content alone: the file at :func:`release_object_key` (`files/<blake3 hex>`) and the sealed record at
:func:`release_record_key` (`records/<blake3 hex>`). The key comes from the kuri, never from a version or a path,
so a name always means the same bytes and a copy is written once (no-overwrite). The record needs no new field:
its `artifacts[].kuri`, `size` and `sha256` already bind the bytes, inside the signature.

**LATEST** is the highest version on a line by :func:`version_key` (`M.N.P` as integers, above every dated
build), found by an index query over the shards newest first (:func:`latest`), with no pointer leaf rewritten
each night. It takes a `list_children(folder)` callable, so the same code runs over the deployment's index
(:func:`index_lister`, with the reader's own signed headers) or over a book's tree (:func:`tree_lister`).
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional
from uuid import UUID, uuid5

RELEASE_YTYPE = "/ytypes/release/"
#: YIP-0036's default signed-field list, in its order. A record carries it as `signed_fields`.
SIGNED_FIELDS = ("product", "channel", "version", "released_at", "kuri", "artifacts", "source_revision",
                 "install_instructions", "publisher", "signature_scheme", "expires_at", "min_host_version")
#: YIP-0036 "The signing payload", step 5: the 20 bytes a signature's message starts with, before the payload.
SIGNING_DOMAIN = b"yettagam-release/v1\n"
#: YIP-0036 "The cutover": a record whose signed `released_at` is strictly before this may still be signed over the
#: bare (undomained) payload; from this instant on, only a signature over :func:`signing_message` verifies.
CUTOVER = datetime(2027, 1, 1, tzinfo=timezone.utc)

_SEGMENT_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")                 # a product or channel folder
_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")         # a version: one path segment
_DATED_RE = re.compile(r"(\d{4})\.(\d{2})\.(\d{2})-([1-9]\d{0,5})")   # 2026.11.30-1: the nightly's shape
_MONTH_RE = re.compile(r"\d{4}-\d{2}")
_DAY_RE = re.compile(r"\d{2}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_HOST_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")  # a host version: "3", "1.2.0"
_NAME_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,127}")           # a file name a downloader saves as
_UUID_NS = UUID("2f7c4b1e-93a8-4d6e-b0c5-71e8a9d3f402")


#: The release bucket's two prefixes (see the module doc, "The release bucket").
RELEASE_FILES_PREFIX = "files/"
RELEASE_RECORDS_PREFIX = "records/"
_KURI_RE = re.compile(r"blake3://([0-9a-f]{64})")


class ReleaseBookError(ValueError):
    """A release that cannot be filed or read as asked: a bad segment, a version whose date disagrees with its
    shard, an artifact without its address."""


def _segment(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _SEGMENT_RE.fullmatch(value):
        raise ReleaseBookError(f"{what} {value!r} is not a folder name (lower-case letters, digits, '-')")
    return value


def _version(value: Any) -> str:
    if not isinstance(value, str) or not _VERSION_RE.fullmatch(value):
        raise ReleaseBookError(f"version {value!r} is not one path segment")
    return value


def _released(released_at: Any, what: str = "released_at") -> datetime:
    """`released_at` (or another date-time field, `what`) as an aware UTC datetime. RFC 3339 with an offset or
    `Z`; a naive time is refused, because the shard is the UTC date and a naive time has none."""
    if not isinstance(released_at, str):
        raise ReleaseBookError(f"{what} is an RFC 3339 date-time string")
    try:
        t = datetime.fromisoformat(released_at.replace("Z", "+00:00"))
    except ValueError as e:
        raise ReleaseBookError(f"{what} {released_at!r} is not RFC 3339") from e
    if t.tzinfo is None:
        raise ReleaseBookError(f"{what} {released_at!r} has no offset; use UTC (`Z`)")
    return t.astimezone(timezone.utc)


def _utc(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def shard(released_at: str) -> tuple:
    """`("YYYY-MM", "DD")`: the UTC date of `released_at`."""
    t = _released(released_at)
    return f"{t.year:04d}-{t.month:02d}", f"{t.day:02d}"


def release_path(product: str, channel: str, version: str, released_at: str) -> str:
    """`/<product>/<channel>/<YYYY-MM>/<DD>/<version>.yobj`. A dated version (`2026.11.30-1`) must name the same
    UTC date as its shard: a build cut at 00:10 UTC under yesterday's version would otherwise be filed where no
    one looks for it."""
    month, day = shard(released_at)
    v = _version(version)
    m = _DATED_RE.fullmatch(v)
    if m and (f"{m[1]}-{m[2]}", m[3]) != (month, day):
        raise ReleaseBookError(f"version {v} names {m[1]}-{m[2]}-{m[3]} but released_at is {month}-{day}")
    return f"/{_segment(product, 'product')}/{_segment(channel, 'channel')}/{month}/{day}/{v}.yobj"


def artifact(*, name: str, kuri: str, data: Optional[bytes] = None, size: Optional[int] = None,
             sha256: Optional[str] = None, media_type: Optional[str] = None,
             platform: Optional[str] = None, files_sha256: Optional[str] = None) -> dict:
    """One `artifacts[]` item. With `data`, `size` and `sha256` are computed from it (and must agree with any
    given). `files_sha256` is the sha256 of the artifact's unpacked file manifest (its FILES.json), for a
    payload a host unpacks into a folder; it is the caller's, since only the builder knows the manifest."""
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise ReleaseBookError(f"artifact name {name!r} is not a plain file name")
    if not isinstance(kuri, str) or not kuri.startswith("blake3://"):
        raise ReleaseBookError(f"artifact {name} has no blake3 kuri")
    if data is not None:
        got_size, got_sha = len(data), hashlib.sha256(data).hexdigest()
        if (size is not None and size != got_size) or (sha256 is not None and sha256 != got_sha):
            raise ReleaseBookError(f"artifact {name}: the given size/sha256 disagree with its bytes")
        size, sha256 = got_size, got_sha
    out: dict = {"name": name, "kuri": kuri}
    if size is not None:
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ReleaseBookError(f"artifact {name}: size is a non-negative integer")
        out["size"] = size
    if sha256 is not None:
        if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
            raise ReleaseBookError(f"artifact {name}: sha256 is 64 lower-case hex digits")
        out["sha256"] = sha256
    if files_sha256 is not None:
        if not isinstance(files_sha256, str) or not _SHA256_RE.fullmatch(files_sha256):
            raise ReleaseBookError(f"artifact {name}: files_sha256 is 64 lower-case hex digits")
        out["files_sha256"] = files_sha256
    for k, v in (("media_type", media_type), ("platform", platform)):
        if v is not None:
            out[k] = v
    return out


def build_record(*, product: str, channel: str, version: str, released_at: str, artifacts: Iterable[dict],
                 kuri: Optional[str] = None, source_revision: Optional[str] = None,
                 install_instructions: Optional[str] = None, publisher: Optional[str] = None,
                 signature_scheme: Optional[str] = None, outcome: Optional[dict] = None,
                 notes: Optional[str] = None, label: Optional[str] = None,
                 description: Optional[str] = None, expires_at: Optional[str] = None,
                 min_host_version: Optional[str] = None) -> dict:
    """A `release` yObj (release 1.1.0's distribution fields) for one build, unsigned. `kuri` defaults to the one
    artifact's kuri; a release with several artifacts names the snapshot root it pins. `uuid` is deterministic
    on product, channel and version, so re-filing the same build supersedes its record.

    `expires_at` (RFC 3339, after `released_at`) is when the record stops being current; `min_host_version` is
    the lowest host version that may install it in place. Both are signed. The record names what its signature
    covers in `signed_fields` (:data:`SIGNED_FIELDS`)."""
    release_path(product, channel, version, released_at)       # every segment and the date, checked once
    released = _released(released_at)
    expires = None
    if expires_at is not None:
        expires = _released(expires_at, "expires_at")
        if expires <= released:
            raise ReleaseBookError(f"expires_at {expires_at} is not after released_at {released_at}")
    if min_host_version is not None and (not isinstance(min_host_version, str)
                                         or not _HOST_VERSION_RE.fullmatch(min_host_version)):
        raise ReleaseBookError(f"min_host_version {min_host_version!r} is not a version string (e.g. \"3\")")
    arts = [dict(a) for a in artifacts]
    if not arts:
        raise ReleaseBookError("a build release holds at least one artifact")
    for a in arts:
        artifact(**a)                                            # each item re-checked, as given
    if kuri is None:
        if len(arts) != 1:
            raise ReleaseBookError("a release with several artifacts names its snapshot kuri")
        kuri = arts[0]["kuri"]
    record: dict = {
        "ytype": RELEASE_YTYPE, "ytype_label": "Release",
        "name": version, "label": label or f"{product} {channel} {version}",
        "description": description or f"{product} {version}, built on the {channel} channel",
        "uuid": str(uuid5(_UUID_NS, f"release:{product}:{channel}:{version}")), "graph": [],
        "version": version, "kuri": kuri, "product": product, "channel": channel,
        "released_at": _utc(released), "artifacts": arts,
    }
    if expires is not None:
        record["expires_at"] = _utc(expires)
    for k, v in (("source_revision", source_revision), ("install_instructions", install_instructions),
                 ("publisher", publisher), ("signature_scheme", signature_scheme), ("outcome", outcome),
                 ("notes", notes), ("min_host_version", min_host_version)):
        if v is not None:
            record[k] = v
    record["signed_fields"] = list(SIGNED_FIELDS)
    return record


def signing_payload(record: dict) -> bytes:
    """The bytes a release signature covers (YIP-0036, "The signing payload"): the fields the record's
    `signed_fields` lists (:data:`SIGNED_FIELDS` when it has none) that the record carries, plus `signed_fields`
    itself when present, as canonical JSON (sorted keys, no whitespace, UTF-8, non-ASCII as itself). A listed
    field the record lacks is left out, not nulled, so a record that predates a field verifies without it.
    Raises ReleaseBookError for a `signed_fields` that is not a list of names."""
    names = record.get("signed_fields", SIGNED_FIELDS)
    if not isinstance(names, (list, tuple)) or not all(isinstance(n, str) for n in names):
        raise ReleaseBookError("signed_fields is a list of field names")
    signed = {k: record[k] for k in names if k in record and k != "signed_fields"}
    if "signed_fields" in record:
        signed["signed_fields"] = record["signed_fields"]
    return json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")



def signing_message(record: dict) -> bytes:
    """What a release signature covers under YIP-0036 ("The signing payload", step 5): :data:`SIGNING_DOMAIN`, then
    :func:`signing_payload`. Verifiers accept it now; signers move to it in phase 2 (see the module docstring).
    Raises ReleaseBookError as :func:`signing_payload` does."""
    return SIGNING_DOMAIN + signing_payload(record)


#: The one form the cutover reads `released_at` in (YIP-0036, "The cutover"): an RFC 3339 date-time in UTC, `Z`.
_CUTOVER_FORM_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z")


def _cut_before_cutover(record: dict) -> bool:
    """True only when the record's `released_at` is a `Z` date-time (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`) strictly
    before :data:`CUTOVER` (YIP-0036, "The cutover"). Any other form (an offset, a date alone, a naive or non-string
    value) counts as absent: False. Never raises."""
    try:
        at = record.get("released_at")
        if not (isinstance(at, str) and _CUTOVER_FORM_RE.fullmatch(at)):
            return False
        return datetime.fromisoformat(at[:-1] + "+00:00") < CUTOVER
    except Exception:                                                # ValueError (e.g. month 13), anything odd
        return False


#: I-JSON's (RFC 7493) safe integer bound: a signed number is an integer within +-(2**53 - 1).
MAX_SAFE_INT = 2 ** 53 - 1
_LOWER_HEX_RE = re.compile(r"(?:[0-9a-f]{2})+")                     # lower-case hex, whole bytes


def _i_json(value: Any) -> bool:
    """True when `value` is I-JSON as YIP-0036 requires of signed values: no floats, integers within
    +-(2**53 - 1), ASCII member names, at every depth (its `validate.py`'s `i_json`). Iterative, so a hostile
    record nested thousands deep is an answer (True or False) and never a RecursionError; a container met twice
    (a cycle, which JSON cannot make) is False."""
    stack, seen = [value], set()
    while stack:
        v = stack.pop()
        if v is None or isinstance(v, (bool, str)):
            continue
        if isinstance(v, float):
            return False
        if isinstance(v, int):
            if not -MAX_SAFE_INT <= v <= MAX_SAFE_INT:
                return False
            continue
        if isinstance(v, (list, dict)):
            if id(v) in seen:
                return False
            seen.add(id(v))
            if isinstance(v, dict):
                if not all(isinstance(k, str) and k.isascii() for k in v):
                    return False
                stack.extend(v.values())
            else:
                stack.extend(v)
            continue
        return False
    return True


def load_record(text: str | bytes) -> dict:
    """Parse a release record's JSON, refusing a repeated member name in ANY object, the record itself included
    (YIP-0036: parsers disagree on which copy wins, so two `expires_at` could be signed as one and enforced as the
    other). Raises ReleaseBookError for a repeat, for JSON that does not parse, or for a top level that is not an
    object."""
    def no_repeats(pairs: list) -> dict:
        seen: set = set()
        for k, _ in pairs:
            if k in seen:
                raise ReleaseBookError(f"repeated member name {k!r}")
            seen.add(k)
        return dict(pairs)
    try:
        record = json.loads(text, object_pairs_hook=no_repeats)
    except ReleaseBookError:
        raise
    except ValueError as e:                                          # JSONDecodeError, bad UTF-8
        raise ReleaseBookError(f"a release record is JSON: {e}") from None
    except RecursionError:
        raise ReleaseBookError("a release record is nested too deeply to read") from None
    if not isinstance(record, dict):
        raise ReleaseBookError("a release record is a JSON object")
    return record


def verify_ed25519(record: dict, public_key_hex: str) -> bool:
    """YIP-0036's verifier ("The signing payload", "Trusting the publisher", "Schemes") for an `ed25519` record.

    `public_key_hex` is the PINNED publisher key, as 64 lower-case hex characters (no `0x`): the key the caller already trusts (an updater's built-in release
    key, the publisher principal's registered key), never one read from the record. True only when, checked in
    this order before the signature:

    - a `signed_fields`, if present, is a list (or tuple) of names holding every name of :data:`SIGNED_FIELDS` and not
      `signature`;
    - `signature_scheme` is `"ed25519"` (a signed record names its scheme; nothing is guessed);
    - the signed values are I-JSON: no floats, integers within +-(2**53 - 1), ASCII member names;
    - `publisher` and `signature` are lower-case hex of whole bytes, and `publisher` IS `public_key_hex` (a
      record naming another publisher fails even when the pinned key signed it);

    and then `signature` is an Ed25519 signature by that key over :func:`signing_message` (the domain, then the
    payload), or, only for a record cut before :data:`CUTOVER` (its signed `released_at` is a `Z` date-time strictly
    earlier; `build_record` always writes that form), over the bare :func:`signing_payload` (YIP-0036, "The cutover"). False on any failure or
    malformed input; never raises. Parse the record with :func:`load_record` so a repeated member name is refused
    too."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(record, dict):
        return False
    if "signed_fields" in record:
        listed = record["signed_fields"]
        if (not isinstance(listed, (list, tuple)) or not all(isinstance(n, str) for n in listed)
                or "signature" in listed or not set(SIGNED_FIELDS) <= set(listed)):
            return False
    if record.get("signature_scheme") != "ed25519":
        return False
    names = record.get("signed_fields", SIGNED_FIELDS)
    if not _i_json({k: record[k] for k in names if k in record}):
        return False
    publisher, signature = record.get("publisher"), record.get("signature")
    if not all(isinstance(v, str) and _LOWER_HEX_RE.fullmatch(v) for v in (publisher, signature)):
        return False
    if publisher != public_key_hex:
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        sig = bytes.fromhex(signature)
        bodies = [signing_message(record)]
        if _cut_before_cutover(record):
            bodies.append(signing_payload(record))
    except (ValueError, TypeError, RecursionError):                  # ReleaseBookError is a ValueError
        return False
    for body in bodies:
        try:
            key.verify(sig, body)
            return True
        except (InvalidSignature, ValueError, TypeError):
            continue
    return False


def release_object_key(kuri: Any, prefix: str = RELEASE_FILES_PREFIX) -> str:
    """`files/<blake3 hex>`: where a build's file is copied in the release bucket, named by its kuri alone. getmnem
    keeps a pinned copy (`getmnem.releases.object_key`). Raises ReleaseBookError for anything not a blake3 kuri."""
    m = _KURI_RE.fullmatch(kuri) if isinstance(kuri, str) else None
    if not m:
        raise ReleaseBookError(f"{kuri!r} is not a blake3://<64 hex> kuri")
    return f"{prefix}{m[1]}"


def release_record_key(leaf_kuri: Any) -> str:
    """`records/<blake3 hex>`: where a release record's SEALED leaf is copied in the release bucket. A reader
    re-hashes the bytes against the index's leaf kuri, then opens them with the book key."""
    return release_object_key(leaf_kuri, RELEASE_RECORDS_PREFIX)


def file_build(wt: Any, data: bytes, *, name: str, product: str, channel: str, version: str, released_at: str,
               recorded_at: Optional[str] = None, media_type: str = "application/zip", platform: str = "any",
               sign: Optional[Callable[[bytes], str]] = None, publisher: Optional[str] = None,
               signature_scheme: Optional[str] = None, files_sha256: Optional[str] = None,
               **fields: Any) -> dict:
    """Hold `data` in the book (plaintext) and stage its release record, ready for ONE push. `wt` is a shallow
    kilai worktree (`content.kilai.KilaiLocal`): its `staged_writes` puts the bytes at origin before anything is
    recorded, and `stage_record` lists them in `derivative_kuris` so the push attests record and file together.

    `sign(payload) -> hex signature` signs :func:`signing_payload`; with it, `publisher` and `signature_scheme`
    are required (they are inside the signed bytes). `files_sha256` (the zip's FILES.json hash) goes on the
    artifact; everything in `fields` (`expires_at`, `min_host_version`, `source_revision`, …) goes to
    :func:`build_record`.

    Returns `{"path", "record", "artifact", "leaf_kuri"}`. Nothing is on chain until the caller pushes. One file is
    :func:`file_build_many` with one entry, byte for byte."""
    out = file_build_many(wt, [{"name": name, "data": data, "media_type": media_type, "platform": platform,
                                "files_sha256": files_sha256}],
                          product=product, channel=channel, version=version, released_at=released_at,
                          recorded_at=recorded_at, sign=sign, publisher=publisher,
                          signature_scheme=signature_scheme, **fields)
    return {"path": out["path"], "record": out["record"], "artifact": out["artifacts"][0],
            "leaf_kuri": out["leaf_kuri"]}


#: The file a release of several artifacts pins as its `kuri`: canonical JSON of each artifact's name, kuri, size
#: and sha256, in the record's order. Held in the book like the artifacts and attested by the same push.
SNAPSHOT_SCHEMA = "mnem-release-snapshot/v1"


def snapshot_manifest(artifacts: Iterable[dict]) -> bytes:
    """The bytes a release of several artifacts pins (:data:`SNAPSHOT_SCHEMA`). Deterministic: the same artifacts
    in the same order give the same bytes, so a re-filed build pins the same snapshot."""
    items = [{"name": a["name"], "kuri": a["kuri"], "size": a["size"], "sha256": a["sha256"]} for a in artifacts]
    return json.dumps({"schema": SNAPSHOT_SCHEMA, "artifacts": items}, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def file_build_many(wt: Any, files: Iterable[dict], *, product: str, channel: str, version: str,
                    released_at: str, recorded_at: Optional[str] = None,
                    sign: Optional[Callable[[bytes], str]] = None, publisher: Optional[str] = None,
                    signature_scheme: Optional[str] = None, **fields: Any) -> dict:
    """Hold several files in the book and stage ONE release record listing them all, ready for ONE push: e.g. a
    build's download zip AND its updater payload. Each entry of `files` is `{"name", "data"}` plus optional
    `media_type` (default `application/zip`), `platform` (default `any`) and `files_sha256`; `artifacts[]` keeps
    that order, so the first file is the one a download link means.

    With one file the record's `kuri` is that file's (as :func:`file_build` always did). With several, it is the kuri
    of :func:`snapshot_manifest`, held in the book beside them; the push attests every file and the manifest with
    the record. Everything is checked before a byte is written: the path, every name (and no name twice), every
    `files_sha256`, and the record's fields.

    Returns `{"path", "record", "artifacts", "snapshot_kuri", "leaf_kuri"}` (`snapshot_kuri` is None for one file)."""
    if sign is not None and (not publisher or not signature_scheme):
        raise ReleaseBookError("a signed release names its publisher and signature_scheme")
    files = [dict(f) for f in files]
    if not files:
        raise ReleaseBookError("a build release holds at least one artifact")
    path = release_path(product, channel, version, released_at)   # refused before a byte is written
    names = []
    for f in files:
        if not isinstance(f.get("data"), (bytes, bytearray)):
            raise ReleaseBookError(f"artifact {f.get('name')!r} has no bytes")
        artifact(name=f.get("name"), kuri="blake3://check", files_sha256=f.get("files_sha256"))   # name, hash
        names.append(f["name"])
    if len(set(names)) != len(names):
        raise ReleaseBookError(f"a release names each artifact once: {names}")
    build_record(product=product, channel=channel, version=version, released_at=released_at,   # and the fields
                 artifacts=[artifact(name=n, kuri="blake3://check") for n in names],
                 kuri="blake3://check" if len(files) > 1 else None, publisher=publisher,
                 signature_scheme=signature_scheme, **fields)
    arts, held = [], []
    with wt.staged_writes() as book:
        for f in files:
            data = bytes(f["data"])
            kuri = book.archiver.archive(data, book.channel_id, key=wt.key, public=True)
            arts.append(artifact(name=f["name"], kuri=kuri, data=data,      # a key given (even None) is kept as
                                 media_type=f["media_type"] if "media_type" in f else "application/zip",
                                 platform=f["platform"] if "platform" in f else "any",   # file_build passed it
                                 files_sha256=f.get("files_sha256")))
            held.append((kuri, len(data)))
        snapshot = None
        if len(arts) > 1:
            manifest = snapshot_manifest(arts)
            snapshot = book.archiver.archive(manifest, book.channel_id, key=wt.key, public=True)
            held.append((snapshot, len(manifest)))
    record = build_record(product=product, channel=channel, version=version, released_at=released_at,
                          artifacts=arts, kuri=snapshot, publisher=publisher, signature_scheme=signature_scheme,
                          **fields)
    if sign is not None:
        record["signature"] = sign(signing_payload(record))
    leaf = wt.stage_record(path, json.dumps(record, sort_keys=True).encode("utf-8"),
                           recorded_at=recorded_at or record["released_at"],
                           derivative_kuris=[k for k, _ in held], derivative_bytes=sum(n for _, n in held))
    return {"path": path, "record": record, "artifacts": arts, "snapshot_kuri": snapshot, "leaf_kuri": leaf}


# ---- reading: latest by index query --------------------------------------------------------------------------

def _base(entry: Any) -> tuple:
    """`(name, is_folder)` of a listing entry: an index row `{"path", "is_folder"}` or a `navigate.Child`, whose
    logical path is its `label` (its `name` is the normalized segment, `2026_11_30_1_yobj`)."""
    path = entry.get("path", "") if isinstance(entry, dict) else entry.label
    folder = entry.get("is_folder") if isinstance(entry, dict) else entry.is_folder
    return str(path or "").rstrip("/").rsplit("/", 1)[-1], bool(folder)


#: The key of a version that is neither `M.N.P` nor dated: below every real version, and never "latest".
UNORDERED = (0, 0, 0, 0, 0)
_SEMVER_RE = re.compile(r"(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})")   # M.N.P, no leading zeros


def version_key(v: Any) -> tuple:
    """THE release ordering, one place for it (getmnem's `releases.version_key` is a pinned copy: its image does
    not ship `content`). Highest first:

    - `M.N.P` (the room updater's versions): `(2, M, N, P, 0)`, each part an integer, so `0.10.0` > `0.9.0`;
    - dated `YYYY.MM.DD-n` (the nightly's earlier shape): `(1, Y, M, D, n)`, below EVERY `M.N.P`;
    - anything else: :data:`UNORDERED`, below both. It is never compared as text, and :func:`latest` skips it."""
    if isinstance(v, str):
        m = _SEMVER_RE.fullmatch(v)
        if m:
            return (2, int(m[1]), int(m[2]), int(m[3]), 0)
        m = _DATED_RE.fullmatch(v)
        if m:
            return (1, int(m[1]), int(m[2]), int(m[3]), int(m[4]))
    return UNORDERED


def latest(list_children: Callable[[str], Iterable[Any]], product: str, channel: str) -> Optional[str]:
    """The path of the HIGHEST release on a line by :func:`version_key`, or None when it has none.

    Walks the line's days newest first. A day's best is its highest version. The walk stops at the first day
    whose best is an `M.N.P` (an `M.N.P` line rises over time, so an older day holds no higher one), and returns
    the best seen so far: a dated build filed on a later day never beats it. While only dated builds are found it
    keeps walking, since an `M.N.P` on an older day outranks them all; a line with no `M.N.P` at all is walked
    once, and its newest dated build is returned. Entries that are not a month, a day or a `<version>.yobj` with
    an orderable version are ignored."""
    line = f"/{_segment(product, 'product')}/{_segment(channel, 'channel')}"
    best: Optional[tuple] = None                                     # (key, path)
    months = sorted((n for n, f in map(_base, list_children(line)) if f and _MONTH_RE.fullmatch(n)), reverse=True)
    for month in months:
        days = sorted((n for n, f in map(_base, list_children(f"{line}/{month}")) if f and _DAY_RE.fullmatch(n)),
                      reverse=True)
        for day in days:
            folder = f"{line}/{month}/{day}"
            versions = [n[:-len(".yobj")] for n, f in map(_base, list_children(folder))
                        if not f and n.endswith(".yobj") and _VERSION_RE.fullmatch(n[:-len(".yobj")])
                        and version_key(n[:-len(".yobj")]) != UNORDERED]
            if not versions:
                continue
            top = max(versions, key=version_key)
            if best is None or version_key(top) > best[0]:
                best = (version_key(top), f"{folder}/{top}.yobj")
            if best[0][0] == 2:
                return best[1]
    return best[1] if best else None


def tree_lister(store: Any, root_kuri: str) -> Callable[[str], list]:
    """`list_children` over a book's tree (a local or cloned store); a folder that is not there lists empty."""
    from .navigate import NotInTree, list_folder

    def ls(folder: str) -> list:
        try:
            return list_folder(store, root_kuri, folder)
        except (NotInTree, KeyError, ValueError):
            return []
    return ls


#: The most index pages one folder listing follows (getmnem's releases.py has the same bound).
MAX_LIST_PAGES = 1000

def index_lister(get_json: Callable[[str], Optional[dict]], book_uuid: str, *,
                 page: int = 200) -> Callable[[str], list]:
    """`list_children` over the deployment index's `/books/{uuid}/list`, following `next_cursor`. `get_json(path)`
    is the reader's own GET (it adds the listener's signed headers) and returns the decoded body, or None for a
    folder that is not there."""
    from urllib.parse import quote

    def ls(folder: str) -> list:
        out: list = []
        cursor: Optional[str] = None
        for _ in range(MAX_LIST_PAGES):                  # a bound: never loop on an index that repeats a cursor
            q = f"/books/{quote(book_uuid, safe='')}/list?folder={quote(folder, safe='/')}&limit={int(page)}"
            if cursor:
                q += f"&cursor={quote(cursor, safe='')}"
            body = get_json(q)
            if not body:
                return out
            out.extend(body.get("entries") or [])
            nxt = body.get("next_cursor")
            if not nxt or nxt == cursor:
                return out
            cursor = nxt
        raise RuntimeError(f"listing {folder} did not end after {MAX_LIST_PAGES} pages")
    return ls
