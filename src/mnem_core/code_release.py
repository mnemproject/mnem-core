"""A CODE RELEASE — the tree a product ships, its version, its manifest, its zip, and the signed `latest.json`.

docs/code-distribution-build-plan.md D2–D4. mnem-archivist and mnem-reading-room are private code that every
chain carries in its own code channels and that an operator installs from a link. One release is one tree:

    the product's TRACKED files at one commit of origin/main (`git ls-files`, exactly what kilai `import-dir`
    files into a codebook), minus the four Anthropic skills whose licence forbids redistribution, plus two
    files the release writes and `git add`s in the temporary worktree:

    VERSION.json    {product, version, git_sha, released_at, data_schema, notes[, requires]}
    MANIFEST.json   {product, version, files: [{path, mode, blake3}]} — every file of the tree but itself

The same tree goes to every chain's codebook and into ONE zip. The zip never changes once uploaded; the
chains' root kuris live only in `latest.json`, which the publisher signs and re-signs as chains are added:

    latest.json     {product, version, sha256, kuri, size, roots: {<deployment>: <root kuri>}, released_at,
                     notes, publisher, signature}

THE CHAIN'S OWN PROOF of the bytes is an ARIKURI: each push files the zip's kuri (`release_kuri`, the blake3 of
the zip, which a keyless machine CAN compute) on that chain's code channel. The updater recomputes it from
the download and refuses unless public chain state holds that arikuri on the channel the deployment
advertises. That check is independent of the signature below; the updater requires both.

THE SIGNATURE proves who published `latest.json` (the codebook's ROOT only signals that a release landed: a
keyless reader cannot recompute a sealed tree's root). It is sr25519 by the publisher over `SIGNING_DOMAIN + canonical_bytes(the
other fields)` — sorted keys, compact separators, UTF-8. The domain prefix keeps a release signature from
ever being a valid signature over anything else the same key signs (index pushes, chain payloads).

PURE apart from reading the files it is handed: no git, no network, no clock. `ops/release-code.py` drives
git, the codebook push and the bucket; `ops/mnem-update.py` verifies with the same functions it was signed
with, so the two sides cannot drift apart.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import zipfile
import zlib
from datetime import date
from typing import Callable, Iterable, Mapping, Optional

#: The OPERATOR-INSTALLABLE products: what `release-code.py`, `mnem-update` and get.mnem.com release, install
#: and update. Closed on purpose — `check_product`, `build_latest` and `verify_latest` hold to it.
PRODUCTS = ("mnem-archivist", "mnem-reading-room")

#: Every product a tenant CODE BOOK carries (fix (o): the tenant's system code on its own chain), with the
#: LICENCE POLICY each release is held to. A superset of `PRODUCTS`; the extra two are pushed into a tenant's
#: code books by the provisioner (`content.code_push.push_tree`) and are never installed by an operator.
#:   proprietary — a top-level `LICENSE` reserving all rights, holder named (`check_license`)
#:   upstream    — someone else's open-source tree (Metarium is a polkadot-sdk fork): a top-level licence
#:                 file must be PRESENT; its text is not rights-checked
CODEBOOK_PRODUCTS = {
    "mnem-archivist": "proprietary",
    "mnem-reading-room": "proprietary",
    "mnem-cloud": "proprietary",
    "mnem-chain": "upstream",
}

VERSION_NAME = "VERSION.json"
MANIFEST_NAME = "MANIFEST.json"
LICENSE_NAME = "LICENSE"
LICENSE_PLACEHOLDER = "<HOLDER>"

#: The four Anthropic skills whose LICENSE forbids distribution. The release removes them from the temporary
#: worktree's index, so neither a codebook nor a zip ever carries them (`third_party/` keeps the rest).
EXCLUDED_DIRS = tuple(f"third_party/anthropic-skills/skills/{s}/" for s in ("docx", "pdf", "pptx", "xlsx"))

SIGNING_DOMAIN = b"mnem-code-release/v1\n"
LATEST_FIELDS = ("product", "version", "sha256", "kuri", "size", "roots", "released_at", "notes", "publisher")
MAX_NOTES = 20

_VERSION_RE = re.compile(r"^(\d{4})\.(\d{2})\.(\d{2})-([1-9]\d{0,5})$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_MODES = (0o644, 0o755)
#: Every zip entry carries this timestamp, so the same tree always zips to the same bytes.
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)


class ReleaseError(ValueError):
    """A release, a manifest or a `latest.json` that must not be shipped or installed. The message says why."""


# ---- the version: M.N.P (or the earlier YYYY.MM.DD-<n>), compared as a key, never as text ---------------------

#: `M.N.P`, each part an integer with no leading zero: the one version scheme from 0.19.0 on (auto-update plan P5)
_SEMVER_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")


def parse_version(version: str) -> tuple:
    """The sort key of a release version, or `ReleaseError`. Versions compare as this key, never as strings.

    - `M.N.P` → `(2, M, N, P, 0)`, each part an integer, so `0.10.0` is newer than `0.9.0`;
    - the earlier `YYYY.MM.DD-<n>` → `(1, Y, M, D, n)` (a real date, n >= 1), so `2026.11.03-10` is newer than
      `2026.11.03-9`, and EVERY dated version is older than every `M.N.P`, `0.0.1` included.

    The same KEY as `release_book.version_key` (the tests pin them equal). The Reading Room updater's `parse_version`
    uses other values but the same ORDER on every version both accept."""
    v = version if isinstance(version, str) else ""
    m = _SEMVER_RE.fullmatch(v)
    if m:
        return (2, int(m.group(1)), int(m.group(2)), int(m.group(3)), 0)
    m = _VERSION_RE.fullmatch(v)
    if not m:
        raise ReleaseError(f"a version is M.N.P (or the earlier YYYY.MM.DD-<n> with n >= 1), got {version!r}")
    try:
        date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError as e:
        raise ReleaseError(f"{version!r} names no real date") from e
    return (1, int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))


def is_semver(version: str) -> bool:
    return isinstance(version, str) and _SEMVER_RE.fullmatch(version) is not None


def version_date(version: str) -> Optional[date]:
    """The date a dated version names; None for an `M.N.P` (which names none). `ReleaseError` for neither."""
    key = parse_version(version)
    return date(key[1], key[2], key[3]) if key[0] == 1 else None


def format_version(day: date, n: int) -> str:
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ReleaseError(f"a release number is an integer >= 1, got {n!r}")
    v = f"{day.year:04d}.{day.month:02d}.{day.day:02d}-{n}"
    parse_version(v)
    return v


def next_version(day: Optional[date], existing: Iterable[str], *, scheme: str = "dated") -> str:
    """The next version after `existing` (the bucket's and the ledgers' versions; strings that are not versions
    are ignored, since a bucket also holds `latest.json` and link records).

    - `scheme="semver"`: MINOR + 1 over the highest `M.N.P` (`0.1.0` when there is none); dated versions are
      older than any `M.N.P`, so they never raise it. `day` is not used.
    - `scheme="dated"` (the earlier one): one more than the highest `<n>` already used on `day`. Refused once any
      `M.N.P` exists: a dated version would sort BELOW it, so it could never become the latest."""
    keys = []
    for v in existing:
        try:
            keys.append(parse_version(v))
        except ReleaseError:
            continue
    if scheme == "semver":
        semver = [k for k in keys if k[0] == 2]
        if not semver:
            return "0.1.0"
        top = max(semver)
        return f"{top[1]}.{top[2] + 1}.0"
    if scheme != "dated":
        raise ReleaseError(f"a version scheme is 'semver' or 'dated', got {scheme!r}")
    if any(k[0] == 2 for k in keys):
        raise ReleaseError("an M.N.P version exists, so a dated one would never be the latest: use scheme='semver'")
    if not isinstance(day, date):
        raise ReleaseError("a dated version needs its day")
    highest = max((k[4] for k in keys if k[0] == 1 and (k[1], k[2], k[3]) == (day.year, day.month, day.day)),
                  default=0)
    return format_version(day, highest + 1)


def is_newer(candidate: str, installed: Optional[str]) -> bool:
    """True if `candidate` is strictly newer than `installed` (None: nothing installed)."""
    if installed is None:
        parse_version(candidate)
        return True
    return parse_version(candidate) > parse_version(installed)


def check_product(product: str) -> str:
    if product not in PRODUCTS:
        raise ReleaseError(f"unknown product {product!r} (one of {PRODUCTS})")
    return product


# ---- the tree ------------------------------------------------------------------------------------------------

def is_excluded(path: str) -> bool:
    return any(path.startswith(d) for d in EXCLUDED_DIRS)


def check_rel_path(path: str) -> str:
    """A path that may appear in a release: relative, `/`-separated, no `.`/`..`/empty segment, no NUL or
    backslash. Applied on BOTH sides, so a tree that could not be installed safely is never released."""
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path or "\x00" in path:
        raise ReleaseError(f"unsafe path in release: {path!r}")
    if any(seg in ("", ".", "..") for seg in path.split("/")):
        raise ReleaseError(f"unsafe path in release: {path!r}")
    return path


def blake3_hex(data: bytes) -> str:
    from blake3 import blake3  # noqa: PLC0415 — the content package's own digest dependency
    return blake3(data).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_KURI_RE = re.compile(r"^blake3://[0-9a-f]{64}$")


def release_kuri(blob: bytes) -> str:
    """The zip's own kuri, `blake3://<hex>` — what the release files as an ARIKURI on each chain's code
    channel, so a keyless updater can recompute it from the bytes it downloaded and find it in public
    chain state (`Arikuris(channel, kuri)`). Only an actant of the channel can file it, so its presence is
    the channel's own authorization of exactly these bytes (decision of 2026-11-03)."""
    return f"blake3://{blake3_hex(blob)}"


def check_kuri(kuri: str) -> str:
    if not isinstance(kuri, str) or not _KURI_RE.fullmatch(kuri):
        raise ReleaseError(f"a release kuri is blake3://<64 hex>, got {kuri!r}")
    return kuri


def git_mode(index_mode: str) -> int:
    """The file mode a release records for a git index mode: 100755 → 0o755, 100644 → 0o644. A symlink
    (120000) or a submodule (160000) is not a releasable file and is refused by the caller's filter."""
    if index_mode == "100755":
        return 0o755
    if index_mode == "100644":
        return 0o644
    raise ReleaseError(f"git index mode {index_mode} is not a regular file")


def build_version(*, product: str, version: str, git_sha: str, released_at: str, data_schema: int,
                  notes: Iterable[str], requires: Optional[Mapping[str, str]] = None,
                  products: Iterable[str] = PRODUCTS) -> dict:
    """The validated `VERSION.json` body. `notes` are the merged PR titles since the last release, at most
    `MAX_NOTES` lines. `requires` maps another product to `>=<version>`. `products` is the set `product` (and
    every required product) must belong to: the operator-installable `PRODUCTS` by default, and
    `CODEBOOK_PRODUCTS` for a tenant code book's release (`content.code_push`)."""
    products = tuple(products)

    def _known(name: str) -> None:
        if name not in products:
            raise ReleaseError(f"unknown product {name!r} (one of {products})")
    _known(product)
    parse_version(version)
    if not isinstance(git_sha, str) or not _SHA_RE.fullmatch(git_sha):
        raise ReleaseError(f"git_sha must be a full 40-hex commit, got {git_sha!r}")
    if not isinstance(released_at, str) or not _ISO_RE.fullmatch(released_at):
        raise ReleaseError(f"released_at is ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ), got {released_at!r}")
    if isinstance(data_schema, bool) or not isinstance(data_schema, int) or data_schema < 1:
        raise ReleaseError(f"data_schema is an integer >= 1, got {data_schema!r}")
    lines = [str(n).replace("\n", " ").strip() for n in (notes or ())]
    lines = [n[:200] for n in lines if n][:MAX_NOTES]
    body = {"product": product, "version": version, "git_sha": git_sha, "released_at": released_at,
            "data_schema": data_schema, "notes": lines}
    if requires:
        req = {}
        for other, spec in requires.items():
            _known(other)
            if other == product:
                raise ReleaseError("a product cannot require itself")
            req[other] = check_requirement(spec)
        body["requires"] = req
    return body


def check_requirement(spec: str) -> str:
    """`>=<version>` — the only requirement form there is."""
    if not isinstance(spec, str) or not spec.startswith(">="):
        raise ReleaseError(f"a requirement is '>=<version>', got {spec!r}")
    parse_version(spec[2:])
    return spec


def requirement_met(spec: str, installed: Optional[str]) -> bool:
    check_requirement(spec)
    return installed is not None and parse_version(installed) >= parse_version(spec[2:])


def build_manifest(*, product: str, version: str, files: Iterable[tuple],
                   products: Iterable[str] = PRODUCTS, require_license: bool = True) -> dict:
    """`MANIFEST.json`: `files` is `(path, mode, data)` for every file of the tree EXCEPT `MANIFEST.json`
    itself (VERSION.json included). Sorted by path; no roots (a root is per chain and lives only in the
    signed `latest.json`).

    `products` / `require_license` exist for `content.code_push.push_tree`, which releases a WIDER set of
    trees (mnem-cloud, mnem-chain) into tenant code books and applies its own per-product licence policy
    before it gets here; the defaults are the operator-facing release, unchanged."""
    if product not in tuple(products):
        raise ReleaseError(f"unknown product {product!r} (one of {tuple(products)})")
    parse_version(version)
    entries, seen = [], set()
    for path, mode, data in files:
        check_rel_path(path)
        if path == MANIFEST_NAME:
            raise ReleaseError("MANIFEST.json does not list itself")
        if is_excluded(path):
            raise ReleaseError(f"{path} is in a directory the release must never carry")
        if mode not in _MODES:
            raise ReleaseError(f"{path}: mode {oct(mode)} is neither 0644 nor 0755")
        if path in seen:
            raise ReleaseError(f"{path} listed twice")
        seen.add(path)
        entries.append({"path": path, "mode": f"{mode:04o}", "blake3": blake3_hex(data)})
    entries.sort(key=lambda e: e["path"])
    if VERSION_NAME not in seen:
        raise ReleaseError("the tree has no VERSION.json")
    if require_license and LICENSE_NAME not in seen:
        raise ReleaseError("the tree has no LICENSE — the code is private, and the licence travels with it")
    return {"product": product, "version": version, "files": entries}


def check_license(text: str) -> None:
    """Refuse to release under an unnamed holder: the licence is what makes the code private."""
    if LICENSE_PLACEHOLDER in text:
        raise ReleaseError(f"LICENSE still holds the placeholder {LICENSE_PLACEHOLDER}; the holder must be "
                           f"named before anything is released")
    if "All rights reserved" not in text:
        raise ReleaseError("LICENSE does not reserve all rights")


def manifest_bytes(manifest: Mapping) -> bytes:
    return (json.dumps(manifest, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def version_bytes(version_json: Mapping) -> bytes:
    return (json.dumps(version_json, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def manifest_modes(manifest: Mapping) -> dict:
    """`path -> (mode int, blake3)` from a parsed manifest, validating every entry."""
    out = {}
    for e in manifest.get("files") or ():
        if not isinstance(e, dict) or set(e) != {"path", "mode", "blake3"}:
            raise ReleaseError(f"malformed manifest entry: {e!r}")
        path = check_rel_path(e["path"])
        try:
            mode = int(e["mode"], 8)
        except (TypeError, ValueError):
            raise ReleaseError(f"{path}: malformed mode {e['mode']!r}") from None
        if mode not in _MODES or not isinstance(e["blake3"], str) or not _HEX64_RE.fullmatch(e["blake3"]):
            raise ReleaseError(f"{path}: malformed mode or blake3")
        if path in out:
            raise ReleaseError(f"{path} listed twice in the manifest")
        out[path] = (mode, e["blake3"])
    return out


# ---- the zip -------------------------------------------------------------------------------------------------

def build_zip(files: Iterable[tuple]) -> bytes:
    """A DETERMINISTIC zip of `(path, mode, data)`: sorted entries, a fixed timestamp, unix modes in the
    external attributes, and NO COMPRESSION. The same tree zips to the same bytes on any machine, so a rebuilt
    zip can be compared to an uploaded one. Stored, because the release's arikuri pins these exact bytes:
    DEFLATE output depends on the zlib build, and a push and a publish on different machines would otherwise
    disagree about bytes the chain has already authorized."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for path, mode, data in sorted(files, key=lambda f: f[0]):
            check_rel_path(path)
            info = zipfile.ZipInfo(path, date_time=_ZIP_EPOCH)
            info.create_system = 3                              # unix, so external_attr carries the mode
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_STORED
            zf.writestr(info, data)
    return buf.getvalue()


def read_zip(blob: bytes, *, max_bytes: int = 512 * 1024 * 1024) -> dict:
    """`path -> bytes` from a release zip, refusing anything an installer must not write: a symlink, a
    directory entry with content, a non-regular file, an unsafe path, a duplicate, or more than `max_bytes`
    uncompressed. (Python's `zipfile` would follow `..` on extract; this never extracts.)"""
    out: dict = {}
    folded: set = set()
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as e:
        raise ReleaseError("not a zip") from e
    try:
        with zf:
            _read_entries(zf, out, folded, max_bytes)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError) as e:
        raise ReleaseError(f"the zip is damaged ({type(e).__name__})") from e
    return out


def _read_entries(zf, out: dict, folded: set, max_bytes: int) -> None:
    """Every entry of an open zip into `out`, with read_zip's refusals."""
    total = 0
    for info in zf.infolist():
        name = info.filename
        if name.endswith("/"):
            if info.file_size:
                raise ReleaseError(f"directory entry with content: {name!r}")
            continue
        check_rel_path(name)
        kind = (info.external_attr >> 16) & 0o170000
        if info.create_system == 3 and kind not in (0, stat.S_IFREG):
            raise ReleaseError(f"{name}: not a regular file (a symlink or device) — refused")
        if name in out:
            raise ReleaseError(f"{name} appears twice in the zip")
        if name.casefold() in folded:
            # two names that differ only by case are ONE file on a case-insensitive disk (macOS)
            raise ReleaseError(f"{name} collides with another entry on a case-insensitive filesystem")
        folded.add(name.casefold())
        total += info.file_size
        if total > max_bytes:
            raise ReleaseError("the zip unpacks to more than the release ceiling")
        out[name] = zf.read(info)


def check_tree_against_manifest(files: Mapping[str, bytes], *, product: str, version: str) -> dict:
    """Verify an unpacked release: `MANIFEST.json` is present, names this product + version, every file is in
    it with a matching blake3, nothing is missing, and nothing is extra (MANIFEST.json itself excepted).
    Returns `path -> mode` for the installer to restore."""
    raw = files.get(MANIFEST_NAME)
    if raw is None:
        raise ReleaseError("the release has no MANIFEST.json")
    try:
        manifest = json.loads(raw)
    except ValueError as e:
        raise ReleaseError("MANIFEST.json is not JSON") from e
    if manifest.get("product") != product or manifest.get("version") != version:
        raise ReleaseError(f"MANIFEST.json names {manifest.get('product')} {manifest.get('version')}, "
                           f"expected {product} {version}")
    entries = manifest_modes(manifest)
    extra = sorted(set(files) - set(entries) - {MANIFEST_NAME})
    if extra:
        raise ReleaseError(f"{len(extra)} file(s) not in the manifest, e.g. {extra[0]}")
    missing = sorted(set(entries) - set(files))
    if missing:
        raise ReleaseError(f"{len(missing)} manifest file(s) missing from the release, e.g. {missing[0]}")
    modes = {}
    for path, (mode, digest) in entries.items():
        if is_excluded(path):
            raise ReleaseError(f"{path} is in a directory a release must never carry")
        if blake3_hex(files[path]) != digest:
            raise ReleaseError(f"{path}: blake3 does not match the manifest")
        modes[path] = mode
    try:
        vj = json.loads(files[VERSION_NAME])
    except (KeyError, ValueError) as e:
        raise ReleaseError("the release has no readable VERSION.json") from e
    if vj.get("product") != product or vj.get("version") != version:
        raise ReleaseError("VERSION.json disagrees with the manifest")
    return modes


# ---- latest.json: canonical bytes, signature, verification ---------------------------------------------------

def canonical_bytes(obj: Mapping) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signing_payload(latest: Mapping) -> bytes:
    """What the publisher signs: the domain, then the canonical JSON of every field except `signature`."""
    missing = [f for f in LATEST_FIELDS if f not in latest]
    if missing:
        raise ReleaseError(f"latest.json is missing {missing}")
    extra = sorted(set(latest) - set(LATEST_FIELDS) - {"signature"})
    if extra:
        raise ReleaseError(f"latest.json carries unsigned field(s) {extra}")
    return SIGNING_DOMAIN + canonical_bytes({f: latest[f] for f in LATEST_FIELDS})


def build_latest(*, product: str, version: str, sha256: str, kuri: str, size: int, roots: Mapping[str, str],
                 released_at: str, notes: Iterable[str], publisher: str) -> dict:
    """The unsigned `latest.json` body, validated."""
    check_product(product)
    parse_version(version)
    if not isinstance(sha256, str) or not _HEX64_RE.fullmatch(sha256):
        raise ReleaseError("sha256 is 64 lowercase hex")
    check_kuri(kuri)
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise ReleaseError("size is a positive integer")
    if not roots or not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in roots.items()):
        raise ReleaseError("roots maps at least one deployment to its codebook root kuri")
    if not isinstance(released_at, str) or not _ISO_RE.fullmatch(released_at):
        raise ReleaseError("released_at is ISO 8601 UTC")
    if not isinstance(publisher, str) or not publisher:
        raise ReleaseError("publisher is the publisher seat's ss58 address")
    return {"product": product, "version": version, "sha256": sha256, "kuri": kuri, "size": size,
            "roots": {k: roots[k] for k in sorted(roots)}, "released_at": released_at,
            "notes": [str(n) for n in notes][:MAX_NOTES], "publisher": publisher}


def sign_latest(latest: Mapping, sign: Callable[[bytes], bytes]) -> dict:
    """`latest` with its `signature` (0x-hex). `sign` is the publisher keypair's `sign`, held by the caller;
    this module never sees a seed."""
    body = {f: latest[f] for f in LATEST_FIELDS}
    sig = sign(signing_payload(body))
    return {**body, "signature": "0x" + bytes(sig).hex()}


def public_key_of(address: str) -> bytes:
    """The 32-byte public key behind an ss58 address (any network prefix) or a 0x-hex public key. Addresses
    are compared BY PUBLIC KEY: the same publisher has a different ss58 string on every chain."""
    if isinstance(address, str) and address.startswith("0x") and _HEX64_RE.fullmatch(address[2:].lower()):
        return bytes.fromhex(address[2:])
    from scalecodec.utils.ss58 import ss58_decode  # noqa: PLC0415 — substrate-interface's own codec
    try:
        return bytes.fromhex(ss58_decode(address))
    except Exception as e:  # noqa: BLE001 — every malformed address is the same refusal
        raise ReleaseError(f"not an ss58 address: {address!r}") from e


def verify_latest(latest: Mapping, *, publisher: str, product: str,
                  verify: Optional[Callable[[bytes, bytes, bytes], bool]] = None) -> dict:
    """The validated `latest.json`, or `ReleaseError`. Checks, in order: the shape, that its `publisher`
    is the PINNED publisher (by public key), and the sr25519 signature over the signing payload against the
    PINNED key — never against the key the document names for itself. `verify(public_key, message, sig)`
    is a seam for tests; the default is sr25519."""
    if not isinstance(latest, Mapping):
        raise ReleaseError("latest.json is not an object")
    payload = signing_payload(latest)
    build_latest(**{f: latest[f] for f in LATEST_FIELDS})          # shape
    if latest["product"] != check_product(product):
        # one publisher signs BOTH products, so a valid signature alone does not say which one this is
        raise ReleaseError(f"latest.json is for {latest['product']}, not {product}")
    pinned = public_key_of(publisher)
    if public_key_of(latest["publisher"]) != pinned:
        raise ReleaseError("latest.json names a different publisher than the one pinned at first install")
    sig_hex = latest.get("signature")
    if not isinstance(sig_hex, str) or not re.fullmatch(r"0x[0-9a-fA-F]{128}", sig_hex):
        raise ReleaseError("latest.json is unsigned or its signature is malformed")
    verify = verify or _sr25519_verify
    try:
        ok = bool(verify(pinned, payload, bytes.fromhex(sig_hex[2:])))
    except Exception:  # noqa: BLE001 — a verifier that throws has not verified
        ok = False
    if not ok:
        raise ReleaseError("latest.json's signature does not verify against the pinned publisher")
    return dict(latest)


def _sr25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    from substrateinterface import Keypair, KeypairType  # noqa: PLC0415 — live dependency
    kp = Keypair(public_key=public_key, crypto_type=KeypairType.SR25519, ss58_format=42)
    return bool(kp.verify(message, signature))


# ---- trees on disk -------------------------------------------------------------------------------------------

def read_dir_files(root: str) -> dict:
    """`path -> bytes` for every regular file under `root` (no symlinks followed). For the read-back: a
    codebook checked out to disk compared with the release tree."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            with open(full, "rb") as f:
                out[rel] = f.read()
    return out


def push_tree(tree_dir: str, **kw) -> dict:
    """The release push as a library — see :func:`content.code_push.push_tree`. Here so the name the plan
    of record uses (`content.code_release.push_tree`) resolves; the implementation lives in `code_push`
    because THIS module stays pure (no kilai, no chain)."""
    from .code_push import push_tree as _push_tree  # noqa: PLC0415 — keeps this module import-light
    return _push_tree(tree_dir, **kw)


def diff_trees(a: Mapping[str, bytes], b: Mapping[str, bytes]) -> list:
    """`diff -rq` over two `path -> bytes` maps: the sorted list of `only in a: p`, `only in b: p`, and
    `differ: p`. Empty means equal."""
    out = [f"only in release: {p}" for p in sorted(set(a) - set(b))]
    out += [f"only in book: {p}" for p in sorted(set(b) - set(a))]
    out += [f"differ: {p}" for p in sorted(set(a) & set(b)) if a[p] != b[p]]
    return out
