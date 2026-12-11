"""Chunked blobs — a file too large to hold in memory, sealed and stored a chunk at a time.

`Archiver.archive` seals a WHOLE buffer and the kuri is the hash of the sealed blob, so a file has to
fit in memory twice over (plaintext and ciphertext) to be stored at all. A multi-GB recording does not.
A **chunked blob** keeps the store exactly as it is — content-addressed, sealed, integrity-checked on
every read — and changes only the unit:

  * the file is cut into fixed `CHUNK_SIZE` pieces; each is sealed with the book key and stored as its
    own content-addressed blob, its AAD binding it to (channel, this file's id, its index);
  * a small **manifest** lists the chunk kuris in order with the plaintext's size and blake3, sealed
    under a DIFFERENT context, and stored the same way. **The manifest's kuri is the file's address** —
    a record's `source.ypath` names it, exactly as it names a single blob today.

**WHAT A BLOB IS, IS DECIDED BY WHICH CONTEXT AUTHENTICATES IT — NEVER BY ITS CONTENT.** A plain blob
opens under `mnembook:<channel>`; a manifest opens only under `mnembook:<channel>|chunked-manifest:v1`.
A file whose plaintext happens to look like a manifest is still a plain blob, because nobody without
the key can make bytes authenticate under the manifest context. So there is no magic prefix to collide
with, and no way to dress a blob up as a manifest.

**THE CHUNK CONTEXT IS WHAT MAKES THE MANIFEST'S ORDER BINDING.** Each chunk's AAD names the file id
and its index, so a chunk cannot be reordered within its file, moved to another index, or spliced in
from another file — any of those fails to open. The kuri already pins the bytes; the context pins the
position.

**A SEALED FORMAT LIVES FOREVER**, so this one is versioned in both contexts and in the manifest's
`format`, and a reader refuses a version it does not know rather than guessing.

Pure functions only: sealing, the manifest's encoding, and the arithmetic of a ranged read. Storing is
the caller's (`kilai.KilaiLocal.put_stream` batches the writes so memory stays bounded); fetching is the
caller's too (`Archiver.read_range`)."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Iterator, Optional

from .crypto import seal, unseal

#: 8 MiB. Small enough that a ranged read near the end of a 4 GB file fetches one chunk, large enough
#: that a 4 GB file is ~500 objects rather than tens of thousands of round trips.
CHUNK_SIZE = 8 * 1024 * 1024

#: **THE MOST CHUNKS A FILE MAY HAVE WHEN EVERY CHUNK IS FILED ON CHAIN.** A record that does NOT declare its
#: layout files every chunk as an arikuri in its commit, and a commit carries at most `MaxArikurisPerCommit`
#: (2046 usable on this chain) — so such a file over this many chunks is given larger chunks up front
#: (`chunk_size_for`, from the caller's size hint) or refused, never split across commits. 1900 leaves room
#: for the record, its thumbnail and the rest of a Store in the same commit.
#:
#: A record that DECLARES its layout (`stage_record(attest_manifest_only=True)`) files only the manifest, so
#: its chunk count is not bounded by a commit: `put_stream(bounded=False)`
#: keeps `CHUNK_SIZE` at every size (phase 6 — a 1 TB file is ~120,000 chunks of 8 MiB).
MAX_CHUNKS = 1900

FORMAT = "mnem-chunked-v1"
_HEX32 = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_KURI = re.compile(r"blake3://[0-9a-f]{64}")
_MANIFEST_SUFFIX = "|chunked-manifest:v1"
_CHUNK_SUFFIX = "|chunk:v1"
_FILE_ID_LEN = 16                       # bytes of randomness; hex in the contexts and the manifest


class ChunkedError(Exception):
    """A manifest that does not describe a well-formed chunked blob, or a read outside it."""


class MalformedManifest(ChunkedError):
    """Bytes that opened under the MANIFEST context — so a key holder sealed them as one — and do not
    describe a well-formed chunked blob. Never reported as a wrong key: the key was right."""


class ChunkedBlobError(ChunkedError):
    """Raised by a whole-blob read (`Archiver.retrieve`) that met a MANIFEST.

    Silently reassembling a multi-GB file into memory is the failure the format exists to avoid, so a
    caller that asked for the whole blob is told what it holds and how to read it instead."""

    def __init__(self, kuri: str, manifest: "Manifest"):
        self.kuri, self.manifest = kuri, manifest
        super().__init__(
            f"{kuri} is a chunked blob ({manifest.size} bytes in {len(manifest.chunks)} chunks) — read it "
            f"with Archiver.open_manifest + read_range / iter_plaintext, not as one buffer")


def base_context(channel_id: int) -> bytes:
    """The channel's own AAD — the same bytes `archiver._context` uses for a plain blob."""
    return f"mnembook:{channel_id}".encode()


def manifest_context(channel_id: int) -> bytes:
    return base_context(channel_id) + _MANIFEST_SUFFIX.encode()


def chunk_context(channel_id: int, file_id: str, index: int) -> bytes:
    if index < 0:
        raise ChunkedError(f"a chunk index is not negative, got {index}")
    return base_context(channel_id) + f"{_CHUNK_SUFFIX}:{file_id}:{index}".encode()


def new_file_id() -> str:
    return os.urandom(_FILE_ID_LEN).hex()


def chunk_size_for(size_hint, *, bounded: bool = True) -> int:
    """`CHUNK_SIZE`, or — for a `bounded` file, one whose every chunk is filed on chain — a larger whole number
    of MiB when `size_hint` bytes would need more than `MAX_CHUNKS` chunks of it. No hint is the default size
    (and `put_stream` refuses a bounded file that then outgrows `MAX_CHUNKS`, rather than splitting it across
    commits). An unbounded file (its record declares the layout) is always `CHUNK_SIZE`."""
    if not bounded or not size_hint or int(size_hint) <= CHUNK_SIZE * MAX_CHUNKS:
        return CHUNK_SIZE
    need = -(-int(size_hint) // MAX_CHUNKS)
    mib = 1024 * 1024
    return -(-need // mib) * mib


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def seal_chunk(data: bytes, key: bytes, *, channel_id: int, file_id: str, index: int) -> bytes:
    return seal(data, key, context=chunk_context(channel_id, file_id, index))


def unseal_chunk(token: bytes, key: bytes, *, channel_id: int, file_id: str, index: int) -> bytes:
    return unseal(token, key, context=chunk_context(channel_id, file_id, index))


@dataclass(frozen=True)
class Manifest:
    """What a manifest says. `chunks` are the sealed chunks' kuris, in plaintext order."""

    file_id: str
    size: int
    blake3: str
    chunks: tuple
    chunk_size: int = CHUNK_SIZE
    format: str = field(default=FORMAT)

    def __post_init__(self):
        if self.format != FORMAT:
            raise ChunkedError(f"a chunked manifest of format {self.format!r} — this reader knows {FORMAT!r}")
        # EXACT checks — a reader that lives forever accepts one spelling of each field and nothing near it.
        if not isinstance(self.file_id, str) or not _HEX32.fullmatch(self.file_id):
            raise ChunkedError("a chunked manifest's file_id is 32 lowercase hex characters")
        if not _is_int(self.size) or self.size < 0:
            raise ChunkedError("a chunked manifest's size is a non-negative integer")
        if not _is_int(self.chunk_size) or self.chunk_size <= 0:
            raise ChunkedError("a chunked manifest's chunk_size is a positive integer")
        want = -(-self.size // self.chunk_size)          # ceil
        if len(self.chunks) != want:
            raise ChunkedError(f"a {self.size}-byte blob in {self.chunk_size}-byte chunks has {want} chunks, "
                               f"and this manifest lists {len(self.chunks)}")
        if any(not isinstance(k, str) or not _KURI.fullmatch(k) for k in self.chunks):
            raise ChunkedError("a chunked manifest lists chunk kuris (blake3://<64 hex>)")
        if not isinstance(self.blake3, str) or not _HEX64.fullmatch(self.blake3):
            raise ChunkedError("a chunked manifest carries the plaintext's blake3 as 64 lowercase hex")

    def chunk_length(self, index: int) -> int:
        """The plaintext length of chunk `index` — every chunk is `chunk_size` but the last."""
        if not 0 <= index < len(self.chunks):
            raise ChunkedError(f"chunk {index} is outside a {len(self.chunks)}-chunk blob")
        if index < len(self.chunks) - 1:
            return self.chunk_size
        return self.size - self.chunk_size * (len(self.chunks) - 1)

    def to_bytes(self) -> bytes:
        return json.dumps({"format": self.format, "file_id": self.file_id, "size": self.size,
                           "chunk_size": self.chunk_size, "blake3": self.blake3,
                           "chunks": list(self.chunks)},
                          sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Manifest":
        try:
            doc = json.loads(bytes(raw).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise ChunkedError(f"a chunked manifest is JSON: {e}") from None
        if not isinstance(doc, dict):
            raise ChunkedError("a chunked manifest is a JSON object")
        extra = set(doc) - {"format", "file_id", "size", "chunk_size", "blake3", "chunks"}
        if extra:
            raise ChunkedError(f"a chunked manifest carries unknown fields: {sorted(extra)}")
        try:
            return cls(file_id=doc["file_id"], size=doc["size"], blake3=doc["blake3"],
                       chunks=tuple(doc["chunks"]), chunk_size=doc["chunk_size"], format=doc["format"])
        except KeyError as e:
            raise ChunkedError(f"a chunked manifest is missing {e.args[0]!r}") from None
        except TypeError as e:
            raise ChunkedError(f"a chunked manifest is malformed: {e}") from None


#: How often a long seal records how far it got (`put_stream(checkpoint=...)`): every this many chunks
#: (2 GiB at 8 MiB). A seal that stops loses at most this much sealing when it resumes.
CHECKPOINT_EVERY = 256

PROGRESS_FORMAT = "mnem-seal-progress-v1"


@dataclass(frozen=True)
class SealProgress:
    """How far a seal got: the file id its chunks were sealed under, their size, and the kuris of the chunks
    that are DURABLE AT ORIGIN, in order (never one still being written). `put_stream(resume=...)` continues
    from here: it reads the first `len(kuris)` chunks again only to hash them (the manifest's blake3 covers
    the whole file and a hash cannot be carried over), seals nothing it already sealed, and writes the rest.

    It names no secret: the kuris are addresses of sealed bytes, and the file id only binds each chunk to
    its place. It is worth nothing without the book key, and wrong progress cannot corrupt a file — a chunk
    sealed for another file or index fails to open, and `put_stream` checks the first and last are at origin.

    **ITS CHUNKS ARE UNREFERENCED UNTIL THE COMMIT**, so the custodian's orphan reaper (`ops/orphan-gc.py`)
    may delete them once they are older than its grace window. `started_at` bounds their age: a caller
    resumes only progress younger than a limit (the drive: `SEAL_PROGRESS_MAX_AGE`, 24 hours) that, with the
    longest seal after it, stays under the reaper's grace (48 hours by default)."""

    file_id: str
    chunk_size: int
    kuris: tuple = field(default_factory=tuple)
    started_at: int = 0          # unix seconds the seal began: its oldest chunk is no older than this

    def __post_init__(self):
        if not isinstance(self.file_id, str) or not _HEX32.fullmatch(self.file_id):
            raise ChunkedError("seal progress names a 32-hex file id")
        if not _is_int(self.started_at) or self.started_at < 0:
            raise ChunkedError("seal progress names when it started, in unix seconds")
        if not _is_int(self.chunk_size) or self.chunk_size <= 0:
            raise ChunkedError("seal progress names a positive chunk size")
        if not isinstance(self.kuris, tuple) or not all(isinstance(k, str) and _KURI.fullmatch(k)
                                                         for k in self.kuris):
            raise ChunkedError("seal progress lists blake3:// kuris")

    def to_bytes(self) -> bytes:
        return json.dumps({"format": PROGRESS_FORMAT, "file_id": self.file_id, "chunk_size": self.chunk_size,
                           "kuris": list(self.kuris), "started_at": self.started_at},
                          sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> "SealProgress":
        try:
            doc = json.loads(bytes(raw).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise ChunkedError(f"seal progress is JSON: {e}") from None
        if not isinstance(doc, dict) or doc.get("format") != PROGRESS_FORMAT:
            raise ChunkedError(f"seal progress is a {PROGRESS_FORMAT} object")
        try:
            return cls(file_id=doc["file_id"], chunk_size=doc["chunk_size"], kuris=tuple(doc["kuris"]),
                       started_at=doc["started_at"])
        except (KeyError, TypeError) as e:
            raise ChunkedError(f"seal progress is malformed: {e}") from None


def seal_manifest(manifest: Manifest, key: bytes, *, channel_id: int) -> bytes:
    return seal(manifest.to_bytes(), key, context=manifest_context(channel_id))


def unseal_manifest(token: bytes, key: bytes, *, channel_id: int) -> Manifest:
    """The manifest, or `DecryptionError` when the bytes do not open under the manifest context (not a
    manifest, or the wrong key) — and `MalformedManifest` when they DO open but do not parse: the key
    was right, so saying "wrong key" would send somebody hunting for the wrong fault."""
    plain = unseal(token, key, context=manifest_context(channel_id))
    try:
        return Manifest.from_bytes(plain)
    except ChunkedError as e:
        raise MalformedManifest(f"a sealed chunked manifest does not parse: {e}") from None


def plan_range(manifest: Manifest, start: int, end: Optional[int] = None) -> list:
    """The chunks a read of plaintext bytes `[start, end)` needs, as `[(index, lo, hi)]` where `lo:hi`
    slices that chunk's plaintext. `end=None` reads to the end. An empty range is `[]`; a range outside
    the blob is refused (an HTTP layer answers 416 for it)."""
    size = manifest.size
    end = size if end is None else end
    if not (0 <= start <= end <= size):
        raise ChunkedError(f"bytes [{start}, {end}) are outside a {size}-byte blob")
    out = []
    pos = start
    while pos < end:
        index = pos // manifest.chunk_size
        base = index * manifest.chunk_size
        lo = pos - base
        hi = min(end - base, manifest.chunk_length(index))
        out.append((index, lo, hi))
        pos = base + hi
    return out


def iter_chunks(fileobj, chunk_size: int = CHUNK_SIZE) -> Iterator[bytes]:
    """Read `fileobj` in `chunk_size` pieces, filling each fully (a short `read` from a pipe or socket is
    not the end of the file), so every chunk but the last is exactly `chunk_size`."""
    while True:
        buf = bytearray()
        while len(buf) < chunk_size:
            got = fileobj.read(chunk_size - len(buf))
            if got is None:
                # A NON-BLOCKING STREAM WITH NOTHING READY, which is not the end of the file — taking it
                # for one would seal a silently truncated file under a manifest that vouches for it.
                raise ChunkedError("the stream returned no data without reaching its end (non-blocking?); "
                                   "hand put_stream a blocking file object")
            if not got:
                break
            buf += got
        if not buf:
            return
        yield bytes(buf)
        if len(buf) < chunk_size:
            return


# ---- the record's DECLARATION of a chunked source -----------------
#
# A file record's `source` names the object holding its contents. When that object is a chunked manifest the
# record SAYS so, and every copier and checker follows the declaration — none opens an object to find out
# what it is. The record is sealed with the book key and is itself on chain, so the
# chain vouches for the declaration, the declaration names the manifest, and the manifest names the chunks.
#
# A record WITHOUT `layout` is a single object, as every record written before this was. A record whose
# `layout` is anything this reader does not know is REFUSED, never guessed at: a copier that guessed could
# report a copy complete while it held none of the chunks.

LAYOUT = "chunked-manifest:v1"


@dataclass(frozen=True)
class DeclaredLayout:
    """What a record declares about its chunked source: the manifest's address, how many chunks it lists,
    and the file's size in plaintext bytes."""

    manifest_kuri: str
    chunks: int
    size: int
    book_uuid: str = ""                   # the book the source lives in: a shortcut's differs from its home


def declare_layout(source: dict, *, chunks: int, size: int) -> dict:
    """`source` (a record's `{ypath, mime_type, …}`) with the chunked declaration added. Returns a new dict."""
    if not _is_int(size) or size < 0:
        raise ChunkedError(f"a chunked source's size is a whole number of bytes, not {size!r}")
    if not _is_int(chunks) or chunks < (1 if size else 0):
        raise ChunkedError(f"a chunked source of {size} bytes has {'at least one chunk' if size else 'no chunks'}"
                           f", not {chunks!r}")
    if not isinstance(source, dict) or not isinstance(source.get("ypath"), str):
        raise ChunkedError("a chunked declaration rides a source that names its ypath")
    _canonical_address(source["ypath"])           # a writer never seals what every reader would refuse
    return {**source, "layout": LAYOUT, "chunks": int(chunks), "size": int(size)}


def _canonical_address(ypath: str) -> tuple:
    """`(book, kuri)` for a source ypath ONLY in its canonical form — `/<book>/files/blake3/<ab>/<cd>/<hex>.ydata`
    that `ypath_for(book, kuri)` rebuilds exactly, a lowercase blake3 address, and a real book segment. A
    path-escaping or malformed ypath (`/bk/files/../x/y/…` parses to the kuri `..://…`) is refused."""
    from .files import parse_ypath, ypath_for
    try:
        book, kuri = parse_ypath(str(ypath or ""))
    except ValueError as e:
        raise ChunkedError(f"a chunked declaration names no content address: {e}") from None
    if book in ("", ".", "..") or not _KURI.fullmatch(kuri) or ypath_for(book, kuri) != ypath:
        raise ChunkedError(f"a chunked declaration's ypath is not a canonical content address: {ypath!r}")
    return book, kuri


def declared_layout(record) -> Optional[DeclaredLayout]:
    """The record's chunked declaration, or None when it declares none (a single-object source, or a record
    with no source). Raises `ChunkedError` for a declaration this reader cannot honour: an unknown `layout`,
    a missing or malformed count or size, or a source ypath that is not a self-contained content address."""
    source = record.get("source") if isinstance(record, dict) else None
    if not isinstance(source, dict) or "layout" not in source:
        return None
    layout = source.get("layout")
    if layout != LAYOUT:
        raise ChunkedError(f"a record declares source layout {layout!r} — this reader knows {LAYOUT!r}; "
                           f"refusing rather than guessing what its contents are")
    chunks, size = source.get("chunks"), source.get("size")
    if not _is_int(size) or size < 0:
        raise ChunkedError(f"a chunked declaration's size must be a whole number of bytes, not {size!r}")
    if not _is_int(chunks) or chunks < (1 if size else 0):
        raise ChunkedError(f"a chunked declaration of {size} bytes needs a chunk count of at least "
                           f"{1 if size else 0}, not {chunks!r}")
    if chunks > size and size:
        raise ChunkedError(f"a chunked declaration of {size} bytes cannot have {chunks} chunks")
    book, kuri = _canonical_address(source.get("ypath"))
    return DeclaredLayout(manifest_kuri=kuri, chunks=int(chunks), size=int(size), book_uuid=book)


def agrees(declared: DeclaredLayout, manifest: Manifest) -> Optional[str]:
    """Why an opened manifest does NOT match what its record declared, or None when it does."""
    if len(manifest.chunks) != declared.chunks:
        return f"the record declares {declared.chunks} chunks and the manifest lists {len(manifest.chunks)}"
    if manifest.size != declared.size:
        return f"the record declares {declared.size} bytes and the manifest holds {manifest.size}"
    return None

