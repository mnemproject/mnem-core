"""The `files/` byte surface + the self-contained `source.ypath` convention (preservation model).

Two serving surfaces exist on every book (routed by URL prefix):
  - ``objects/<logical path>``  → tree walk from ``root_kuri`` → a leaf yObj  (resolved via the index)
  - ``files/blake3/<ab>/<cd>/<hash>.ydata`` → **direct serve-by-kuri**: the path *spells out* the kuri,
    so no tree walk is needed. This is byte-for-byte the content-addressed store layout
    (``cloud_store.object_key`` = ``<schema>/<ab>/<cd>/<hash>``) with a ``files/`` prefix + ``.ydata`` suffix.

A leaf's ``source.ypath`` is a **full, self-contained address** that names BOTH the book that holds the
bytes and the bytes themselves::

    /<bookUUID>/files/blake3/<ab>/<cd>/<hash>.ydata
      └ which book ┘ └──────── the kuri, spelled as a path ────────┘

Because the bookUUID is *in* the ypath, there is no separate ``target_mnembook_uuid`` field, and a
**shortcut** (a leaf yObj copied into another channel) is detected purely by comparing the ypath's bookUUID
to the channel the yObj lives in. These helpers are the parse/format layer for that convention; serving
(``serving.py``) and the leaf builder (``leaf.py``) build on them.
"""
from __future__ import annotations

from .store import is_kuri, kuri_parts

YDATA_SUFFIX = ".ydata"
FILES_PREFIX = "files/"


def files_path(kuri: str) -> str:
    """``kuri`` → ``files/blake3/<ab>/<cd>/<hash>.ydata`` (the book-relative byte path). Inverse:
    :func:`kuri_from_files_path`. The fan-out shards on the hash's first 4 hex chars, matching the store's
    on-disk / object-key layout so the same kuri maps to the same place everywhere."""
    schema, digest = kuri_parts(kuri)
    return f"{FILES_PREFIX}{schema}/{digest[:2]}/{digest[2:4]}/{digest}{YDATA_SUFFIX}"


def is_files_path(path: str) -> bool:
    """True iff ``path`` is a ``files/…`` byte path (the direct serve-by-kuri route), tolerant of a leading
    ``/``. A logical ``objects/`` path or a bare logical path returns False."""
    return path.lstrip("/").startswith(FILES_PREFIX)


def kuri_from_files_path(path: str) -> str:
    """Parse the kuri back out of a (book-relative) ``files/<schema>/<ab>/<cd>/<hash>.ydata`` path. Accepts
    a leading ``/``. Raises ``ValueError`` if it isn't a well-formed files path."""
    rel = path.lstrip("/")
    if not rel.startswith(FILES_PREFIX):
        raise ValueError(f"not a files/ path: {path!r}")
    parts = rel[len(FILES_PREFIX):].split("/")
    if len(parts) < 2:
        raise ValueError(f"malformed files/ path: {path!r}")
    schema = parts[0]
    digest = parts[-1]
    if digest.endswith(YDATA_SUFFIX):
        digest = digest[: -len(YDATA_SUFFIX)]
    kuri = f"{schema}://{digest}"
    if not is_kuri(kuri):
        raise ValueError(f"files/ path does not encode a kuri: {path!r}")
    return kuri


def ypath_for(book_uuid: str, kuri: str) -> str:
    """The self-contained ``source.ypath`` for ``kuri`` on ``book_uuid``:
    ``/<book>/files/blake3/<ab>/<cd>/<hash>.ydata``. Inverse: :func:`parse_ypath`."""
    return f"/{book_uuid}/{files_path(kuri)}"


def parse_ypath(ypath: str) -> tuple[str, str]:
    """``/<book>/files/blake3/<ab>/<cd>/<hash>.ydata`` → ``(book_uuid, kuri)``. Raises ``ValueError`` if it
    isn't a self-contained files ypath (e.g. a book-relative ``files/…`` path with no leading book)."""
    parts = ypath.strip("/").split("/", 1)
    if len(parts) != 2 or not parts[0] or not is_files_path(parts[1]):
        raise ValueError(f"not a self-contained files ypath '/<book>/files/…': {ypath!r}")
    book_uuid, rel = parts
    return book_uuid, kuri_from_files_path(rel)
