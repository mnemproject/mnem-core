"""C2 — read-as-is (``files/native/…``): serve a disk's bytes IN PLACE, without copying or re-sealing.

For TB-scale accessioning, re-hashing + re-sealing every byte into the content-addressed store (the
``files/blake3/…`` surface) is prohibitive. Read-as-is treats the disk as the store: a leaf's
``source.ypath`` points at ``/<book>/files/native/<relpath>`` and the gateway reads
``<native-root>/<relpath>`` directly off the medium — no copy, no second seal. This is the clean seam the
two-book-split design reserved: the index / shortcut / serving MODEL is
unchanged; only the byte surface differs (``native`` instead of ``blake3``, a path instead of a hash).

Trade-off vs. ``files/blake3``: content-addressed bytes self-verify on every read (re-hash == the kuri);
read-as-is bytes are NOT content-addressed, so integrity rests on the medium + a recorded fixity check, and
the leaf is **bound to a native layout** rather than a portable hash. Use it for bulk cold media kept in
place; use ``files/blake3`` when you want a portable, self-verifying copy.
"""
from __future__ import annotations

import os
from typing import Optional

from .files import FILES_PREFIX

NATIVE_SCHEME = "native"
NATIVE_PREFIX = f"{FILES_PREFIX}{NATIVE_SCHEME}/"   # "files/native/"


def native_files_path(rel: str) -> str:
    """A native byte path ``files/native/<relpath>`` (book-relative). ``rel`` is the path of the file ON THE
    MEDIUM, relative to the medium's native root — used verbatim (no hashing)."""
    return f"{NATIVE_PREFIX}{rel.lstrip('/')}"


def is_native_files_path(path: str) -> bool:
    """True iff ``path`` is a read-as-is ``files/native/…`` byte path (tolerant of a leading ``/``)."""
    return path.lstrip("/").startswith(NATIVE_PREFIX)


def native_rel_from_files_path(path: str) -> str:
    """The medium-relative ``<relpath>`` parsed back out of a ``files/native/<relpath>`` path."""
    rel = path.lstrip("/")
    if not rel.startswith(NATIVE_PREFIX):
        raise ValueError(f"not a files/native/ path: {path!r}")
    out = rel[len(NATIVE_PREFIX):]
    if not out:
        raise ValueError(f"files/native/ path has no relpath: {path!r}")
    return out


def native_ypath_for(book_uuid: str, rel: str) -> str:
    """The self-contained ``source.ypath`` for a read-as-is leaf:
    ``/<book>/files/native/<relpath>``. Inverse: :func:`parse_native_ypath`."""
    return f"/{book_uuid}/{native_files_path(rel)}"


def parse_native_ypath(ypath: str) -> tuple[str, str]:
    """``/<book>/files/native/<relpath>`` → ``(book_uuid, relpath)``. Raises ``ValueError`` otherwise."""
    parts = ypath.strip("/").split("/", 1)
    if len(parts) != 2 or not parts[0] or not is_native_files_path(parts[1]):
        raise ValueError(f"not a native ypath '/<book>/files/native/…': {ypath!r}")
    return parts[0], native_rel_from_files_path(parts[1])


class NativeReader:
    """Reads bytes from a medium IN PLACE under ``root`` — the read-as-is backend. Given a
    ``files/native/<rel>`` path (or a bare ``rel``), it reads ``<root>/<rel>`` directly off disk; it never
    writes, copies, or hashes. Path traversal outside ``root`` is refused (a leaf can't escape the medium)."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)

    def _resolve(self, path_or_rel: str) -> str:
        rel = native_rel_from_files_path(path_or_rel) if is_native_files_path(path_or_rel) else path_or_rel.lstrip("/")
        full = os.path.abspath(os.path.join(self.root, rel))
        if full != self.root and not full.startswith(self.root + os.sep):
            raise ValueError(f"native path escapes the medium root: {path_or_rel!r}")
        return full

    def has(self, path_or_rel: str) -> bool:
        try:
            return os.path.isfile(self._resolve(path_or_rel))
        except ValueError:
            return False

    def read(self, path_or_rel: str) -> bytes:
        with open(self._resolve(path_or_rel), "rb") as fh:
            return fh.read()

    def size(self, path_or_rel: str) -> Optional[int]:
        full = self._resolve(path_or_rel)
        return os.path.getsize(full) if os.path.isfile(full) else None
