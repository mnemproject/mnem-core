"""Parallel content transfer for a GCS-backed origin (the ONE-cascade rule's transfer half).

A book's LOCAL store lays each blob out at ``<book_uuid>/blake3/xx/yy/<hash>`` (``LocalDirBackend``),
byte-for-byte the SAME key layout the GCS backend uses (``<prefix><book_uuid>/blake3/xx/yy/<hash>``,
``CloudObjectStoreBackend``). So moving a book's whole content closure between the two is ONE directory
sync — a PARALLEL ``gcloud storage rsync --recursive`` — not the sequential per-blob DFS
(``replicate.sync_tree``) that costs one round-trip per object.

This module is that fast path. It introspects the two stores' backends and, when one side is a
local directory and the other a GCS bucket, shells out to ``gcloud``. When the pair is anything else —
a local origin, the media gateway, or the in-memory test client (no bucket name) — ``rsync_book``
returns ``False`` and the caller falls back to ``sync_tree``, so the rsync path is a pure optimization
that never forks behaviour (every existing local/gateway test still runs the DFS unchanged).

Integrity survives the shortcut the content-addressed way: a kuri's object key IS the blake3 of its
bytes, so a corrupted transfer lands under the WRONG key and is rejected on the next re-hashing read
(``ContentStore.get``) — the same guarantee ``sync_tree``'s write-side re-hash gives, deferred from
write to read. A non-zero ``gcloud`` exit raises ``RsyncError`` so a FAILED transfer is never mistaken
for a durable closure (the caller must not anchor a root whose blobs may be missing).
"""
from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any, Callable, Optional


class RsyncError(RuntimeError):
    """``gcloud storage rsync`` exited non-zero — the transfer did NOT complete. The caller must NOT
    proceed as if the closure is durable (never anchor a root whose blobs may not have crossed)."""


def _local_root(store: Any) -> Optional[str]:
    """The on-disk root of a ``LocalDirBackend``-backed store, or None (not a local-dir store)."""
    from .store import LocalDirBackend, _plain_path
    backend = getattr(store, "backend", None)
    if isinstance(backend, LocalDirBackend):
        return _plain_path(str(backend.root))   # gcloud gets a plain path, never the \\?\ spelling
    return None


def _gcs_uri(store: Any) -> Optional[str]:
    """The ``gs://<bucket>/<prefix>`` a GCS-backed ``CloudObjectStoreBackend`` store's keys live under
    (the backend prefix already carries ``<...><book_uuid>/`` with a trailing slash), or None. The
    in-memory test client exposes no bucket name, so it returns None → the caller falls back to
    ``sync_tree`` (this is exactly what keeps every non-GCS test on the DFS path)."""
    from .cloud_store import CloudObjectStoreBackend
    backend = getattr(store, "backend", None)
    if not isinstance(backend, CloudObjectStoreBackend):
        return None
    client = getattr(backend, "client", None)
    bucket = getattr(getattr(client, "_bucket", None), "name", None)
    if not bucket:
        return None
    return f"gs://{bucket}/{backend.prefix}"


def _default_project() -> Optional[str]:
    """The GCP project to bill the rsync to, from the env (first of ``MNEM_GCS_PROJECT``,
    ``CLOUDSDK_CORE_PROJECT``, ``GOOGLE_CLOUD_PROJECT``), or None to let ``gcloud`` use its config."""
    for var in ("MNEM_GCS_PROJECT", "CLOUDSDK_CORE_PROJECT", "GOOGLE_CLOUD_PROJECT"):
        value = os.environ.get(var)
        if value:
            return value
    return None


def rsync_command(local_root: str, gcs_uri: str, *, direction: str,
                  project: Optional[str] = None) -> list[str]:
    """The ``gcloud storage rsync --recursive`` argv moving a book's store dir ⇆ its GCS prefix.
    Pure (no I/O), so the argv is unit-testable. ``direction``: ``'up'`` (local→gcs, the push) or
    ``'down'`` (gcs→local, the clone). The local side always carries a trailing slash so rsync mirrors
    the directory's CONTENTS into the prefix, not a nested copy of the dir itself."""
    if direction not in ("up", "down"):
        raise ValueError(f"direction must be 'up' or 'down', not {direction!r}")
    sep = "\\" if "\\" in local_root and "/" not in local_root else "/"
    local = local_root.rstrip("/\\") + sep
    src, dst = (local, gcs_uri) if direction == "up" else (gcs_uri, local)
    cmd = ["gcloud", "storage", "rsync", "--recursive", src, dst]
    if project:
        cmd += ["--project", project]
    return cmd


def rsync_book(local_store: Any, remote_store: Any, *, direction: str,
               project: Optional[str] = None,
               runner: Callable[..., Any] = subprocess.run,
               which: Callable[[str], Optional[str]] = shutil.which) -> bool:
    """Move a book's whole content closure between its LOCAL store dir and its GCS prefix with a single
    PARALLEL ``gcloud storage rsync`` — the ONE-cascade rule's transfer half. ``direction``: ``'up'``
    (push: local→gcs) or ``'down'`` (clone: gcs→local).

    Returns True iff the parallel rsync ran (remote is GCS, local is a dir, and ``gcloud`` is on PATH);
    False → not applicable, the caller falls back to ``replicate.sync_tree``. Raises ``RsyncError`` on
    a non-zero exit. ``runner``/``which`` are injectable seams so the argv + fallback are unit-tested
    without a real ``gcloud`` or bucket."""
    local_root = _local_root(local_store)
    gcs_uri = _gcs_uri(remote_store)
    if not local_root or not gcs_uri or which("gcloud") is None:
        return False
    if direction == "down":
        os.makedirs(local_root, exist_ok=True)           # rsync-down needs the dest dir to exist
    cmd = rsync_command(local_root, gcs_uri, direction=direction,
                        project=project if project is not None else _default_project())
    result = runner(cmd)
    returncode = getattr(result, "returncode", 0)
    if returncode != 0:
        raise RsyncError(
            f"gcloud storage rsync ({direction}) exited {returncode}: {' '.join(cmd)} — the transfer "
            f"did NOT complete; do NOT anchor a root whose closure may be missing")
    return True
