"""Self-identifying filenames for persisted keys / credentials / keyrings / artifacts.

THE RULE — **never a generic filename.** A content key, a keyring, a join-keys file, a runtime key: its
filename MUST encode its full stack — the deployment (archive) name, and where they apply the channel, the
book (first uuid segment), and the purpose — so the file is LOCATABLE BY GREP even after it's copied out of
its directory, and so two deployments' artifacts never collide in one folder. A lost content key is a lost
BOOK (the hardest-won lesson: keys minted + saved as `keyring.json` / `content.key` get orphaned and can't
be matched back to what they unlock). A name like `example-archive-ch7-0a1b2c3d-content-key.hex` says exactly
what it is; `content.key` says nothing.

Every tool that persists a secret/artifact builds its path through `artifact_name(...)` — the convention is
mechanical, not a matter of remembering. `is_generic_artifact_name(...)` flags the bare names to refuse;
`require_locatable_name(...)` is the WRITE-TIME gate every secret persister calls before touching disk."""
from __future__ import annotations

import os
import re
from typing import Optional

# Migration-only escape hatch for `require_locatable_name` — set to "1" to permit ONE deliberate write of a
# legacy-named copy (e.g. `ops/migrate-secrets.py` preserving an original `join-keys.json` as the 2nd home).
# Never set it in a service environment: with it on, the write-time gate is open.
ALLOW_GENERIC_ENV = "MNEM_ALLOW_GENERIC_KEYNAME"

# Bare, non-locatable filenames we must never write a key/artifact as (checked stem, any extension).
_GENERIC_STEMS = frozenset({
    "keyring", "key", "keys", "content-key", "content_key", "contentkey", "join-keys", "joinkeys",
    "runtime", "runtime-key", "secret", "secrets", "creds", "credentials", "principal", "enc", "enc-key",
    "capability", "cap", "token", "keyfile", "inventory",
})


def _slug(s: str) -> str:
    """Lowercase, keep [a-z0-9-], collapse the rest to '-'. Keeps the name filesystem- + grep-friendly."""
    return re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9]+", "-", str(s).lower())).strip("-")


def _book8(book_uuid: str) -> str:
    """The first uuid segment (8 hex) — enough to disambiguate a book in a filename without the full uuid."""
    return str(book_uuid).split("-", 1)[0]


def artifact_name(deployment: str, purpose: str, *, channel: Optional[int] = None,
                  book_uuid: Optional[str] = None, ext: str = "json") -> str:
    """The canonical, self-identifying filename: `<deployment>[-ch<channel>][-<book8>]-<purpose>.<ext>`.

    ALWAYS lead with the deployment (archive) name; add `ch<channel>` and/or the book's first uuid segment
    when the artifact is scoped to one; end with the `purpose`. e.g.
    `artifact_name("example-archive", "content-key", channel=7, book_uuid="0a1b2c3d-…", ext="hex")`
    → `example-archive-ch7-0a1b2c3d-content-key.hex`. Raises on an empty deployment or purpose (a nameless
    artifact is the very thing this prevents)."""
    dep, pur = _slug(deployment), _slug(purpose)
    if not dep:
        raise ValueError("deployment (archive) name is required — an artifact filename must lead with it")
    if not pur:
        raise ValueError("purpose is required — say what the artifact IS (e.g. 'content-key', 'runtime-key')")
    parts = [dep]
    if channel is not None:
        parts.append(f"ch{int(channel)}")
    if book_uuid:
        parts.append(_book8(book_uuid))
    parts.append(pur)
    stem = "-".join(parts)
    return f"{stem}.{ext.lstrip('.')}" if ext else stem


def require_locatable_name(path: str, *, kind: str = "secret") -> str:
    """The WRITE-TIME gate on the naming rule: raise `ValueError` if `path`'s filename is generic
    (`is_generic_artifact_name`), else return `path` unchanged. Every persister of secret material calls this
    BEFORE writing (`KeyRing.save`, `vault.deposit`) — the check existed since the convention landed but was
    only ever called in tests, so production kept writing `keyring.json`/`join-keys.json`. `kind` names what is
    being written, for the error.
    `$MNEM_ALLOW_GENERIC_KEYNAME=1` bypasses — for migration copies only."""
    if is_generic_artifact_name(path) and os.environ.get(ALLOW_GENERIC_ENV) != "1":
        basename = str(path).rsplit("/", 1)[-1]
        raise ValueError(
            f"refusing to write a {kind} under the generic filename {basename!r} — a generic-named secret is "
            f"unfindable later and can't be matched back to what it unlocks (a lost content key is a lost "
            f"book). Build the name with artifact_name(deployment, purpose, …) — e.g. "
            f"'<deployment>-{kind}.json' — or deposit via content.vault. Migrating a legacy file? "
            f"{ALLOW_GENERIC_ENV}=1 bypasses for that one copy.")
    return path


def is_generic_artifact_name(filename: str) -> bool:
    """True if `filename`'s stem is a bare, non-locatable name (e.g. `keyring.json`, `content.key`,
    `join-keys.json`) — the names this convention refuses. A hygiene check can key on this to catch a
    regression before a key is orphaned. (A properly-named artifact leads with a deployment slug, so its
    stem is never a bare generic word.)"""
    basename = str(filename).rsplit("/", 1)[-1]
    stem = basename.rsplit(".", 1)[0]                       # drop the last extension
    # Flag if EITHER the stem is a bare word (`keyring.json` → "keyring") OR the whole basename reads as one
    # (`content.key` → "content-key", where ".key" is really part of the name, not an extension).
    return _slug(stem) in _GENERIC_STEMS or _slug(basename) in _GENERIC_STEMS
