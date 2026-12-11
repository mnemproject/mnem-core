"""KeyRing — resolve a book's content key by `book_uuid` (the per-book-key model).

Because a kuri addresses the SEALED blob
(`archiver.py`), each book is sealed with its OWN key — so opening a book means resolving *that book's* key.
A **single-key** deployment (the pre-existing model, still live on older archives) resolves every book to one
`default` key — fully backward-compatible; a **per-book** deployment maps each `book_uuid` to its own key.

The SECRET KEY BYTES live here (a per-operator keyring, persisted 0600, keyed by `book_uuid`). The on-chain
`encryption_key` credential registry (in the owning inventory book) only POINTS at custody — never the bytes.
"""
from __future__ import annotations

import json
import os
import stat
import tempfile
import time
from typing import Optional


ATOMIC_TMP_PREFIX = ".atomic-tmp-"   # distinctive prefix for the temp files atomic writes create: directory
                                     # scanners (e.g. vault.list_vault) skip it, and _sweep_stale_temps
                                     # collects the ones a SIGKILL/power-loss stranded.
_STALE_TMP_SECS = 3600               # a temp older than this had its writer die; a live save's temp is
                                     # seconds old, so the sweep never touches an in-flight concurrent save.


def _sweep_stale_temps(parent: str) -> None:
    """Best-effort: unlink atomic-write temp files a SIGKILL or power loss stranded in `parent`. Only files
    older than `_STALE_TMP_SECS` are swept, so a concurrent in-flight save (its temp seconds old) is never
    touched. The DESTINATION guarantee never depended on this — it only keeps 0600 temp copies of secret
    material from accumulating (and, in the vault, from being mistaken for real deposits)."""
    try:
        now = time.time()
        with os.scandir(parent) as it:
            for entry in it:
                if not entry.name.startswith(ATOMIC_TMP_PREFIX):
                    continue
                try:
                    if now - entry.stat().st_mtime > _STALE_TMP_SECS:
                        os.unlink(entry.path)
                except OSError:
                    pass
    except OSError:
        pass


def atomic_write_bytes(path: str, data: bytes, *, mode: int = 0o600, make_parents: bool = True) -> None:
    """Write `data` to `path` so the destination is NEVER left partially written. THE write primitive for
    persisted secret material — keyrings (`KeyRing.save`), vault deposits (`vault._write_0600`), the
    collected-keys file (`ops/collect-keys.py`).

    A truncate-in-place (`open(path, "wb")`) followed by a write has a window in which the destination is
    empty or half-written: a Ctrl-C, SIGTERM, OOM kill or a full disk lands right there and the file that
    held the key material is gone. A book whose content key is lost is UNREADABLE FOREVER (the lost-key
    incident class), and an identity key nobody can reconstruct is the same wound one layer down — so no
    secret takes that window. Instead: write into a temp file in the SAME directory (same filesystem, so
    the rename is atomic), fsync it, then `os.replace` it over the destination. Every reader sees either
    the whole OLD file or the whole NEW one, and a kill at ANY point leaves the previous file intact —
    the worst case is a write that didn't happen, never a write that destroyed what was there.

    The DESTINATION is what this guarantees; the temp file is only cleaned up on a Python-level unwind
    (including KeyboardInterrupt). A SIGKILL or a power loss can strand a complete temp file (named with
    the `.atomic-tmp-` prefix) beside it — owner-only, so not a disclosure. Each write first sweeps such
    temps older than an hour, and directory scanners (`vault.list_vault`, and `migrate_vault` through it)
    skip the prefix, so a stranded 0600 copy of secret material is neither accumulated nor mistaken for a
    real deposit.

    `mode` is a CEILING on an existing destination: it keeps any tighter bits an operator already set
    (0o400 stays 0o400) and a loose one is tightened (0o644 → 0o600). The one bit that is a FLOOR is
    owner-read — a 0o200 or 0o000 secret is one nobody can open, which is a lost key by another route
    (and it would make `save_keyring`'s verify-reload throw on a key that did persist). The temp file is
    created 0600 by `mkstemp`, so the secret is never briefly world-readable.

    Any parent directory it has to create comes out 0700, under this function's OWN `umask(0o077)` — not
    a convention callers are trusted to hold. It was one before, and the vault tree then took the mode of
    whichever writer reached a new deployment first: `vault.deposit` (which holds the umask) got 0700,
    `save_keyring(vault=...)` (which goes through `KeyRing.save` and does not) got 0755 under the usual
    umask 022. A world-listable `<root>/<who>/<deployment>/` discloses which principals hold keys for
    which books — not the key bytes, but the shape of the custody map.

    Three consequences of publishing by rename, all deliberate:
      · the destination gets a NEW inode, so HARDLINKS to the old one stop tracking it — a second keyring
        home must be a real second file (what `save_keyring`'s ≥2 paths give you), never a hardlink. The
        same fresh inode drops any ACL or xattr set on the old one; POSIX bits are carried over (above),
        richer ACLs are NOT;
      · write permission moves from the FILE to its DIRECTORY. A `chmod 400` on the destination no longer
        REFUSES an overwrite the way `open(path, "wb")` did — the bits are preserved but they stop being
        write protection. A 0500 directory is what refuses one now;
      · a SYMLINK destination is written THROUGH to its target, matching the old `open()` behaviour so a
        symlinked vault copy still lands in the vault. A DANGLING symlink fails loudly rather than
        materialising the missing target somewhere useless (an unmounted backup volume) — and it fails
        that way whether the dangling link is the LEAF (mkstemp in the absent target directory raises
        FileNotFoundError) OR an INTERMEDIATE component (`~/mnem` → an unmounted `/Volumes/HDD/mnem`):
        `makedirs` runs on the UNRESOLVED parent, so it raises there before `realpath` can resolve through
        it and rebuild the tree as a shadow on the boot disk. Both `vault._write_0600` and `KeyRing.save`
        are covered by this. `realpath` is used ONLY to place the temp beside the final target so
        `os.replace` stays on one filesystem — never to decide where the tree gets created.

    `make_parents=False` skips creating the tree at all, so a missing parent directory raises
    FileNotFoundError instead of being silently created — the loud failure `ops/collect-keys.py --out`
    depends on when handed a path under a directory that does not exist.
    """
    raw = os.path.expanduser(path)
    parent = os.path.dirname(raw)               # the UNRESOLVED parent — never realpath's
    if make_parents and parent:
        # makedirs on the UNRESOLVED parent: a mounted volume's intermediate symlinks are walked through,
        # but a DANGLING symlink (leaf or intermediate — an unmounted volume) raises FileNotFoundError
        # here instead of being resolved through by realpath and rebuilt as a shadow tree on the boot disk.
        old_umask = os.umask(0o077)     # secret material — the TREE is owner-only too, not just the file
        try:
            os.makedirs(parent, exist_ok=True)
        finally:
            os.umask(old_umask)
    path = os.path.realpath(raw)                 # resolve ONLY to place the temp beside the FINAL target
    parent = os.path.dirname(path)               #   (same filesystem → os.replace stays atomic)
    _sweep_stale_temps(parent)
    try:
        existing = stat.S_IMODE(os.stat(path).st_mode)
        mode = (existing & mode) | stat.S_IRUSR      # keep tighter bits, never loosen — but always readable
    except OSError:
        pass                                         # no destination yet — `mode` as given
    prefix = ATOMIC_TMP_PREFIX + os.path.basename(path)[:80] + "."   # bounded: mkstemp adds 12 more bytes
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=prefix, suffix=".tmp")
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with handle as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())        # durable BEFORE the rename publishes it
        os.chmod(tmp, mode)
        os.replace(tmp, path)           # atomic swap — the destination is the old file or the new one
    except BaseException:
        try:
            os.unlink(tmp)              # never leave a stray half-written copy of secret material
        except OSError:
            pass
        raise
    try:                                # fsync the DIRECTORY so the rename itself survives a power loss
        dfd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass                            # best-effort — not every platform/filesystem permits it


def atomic_write_text(path: str, text: str, *, mode: int = 0o600, make_parents: bool = True) -> None:
    """`atomic_write_bytes` for utf-8 text — the same never-partially-written guarantee for a JSON
    keyring. Encoding happens BEFORE anything is opened, so an un-encodable string never reaches the
    filesystem at all."""
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode, make_parents=make_parents)


class KeyRing:
    """`book_uuid -> content key`. `default` (if set) is returned for any book not explicitly mapped — that
    is the single-key model. A per-book ring maps each book and (usually) has no default, so an unknown book
    raises rather than silently decrypting with the wrong key."""

    def __init__(self, keys: Optional[dict] = None, *, default: Optional[bytes] = None,
                 single: bool = False):
        self._keys: dict[str, bytes] = {str(k): bytes(v) for k, v in (keys or {}).items()}
        self._default: Optional[bytes] = bytes(default) if default is not None else None
        # `single` = an INTENTIONAL single-key deployment (KeyRing.single): the default is the deployment key
        # and covers every book, even alongside per-book overrides. A ring NOT built that way treats a default
        # as NON-catch-all once it has explicit keys (the dropped footgun). A pure default-only ring reads as
        # single either way.
        self._single: bool = bool(single)

    def _default_covers_all(self) -> bool:
        """Does the `default` act as a catch-all? Only for an INTENTIONAL single-key ring, or a pure
        default-only ring (no explicit per-book keys). A per-book ring with a stray default does NOT."""
        return self._default is not None and (self._single or not self._keys)

    @property
    def per_book(self) -> bool:
        """True for a PER-BOOK ring (each book its own key — the model every production mint uses), False for
        a single-key ring whose default covers every book. K2's escrow guard keys on this: a per-book ring
        mints keys that exist nowhere else, so it must escrow them (or opt out by name)."""
        return not self._default_covers_all()

    @classmethod
    def single(cls, key: bytes) -> "KeyRing":
        """A one-key ring — EVERY book resolves to `key`, including after per-book overrides are minted. The
        INTENTIONAL single-key model (backward-compat). A per-book ring is `KeyRing(keys=...)`."""
        return cls(default=key, single=True)

    def key_for(self, book_uuid: str) -> bytes:
        """The content key for `book_uuid` — its OWN mapped key. NO SILENT DEFAULT CATCH-ALL on a PER-BOOK
        ring: the `default` is honoured only for an INTENTIONAL single-key ring (`KeyRing.single`) or a pure
        default-only ring. Once a per-book ring maps explicit keys, a book with no key of its own raises
        `KeyError` — it does NOT fall back to a shared default. That silent fallback is how keys get lost:
        an app-creation flow that mints keys without persisting them leaves `key_for` returning the (stray)
        default for several books, one key seals them all, and a joiner seeds records nobody can read. A loud
        KeyError the operator fixes (mint+persist the book's key) beats silent shared-key corruption."""
        k = self._keys.get(str(book_uuid))
        if k is not None:
            return k
        if self._default_covers_all():
            return self._default
        if self._default is not None:
            raise KeyError(
                f"no per-book content key for {book_uuid!r}. This is a PER-BOOK keyring ({len(self._keys)} "
                f"explicit keys) — it does NOT fall back to the `default` catch-all (that silently shares one "
                f"key across books). mint+persist this book's key: "
                f"stack.mint_book_key(book) then save_keyring(<primary>, <backup>). (If this really is a "
                f"single-key deployment, rebuild the ring with KeyRing.single.)")
        raise KeyError(f"no content key for book {book_uuid!r} in the keyring (empty ring, no default)")

    def set(self, book_uuid: str, key: bytes) -> None:
        """Add/replace a book's key (e.g. after minting a fresh `generate_key()` for a new book)."""
        self._keys[str(book_uuid)] = bytes(key)

    def has(self, book_uuid: str) -> bool:
        """True iff `key_for` would resolve — an explicit mapping, OR a default that covers all (an
        intentional single-key ring / a pure default-only ring). A stray default on a per-book ring is NOT
        a catch-all (see `key_for`)."""
        return str(book_uuid) in self._keys or self._default_covers_all()

    def book_uuids(self) -> list:
        """The explicitly-mapped book uuids (sorted); excludes the catch-all default."""
        return sorted(self._keys)

    def save(self, path: str, *, merge: bool = False) -> None:
        """Persist to a 0600 JSON of hex (`{default, keys:{book_uuid:hex}}`) — the per-operator keyring file.

        REFUSES a generic filename (`keyring.json`, `keys.json`, …) — the write-time gate
        (`artifact_naming.require_locatable_name`): a keyring that isn't named for its deployment is the
        lost-key incident class. Name it `<deployment>-keyring.json` (see `artifact_name`), or set
        `MNEM_ALLOW_GENERIC_KEYNAME=1` for a one-off migration copy. `load` stays name-agnostic — legacy
        files remain readable; only NEW writes are gated.

        ATOMIC (`atomic_write_text`): the JSON is serialized in full, written to a temp file beside the
        destination, fsynced, and renamed into place. An interrupted save leaves the PREVIOUS keyring
        whole — it can never truncate the file the keys live in."""
        from .artifact_naming import require_locatable_name
        path = os.path.expanduser(path)
        require_locatable_name(path, kind="keyring")
        if not merge:
            self._write(path)
            return
        # MERGE (`merge=True`): more than one process mints into the same file (an arann archive's processor and
        # its toolbox). Under an exclusive lock, every key already on disk that this keyring lacks is ADOPTED
        # (into memory too, so this process can use it), and only then is the union written: a save never drops
        # a key another process saved in between. The same book under two different keys is refused.
        import fcntl
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700, exist_ok=True)   # as a plain save's atomic write would make it
        lock = os.open(path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if os.path.exists(path):
                disk = KeyRing.load(path)
                for bu, k in disk._keys.items():
                    if bu not in self._keys:
                        self._keys[bu] = k
                    elif self._keys[bu] != k:
                        raise ValueError(f"keyring conflict in {path}: book {bu} holds a different key on disk than "
                                         f"here; nothing was written")
                if self._default is None and disk._default is not None:
                    self._default = disk._default
            self._write(path)
        finally:
            os.close(lock)

    def _write(self, path: str) -> None:
        data = {"default": self._default.hex() if self._default is not None else None,
                "keys": {k: v.hex() for k, v in self._keys.items()}, "single": self._single}
        # Serialize BEFORE opening anything: a serialization failure never reaches the filesystem at all.
        atomic_write_text(path, json.dumps(data, indent=2))   # 0600 — secret material, owner-only

    @classmethod
    def load(cls, path: str) -> "KeyRing":
        """Load a keyring. Accepts the canonical nested form (`{default, keys:{book_uuid:hex}}` — what
        `.save()` writes) OR a FLAT `{book_uuid: hex}` map (what `ops/collect-keys.py --out` appends, one
        delivered key at a time). The flat form is detected by the absence of a `keys` field; every value is
        then a per-book key and there is no default. Tolerating both means a collected keyring drops straight
        into `MNEM_KEYRING_PATH` with no hand-conversion."""
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            data = json.load(f)
        if "keys" not in data and "default" not in data:
            # flat {book_uuid: hex} (collect-keys output) — no default, each entry a per-book key
            return cls({k: bytes.fromhex(v) for k, v in data.items()}, default=None)
        keys = {k: bytes.fromhex(v) for k, v in (data.get("keys") or {}).items()}
        default = data.get("default")
        # `single` persisted by save(); absent in pre-flag files → False. A file with a default but no
        # explicit keys still reads as single-key via `_default_covers_all`, so old single-key files keep working.
        return cls(keys, default=bytes.fromhex(default) if default else None,
                   single=bool(data.get("single", False)))
