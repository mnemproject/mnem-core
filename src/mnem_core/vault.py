"""The key vault — ONE resolved, relocatable home on the operator's machine for every persisted key.

THE PROBLEM this closes. Keys are minted in several places and persisted to ad-hoc paths (a workspace
`keyring.json`, a `join-keys.json`, an off-system backup the operator picks by hand). A key that lands
somewhere unstructured is a key that later can't be found or matched back to what it unlocks — a lost key
is a lost BOOK. `artifact_naming.artifact_name` already makes each FILE self-identifying; this module makes
their HOME structured and single-rooted, so code (and a human) can always find a key deterministically.

THE MODEL.

- **One root, resolved in ONE place** — `vault_root()` reads `$MNEM_VAULT`, defaulting to `~/mnem`. Change
  that one env var (or call `migrate_vault`) and the WHOLE tree moves to an external HDD — nothing else in
  the code hardcodes a key location.
- **Structured by WHO the key is for** — the top folder is the principal the key belongs to
  (`custodian`, `sudo`, `agent/<addr>`, `joiner/<name>`, `operator`), then the deployment (archive) name,
  then the self-identifying filename. So
  `~/mnem/custodian/example-archive/example-archive-ch7-0a1b2c3d-content-key.hex`
  reads, from its path alone, as "the custodian's content key for book 0a1b2c3d on channel 7 of
  example-archive" — and the *filename* still says the same after it's copied out of the tree.
- **A copy, never the only copy** — the vault is one of the ≥2 places a key must live (the footgun rule).
  Depositing here is additive to the workspace keyring + off-system backup, not a replacement.

THE ONE KEY HOME. `content.vault` (`$MNEM_VAULT`, default `~/mnem`) is the SINGLE local home a key ever
lands in — every key-path answer (including `whoami.vault_path_for`, the whoami-authoritative "where is
this operator's vault") resolves through `vault_root()`. Do NOT invent a second root. In particular,
`~/.mnem-archivist/<deployment>/` (the `DEP` env — the per-deployment WORKING directory a tool runs in)
is a runtime work-dir, NOT a key store: a workspace may keep a runtime working COPY of a keyring there,
but the authoritative custody home is here in the vault.

Every deposit is written 0600 (owner-only) under an owner-only-created tree; secret material never gets a
world-readable byte. Every deposit is also ATOMIC (`keyring.atomic_write_bytes`) — temp file, fsync,
rename — so an interrupted write can never leave a custody copy truncated. Reads/writes only — no chain,
no crypto; a keyless ops box uses this module directly.
"""
from __future__ import annotations

import os
import shutil
from typing import Optional, Union

from .artifact_naming import artifact_name, require_locatable_name
from .keyring import atomic_write_bytes

# The env var that relocates the whole vault (e.g. to an external HDD). Resolved in exactly one function.
VAULT_ENV = "MNEM_VAULT"
DEFAULT_VAULT = "~/mnem"

# The recognised "who" top-level buckets. NOT enforced (a `who` is a free slug so a new principal kind never
# needs a code change) — documented so callers converge on the same words instead of inventing synonyms.
WHO_SUDO = "sudo"
WHO_CUSTODIAN = "custodian"
WHO_OPERATOR = "operator"


def vault_root() -> str:
    """The vault's absolute root — `$MNEM_VAULT` if set, else `~/mnem`. THE single place the location is
    resolved; everything else derives from it, so one env var (or `migrate_vault`) relocates the whole tree
    to a different path or an external HDD. `~` and `$VARS` in the value are expanded."""
    raw = os.environ.get(VAULT_ENV) or DEFAULT_VAULT
    return os.path.abspath(os.path.expanduser(os.path.expandvars(raw)))


def _slug_who(who: str) -> str:
    """Slug a `who`, preserving `/` as folder separators so `agent/<addr>` nests as two folders. Each
    segment is slugged like `artifact_name` does; empty/`.`/`..` segments are dropped (no path escape)."""
    from .artifact_naming import _slug  # reuse the one slug rule
    segs = [s for seg in str(who).split("/") if (s := _slug(seg)) and s not in (".", "..")]
    if not segs:
        raise ValueError("who is required — say who the key is FOR (e.g. 'custodian', 'agent/<addr>')")
    return "/".join(segs)


def vault_dir(who: str, deployment: str, identity: Optional[str] = None) -> str:
    """The folder a principal's keys for one deployment live in: `<root>/<who>/<deployment>/`, or
    `<root>/<who>/<deployment>/<identity>/` when an identity is named. Created on deposit; safe to compute
    without side effects.

    IDENTITY IS WHAT MAKES TWO SEATS ON ONE ARCHIVE POSSIBLE. Without it the path is keyed by archive name
    alone, so a second operator joining the same archive collides with the first and the mint refuses —
    even though the OPERATOR vault has always kept them side by side under
    `identities/<label>--<addr8>/`. The two vaults disagreed, and the key vault's shape was the one that
    made the operator skill's "a second identity just needs its own workspace" untrue in practice. Callers
    pass `operator_vault.identity_dirname(label, ss58)` so both trees use the SAME discriminator and a
    person reading one can find the other.

    `identity=None` keeps the historical flat path, so keys already deposited stay exactly where they are.

    The identity component is GATED (`operator_vault._safe_component`), never re-slugged. `_slug` — right
    for `who`/`deployment`, where the input is prose — collapses a `--` run, so it silently rewrote
    `sam--5grwvaef` to `sam-5grwvaef` and the two vault trees named the SAME seat differently:
    exactly the correspondence this component exists to create. The gate refuses a traversal instead of
    sanitizing one, which is also what a component that must match `identity_dirname` byte for byte needs.
    """
    from .artifact_naming import _slug
    dep = _slug(deployment)
    if not dep:
        raise ValueError("deployment (archive) name is required for a vault path")
    base = os.path.join(vault_root(), _slug_who(who), dep)
    if identity is None:
        return base
    from .operator_vault import UnsafeName, check_name
    try:
        ident = check_name(str(identity).strip(), what="identity")
    except UnsafeName as e:
        raise ValueError(f"unusable identity component for a vault path: {e}") from e
    return os.path.join(base, ident)


def vault_path(*, who: str, deployment: str, purpose: str, channel: Optional[int] = None,
               book_uuid: Optional[str] = None, ext: str = "json",
               identity: Optional[str] = None) -> str:
    """The full vault path for a key: `<root>/<who>/<deployment>[/<identity>]/<artifact_name(...)>`. The
    FILENAME is the same self-identifying `artifact_name` used everywhere else, so a key stays
    locatable-by-grep even if it is later copied out of the vault. Pure — no I/O.

    `identity` is how two seats on ONE archive stay apart; see `vault_dir`."""
    fname = artifact_name(deployment, purpose, channel=channel, book_uuid=book_uuid, ext=ext)
    return os.path.join(vault_dir(who, deployment, identity), fname)


def _write_0600(path: str, data: bytes) -> str:
    """Write `data` to `path` owner-only, creating the tree owner-only. Returns the path.

    ATOMIC (`keyring.atomic_write_bytes`): a temp file beside the destination, fsynced, then renamed over
    it. A truncate-in-place would leave a window where a Ctrl-C, SIGTERM, OOM kill or full disk lands and
    the deposited secret is empty or half-written — and the vault copy is one of the ≥2 homes a key has,
    so silently shortening it retires a custody copy without anyone noticing. An interrupted deposit now
    leaves whatever was there whole; the worst case is a deposit that didn't happen.

    Publishing by rename has two edges worth knowing at a custody home: a `chmod 400` on a vault copy
    preserves its bits but no longer REFUSES a supersede (the directory's mode is what does that now),
    and a HARDLINKED second copy stops tracking the vault one — a second home must be a real file.

    The `makedirs` here is belt-and-braces with the one inside `atomic_write_bytes`: both run on the
    UNRESOLVED parent now, so a vault root that is a dangling symlink (an external HDD that isn't mounted)
    raises rather than being resolved through and rebuilt as a shadow tree on the boot disk.
    """
    path = os.path.expanduser(path)      # match atomic_write_bytes, or the tree and the file diverge
    parent = os.path.dirname(os.path.abspath(path))
    old = os.umask(0o077)  # secret material — owner-only, tree included
    try:
        if parent:
            os.makedirs(parent, exist_ok=True)
        atomic_write_bytes(path, data)   # 0600 ceiling; never truncates the destination in place
    finally:
        os.umask(old)
    return path


class VaultCollision(ValueError):
    """A DIFFERENT secret already lives at this vault path. The vault path is deployment-keyed, so a
    second identity minted against the same deployment would silently CLOBBER the first's vault copy (a
    second joiner deposit on one deployment lands on the same path as any earlier joiner's). Depositing
    IDENTICAL bytes is a benign no-op; a different payload
    needs `overwrite=True` (a deliberate supersede) or a distinct identity (a different `who`/dep)."""


def deposit(data: Union[bytes, str], *, who: str, deployment: str, purpose: str,
            channel: Optional[int] = None, book_uuid: Optional[str] = None, ext: str = "json",
            overwrite: bool = False, identity: Optional[str] = None) -> str:
    """Write key material INTO the vault at its structured, self-identifying path (0600). `data` may be
    bytes or str (utf-8). Returns the path written. This is the deposit primitive; a mint choke point calls
    it so every minted key lands in the vault as one of its ≥2 homes.

    CREATE-ONLY by default: re-depositing IDENTICAL bytes is a no-op (idempotent re-runs); a path already
    holding DIFFERENT bytes raises `VaultCollision` unless `overwrite=True` — a vault copy is a custody
    home, and silently replacing one loses a key."""
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    # write-time gate (belt-and-braces: `artifact_name` leads with the deployment so the name is never
    # generic by construction — this keeps a future raw-path deposit from bypassing the rule)
    path = require_locatable_name(vault_path(who=who, deployment=deployment, purpose=purpose,
                                             channel=channel, book_uuid=book_uuid, ext=ext,
                                             identity=identity), kind=purpose)
    if not overwrite and os.path.exists(path):
        with open(path, "rb") as f:
            existing = f.read()
        if existing == payload:
            return path                                     # identical re-deposit → benign no-op
        raise VaultCollision(
            f"a DIFFERENT secret already lives at {path} — refusing to clobber a vault copy. "
            f"Pass overwrite=True only for a deliberate supersede; a second identity for the same "
            f"deployment should use a distinct `who` (e.g. who='joiner/<name>').")
    return _write_0600(path, payload)


def deposit_file(src_path: str, *, who: str, deployment: str, purpose: str, channel: Optional[int] = None,
                 book_uuid: Optional[str] = None, ext: Optional[str] = None,
                 identity: Optional[str] = None) -> str:
    """Copy an already-written key FILE into the vault (0600), preserving its extension unless `ext` is
    given. Use when a tool already wrote a keyring / join-keys file and wants a structured vault copy as its
    second home. Returns the vault path. Raises if `src_path` is missing.

    `identity` scopes the copy to one seat, exactly as in `deposit`/`vault_dir`; omit it for the flat path."""
    src = os.path.expanduser(src_path)
    if not os.path.isfile(src):
        raise FileNotFoundError(f"cannot vault a key file that does not exist: {src_path}")
    if ext is None:
        base = os.path.basename(src)
        ext = base.rsplit(".", 1)[1] if "." in base else "bin"
    with open(src, "rb") as f:
        return deposit(f.read(), who=who, deployment=deployment, purpose=purpose, channel=channel,
                       book_uuid=book_uuid, ext=ext, identity=identity)


def list_vault(root: Optional[str] = None) -> list[str]:
    """Every DEPOSIT under the vault (absolute paths, sorted) — the discovery surface. `root` defaults to
    `vault_root()`. Returns [] if the vault does not exist yet.

    Skips the atomic-write temp files (`keyring.ATOMIC_TMP_PREFIX`): a SIGKILL between temp-create and
    rename can strand a complete 0600 copy of a secret beside its destination, and it must not be reported
    as a deposit — nor (via `migrate_vault`, which enumerates through here) copied to an external drive."""
    from .keyring import ATOMIC_TMP_PREFIX
    base = os.path.abspath(os.path.expanduser(root)) if root else vault_root()
    if not os.path.isdir(base):
        return []
    out: list[str] = []
    for dirpath, _dirs, files in os.walk(base):
        out.extend(os.path.join(dirpath, f) for f in files if not f.startswith(ATOMIC_TMP_PREFIX))
    return sorted(out)


def migrate_vault(new_root: str, *, old_root: Optional[str] = None, move: bool = False) -> list[tuple]:
    """Relocate the vault to `new_root` (e.g. an external HDD). Copies (or MOVES, if `move=True`) every file
    under `old_root` (default: the current `vault_root()`) to the same relative path under `new_root`, 0600.
    Returns [(src, dest), ...] for what was transferred. Does NOT change `$MNEM_VAULT` — after a successful
    migrate, point `$MNEM_VAULT` at `new_root` (that env change is the switch; this just moves the bytes).
    Idempotent-ish: re-running overwrites destinations. Refuses to migrate a vault onto itself."""
    src_root = os.path.abspath(os.path.expanduser(old_root)) if old_root else vault_root()
    dest_root = os.path.abspath(os.path.expanduser(os.path.expandvars(new_root)))
    if src_root == dest_root:
        raise ValueError(f"new_root is the current vault ({dest_root}) — nothing to migrate")
    transferred: list[tuple] = []
    for src in list_vault(src_root):
        rel = os.path.relpath(src, src_root)
        dest = os.path.join(dest_root, rel)
        with open(src, "rb") as f:
            _write_0600(dest, f.read())
        if move:
            os.remove(src)
        transferred.append((src, dest))
    return transferred
