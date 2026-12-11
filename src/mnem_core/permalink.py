"""Chain permalinks — `https://<chain>.local/<channel>/<path in book>`, one rule for EVERY chain.

It replaces two older forms for NEW links:
- the per-chain public domain of the older rule (`https://example-chain.example.org/…`, `<chain>.net`);
- the `mnem://<book>/…` / `mnem://<genesis>/<book>/objects/…` identities that inventory records and content
  QRs carried.

A permalink already written into a record, printed on a label or anchored on chain keeps the form it was
minted with — nothing is rewritten — so readers keep accepting `mnem://` (see `content.serving`).

The chain is named by a single DNS label (`example-chain`); the channel is one path segment (the Reading Room
uses the channel NUMBER, e.g. `7`); the path is the record's path inside the book.

WHERE THE NAME COMES FROM: ONE local record names an archive,
the operator vault's `deployments/<name>/` folder, filled when the archive is joined through its intake. Its folder
name IS the chain name. `chain_name_for` reads it; `MNEM_CHAIN_NAME` stays only as an override, and a cloud service
(which has no vault) falls back to `MNEM_TENANT_ID`, which every tenant service already has.
"""
from __future__ import annotations

import os
import re
from typing import Optional

_CHAIN_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_URL_RE = re.compile(r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.local/([^/]+)/(.*)$")


def chain_host(chain_name: str) -> str:
    """The permalink host of a chain: `<chain>.local`. The chain name is one DNS label — `example-chain`, not a
    host — so an old public domain passed by mistake is refused rather than embedded."""
    name = (chain_name or "").strip().lower()
    if not _CHAIN_NAME_RE.match(name):
        raise ValueError(f"chain name must be one DNS label (e.g. 'example-chain'), got {chain_name!r}")
    return f"{name}.local"


def permalink(chain_name: str, channel: "str | int", path: str) -> str:
    """`https://<chain>.local/<channel>/<path>`."""
    host = chain_host(chain_name)
    channel = str(channel if channel is not None else "").strip().strip("/")
    if not channel or "/" in channel:
        raise ValueError(f"channel must be one path segment, got {channel!r}")
    return f"https://{host}/{channel}/{path.lstrip('/')}"


#: the Reading Room's standard port: the room mints `http://<name>.local:8377/<channel number>/<path>` and redirects
#: a visit to https when this computer trusts it (Reading Room docs/metarium-links-plan.md, L2, 2026-11-30)
ROOM_PORT = 8377


def room_link(chain_name: str, channel_id: int, path: str) -> str:
    """The link the Reading Room answers for a record, as a QR or a printed label encodes it:
    `http://<chain>.local:8377/<channel number>/<path>` (the same form as the room's own `permalink_for`)."""
    from urllib.parse import quote  # noqa: PLC0415
    host = chain_host(chain_name)
    if isinstance(channel_id, bool) or not isinstance(channel_id, int) or channel_id < 0:
        raise ValueError(f"the channel is its NUMBER here, got {channel_id!r}")
    return f"http://{host}:{ROOM_PORT}/{channel_id}/{quote(path.lstrip('/'), safe='/-._~')}"


def parse_permalink(url: str) -> tuple[str, str, str]:
    """Inverse of `permalink` → `(chain_name, channel, path)` (path with a leading '/')."""
    m = _URL_RE.match(url or "")
    if not m or not m.group(3):
        raise ValueError(f"not a chain permalink https://<chain>.local/<channel>/<path>: {url!r}")
    return m.group(1), m.group(2), "/" + m.group(3)


def is_permalink(url: str) -> bool:
    try:
        parse_permalink(url)
        return True
    except ValueError:
        return False


def _label(name: Optional[str]) -> Optional[str]:
    n = (name or "").strip().lower()
    return n if _CHAIN_NAME_RE.match(n) else None


def chain_name_for(deployment: Optional[str] = None, *, genesis: Optional[str] = None,
                   vault_root: Optional[str] = None, env=None) -> Optional[str]:
    """The chain name (the `<name>.local` permalink host) for an archive, or None when nothing names it.

    In order:
    1. `MNEM_CHAIN_NAME`: an explicit override, as before.
    2. `deployment`: the operator vault's `deployments/<deployment>/` folder, when it exists. Its name is the name.
    3. `genesis`: the ONE vault deployment whose `deployment.json` names that genesis (two → None: no guessing).
    4. `MNEM_TENANT_ID`: a cloud tenant service's slug, which is its archive's name.
    A value that cannot be a host label is skipped, never embedded."""
    env = os.environ if env is None else env
    over = env.get("MNEM_CHAIN_NAME")
    if over and over.strip():
        return _label(over)
    if deployment or genesis:
        from . import operator_vault as ov
        root = vault_root or ov.vault_root()
        if deployment and _label(deployment) == deployment and os.path.isdir(ov.deployment_dir(root, deployment)):
            return deployment
        if genesis:
            try:
                names = ov.list_deployments(root)
            except OSError:
                names = []
            hits = [n for n in names if _genesis_of(ov, root, n) == genesis]
            if len(hits) == 1 and _label(hits[0]) == hits[0]:
                return hits[0]
    return _label(env.get("MNEM_TENANT_ID"))


class ArchiveNameConflict(ValueError):
    """Two sources name different archives for one run. Never resolved by picking one: the caller refuses."""


def bound_deployment(typed: Optional[str] = None, *, flag: str = "--deployment", env=None) -> Optional[str]:
    """The archive this run is for: the vault-bound `MNEM_DEPLOYMENT` (set by `ops/as-custodian.py` and the
    operator env from the bound vault folder) when it is set, else `typed`. A typed name that DISAGREES with
    the vault-bound one raises `ArchiveNameConflict` naming both — it would mint another archive's
    `<name>.local` permalinks for this one."""
    env = os.environ if env is None else env
    bound = (env.get("MNEM_DEPLOYMENT") or "").strip() or None
    typed = (typed or "").strip() or None
    if bound and typed and typed != bound:
        raise ArchiveNameConflict(
            f"{flag} {typed!r} is not the archive this run is bound to: MNEM_DEPLOYMENT is {bound!r} (the vault's "
            f"name for it). Drop {flag}, or run bound to {typed!r}.")
    return bound or typed


def check_chain_name_override(deployment: str, env) -> None:
    """`MNEM_CHAIN_NAME` outranks the vault in `chain_name_for`, so a run bound to a vault deployment must not
    carry one naming ANOTHER archive. Agreeing is fine; with no vault-bound deployment (a cloud service) this
    is never called and the override keeps working. Raises `ArchiveNameConflict` naming both."""
    over = (env.get("MNEM_CHAIN_NAME") or "").strip()
    if over and over.lower() != (deployment or "").strip().lower():
        raise ArchiveNameConflict(
            f"the environment sets MNEM_CHAIN_NAME={over!r}, but this run is bound to {deployment!r} (the vault's "
            f"name for the archive) — its permalinks would be minted as {over!r}.local. Unset MNEM_CHAIN_NAME, or "
            f"bind the deployment it names.")


def _genesis_of(ov, root: str, name: str) -> Optional[str]:
    try:
        return (ov.read_deployment(root, name) or {}).get("genesis")
    except (OSError, ValueError):
        return None                       # an unreadable deployment.json names no chain
