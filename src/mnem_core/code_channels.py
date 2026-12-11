"""content.code_channels — where a chain's code channels are.

Each chain carries projects whose CODEBOOKS hold released code. The custodian records their coordinates as a
`code` block in its `deployment_config`; it travels deployment_config → project_whoami → the whoami's
`deployment{}` → refresh() → each operator's `deployment.json`, and the intake's public `/info` serves it:

    code: {"mnem-archivist": {"project_uuid": "<uuid>", "codebook": {"uuid": "<uuid>", "channel": <int>}},
           "mnem-reading-room": {...}, "mnem-cloud": {...}, "mnem-chain": {...}}

The products (`PRODUCTS`, a closed set — any other key is refused):

- `mnem-archivist` — the archivist library, ops and skills; operator-installable (`ops/release-code.py`,
  `ops/mnem-update.py`, the update service).
- `mnem-reading-room` — the Reading Room desktop client; operator-installable.
- `mnem-cloud` — the tenant's system code (control-api, provisioner, services) that tenant provisioning records
  on the tenant's own chain by the hosted control plane. NOT operator-installable.
- `mnem-chain` — the chain node's source (the Metarium fork built for this chain). The key is FIXED; the chain
  project's own project_id (e.g. `example-chain`) lives in its project record, not in the key. NOT
  operator-installable.

`PRODUCTS` is the set a `code` block may carry — it is NOT the list of products an operator can install or
release. Those lists live with their tools (`content.code_release.PRODUCTS` and the update service) and
stay `mnem-archivist` + `mnem-reading-room`; `OPERATOR_PRODUCTS` names that subset here. Nothing that offers
products to operators may iterate `PRODUCTS`.

The channels differ from chain to chain; nothing hard-codes them. This module is the ONE validator every
surface (physical.deployment_config, content.whoami, the intake) shares. Pure, no I/O.
"""
from __future__ import annotations

from uuid import UUID

#: the operator-installable products — the subset an operator's tools may offer (release / update / the update
#: service)
OPERATOR_PRODUCTS = ("mnem-archivist", "mnem-reading-room")
#: every key a `code` block may carry: the operator products plus the tenant system code and the chain node
PRODUCTS = OPERATOR_PRODUCTS + ("mnem-cloud", "mnem-chain")


def _uuid_str(value, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"code {where} must be a uuid string, got {value!r}")
    try:
        return str(UUID(value))
    except ValueError:
        raise ValueError(f"code {where} is not a uuid: {value!r}") from None


def validate_code_block(code) -> dict:
    """Validate a `code` block and return a normalized copy. Every wall is a `ValueError`: the block must be
    a dict keyed only by `PRODUCTS`, each value exactly `{project_uuid, codebook: {uuid, channel}}`, the
    uuids well-formed and `channel` a non-negative int (a bool is refused). Unknown keys are refused at
    every level. An empty dict is valid (a chain with no code channels yet). Any uuid spelling `uuid.UUID`
    accepts (uppercase, dashless, braced, `urn:uuid:`) comes back in the canonical lowercase dashed form."""
    if not isinstance(code, dict):
        raise ValueError(f"code must be an object, got {type(code).__name__}")
    unknown = [k for k in code if k not in PRODUCTS]
    if unknown:
        raise ValueError(f"code has unknown products {unknown} (allowed: {list(PRODUCTS)})")
    out: dict = {}
    for product, entry in code.items():
        if not isinstance(entry, dict) or set(entry.keys()) != {"project_uuid", "codebook"}:
            raise ValueError(f"code[{product!r}] must be exactly {{project_uuid, codebook}}, got {entry!r}")
        book = entry["codebook"]
        if not isinstance(book, dict) or set(book.keys()) != {"uuid", "channel"}:
            raise ValueError(f"code[{product!r}].codebook must be exactly {{uuid, channel}}, got {book!r}")
        channel = book["channel"]
        if isinstance(channel, bool) or not isinstance(channel, int) or channel < 0:
            raise ValueError(f"code[{product!r}].codebook.channel must be an int >= 0, got {channel!r}")
        out[product] = {"project_uuid": _uuid_str(entry["project_uuid"], f"[{product!r}].project_uuid"),
                        "codebook": {"uuid": _uuid_str(book["uuid"], f"[{product!r}].codebook.uuid"),
                                     "channel": channel}}
    return out
