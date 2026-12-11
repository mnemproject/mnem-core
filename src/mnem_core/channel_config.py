"""The `channel_config` yType — the custodian's per-mnembook OPERATING POLICY, and its publication to
the channel's on-chain `functional_metadata` so the book's own operators can read it (the config-in-inventory
convention).

Two homes, one record:
- **Source of truth** — a `channel_config` record per mnembook in the custodian's PRINCIPAL/inventory
  book (sealed, book-local-validated, listed alongside `service_config`). The custodian owns it.
- **Published projection** — the SAME config, stored PUBLIC (unsealed governance — an operator must be
  able to read policy at startup WITHOUT the content key) in the target channel's store and pointed at
  by the channel's `functional_metadata` (extrinsic #19, custodian-only). ONE-WAY custodian→channel.

The publish is content-first (the pallet enforces it: `functional_metadata` must point at an EXISTING
arikuri): push the config yObj to the channel store → `add_arikuri` → `set_functional_metadata`.

IMPORTANT — this config is ADVISORY POLICY, not chain enforcement. `protected_main: true` tells
well-behaved operators to file pull_requests rather than self-merge; the CHAIN does not stop an actant
from CASing main. The hard wall is the ACTANT SET (an operator who must never write main is simply not
an actant); `channel_config` expresses intent + parameters that cooperative operators honor.

The ENFORCED counterpart (metarium v5) is the channel's on-chain `adhoc_arikuri_allowed` flag — a
native ChannelInfo field the PALLET checks at dispatch (`channel_adhoc_arikuri_policy_set`, call 33). It
governs the write MECHANICS (ad-hoc arikuris vs the
single-call commit), not who may write; the actant set stays the ACL wall, and this yObj stays the
advisory operating-intent layer.
"""
from __future__ import annotations

import json
from typing import Any, Optional
from uuid import UUID, uuid5

CHANNEL_CONFIG_YTYPE = "/ytypes/channel_config/"
CHANNEL_CONFIG_FOLDER = "channel_config"
_UUID_NAMESPACE = UUID("2d9f4b17-6c8a-4e31-9b57-0a1c3e6d8f42")

STATUSES = ("active", "retired")


class ChannelConfigError(ValueError):
    """A functional_metadata pointer resolved to bytes that are NOT a well-formed channel_config yObj —
    a mis-pointed / stale arikuri that must NOT be handed back as trusted policy."""

CHANNEL_CONFIG_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    "$version": "1.1.0",
    "$role": "type-definition",
    "name": "channel_config",
    "label": "Channel Config",
    "description": (
        "A custodian's operating policy for ONE mnembook it governs — published to the channel's "
        "functional_metadata so the book's operators read it at startup. ADVISORY policy (cooperative), "
        "NOT chain enforcement: protected_main asks operators to PR rather than self-merge; the actant "
        "set is what actually gates writes."
    ),
    "kind": "concrete",
    "final": False,
    "singleton": False,
    "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {
        "type": "object",
        "properties": {
            "target_book": {"type": "string"},   # the mnembook (bookUUID) this config governs
            "channel": {"type": "integer"},       # its channel id
            "protected_main": {"type": "boolean"},  # advisory: operators PR to main, don't self-merge
            "mergers": {"type": "array", "items": {"type": "string"}},   # ss58 who process PRs (informational)
            "writers": {"type": "array", "items": {"type": "string"}},   # ss58 granted write (the ACL is authoritative)
            "policy": {"type": "string"},         # free-form / named policy note
            "index_endpoint": {"type": "string"},  # the DATA GATE: which index API this book binds to
            "media_endpoint": {"type": "string"},  # the media/content gateway this book binds to
            "status": {"type": "string"},
        },
        "required": ["target_book", "channel", "protected_main", "status"],
    },
}


def build_channel_config(target_book: str, channel: int, *, protected_main: bool = True,
                         mergers: Optional[list] = None, writers: Optional[list] = None,
                         policy: Optional[str] = None, index_endpoint: Optional[str] = None,
                         media_endpoint: Optional[str] = None, status: str = "active",
                         name: Optional[str] = None, label: Optional[str] = None,
                         description: Optional[str] = None) -> dict:
    """A schema-valid `channel_config` yObj. `uuid` is deterministic on `target_book`, so re-publishing
    a book's config SUPERSEDES its record (the version trail is the policy's audit log).

    `index_endpoint` / `media_endpoint` are the book's DATA GATE — which index API + media gateway its
    operators bind to (local OR remote read the SAME published value, so the gate is uniform). The custodian
    can RE-ROUTE a book to a different index by simply re-publishing this record with a new endpoint — a
    one-record supersede, NOT a data migration: the index is a projection rebuildable from the chain root +
    GCS, so a new index API server re-populates itself and serves from the new endpoint with nothing else in
    the system affected. Read keylessly at startup (`read_channel_config`)."""
    if status not in STATUSES:
        raise ValueError(f"status={status!r} not in {STATUSES}")
    if not target_book:
        raise ValueError("a channel_config governs a book — target_book is required")
    yobj: dict = {
        "ytype": CHANNEL_CONFIG_YTYPE, "ytype_label": "Channel Config",
        "name": name or f"config:{target_book}",
        "label": label or f"channel {channel} config",
        "description": description or (f"operating policy for {target_book} (ch{channel}); "
                                      f"protected_main={protected_main}"),
        "uuid": str(uuid5(_UUID_NAMESPACE, f"channel_config:{target_book}")),
        "graph": [],
        "target_book": target_book, "channel": int(channel),
        "protected_main": bool(protected_main), "status": status,
    }
    if mergers is not None:
        yobj["mergers"] = list(mergers)
    if writers is not None:
        yobj["writers"] = list(writers)
    if policy is not None:
        yobj["policy"] = policy
    if index_endpoint is not None:
        yobj["index_endpoint"] = index_endpoint
    if media_endpoint is not None:
        yobj["media_endpoint"] = media_endpoint
    return yobj


def channel_config_endpoints(config_yobj: dict) -> dict:
    """The book's DATA GATE from its `channel_config` — `{"index": <url|None>, "media": <url|None>}`. An
    app (local or remote) reads this at startup (via `read_channel_config`) to bind to the right index +
    media, so nothing is hardcoded and re-routing is a custodian re-publish, not a migration."""
    return {"index": (config_yobj or {}).get("index_endpoint"),
            "media": (config_yobj or {}).get("media_endpoint")}


def resolve_endpoints(config_yobj: Optional[dict], deployment_config: Optional[dict] = None) -> dict:
    """The EFFECTIVE `{index, media}` a book binds to: the per-book `channel_config` override WINS; where it
    is unset, fall back to the deployment's CORE endpoints (`deployment_config.core_endpoints`). So "app config
    defines the media server to push to" is an OVERRIDE, not a required duplicate — a book with no explicit
    endpoints inherits the shared core store-of-record, and a book that must route elsewhere says so."""
    own = channel_config_endpoints(config_yobj)
    core = {"index": None, "media": None}
    if deployment_config:
        core = {"index": deployment_config.get("core_index_endpoint"),
                "media": deployment_config.get("core_media_endpoint")}
    return {"index": own["index"] or core["index"], "media": own["media"] or core["media"]}


# ---- publish (custodian→channel) + read (operator) — the PUBLIC projection over functional_metadata ----

# Fields kept OUT of the public functional_metadata projection: operator ss58 lists + policy. `writers` is
# redundant (the on-chain actant set is the authoritative ACL) and `mergers` is informational, so neither is
# needed pre-key; publishing them would let anyone keylessly scrape the deployment's operator roster + policy
# as one off-chain document. They remain in the book-local SEALED record (`file_channel_config`).
_PUBLIC_REDACTED_FIELDS = ("writers", "mergers", "policy")


def _public_projection(config_yobj: dict) -> dict:
    """The endpoints-only PUBLIC view of a channel_config. An operator needs only the target + the data-gate
    endpoints (index/media) pre-key; the operator ss58 lists (writers/mergers) and policy are dropped here —
    the authoritative ACL is the on-chain actant set, and the full config is the sealed book-local record."""
    return {k: v for k, v in config_yobj.items() if k not in _PUBLIC_REDACTED_FIELDS}


def _public_bytes(config_yobj: dict) -> bytes:
    """Canonical JSON of the (redacted) public projection, stored PLAINTEXT so any operator resolves the
    data-gate endpoints from `functional_metadata` without the content key. See `_public_projection` — the
    operator ss58 lists + policy are NOT world-readable here."""
    return json.dumps(_public_projection(config_yobj), sort_keys=True, separators=(",", ":")).encode("utf-8")


def publish_channel_config(mnembook: Any, channel_store: Any, channel_id: int, config_yobj: dict, *,
                           signer: Any) -> str:
    """CONTENT-FIRST publish of a book's config to its channel's `functional_metadata`:
      1. store the config yObj PUBLIC (plaintext) in the channel store → kuri;
      2. `add_arikuri(kuri, channel)` — the pallet requires the pointer target to be an existing arikuri;
      3. `set_functional_metadata(channel, kuri)` — the one-way custodian→channel publish.
    Idempotent (content-addressed; re-publishing identical config is a no-op pointer set). Returns the
    config kuri. `signer` must be the custodian (or configurator)."""
    kuri = channel_store.put(_public_bytes(config_yobj))     # (1) content to the store FIRST
    mnembook.add_arikuri(kuri, channel_id, signer=signer)    # (2) attest it on the channel
    mnembook.set_functional_metadata(channel_id, kuri, signer=signer)  # (3) point functional_metadata at it
    return kuri


def _validate_public_config(config: Any, kuri: str) -> dict:
    """Defense-in-depth on the READ side. The write side (`file_channel_config`) strict-validates against
    the book-local type, but this public projection is resolved from an on-chain pointer with NO book-local
    type context — so a stale/mis-pointed `functional_metadata` arikuri (or a `set_functional_metadata` that
    slipped past the content-first gate) could otherwise be returned as trusted policy. Reject anything that
    isn't a well-formed `channel_config` yObj rather than hand untyped bytes back as governance."""
    if not isinstance(config, dict):
        raise ChannelConfigError(f"functional_metadata {kuri} is not a channel_config yObj (got {type(config).__name__})")
    if config.get("ytype") != CHANNEL_CONFIG_YTYPE:
        raise ChannelConfigError(f"functional_metadata {kuri} has ytype {config.get('ytype')!r}, "
                                 f"expected {CHANNEL_CONFIG_YTYPE!r}")
    missing = [f for f in CHANNEL_CONFIG_LOCAL_TYPE["schema"]["required"] if f not in config]
    if missing:
        raise ChannelConfigError(f"functional_metadata {kuri}: channel_config missing required field(s) {missing}")
    return config


def read_channel_config(mnembook: Any, channel_store: Any, channel_id: int) -> Optional[dict]:
    """OPERATOR-side read: resolve the channel's `functional_metadata` → fetch the public config yObj →
    parse + validate. A chain read + a store read, NO content key. Returns the config dict, or None if
    unpublished. Raises `ChannelConfigError` if the pointer resolves to bytes that aren't a valid
    channel_config (so a mis-pointed arikuri can't masquerade as policy)."""
    kuri = mnembook.channel_functional_metadata(channel_id)
    if not kuri:
        return None
    config = json.loads(bytes(channel_store.get(kuri)).decode("utf-8"))
    return _validate_public_config(config, kuri)
