"""Clean-slate bootstrap (C6 — the Eval-1 entry): decide local vs cloud, and know what
infrastructure to set up vs what's already there.

Inventory-first (the operator skill's inventory-and-health step, always run first):
you never provision blindly — you preflight, then stand up only what's missing. This module is the
pure config + plan + preflight; actually provisioning (start a local devnet / connect the cloud
chain, ensure storage, run the serving layer, create the inventory mnembook) is the chain-touching
follow-up (run attended, on a machine set aside for it, never against nodes that are serving).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, replace
from typing import Optional, Protocol, runtime_checkable

# The infra the eval needs stood up from a clean slate, in dependency order.
BOOTSTRAP_STEPS = ("chain", "storage", "serving", "inventory_mnembook")

LOCAL_CHAIN = "ws://127.0.0.1:9944"
# Placeholders: a cloud deployment names its own chain endpoint and bucket (every live caller passes
# `chain_url=` and `cloud_store_ref=`). `chain_url` is only rendered by `preflight`; a bucket name with
# angle brackets is not a valid GCS name, so an unset store fails loudly rather than writing elsewhere.
CLOUD_CHAIN = "wss://rpc.example.org"
CLOUD_STORE_REF = "gs://<your-bucket>"
DEFAULT_SERVING = "http://localhost:8066"


@dataclass(frozen=True)
class StackConfig:
    mode: str                            # "local" | "cloud"
    chain_url: str
    storage_dir: Optional[str]           # local mode: a directory
    cloud_store_ref: Optional[str]       # cloud mode: e.g. gs://bucket
    serving_origin: str
    inventory_book_uuid: str
    inventory_channel_id: Optional[int]  # None until the inventory mnembook is created on-chain
    index_db_path: Optional[str] = None  # lookup-path index: sqlite file (shared w/ the index process), else in-memory
    index_backend: Optional[str] = None  # None → sqlite (if index_db_path) / in-memory; "datastore" → opt into the managed Datastore index
    shared_index_url: Optional[str] = None  # master (content-node) index origin; set → writes push the projection there too
    chain_name: Optional[str] = None     # the chain's name → permalink host `<chain>.local` (content.permalink.chain_name_for)


def default_config(mode: str, *, deployment: Optional[str] = None, genesis: Optional[str] = None,
                   **overrides) -> StackConfig:
    """Sensible defaults per mode; `**overrides` replace any field (validated).

    `deployment` / `genesis` say WHICH archive this stack is for, so the chain name (the `<name>.local`
    permalink host) is read from the operator vault's `deployments/<name>/` — the archive's provisioned
    name — rather than falling back. An entrypoint that knows either passes it; with neither, the
    `MNEM_DEPLOYMENT` env (the ops scripts' name for the archive) stands in for `deployment`. Neither is a
    config field: they only decide `chain_name`, and an explicit `chain_name=` override still wins."""
    if mode == "local":
        cfg = StackConfig(mode="local", chain_url=LOCAL_CHAIN,
                          storage_dir="~/.mnem-archivist/store", cloud_store_ref=None,
                          serving_origin=DEFAULT_SERVING, inventory_book_uuid="inventory",
                          inventory_channel_id=None)
    elif mode == "cloud":
        cfg = StackConfig(mode="cloud", chain_url=CLOUD_CHAIN,
                          storage_dir=None, cloud_store_ref=CLOUD_STORE_REF,
                          serving_origin=DEFAULT_SERVING, inventory_book_uuid="inventory",
                          inventory_channel_id=None)
    else:
        raise ValueError(f"mode must be 'local' or 'cloud', got {mode!r}")
    # The chain's NAME is what every new permalink is hosted on (`https://<chain>.local/…`). A
    # plain-string coordinate like MNEM_INVENTORY_BOOK_UUID, so every entrypoint picks it up the same way.
    # Where it comes from: content.permalink.chain_name_for — MNEM_CHAIN_NAME as an override, then the
    # vault's deployments/<deployment>/ (or the one vault deployment on `genesis`), else a cloud tenant's
    # MNEM_TENANT_ID. Called with NO deployment,
    # the vault step never ran and a local tool fell straight through to the fallback.
    if "chain_name" not in overrides:
        from .permalink import chain_name_for
        if deployment is None and genesis is None:
            deployment = os.environ.get("MNEM_DEPLOYMENT") or None
        name = chain_name_for(deployment, genesis=genesis)
        if name:
            cfg = replace(cfg, chain_name=name)
    if overrides:
        unknown = set(overrides) - set(cfg.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown config overrides: {sorted(unknown)}")
        cfg = replace(cfg, **overrides)
    return cfg


@runtime_checkable
class Probes(Protocol):
    """Read-only checks of what infra already exists. Injected — real ones do RPC/fs/http; tests fake."""

    def chain_reachable(self) -> bool: ...
    def storage_present(self) -> bool: ...
    def serving_up(self) -> bool: ...
    def inventory_exists(self) -> bool: ...


@dataclass(frozen=True)
class StepStatus:
    name: str
    ready: bool
    detail: str


def preflight(config: StackConfig, probes: Probes) -> list[StepStatus]:
    """Inventory-first check of each bootstrap step against the chosen config."""
    store_detail = config.storage_dir if config.mode == "local" else config.cloud_store_ref
    checks = {
        "chain": (probes.chain_reachable, config.chain_url),
        "storage": (probes.storage_present, store_detail),
        "serving": (probes.serving_up, config.serving_origin),
        "inventory_mnembook": (probes.inventory_exists,
                               f"book {config.inventory_book_uuid} (channel {config.inventory_channel_id})"),
    }
    return [StepStatus(name=n, ready=bool(checks[n][0]()), detail=str(checks[n][1])) for n in BOOTSTRAP_STEPS]


def missing(statuses: list[StepStatus]) -> list[str]:
    """The steps still to set up — the bootstrap to-do, in dependency order."""
    return [s.name for s in statuses if not s.ready]


def is_ready(statuses: list[StepStatus]) -> bool:
    return not missing(statuses)
