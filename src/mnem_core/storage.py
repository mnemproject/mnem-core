"""The storage yObj — a byte-holder: the accession record for a medium (disk / cloud bucket /
vault / tape) that holds a mnembook's content (the storage/ folder).

A storage record is the durable-media side of preservation: WHAT kind of medium, its lifecycle status,
the **fixity anchor** (the book `root_kuri` it must re-derive to), and — as base `graph` edges in one
authoritative direction — WHICH book it holds (`custody:storedOn` → the book) and WHERE it physically
lives (`spatial:within` → a location). The schema has no `stores`/`within` scalar fields; the bindings
are edges (the reverse is derived at read time, never stored). The **accession number** is this yObj's
uuid (what the QR encodes).

Pure builder (like principal/address/credential) returning a schema-valid `/ytypes/storage/` (1.0.0)
yObj that carries base's required fields, so it validates against the resolved (base ⊕ storage) schema.
The schema's x:enum vocabularies are HINTS jsonschema won't enforce, so the builder enforces them — an
out-of-vocabulary value raises rather than silently corrupting an immutable, content-addressed yObj.
"""
from __future__ import annotations

import re
from typing import Optional
from uuid import UUID, uuid5

from .tree import yobj_kuri

STORAGE_YTYPE = "/ytypes/storage/"

# storage 1.0.0 x:enum vocabularies
STORAGE_KINDS = ("cloud_object_store", "harddisk", "vault", "tape", "other")
STATUSES = ("online", "offline", "archived", "lost", "decommissioned")
PROVIDERS = ("gcp", "aws", "azure", "on-prem", "local", "other")

# closed-vocabulary edge predicates this yObj authors
STORED_ON = "custody:storedOn"     # → the book whose bytes this medium holds
WITHIN = "spatial:within"          # → the location this medium physically lives in
REPLICATES = "identity:replicates" # → the source storage record this medium is a replica of
PART_OF = "part:isPartOf"          # → the disk series this volume belongs to

_STORAGE_UUID_NAMESPACE = UUID("5e3a1f7c-0b2d-4c6e-9a1b-2c3d4e5f6071")
_NAME_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _safe_name(s: str) -> str:
    return _NAME_RE.sub("_", s).strip("_") or "storage"


def _leaf_label(path: str) -> str:
    seg = path.rstrip("/").split("/")[-1]
    return seg[:-5] if seg.endswith(".yobj") else seg or path


def _edge(predicate: str, ytype: str, ytype_label: str, yobj: str) -> dict:
    return {"predicate": predicate, "ytype": ytype, "ytype_label": ytype_label,
            "yobj": yobj, "yobj_label": _leaf_label(yobj)}


def build_storage(storage_kind: str, *, status: str = "online", fixity_anchor: Optional[str] = None,
                  stores: Optional[str] = None, within: Optional[str] = None,
                  replicates: Optional[str] = None, part_of: Optional[str] = None,
                  accessioned_at: Optional[str] = None, media_lifetime: Optional[str] = None,
                  last_verified: Optional[str] = None, serial_number: Optional[str] = None,
                  make: Optional[str] = None, model: Optional[str] = None,
                  connection_interface: Optional[str] = None, manufactured_year: Optional[int] = None,
                  provider: Optional[str] = None, region: Optional[str] = None,
                  capacity_bytes: Optional[int] = None, used_bytes: Optional[int] = None,
                  volume_label: Optional[str] = None, filesystem: Optional[str] = None,
                  disk_type: Optional[str] = None, encryption: Optional[str] = None,
                  name: Optional[str] = None,
                  label: Optional[str] = None, description: Optional[str] = None,
                  uuid: Optional[str] = None) -> dict:
    """Build a schema-valid `/ytypes/storage/` (1.0.0) accession record.

    `storage_kind` — the medium ∈ STORAGE_KINDS (the only type-required field).
    `fixity_anchor` — the book `root_kuri` this medium must re-derive to (the fixity check's target).
    `stores`       — the book's lookup path / identity this medium holds → a `custody:storedOn` edge.
    `within`       — the location's lookup path this medium lives in → a `spatial:within` edge.
    `replicates`   — the source storage record this medium copies → an `identity:replicates` edge (the
                     one authoritative direction; the reverse is derived).
    `part_of`      — the disk series this volume belongs to → a `part:isPartOf` edge (chain tapping).
    `status`       — online | offline | archived | lost | decommissioned (lifecycle).
    harddisk/tape: `serial_number`/`make`/`model`/`connection_interface`/`manufactured_year`/
    `volume_label`/`filesystem`/`disk_type`/`encryption`/`used_bytes` (all existing storage 1.0.0 fields);
    cloud: `provider`/`region`/`capacity_bytes`. `uuid` (the accession number) defaults to a deterministic
    uuid5 of the serial number (or fixity anchor) so the yObj is byte-for-byte reproducible.

    Raises ValueError on an out-of-vocabulary enum value (jsonschema can't — x:enum is a hint)."""
    for field, value, allowed in (("storage_kind", storage_kind, STORAGE_KINDS),
                                  ("status", status, STATUSES)):
        if value not in allowed:
            raise ValueError(f"{field}={value!r} not in {allowed}")
    if provider is not None and provider not in PROVIDERS:
        raise ValueError(f"provider={provider!r} not in {PROVIDERS}")

    graph = []
    if stores:
        graph.append(_edge(STORED_ON, "/ytypes/list/", "Book", stores))
    if within:
        graph.append(_edge(WITHIN, "/ytypes/location/", "Location", within))
    if replicates:
        graph.append(_edge(REPLICATES, STORAGE_YTYPE, "Storage", replicates))
    if part_of:
        graph.append(_edge(PART_OF, "/ytypes/storage_series/", "Storage series", part_of))

    key = serial_number or fixity_anchor or label or name or storage_kind
    yobj = {
        "ytype": STORAGE_YTYPE,
        "ytype_label": "Storage",
        "name": _safe_name(name or (f"storage-{serial_number}" if serial_number else f"storage-{storage_kind}")),
        "label": label or (f"{storage_kind} {serial_number}" if serial_number else storage_kind),
        "description": description or f"{storage_kind} storage medium ({status}).",
        "uuid": uuid or str(uuid5(_STORAGE_UUID_NAMESPACE, f"storage:{key}")),
        "storage_kind": storage_kind,
        "status": status,
        "graph": graph,
    }
    for k, v in (("fixity_anchor", fixity_anchor), ("accessioned_at", accessioned_at),
                 ("media_lifetime", media_lifetime), ("last_verified", last_verified),
                 ("serial_number", serial_number), ("make", make), ("model", model),
                 ("connection_interface", connection_interface),
                 ("manufactured_year", manufactured_year), ("provider", provider),
                 ("region", region), ("capacity_bytes", capacity_bytes), ("used_bytes", used_bytes),
                 ("volume_label", volume_label), ("filesystem", filesystem), ("disk_type", disk_type),
                 ("encryption", encryption)):
        if v is not None:
            yobj[k] = v
    return yobj


def storage_kuri(storage_yobj: dict) -> str:
    """The content address of a storage yObj — `blake3://<hash>`."""
    return yobj_kuri(storage_yobj)
