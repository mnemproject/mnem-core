"""The service yObj (yettagam `/ytypes/service/` 1.1.0) — a running node/process in the deployment (the
`services/` inventory folder): a validator, index, media server, coordinator, gateway, …

A service record is the sole owner of node-role (the model's rule: read node-role from `services/`, never
cache it elsewhere). WHAT it is (`service_kind`), where it's reachable (`peer_id`/`endpoint`), its
lifecycle (`status`), and — as a base `graph` edge in one authoritative direction — WHICH device it runs on
(`custody:runsOn` → the device). `serves_channels` is a scalar list of channel ids (membership, not edges).

Pure builder (like principal/address/storage/location/credential) returning a schema-valid yObj that
carries base's required fields (incl. `uuid`), so it validates against the resolved (base ⊕ service) schema.
The schema's x:enum vocabularies are HINTS jsonschema won't enforce, so `service_record_refusal` enforces
them — an out-of-vocabulary value raises rather than silently corrupting an immutable, content-addressed
yObj — and it is consulted at BUILD time (`build_service`) AND at FILE time (the per-ytype hook in
`content.record_vocab`, which `PrincipalBook.put_asset` runs on every infra write). One implementation,
two moments: a build-time-only check is not a wall, because a record can reach the book without the
builder (where `tier='Mainnet'` filed straight past the permanence gate).
"""
from __future__ import annotations

import re
from typing import Optional
from uuid import UUID, uuid5

from .tree import yobj_kuri

SERVICE_YTYPE = "/ytypes/service/"

# service x:enum vocabularies.
#
# THE VOCABULARY NAMES WHAT WE ACTUALLY RUN, AND IT GROWS BY ADDITION. A service record is "the sole
# authoritative home of node-role" (module docstring), so a role that names nothing real is worse than a
# longer list: forcing `chain-relay` into `coordinator`, or `custodian-signer` into `worker`, writes a FALSE
# claim into the one field every reader trusts for what a node is. An audit of a live deployment found
# services with no honest label here — `toolbox`, `chain-relay`, `custodian-signer` are those roles.
#
# They are ROLES, not service names. The record already carries `name` (`example-toolbox` is a name), and a
# vocabulary member that is a product name conflates the two fields and bakes branding into a role.
#
# ADD, NEVER REPLACE. Every member below is written across live records — chain deployments file `validator`
# and `archive` nodes, `rpc`/`gateway`/`worker`/`index`/`media` are all in use — so dropping one does not
# tidy the vocabulary, it invalidates records already in books whose next write would then be refused.
#
# NOTE THE MIRROR DIVERGENCE, PRECISELY. `schemas/yettagam/service.ytype` is a MIRROR of yettagam.net
# (re-mirrored only after a YIP), and it is CURRENT at `$version` 1.1.0: it already declares
# `chain_lifecycle` and `controls`. What lags is specifically the `service_kind` and `status` `x:enum`
# lists, which still hold the pre-audit set. That costs nothing at runtime — `x:enum` is an extension
# keyword jsonschema ignores, and THESE tuples are the only enforcement any of these values has — but the
# three new roles AND `retired` have to graduate through a YIP before the mirrored hints agree with the
# wall. (Reconcile with the hosted control plane's provisioner in the same pass: it still believes 1.0.0 has
# no `chain_lifecycle` and carries the marker in `description` as a stopgap.)
SERVICE_KINDS = ("validator", "light", "bootnode", "archive", "rpc", "gateway", "coordinator", "index",
                 "media", "intelligence", "backup", "build", "worker", "storage",
                 "toolbox", "chain-relay", "custodian-signer", "drive", "concierge", "other")
# `drive` is the drive service's role: a service that ACCEPTS files into a book's folder and SERVES
# them to holders of a scoped, expiring link (`content.drive_link`). It is not a `gateway` (that is the
# media server, serving sealed bytes to key holders) and not `storage` (it holds nothing of its own) — it
# writes and decrypts as its own seat on behalf of people who hold no key at all.
# `concierge` is a custodian's agent service: one that holds a seat and acts for a keyless
# session. A local addition — the mirrored `x:enum` hint in
# `/ytypes/service/` catches up in the YIP pass this module already owes for `toolbox`/`chain-relay`/….

# `retired` IS THE SAME FIX, ONE FIELD OVER — the vocabulary must name what we actually DO, and we retire
# services. `physical.commission.decommission` tears the resource down and then files the record with its
# type's terminal status; the whole repo's word for that is `retired` (domain_mapping, agents, email_route,
# product, bootstrap_template, cloudrun's own STATUSES, app_decommission). This tuple had no retirement word
# at all, so once the vocabulary was walled at file time, retiring a service RAISED — after the irreversible
# teardown had already run, leaving the resource gone and the book still saying `active`. That is exactly the
# state a review reversed the ordering to prevent, reached through the wall itself.
#
# The other two earn their place and stay (ADD, never replace):
#   `inactive` — a service that is DOWN but not gone. It is what a `chain_lifecycle="dynamic"` node is
#     between janitor stop and restart, and it is the honest reading of a paused process. It is NOT a
#     synonym for retired: a decommission destroys the resource, and a record that says `inactive` invites
#     someone to start it again.
#   `degraded` — up and failing. Live health is a `service_health` record (`physical.service_health`, its
#     own up/degraded/down/unknown), so this is rarely the right field to write; it is declared by the
#     mirrored type and dropping it would be a REPLACEMENT, which is the thing this change refuses to do.
# `retired` was the only real gap.
STATUSES = ("active", "inactive", "degraded", "retired")
# For a chain-node service — declared by the type, writable by hand (this builder has no parameter for it).
CHAIN_LIFECYCLES = ("always_on", "dynamic")

# THE CLOSED VOCABULARIES, AS DATA — read once by `service_record_refusal`, which is the build-time check
# AND the file-time check. Each entry is `(field, allowed, optional)`; an optional field may be ABSENT
# (only `service_kind` is type-required, and every record predating a field has none), never wrong.
#
# `controls` is deliberately NOT here: the type itself calls it "a UI-hint vocabulary (x:enum), not
# enforced; a site may surface its own control names" — it is an OPEN list, and enforcing it would refuse
# records the type permits.
_CLOSED_VOCABULARIES = (
    ("service_kind", SERVICE_KINDS, False),
    ("status", STATUSES, True),
    ("chain_lifecycle", CHAIN_LIFECYCLES, True),
)


def service_record_refusal(record: dict) -> Optional[str]:
    """Every closed vocabulary a `/ytypes/service/` record must satisfy, as a refusal message or None.
    Also the checker for `physical.service_config`, whose type `inherits_from: ["/ytypes/service/"]` and
    therefore inherits this vocabulary rather than restating it.

    THE ONE IMPLEMENTATION, CONSULTED AT BOTH MOMENTS — by `check_service_record` (which raises) from
    `build_service`, and by the per-ytype hook `content.record_vocab` runs inside `put_asset`. That shape
    is the `domain_mapping.tier` resolution applied here: the finding there was a rule stated in two places whose
    disagreement was the defect, so the fix was not a second copy at file time but ONE checker both moments
    call. `x:enum` is an extension keyword jsonschema IGNORES, so `validate_yobj(strict=True,
    require_schema=True)` — which closes the record's SHAPE — sees nothing wrong with
    `service_kind='Validator'`. This function is the only enforcement these vocabularies have.

    It gates WRITES, never reads. A record already in a book with an out-of-vocabulary kind stays readable,
    listable and censusable; it is refused only when something tries to write it again.

    THE WEDGE ESCAPE, NAMED (because the next person to meet one should not have to rediscover it). A
    record whose vocabulary has drifted is not stuck the way a `domain_mapping` could be: the
    inventory leaf is keyed by `asset_uuid` (`put_asset`), so re-filing a CORRECTED record supersedes the
    drifted one in place and the version trail keeps the original. The escape is ALL-OR-NOTHING, and that
    is the part that surprises people: every drifted field must be corrected in the SAME write. Fixing only
    the kind on a record that also carries a drifted status is refused by the status, and vice versa —
    the obvious operator move (fix one field, re-file, repeat) never terminates. Correct them together."""
    from .record_vocab import closed_vocabulary_refusal
    return closed_vocabulary_refusal(record, _CLOSED_VOCABULARIES)


def check_service_record(record: dict) -> None:
    """`service_record_refusal`, RAISED — `ValueError`, the form `build_service` and the file-time hook
    both use. Derives nothing of its own."""
    refusal = service_record_refusal(record)
    if refusal is not None:
        raise ValueError(refusal)

RUNS_ON = "custody:runsOn"   # → the device this service runs on

_SERVICE_UUID_NAMESPACE = UUID("9b1c2d3e-4f50-4617-8a29-3b4c5d6e7f80")
_NAME_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _safe_name(s: str) -> str:
    return _NAME_RE.sub("_", s).strip("_") or "service"


def _leaf_label(path: str) -> str:
    seg = path.rstrip("/").split("/")[-1]
    return seg[:-5] if seg.endswith(".yobj") else seg or path


def _edge(predicate: str, ytype: str, ytype_label: str, yobj: str) -> dict:
    return {"predicate": predicate, "ytype": ytype, "ytype_label": ytype_label,
            "yobj": yobj, "yobj_label": _leaf_label(yobj)}


def build_service(service_kind: str, *, status: str = "active", runs_on: Optional[str] = None,
                  peer_id: Optional[str] = None, endpoint: Optional[str] = None,
                  serves_channels: Optional[list] = None, name: Optional[str] = None,
                  label: Optional[str] = None, description: Optional[str] = None,
                  uuid: Optional[str] = None) -> dict:
    """Build a schema-valid `/ytypes/service/` (1.1.0) record for one running node/process.

    `service_kind` — the role ∈ SERVICE_KINDS (the only type-required field).
    `runs_on`      — the device's lookup path/identity this service runs on → a `custody:runsOn` edge.
    `peer_id`/`endpoint` — reachability (the node's libp2p peer id / host:port). `status` — active|inactive|
    degraded. `serves_channels` — channel ids this service serves (a scalar list, not edges). `uuid`
    (base-required) defaults to a deterministic uuid5 of peer_id/endpoint/name/kind so the yObj is
    reproducible.

    Raises ValueError on an out-of-vocabulary enum value (jsonschema can't — x:enum is a hint), via
    `check_service_record` — the SAME checker the file path runs, so the builder and the wall cannot drift
    apart. The check is on the assembled record rather than on the arguments for exactly that reason."""
    graph = []
    if runs_on:
        graph.append(_edge(RUNS_ON, "/ytypes/device/", "Device", runs_on))

    key = peer_id or endpoint or name or service_kind
    yobj: dict = {
        "ytype": SERVICE_YTYPE,
        "ytype_label": "Service",
        "name": _safe_name(name or f"service-{service_kind}"),
        "label": label or service_kind,
        "description": description or f"{service_kind} service ({status}).",
        "uuid": uuid or str(uuid5(_SERVICE_UUID_NAMESPACE, f"service:{key}")),
        "service_kind": service_kind,
        "status": status,
        "graph": graph,
    }
    for k, v in (("peer_id", peer_id), ("endpoint", endpoint), ("serves_channels", serves_channels)):
        if v is not None:
            yobj[k] = v
    check_service_record(yobj)
    return yobj


def service_kuri(service_yobj: dict) -> str:
    """The content address of a service yObj — `blake3://<hash>`."""
    return yobj_kuri(service_yobj)
