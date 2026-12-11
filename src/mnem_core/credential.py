"""The credential yObj — a CUSTODY RECORD for off-box secret material (the credentials/ folder).

This is the operator's mandatory key-custody table: seeds, node keys, GRANDPA keys, session keystores,
service-account keys, deploy keys, DNS tokens, TLS keys — the set most dangerous to lose, and the thing
`addresses/` (ss58 public identity only) structurally cannot home. A credential yObj records WHAT the
secret is (`credential_kind`), a NON-secret `fingerprint`, its lifecycle, and WHERE it lives — a
`custody:sealedOn` device or `custody:storedOn` storage edge. It NEVER carries the secret bytes: the
builder has no parameter for them, so a raw seed cannot enter a credential yObj even by mistake.

Pure builder, like principal.py/commit.py; returns a schema-valid `/ytypes/credential/` (2.0.0) yObj
that carries base's required fields (so it validates against the resolved base ⊕ credential schema). The
schema's vocabularies are `x:enum` hints (jsonschema does not enforce them), so the builder enforces
them — an out-of-vocabulary value raises ValueError.
"""
from __future__ import annotations

import re
from typing import Optional
from uuid import UUID, uuid5

from .tree import yobj_kuri

CREDENTIAL_YTYPE = "/ytypes/credential/"

# the credential 2.0.0 x:enum vocabularies
CREDENTIAL_KINDS = ("seed", "node_key", "grandpa_key", "session_keystore", "service_account_key",
                    "deploy_key", "dns_token", "tls_key", "encryption_key", "api_token", "other")
STATUSES = ("active", "revoked", "rotated")

# the closed-vocabulary custody edge predicates this yObj authors (base graph[].predicate enum)
SEALED_ON = "custody:sealedOn"   # → a device that holds the secret
STORED_ON = "custody:storedOn"   # → a storage vessel that holds the secret

_CREDENTIAL_UUID_NAMESPACE = UUID("c2ede411-7a6b-4c5d-8e9f-0a1b2c3d4e5f")

_NAME_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _safe_name(s: str) -> str:
    """A base-`name`-safe slug (`^[a-zA-Z0-9_-]+$`)."""
    return _NAME_RE.sub("_", s).strip("_") or "credential"


def _leaf_label(path: str) -> str:
    seg = path.rstrip("/").split("/")[-1]
    return seg[:-5] if seg.endswith(".yobj") else seg or path


def _edge(predicate: str, ytype: str, ytype_label: str, yobj: str) -> dict:
    return {"predicate": predicate, "ytype": ytype, "ytype_label": ytype_label,
            "yobj": yobj, "yobj_label": _leaf_label(yobj)}


def build_credential(credential_kind: str, *, name: str, fingerprint: Optional[str] = None,
                     status: str = "active", valid_from: Optional[str] = None,
                     valid_until: Optional[str] = None, rotation_policy: Optional[str] = None,
                     sealed_on: Optional[str] = None, stored_on: Optional[str] = None,
                     label: Optional[str] = None, description: Optional[str] = None,
                     uuid: Optional[str] = None) -> dict:
    """Build a schema-valid `/ytypes/credential/` (2.0.0) custody record. NEVER stores the secret bytes.

    `credential_kind` — what the secret is ∈ CREDENTIAL_KINDS; the only type-required field.
    `name`            — the operator's stable handle for this credential (required; also seeds the
                        deterministic uuid). There is no natural unique key for a secret, so the handle
                        is mandatory.
    `fingerprint`     — a NON-secret identifier (a public key, key id, or hash); never the secret itself.
    `status`          — active | revoked | rotated.
    `valid_from` / `valid_until` — ISO-8601 lifecycle window (passed in; omitted when None).
    `rotation_policy` — optional human note on how/when this is rotated.
    `sealed_on`       — lookup path of the device holding it → a `custody:sealedOn` edge.
    `stored_on`       — lookup path of the storage vessel holding it → a `custody:storedOn` edge.
    `uuid`            — defaults to a deterministic uuid5 of the name.

    Raises ValueError on a missing name or an out-of-vocabulary enum (jsonschema cannot — x:enum hints).
    There is intentionally NO parameter for the secret material."""
    if credential_kind not in CREDENTIAL_KINDS:
        raise ValueError(f"credential_kind={credential_kind!r} not in {CREDENTIAL_KINDS}")
    if status not in STATUSES:
        raise ValueError(f"status={status!r} not in {STATUSES}")
    if not name:
        raise ValueError("name is required (the operator's stable handle for this credential)")

    graph = []
    if sealed_on:
        graph.append(_edge(SEALED_ON, "/ytypes/device/", "Device", sealed_on))
    if stored_on:
        graph.append(_edge(STORED_ON, "/ytypes/storage/", "Storage", stored_on))

    yobj = {
        "ytype": CREDENTIAL_YTYPE,
        "ytype_label": "Credential",
        "name": _safe_name(name),
        "label": label or name,
        "description": description
        or f"Custody record for a {credential_kind} (off-box secret; the secret bytes are NOT stored here).",
        "uuid": uuid or str(uuid5(_CREDENTIAL_UUID_NAMESPACE, f"credential:{name}")),
        "credential_kind": credential_kind,
        "status": status,
        "graph": graph,
    }
    if fingerprint is not None:
        yobj["fingerprint"] = fingerprint
    if valid_from is not None:
        yobj["valid_from"] = valid_from
    if valid_until is not None:
        yobj["valid_until"] = valid_until
    if rotation_policy is not None:
        yobj["rotation_policy"] = rotation_policy
    return yobj


def credential_kuri(cred_yobj: dict) -> str:
    """The content address of a credential yObj — `blake3://<hash>`."""
    return yobj_kuri(cred_yobj)
