"""content.whoami — the operator's self-serve operational identity (yettagam `whoami` 1.0.0, YIP-0021).

A `whoami` answers **"who am I, who is my custodian, how do I reach them, and what do I run"** from an
authoritative, chain-anchored source — the operator's principal book — instead of local scratch a context
reset erases. It is filed at `WHOAMI_PATH` (`/whoami.yobj`) as a SEALED leaf, superseded in place: the
operator reads it with their OWN book content key (delivered on join in Packet 2), and the custodian reads
it as an actant on the book. It is NOT public — a world-readable whoami would let anyone keylessly enumerate
every operator's address, enc key, principal book, custodian coords, endpoints, and projects. The operator's
first, pre-key knowledge of the deployment endpoints comes from Packet 2 (`join_response`), not this leaf.

`whoami` is deliberately SEPARATE from `principal` and never enters the verify path:

  - `principal` is the co-signed SECURITY artifact (address↔enc_key bindings attested by `proof[]`) —
    stable, verified by `verify_principal`, consumed by the delivery gates;
  - `whoami` is the mutable, CUSTODIAN-ASSERTED operational surface (routing + roles) — its provenance is
    the custodian-signed anchor, it carries NO proof[], and it is re-projected on every role edit /
    custodian-config propagation / rotation.

The motivating incident: an operator guessed the custodian's request book from a stale
`join-response.json` — every filing 403'd, and the correct uuid was nowhere self-serve. The
`custodian.{request_book, request_channel, index_url}` triple IS the correspondence config; a consumer
verifies it with a `root_kuri` probe before trusting it (the SAME index may serve content books too — the
probe, not an assumption, decides).

`applications` carries `{app_id, roles[]}` — the DECLARED roles from the custodian's `app_role` policy
records (`physical.app_role`), never expanded compositions (expansion happens at check time via
`roles_for`) and never book maps (those are re-derivable from `book_registration` records by app_id).
Operator addresses are DISPENSABLE by doctrine (rotate, never recover): a rotation re-files this whoami
with the successor address; identity continuity lives in the principal.
"""
from __future__ import annotations

import re
from pathlib import Path
from uuid import UUID, uuid5

from .artifact_naming import _slug
from .code_channels import validate_code_block
from .vault import vault_root

WHOAMI_YTYPE = "/ytypes/whoami/"
WHOAMI_PATH = "/whoami.yobj"                       # fixed leaf at the principal-book root — supersede-in-place
WHOAMI_DESCRIPTION = "operator whoami."            # the FIXED base `description` — never caller prose
_WHOAMI_UUID_NAMESPACE = UUID("b7c4e6d2-9a1f-4c3b-8e5d-2f0a6b8c4d1e")

# The full role vocabulary — the single source (physical.app_role imports it; the bundled whoami.ytype
# x:enum mirrors it, pinned by a drift test). Two planes: ACCESS roles are enforced by chain seats + key
# grants over an app's purpose-classified books (book_registration: code|data); WORKFLOW roles by the
# custodian's request loop (deploy/pull_request routing). Composition (owner ⇒ all; editor ⇒ code-editor +
# data-editor; committer ⇒ code-editor ⇒ code-viewer; reviewer ⇒ code-viewer; NO cross-class code*↔data*
# implication) expands at CHECK time (`physical.app_role.expand_roles`), never in the stored records.
#
# `editor` is FULL AUTHORSHIP ON BOTH CLASSES WITHOUT OWNERSHIP — the role a project gives a collaborator
# who writes its code AND its content but must not confer roles or stand as its owner. It is declared as a
# role of its own rather than left to a two-role set because a join, a whoami entry and an `app_role` record
# each carry ONE role, so "both editor classes" had no sayable name and a joining author was seated on one
# book class only.
# a namespace path on a whoami project (whoami 2.2.0): 1-8 segments of [a-z0-9][a-z0-9-]*, none all digits — the
# shape `physical.app_registry.validate_namespace_path` enforces (content does not import physical)
_WHOAMI_NAMESPACE = re.compile(r"(/(?![0-9]+(?:/|$))[a-z0-9][a-z0-9-]*){1,8}")

WHOAMI_ROLES = ("owner", "editor", "committer", "code-editor", "code-viewer",
                "reviewer", "deployer", "data-editor", "data-viewer")

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_CUSTODIAN_KEYS = ("address", "principal_book", "request_book", "request_channel", "index_url")
_DEPLOYMENT_KEYS = ("name", "genesis", "rpc", "media", "content_index")


def vault_path_for(deployment_name: str, operator_address: str, *,
                   base: "str | Path | None" = None, filename: str = "vault.json") -> Path:
    """The LOCAL key-vault path for ONE operator, rooted in the SINGLE local key home `content.vault`
    (`$MNEM_VAULT`, default `~/mnem`) — an ALIAS into that one tree, NOT a second root. Structured as a
    `content.vault` path with `who = operator/<address>`:
    `<vault_root>/operator/<address>/<deployment>/vault.json`. UNIQUE per (deployment, operator) — a
    distinct operator is a distinct `who`, so a second operator on the same machine lands in a distinct
    subtree and never OVERWRITES the first's keys (a same-path deposit of different bytes is refused by
    `content.vault.VaultCollision`). Deterministic, derived from whoami identity (deployment name + ss58
    address). `base` overrides the vault root (tests only); production resolves through
    `content.vault.vault_root()`, so relocating `$MNEM_VAULT` moves this answer too."""
    deployment_name = (deployment_name or "").strip()
    operator_address = (operator_address or "").strip()
    if not deployment_name or not operator_address:
        raise ValueError("vault_path_for requires deployment_name + operator_address")
    # the address is joined RAW as a path segment (to match the real ss58 — case-sensitive base58check;
    # lowercasing could collapse two distinct addresses) — reject anything that could path-traverse so an
    # untrusted whoami can't redirect the vault (a real ss58 is base58, always safe).
    if "/" in operator_address or "\\" in operator_address or ".." in operator_address \
            or operator_address.startswith("."):
        raise ValueError("vault_path_for operator_address must not contain path separators or '..'")
    root = Path(base).expanduser() if base else Path(vault_root())
    return root / "operator" / operator_address / _slug(deployment_name) / filename


def vault_path_from_whoami(whoami: dict, *, base: "str | Path | None" = None,
                           filename: str = "vault.json") -> Path:
    """`vault_path_for` sourced from a whoami dict (`deployment.name` + `operator_address`) — the
    whoami is the authority for WHERE (inside the one `content.vault` tree) an operator's local vault
    lives."""
    dep = (whoami or {}).get("deployment") or {}
    return vault_path_for(dep.get("name", ""), (whoami or {}).get("operator_address", ""),
                          base=base, filename=filename)


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", s).strip("_") or "whoami"


def whoami_uuid(operator_address: str) -> str:
    """Deterministic per-operator uuid — re-projection supersedes the SAME leaf (the version trail is the
    audit log); a rotation's successor address gets a NEW uuid (a new record, as it should be)."""
    return str(uuid5(_WHOAMI_UUID_NAMESPACE, f"whoami:{operator_address}"))


def _iso_or_raise(value: str, field: str) -> str:
    if not isinstance(value, str) or len(value) < 10:
        raise ValueError(f"whoami {field} must be an ISO-8601 timestamp, got {value!r}")
    return value


def build_whoami(operator_address: str, enc_public_hex: str, *, principal_book: dict,
                 custodian: dict, deployment: dict, applications: "list | tuple" = (),
                 projects: "list | tuple" = (),
                 updated_at: str, seated_at: "str | None" = None,
                 name: "str | None" = None, label: "str | None" = None,
                 uuid: "str | None" = None) -> dict:
    """A canonical whoami yObj (yettagam `whoami` 1.0.0). Pure — every wall is a `ValueError` here (the
    schema's x:enum is a hint, not enforcement), and the emitted keys are EXACTLY the declared schema
    (strict validation closes the top level). NO proof[]/co-sign — provenance is the custodian-signed
    anchor.

    `enc_public_hex` must be the 64-hex X25519 public attested as `enc_key` on the operator's principal
    (the caller cross-checks; this builder checks shape). `custodian` requires
    `{address, principal_book, request_book, request_channel, index_url}`; `deployment` requires
    `{name, genesis, rpc, media, content_index}` (+ optional `rpcs`, a backup-RPC list, `relay_url`, and
    `code`, the chain's code channels checked by `content.code_channels.validate_code_block`; the published
    whoami type does not declare `code` yet, and its open `deployment` object admits it). `projects`
    items are exactly `{project_id, roles}` with `roles` a non-empty
    subset of `WHOAMI_ROLES`; `[]` is valid (an operator with no projects yet), and it is ALWAYS emitted
    (Phase 4: `applications[]` was dropped). The legacy `applications=` param is still accepted and folded
    into `projects` (app_id → project_id) for un-migrated callers."""
    if not operator_address or not isinstance(operator_address, str):
        raise ValueError("whoami operator_address is required")
    if not isinstance(enc_public_hex, str) or not _HEX64_RE.match(enc_public_hex):
        raise ValueError("whoami enc_public_hex must be 64 hex chars (a raw X25519 public key)")

    if not isinstance(principal_book, dict) or not principal_book.get("uuid") \
            or principal_book.get("channel") is None:
        raise ValueError("whoami principal_book requires {uuid, channel}")
    pbook = {"uuid": str(principal_book["uuid"]), "channel": int(principal_book["channel"])}

    if not isinstance(custodian, dict):
        raise ValueError("whoami custodian must be an object")
    missing = [k for k in _CUSTODIAN_KEYS if custodian.get(k) in (None, "")]
    if missing:
        raise ValueError(f"whoami custodian is missing {missing} (requires {list(_CUSTODIAN_KEYS)})")
    cust = {k: custodian[k] for k in _CUSTODIAN_KEYS}
    cust["request_channel"] = int(cust["request_channel"])

    if not isinstance(deployment, dict):
        raise ValueError("whoami deployment must be an object")
    missing = [k for k in _DEPLOYMENT_KEYS if deployment.get(k) in (None, "")]
    if missing:
        raise ValueError(f"whoami deployment is missing {missing} (requires {list(_DEPLOYMENT_KEYS)})")
    dep = {k: deployment[k] for k in _DEPLOYMENT_KEYS}
    rpcs = deployment.get("rpcs")
    if rpcs is not None:
        if not isinstance(rpcs, (list, tuple)) or not all(isinstance(r, str) and r for r in rpcs):
            raise ValueError("whoami deployment.rpcs must be a list of RPC url strings")
        dep["rpcs"] = list(rpcs)
    # relay_url — OPTIONAL: the PUBLIC keyless chain-write endpoint (a remote operator anchors here with
    # its OWN key; rpc may be private). Emitted only when supplied so old leaves without it still validate.
    relay_url = deployment.get("relay_url")
    if relay_url is not None:
        if not isinstance(relay_url, str) or not relay_url:
            raise ValueError("whoami deployment.relay_url must be a non-empty url string")
        dep["relay_url"] = relay_url
    # code — OPTIONAL: where this chain's code channels are (content.code_channels; the code-distribution
    # plan D1), copied from the custodian's deployment_config. Emitted only when supplied, like relay_url.
    code = deployment.get("code")
    if code is not None:
        dep["code"] = validate_code_block(code)

    # `projects` is the canonical role surface — the
    # `applications[]` field was DROPPED in Phase 4. The legacy `applications=` param is still
    # accepted and folded into `projects` (app_id → project_id) so an un-migrated caller keeps
    # working; the emitted leaf carries ONLY `projects`. (Live whoami leaves gain `projects[]` on
    # the next re-projection — a deploy-time migration, since books are append-only.)
    incoming = list(projects or ())
    if applications and not incoming:
        incoming = [{"project_id": a["app_id"], "roles": a["roles"]}
                    for a in applications
                    if isinstance(a, dict) and set(a.keys()) == {"app_id", "roles"}]
    projs = []
    for item in incoming:
        # `namespace` (whoami 2.2.0, YIP-0037) is OPTIONAL: the namespace path the project lives in. Absent means
        # unknown — never the root.
        if not isinstance(item, dict) or not ({"project_id", "roles"} <= set(item.keys())
                                              <= {"project_id", "roles", "namespace"}):
            raise ValueError(f"whoami projects items must be exactly {{project_id, roles}} plus an optional "
                             f"namespace, got {item!r}")
        project_id, roles = item["project_id"], item["roles"]
        namespace = item.get("namespace")
        if namespace is not None and not (isinstance(namespace, str) and namespace.startswith("/")
                                          and namespace != "/" and _WHOAMI_NAMESPACE.fullmatch(namespace)):
            raise ValueError(f"whoami project {project_id!r} namespace {namespace!r} must be a namespace path "
                             f"(/seg[/seg…], lowercase [a-z0-9-])")
        if not project_id or not isinstance(project_id, str):
            raise ValueError("whoami project project_id is required")
        if not isinstance(roles, (list, tuple)) or not roles:
            raise ValueError(f"whoami project {project_id!r} roles must be a non-empty list")
        unknown = [r for r in roles if r not in WHOAMI_ROLES]
        if unknown:
            raise ValueError(f"whoami project {project_id!r} has unknown roles {unknown} "
                             f"(allowed: {list(WHOAMI_ROLES)})")
        projs.append({"project_id": project_id, "roles": list(roles),
                      **({"namespace": namespace} if namespace is not None else {})})

    obj: dict = {"ytype": WHOAMI_YTYPE, "ytype_label": "Whoami",
                 "name": _safe_name(name or f"whoami-{operator_address[:8]}"),
                 "label": label or f"operator whoami ({operator_address[:8]}…)",
                 "description": WHOAMI_DESCRIPTION,
                 "uuid": uuid or whoami_uuid(operator_address),
                 "graph": [],
                 "operator_address": operator_address,
                 "enc_public_hex": enc_public_hex.lower(),
                 "principal_book": pbook,
                 "custodian": cust,
                 "deployment": dep,
                 "projects": projs,
                 "updated_at": _iso_or_raise(updated_at, "updated_at")}
    if seated_at is not None:
        obj["seated_at"] = _iso_or_raise(seated_at, "seated_at")
    return obj


__all__ = ["WHOAMI_YTYPE", "WHOAMI_PATH", "WHOAMI_DESCRIPTION", "WHOAMI_ROLES",
           "whoami_uuid", "build_whoami"]
