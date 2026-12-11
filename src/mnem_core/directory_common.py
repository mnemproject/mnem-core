"""The names the machine and agent records share with the directory's actant layer: a leaf.

`directory_machine` (a record both products write: a person's machines and the named agents on them) needs five
small names that `directory_actant` (the directory SERVICE, 2000+ lines of governance, memory and charges) also
uses. They live here so the record module does not import the service module; `directory_actant` imports them
back, so `content.directory_actant.ACTANT_YTYPE` (and the rest) still resolve for every existing importer.
Imports only `addresses`. (docs/repo-boundaries-plan.md, Appendix C, cuts 1 and 2)
"""
from __future__ import annotations

import re
from typing import Any

from .addresses import is_ss58

ACTANT_YTYPE = "/ytypes/actant/"
ACTANTS_FOLDER = "actants"


def _s(desc: str) -> dict:
    return {"type": "string", "description": desc}


def _shard_ss58(address: str) -> str:
    if not is_ss58(address):
        raise ValueError(f"not an ss58 address: {address!r}")
    return address[1:3]


def _envelope(ytype: str, label: str, name: str, display: str, description: str, uuid: str) -> dict:
    return {"ytype": ytype, "ytype_label": label, "name": name, "label": display,
            "description": description, "uuid": uuid, "graph": []}


# ---- the namespace-path rule (a department is a namespace path) ----------------------------------------------------
# It lives here, not in `invites` (the custodian's invite decisions), because `directory_machine.check_department`
# applies it; `invites` imports it back and still exports it. Cut 2 (Appendix C).

NAMESPACE_MAX_DEPTH = 8       # physical.app_registry.NAMESPACE_MAX_DEPTH; checked again against the ledger
_NS_SEGMENT_RE = re.compile(r"[a-z0-9][a-z0-9-]*")


def check_namespace_path(path: Any) -> str:
    """`path` when it is a well-formed namespace path (`/a`, `/a/b-c`), else ValueError. The same rule as
    `physical.app_registry.validate_namespace_path`; the ledger is still the judge of whether it EXISTS."""
    if not isinstance(path, str) or not path.startswith("/") or path == "/":
        raise ValueError(f"namespace path {path!r} must start with '/' and name a namespace below the root")
    segments = path[1:].split("/")
    if len(segments) > NAMESPACE_MAX_DEPTH:
        raise ValueError(f"namespace path {path!r} has more than {NAMESPACE_MAX_DEPTH} segments")
    for seg in segments:
        if not _NS_SEGMENT_RE.fullmatch(seg) or seg.isdigit():
            raise ValueError(f"namespace path {path!r}: segment {seg!r} is not [a-z0-9][a-z0-9-]* (and not all digits)")
    return path
