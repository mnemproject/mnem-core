"""The operator flows that were the archivist's `ops/` scripts (B11 wave d, mnem-archivist docs/b11-split-plan.md).

    join_request         ops/join-request.py         mint an identity's keys and file a join request
    register_join        ops/register-join.py        read the custodian's answer and finish the join
    file_request_kilai   ops/file-request-kilai.py   file a governance request through kilai
    read_correspondence  ops/read-correspondence.py  read the identity's correspondence
    vault_cli            ops/_vault_cli.py           the ops layer's one door into the operator vault
    kilai                ops/kilai.py                the kilai CLI (clone, file, push, pr, serve)

Each keeps its `main(argv=None)`; the archivist's scripts are thin wrappers over these modules, so their paths still
work. `vault_cli` reads keys only through `mnem_core.operator_vault`, exactly as the script did.

Four edges of `kilai` reach code that stays in the archivist. Core never imports it: the archivist registers each one
with `register_ops_edges` (mnem-archivist `bootstrap.core_wiring`), and `ops_edge` refuses (`ValueError`) when nothing
is registered:

    principal_book(archiver, *, channel_id, book_uuid, key, repository)  the request book (physical.inventory.PrincipalBook)
    pull_request_filer(request_book, *, requester, signer)               physical.requests.pull_request_filer
    pr_surface()                                                         returns the PR-merge decisions (bootstrap.pr_surface)
    kilai_serve_script()                                                 returns the path of ops/kilai-serve.sh

`kilai` also builds stacks through `mnem_core.kilai_stacks`, which needs `mnem_core.stack_surface.register_stack_wiring`
(wave c), and `file_request_kilai` builds records with `mnem_core.request_record`, whose `file_shelf_records` params
wall is registered by the archivist's `physical.requests`.
"""
from __future__ import annotations

from typing import Any, Callable

#: The edges `kilai` may ask for. A name outside this set is a programming error, not a missing registration.
OPS_EDGES = ("principal_book", "pull_request_filer", "pr_surface", "kilai_serve_script")

_EDGES: dict = {}


def register_ops_edges(**edges: Callable[..., Any]) -> None:
    """Register some or all of `OPS_EDGES`. Registering a name again replaces it (a test may register fakes)."""
    unknown = sorted(set(edges) - set(OPS_EDGES))
    if unknown:
        raise TypeError(f"unknown ops edge(s) {unknown}; known: {list(OPS_EDGES)}")
    for name, fn in edges.items():
        if not callable(fn):
            raise TypeError(f"ops edge {name!r} must be callable, got {fn!r}")
    _EDGES.update(edges)


def ops_edge(name: str) -> Callable[..., Any]:
    """The registered edge `name`. Refuses when nothing is registered: core has none of its own."""
    if name not in OPS_EDGES:
        raise KeyError(f"unknown ops edge {name!r}; known: {list(OPS_EDGES)}")
    try:
        return _EDGES[name]
    except KeyError:
        raise ValueError(f"no {name!r} is registered: mnem-core does not carry it. The archivist registers it "
                         f"when the bootstrap package is imported; another product calls "
                         f"mnem_core.ops.register_ops_edges({name}=...) first") from None


def clear_ops_edges() -> None:
    """Forget what was registered (tests)."""
    _EDGES.clear()
