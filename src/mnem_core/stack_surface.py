"""The `Stack` surface other products use, and the edges a core caller injects to build one (B11 wave c).

`Stack` itself (the archivist's `bootstrap.stack.Stack`, 4150 lines and 103 methods) stays in the archivist. What
moved to mnem-core is the wiring around it: `bootstrap_plan` (`StackConfig`, `default_config`), `kilai_window`
(`KilaiWindow`) and `kilai_stacks` (`build_stacks`). They reach the archivist only through what is injected here,
and core imports and carries no index code:

* `register_stack_wiring(build_stack, index_factories)`: the function that builds one `Stack` from a `StackConfig`,
  and the factories for the index objects a stack holds (`index.repository`, `index.outbox`, `index.pending_head`,
  `index.read_through`, `index.datastore_repository`) and its inventory book (`physical.inventory.PrincipalBook`).
* `kilai_window.register_window_committer(commit_window)`: the committer `KilaiWindow.commit` delegates to.

With nothing registered, a core caller refuses (`ValueError`); it never falls back to something else. The archivist
registers its real ones when `bootstrap.kilai` or `bootstrap.kilai_window` is imported.

`Stack` (the Protocol below) is exactly the members the Reading Room and mnem cloud were measured to touch on a stack
they hold (mnem-archivist `docs/b11-split-plan.md`, wave c). It is a type for those callers, not the archivist's whole
class: a member nobody outside the archivist reaches is not part of it.
"""
from __future__ import annotations

from typing import Any, Callable, Optional, Protocol, runtime_checkable

__all__ = ["Stack", "IndexFactories", "StackBuilder", "register_stack_wiring", "stack_wiring",
           "clear_stack_wiring"]


@runtime_checkable
class Stack(Protocol):
    """The members of the archivist's `Stack` that another product touches (measured 2026-12-10).

    Reading Room, its own code: `book_store`, `mnembook`. Reading Room, its tests: `commit`, `open_book`,
    `anchor_book`, `vcs_init`, `vcs_commit`, `repository` (and the private `_book`, which is not part of this surface).
    mnem cloud: `book_store`, `mnembook`, `conversation_book`, `provision_principal`, `keyring`."""

    #: The chain client (`mnem_core.mnembook.client.MnembookClient`, or a relay-backed one).
    mnembook: Any
    #: The stack's `mnem_core.keyring.KeyRing`.
    keyring: Any
    #: The lookup-path projection (built by `IndexFactories`).
    repository: Any

    def book_store(self, book_uuid: str) -> Any:
        """The per-book `mnem_core.store.ContentStore`."""
        ...

    def conversation_book(self, book_uuid: str, channel_id: int, *, key: Any = None) -> Any:
        """A principal book over (book_uuid, channel_id)."""
        ...

    def open_book(self, book_uuid: str, channel_id: int, *, key: Any = None) -> Any:
        """A databook over (book_uuid, channel_id)."""
        ...

    def provision_principal(self, addr: str, *, governs: bool = False, sudo_signer: Any, addr_signer: Any,
                            fund_amount: int = 0, governor_req_cid: Any = None, governor_signer: Any = None,
                            role: str = "agent", committed_at: Any = None, namespace: Optional[str] = "unnamed",
                            namespace_channel: Optional[int] = None, ledger: Any = None) -> dict:
        ...

    def commit(self, book_uuid: str, path: str, data: bytes, channel_id: int, *, key: bytes, signer: Any,
               committed_at: str, mime_type: Any = None, source_medium: Any = None, async_chain: bool = False,
               extra_arikuris: tuple = (), summary: Any = None) -> tuple:
        ...

    def anchor_book(self, book_uuid: str, channel_id: int, *, signer: Any, committed_at: str, documents: Any = (),
                    from_root: Any = None, allow_reset: bool = False, actions_count: Any = None,
                    summary: Any = None, leaf_kuris: Any = (), audit: Any = None, progress: Any = None) -> Any:
        ...

    def vcs_init(self, book_uuid: str, channel_id: int, *, key: bytes, signer: Any, committed_at: str,
                 default_branch: str = "main", protected_branches: tuple = ("main",), materialize: Any = None,
                 async_chain: bool = False) -> Any:
        ...

    def vcs_commit(self, book_uuid: str, channel_id: int, branch: str, message: str, *, key: bytes, signer: Any,
                   author: dict, committed_at: str, allow_empty: bool = False, anchor_tree_tip: bool = False,
                   async_chain: bool = False) -> Any:
        ...


@runtime_checkable
class IndexFactories(Protocol):
    """What a stack builder needs from the index, injected so core carries none of it.

    Each `*_index` factory returns `(repository, outbox, pending_heads)`: the lookup-path projection, the chain-write
    outbox and the pending-head store, which are built together because they share one backend."""

    def memory_index(self) -> tuple:
        """In-memory (volatile) projection, outbox and pending heads."""
        ...

    def sqlite_index(self, path: str) -> tuple:
        """A sqlite file shared with the index process."""
        ...

    def datastore_index(self, client: Any, *, read_only: bool) -> tuple:
        """The managed Datastore index. `read_only=True` reads through the shared index and keeps the outbox and
        pending heads in memory, so the stack can neither drain the deployment's queue nor race its committer."""
        ...

    def datastore_client(self, namespace: Optional[str] = None) -> Any:
        """A Datastore client, scoped to the tenant's `namespace`."""
        ...

    def principal_book(self, archiver: Any, *, channel_id: int, book_uuid: str, key: bytes, repository: Any,
                       media_origin: str, chain_name: Optional[str]) -> Any:
        """The stack's inventory book."""
        ...


#: `build_stack(config, **kwargs) -> Stack`: the keywords are the archivist's `bootstrap.stack.build_stack`'s.
StackBuilder = Callable[..., Stack]

_WIRING: dict = {}


def register_stack_wiring(build_stack: StackBuilder, index_factories: IndexFactories) -> None:
    """Name the stack builder and the index factories core callers (`kilai_stacks.build_stacks`) use.

    Registering again replaces both (the archivist registers once per process; a test may register fakes)."""
    if not callable(build_stack):
        raise TypeError(f"build_stack must be callable, got {build_stack!r}")
    if not isinstance(index_factories, IndexFactories):
        raise TypeError(f"index_factories must provide the IndexFactories methods, got {index_factories!r}")
    _WIRING["build_stack"] = build_stack
    _WIRING["index_factories"] = index_factories


def stack_wiring() -> tuple:
    """`(build_stack, index_factories)` as registered. Refuses when nothing is: core has no stack builder of its own
    and no index, and a stack built without them would be one the caller did not ask for."""
    if "build_stack" not in _WIRING:
        raise ValueError("no stack builder is registered: mnem-core does not build a Stack itself. The archivist "
                         "registers one when bootstrap.kilai is imported; another product calls "
                         "mnem_core.stack_surface.register_stack_wiring(build_stack, index_factories) first")
    return _WIRING["build_stack"], _WIRING["index_factories"]


def clear_stack_wiring() -> None:
    """Forget what was registered (tests)."""
    _WIRING.clear()
