"""WHO IS ACTING for a record a department machine signs (organization build plan O18, gap 1).

A department machine's address signs its records; each one must carry the handle of the person acting through it
(`department_machine.acting`). One process-wide GUARD, installed by the session that serves a machine, decides:

* the signer is not a department machine's address (a person's own, a person-owned machine's, an agent's, the
  custodian's): NOTHING is stamped and nothing changes;
* the signer IS a department machine's address: the record is stamped `acting` from the VERIFIED connect session
  (`department_machine.acting_person`: a session entry on that machine, and the connect check passing now). With
  no verified person the write is REFUSED (ValueError) — the existing design (`acting_person` raises); a record is
  never filed unattributed or marked "unattributed".

Two layers, so no writer has to be remembered:

1. `attributed` wraps the record writers (`Databook.file_record`, `Inventory.file_request`, `message.file_message`
   and `file_receipt`, the ingress `requests.ingest_filer`): it stamps the record IN PLACE before validation and
   marks the write attributed for its duration.
2. `TreeBook.file` (every leaf write, whatever wrote it) calls `require_attributed(signer)`: a leaf signed by a
   department machine's address outside an attributed write is refused. A writer nobody wired is therefore closed,
   not open.

Since base 4.2.0 (yettagam 6.15.0) every type that inherits base carries an optional `acting`, so the stamp is
accepted. A type that does NOT inherit base (a book-local type with no `acting` field) still refuses the stamp (strict
validation closes the top level): a department machine cannot sign that type until its yType carries an optional
`acting`. That is the safe default, and is reported, not worked around.

The guard is None until a session installs it, so a deployment that runs no department machine is unchanged."""
from __future__ import annotations

import contextvars
import functools
from contextlib import contextmanager
from typing import Any, Callable, Optional

_GUARD: Any = None
_ATTRIBUTED: contextvars.ContextVar = contextvars.ContextVar("mnem_acting_attributed", default=None)


def install_guard(guard: Any) -> None:
    """Install the process-wide guard: an object with `covers(address) -> bool` (is it a department machine's
    address; raises when that cannot be read) and `acting_for(address) -> Optional[str]` (the verified acting
    handle, None when the address is not a department machine's, ValueError when it is and nobody is verified)."""
    global _GUARD
    _GUARD = guard


def clear_guard() -> None:
    global _GUARD
    _GUARD = None


def current_guard() -> Any:
    return _GUARD


def _address(signer: Any) -> Optional[str]:
    a = signer if isinstance(signer, str) else getattr(signer, "ss58_address", None)
    return a if isinstance(a, str) and a else None


@contextmanager
def attributing(record: Any, signer: Any):
    """Stamp `record` (a dict, in place) with the acting person's handle when `signer` is a department machine's
    address, and mark the writes inside the block attributed. Raises ValueError when a department machine signs
    with no verified acting person, or the guard cannot tell (fail closed). A no-op with no guard installed."""
    guard = _GUARD
    addr = _address(signer)
    if guard is None or addr is None:
        yield None
        return
    try:
        handle = guard.acting_for(addr)
    except ValueError:
        raise
    except Exception as exc:  # noqa: BLE001 — a guard that cannot answer has not cleared the write
        raise ValueError(f"could not tell whether {addr} is a department machine ({type(exc).__name__}): "
                         f"refusing the write") from None
    if handle is None:
        yield None
        return
    from .department_machine import acting  # noqa: PLC0415
    added = isinstance(record, dict) and "acting" not in record
    if isinstance(record, dict):
        record.update(acting(record, handle))
    token = _ATTRIBUTED.set((addr, handle))      # THIS signer, THIS handle: no other signer rides on it
    try:
        yield handle
    except Exception as exc:
        if added:
            record.pop("acting", None)          # a refused write leaves the caller's record as it was
        if "acting" in str(exc) and isinstance(record, dict):
            raise ValueError(f"{record.get('ytype', 'this record type')} has no `acting` field, so a department "
                             f"machine cannot sign it ({exc})") from exc
        raise
    finally:
        _ATTRIBUTED.reset(token)


def require_attributed(signer: Any) -> None:
    """The leaf-level backstop (`TreeBook.file`): refuse a leaf a department machine's address signs outside an
    attributed write. A no-op with no guard, for a signer that has no address, and for any non-machine signer."""
    guard = _GUARD
    if guard is None:
        return
    addr = _address(signer)
    if addr is None:
        return
    held = _ATTRIBUTED.get()
    if held is not None and held[0] == addr:
        return
    try:
        covered = guard.covers(addr)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"could not tell whether {addr} is a department machine ({type(exc).__name__}): "
                         f"refusing the write") from None
    if covered:
        raise ValueError(f"{addr} is a department machine's address: it signs only records that carry the acting "
                         f"person's handle (this write is not attributed)")


def restamp(record: Any, signer: Any) -> Any:
    """Inside an attributed write, stamp a record the writer REBUILT (a CAS retry's rebase) with the same handle;
    outside one, or for another signer, return it unchanged."""
    held = _ATTRIBUTED.get()
    if held is not None and held[0] == _address(signer) and isinstance(record, dict):
        record["acting"] = held[1]
    return record


_RECORD_KWARGS = ("yobj", "request_yobj", "record")


def attributed(fn: Callable) -> Callable:
    """Decorator for a record writer `fn(self_or_book, record, ..., signer=...)`: the first dict argument is the
    record, `signer` the keyword."""
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any):
        record = next((a for a in args[1:] if isinstance(a, dict)), None) \
            or next((kwargs[k] for k in _RECORD_KWARGS if isinstance(kwargs.get(k), dict)), None)
        with attributing(record, kwargs.get("signer")):
            return fn(*args, **kwargs)
    return wrapper
