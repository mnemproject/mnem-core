"""THE PER-yTYPE CLOSED-VOCABULARY HOOK — the one seam a generic record writer consults so that a type's
`x:enum` vocabularies are enforced at FILE time, not only in its builder.

**Why this exists, and why it is general rather than one type's `if`.** `x:enum` is an EXTENSION keyword:
jsonschema ignores it. So `validate_yobj(strict=True, require_schema=True)` closes a record's SHAPE — a
typo'd field is rejected, an unbundled ytype is rejected — and says nothing at all about a closed
vocabulary's VALUES. Every infra builder in this package therefore enforces its own vocabularies itself,
and every one of them is bypassed the moment a record reaches the book by any other route: a hand-built
dict, a rebuilt record carried forward from an older write, a tool that assembles the yObj inline.

That is not hypothetical. It happened on `domain_mapping.tier`: build-time-only enforcement let
`tier='Mainnet'` file, which walked around the permanence gate (which keys on `'mainnet'` exactly) AND
released a held apex through `held_domain`'s release wall (same book, same record, one capital letter).
An earlier resolution is the shape this module copies: NOT a second statement of the rules at file time —
two copies of one rule is precisely the finding — but ONE checker per type, consulted at both moments.

**The hook is the general form of that.** `PrincipalBook.put_asset` is the generic writer for all seven
infra folders, so a `service`-shaped check inline there would be wrong in shape and would have to be
repeated for the next type. Instead this module answers ONE type-agnostic question — "does this record's
ytype declare a vocabulary checker, and what does it say?" — and `put_asset` asks it once, for everything.

**TWO SHAPES, AND WHICH ONE A WRITE PATH USES IS DECIDED BY WHETHER IT KNOWS THE TYPE.**

  - A GENERIC writer (`put_asset`, for all seven infra folders) cannot name a type, so it asks the
    REGISTRY: `check_record_vocabulary(yobj)`.
  - A type's OWN filer (`file_cloudrun_service`, `file_service_config` — and `file_domain_mapping`, which
    got here first) names its checker DIRECTLY. That is C2's shape, unchanged: the filer already knows
    exactly what it is filing, and an indirection through a registry would only hide that.

Both reach the same per-type checker, and every checker is built from `closed_vocabulary_refusal` below —
so there is ONE loop, one refusal-message format, and one table per type. A second copy of a vocabulary
rule is the drift this module exists to close; it would be an odd module that reintroduced it internally.

**A ytype with no entry here is UNAFFECTED.** Registration is opt-in per type, because a file-time content
rule creates a WEDGE for records that already carry the refused value: a record whose vocabulary has
drifted can no longer be re-filed at all, and if the only path to fixing it rebuilds through the builder,
it has no legal next move (`domain_mapping.retire_carry` exists as the escape from exactly that). So a
type joins this table deliberately, when someone has looked at what is already in the books under it.

**IT GATES WRITES, NOT READS.** Nothing here is on a read path. A record filed before its vocabulary
existed, or filed around the wall by an older build, stays readable, listable and censusable forever; it
is refused only when something tries to write it again.
"""
from __future__ import annotations

from typing import Callable, Iterable, Optional, Tuple


def closed_vocabulary_refusal(record: dict, table: Iterable[Tuple[str, tuple, bool]]) -> Optional[str]:
    """THE ONE LOOP every per-type checker is built from. `table` is `(field, allowed, optional)` rows; an
    optional field may be ABSENT (a record predating the field cannot carry one) but never wrong. Returns
    the first refusal message, or None.

    Pure. It takes a RECORD, not builder arguments — which is the whole reason a checker can serve as the
    file-time wall as well as the build-time one, since a record is what both moments actually have.

    THE WEDGE THIS CREATES IS ALL-OR-NOTHING, and callers should say so in their own docstrings: a record
    with two drifted fields refuses a write that corrects only one, so the fields must be corrected
    together. That is a property of checking a whole record at once, and it is worth the cost — a
    per-field escape would let a half-corrected record land, which is the state nobody can reason about."""
    for field_name, allowed, optional in table:
        value = record.get(field_name)
        if optional and value is None:
            continue
        if value not in allowed:
            return f"{field_name}={value!r} not in {allowed}"
    return None


# ytype → the refusal function that owns its closed vocabularies (returns a message, or None to allow).
# Each checker lives WITH its type — this table only says which types have one. Imported lazily so a
# generic writer's import graph does not pull in every record module.
_REGISTRY: Optional[dict] = None


def _registry() -> dict:
    global _REGISTRY
    if _REGISTRY is None:
        from .service import SERVICE_YTYPE, service_record_refusal
        _REGISTRY = {SERVICE_YTYPE: service_record_refusal}
    return _REGISTRY


def vocabulary_checker(ytype: str) -> Optional[Callable[[dict], Optional[str]]]:
    """The refusal function registered for `ytype`, or None when the type declares no enforced
    vocabulary — the honest answer for a type nobody has audited yet, never a silent pass disguised
    as a check."""
    return _registry().get(ytype)


def vocabulary_refusal(yobj: dict) -> Optional[str]:
    """Why this record's closed vocabularies refuse it, or None to allow (including None for a ytype with
    no registered checker). Pure: reads the record, writes nothing, raises nothing."""
    checker = vocabulary_checker(yobj.get("ytype") or "")
    return checker(yobj) if checker is not None else None


def check_record_vocabulary(yobj: dict) -> None:
    """`vocabulary_refusal`, RAISED — a `ValueError`, so a caller already catching the builders' and the
    inventory's validation errors catches this too. This is the form a write path calls."""
    refusal = vocabulary_refusal(yobj)
    if refusal is not None:
        raise ValueError(refusal)
