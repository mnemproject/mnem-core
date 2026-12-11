"""YFF — the yettagam folder format registry (numbered folder-saving styles).

The house shard styles, registered by number so any book design references them by id.
YFF is NOT timeline-specific: YFF-1 weekly is the upload
`inbox`/`files`/`objects` convention, YFF-3 daily is the `conversations/`/`requests/` date shard,
YFF-4 hash-prefix is the `principals/`/`addresses/` layout. YFF-0 flat is REGISTERED AS THE
ANTI-PATTERN for anything that grows (O(N) folder list) — `shard()` refuses it unless the caller
passes `allow_anti_pattern=True` for a genuinely bounded set.

`shard(yff_id, when=…, ident=…)` returns the folder-relative shard path for an item; a book that
lets the user choose a style records the YFF id in its manifest yObj (see `content.timeline`).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Union

WEEK_SECONDS = 7 * 86400


@dataclass(frozen=True)
class Yff:
    id: int
    name: str
    description: str
    anti_pattern: bool = False

    @property
    def label(self) -> str:
        return f"YFF-{self.id}"


REGISTRY: dict[int, Yff] = {
    0: Yff(0, "flat", "flat <folder>/<id> — bounded sets ONLY; the registered anti-pattern for growth",
           anti_pattern=True),
    1: Yff(1, "weekly", "W<week>/<id> (weeks since unix epoch) — low-cadence appends (≤~10/week)"),
    2: Yff(2, "monthly", "<YYYY-MM>/<id> — sparse appends"),
    3: Yff(3, "daily", "<YYYY-MM>/<DD>/<id> — high-volume, append-heavy, loop-processed"),
    4: Yff(4, "hash-prefix", "<aa>/<bb>/<id> (blake3 of the id) — keyed access, no time order"),
}


class UnknownYff(ValueError):
    """The yff id is not in the registry — closed vocabulary, enforced at use time."""


def get(yff_id: int) -> Yff:
    try:
        return REGISTRY[int(yff_id)]
    except (KeyError, TypeError, ValueError):
        raise UnknownYff(f"YFF-{yff_id!r} is not a registered folder format "
                         f"(registered: {sorted(REGISTRY)})") from None


def week_number(when: Union[datetime, float, int]) -> int:
    """The `W<n>` week number: whole weeks since the unix epoch (the existing upload convention)."""
    return int(_ts(when) // WEEK_SECONDS)


def _ts(when: Union[datetime, float, int]) -> float:
    if isinstance(when, datetime):
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return when.timestamp()
    return float(when)


def _dt(when: Union[datetime, float, int]) -> datetime:
    return datetime.fromtimestamp(_ts(when), tz=timezone.utc)


def shard(yff_id: int, *, when: Union[datetime, float, int], ident: str,
          allow_anti_pattern: bool = False) -> str:
    """The folder-relative shard path for an item under the registered style `yff_id`.

    `when` (datetime or unix seconds, UTC) drives the time-based styles; `ident` is the item's id
    (for time-ordered books use a sortable `<time-compact>-<short-uuid>` id so lexical order ≈ time
    order and the shard-pruning cursor applies). YFF-0 raises unless `allow_anti_pattern=True`."""
    fmt = get(yff_id)
    if fmt.anti_pattern and not allow_anti_pattern:
        raise UnknownYff(f"{fmt.label} (flat) is the registered anti-pattern for a growing folder — "
                         f"pick a sharded style, or pass allow_anti_pattern=True for a bounded set")
    if fmt.id == 0:
        return ident
    if fmt.id == 1:
        return f"W{week_number(when)}/{ident}"
    d = _dt(when)
    if fmt.id == 2:
        return f"{d:%Y-%m}/{ident}"
    if fmt.id == 3:
        return f"{d:%Y-%m}/{d:%d}/{ident}"
    # YFF-4: hash-prefix over the ident (blake3, matching the store's fan-out)
    import blake3  # lazy, like content.store
    h = blake3.blake3(ident.encode("utf-8")).hexdigest()
    return f"{h[:2]}/{h[2:4]}/{ident}"


def choose(expected_posts_per_week: float) -> int:
    """Pick a time-based style from the user's expected posting frequency (the timeline-start
    question): >~10/day → YFF-3 daily; ≥~10/week → YFF-1 weekly stays bounded so keep it;
    sparse (≤~2/week ≈ ≤10/month) → YFF-2 monthly; default YFF-1."""
    if expected_posts_per_week > 70:
        return 3
    if expected_posts_per_week <= 2.5:
        return 2
    return 1
