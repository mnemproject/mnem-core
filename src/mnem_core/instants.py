"""ISO 8601 UTC instants: the one parser, a leaf.

`parse_instant` was in `custodian_memory`, and `project_folder` and `residents_jobs` (records both products
write) imported all of the custodian's memory module for it. It lives here; `custodian_memory` imports it back, so
`content.custodian_memory.parse_instant` still resolves. Imports nothing from the package.
(docs/repo-boundaries-plan.md, Appendix C, cut 4)
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

_ISO_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z")       # fullmatch only


def parse_instant(s: str) -> datetime:
    """An ISO 8601 UTC instant (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) as an aware datetime, or ValueError — the
    pattern AND the calendar (`2026-02-30`, `T25:00`, a trailing newline are all refused)."""
    if not isinstance(s, str) or not _ISO_RE.fullmatch(s):
        raise ValueError(f"an ISO 8601 UTC instant (YYYY-MM-DDTHH:MM:SSZ), got {s!r}")
    return datetime.fromisoformat(s[:-1]).replace(tzinfo=timezone.utc)
