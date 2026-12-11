"""Addresses — the two keys a directory looks people up by: a chain address (ss58) and an email address.

A leaf module (it imports nothing of this package), so `content.directory_actant` and the modules it registers
types from (`content.project_folder`) can both use it without an import cycle. `directory_actant` re-exports
both names; existing callers keep working.
"""
from __future__ import annotations

import re

_SS58_RE = re.compile(r"^5[1-9A-HJ-NP-Za-km-z]{40,50}\Z")

try:  # the ss58 CHECKSUM, when the decoder is installed (every venv that talks to a chain has scalecodec);
    from scalecodec.utils.ss58 import ss58_decode as _ss58_decode  # without it the shape check still stands.
except Exception:  # noqa: BLE001 — an optional dependency
    _ss58_decode = None


def normalize_email(email: str) -> str:
    """The lookup key: ONE address, trimmed, lower-cased, a display-name wrapper stripped (`Pat <pat@x>` →
    `pat@x`). A header carrying two addresses is refused — a lookup must never pick one of them."""
    s = (email or "").strip()
    if s.count("<") > 1 or s.count(">") > 1:
        raise ValueError(f"one address only, got {email!r}")
    if "<" in s and s.endswith(">"):
        if "@" in s[:s.rindex("<")]:
            raise ValueError(f"one address only, got {email!r}")       # `pat@x <eve@evil>`: two claims
        s = s[s.rindex("<") + 1:-1].strip()
    s = s.lower()
    if "@" not in s or s.startswith("@") or s.endswith("@") or any(c in s for c in ",;<> \t\n"):
        raise ValueError(f"not a single email address: {email!r}")
    if s.count("@") != 1:
        raise ValueError(f"not a single email address: {email!r}")
    return s


def is_ss58(address: str) -> bool:
    """A canonical address: the shape every Metarium (prefix-42) address has, and — when the decoder is
    installed — the checksum, so a one-character typo in `register --address` cannot mint a ghost actant."""
    if not address or not _SS58_RE.match(address):
        return False
    if _ss58_decode is not None:
        try:
            _ss58_decode(address)
        except Exception:  # noqa: BLE001 — any decode failure is "not an address"
            return False
    return True
