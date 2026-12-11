"""Per-operator relay capability tokens — the reqauth gate the chain-relay's `auth.py` anticipated.

The keyless chain-relay is bearer-gated (a DDoS/abuse lock — "keyless" means it holds no CHAIN SIGNING
KEY, not that it is unauthenticated). A single shared `MNEM_RELAY_TOKEN` cannot be handed to remote
operators (one leak revokes everyone), so each seated operator gets its OWN capability token, minted by
the custodian at seat time and delivered in Packet 2 + the sealed whoami.

A capability is STATELESS: it is an HMAC over the operator id, keyed by the relay's master secret (the
existing `MNEM_RELAY_TOKEN`). The relay verifies by recomputing the HMAC — it holds ONE secret and no
per-operator state, so it stays keyless/O(1). The custodian, which seats operators, is the only party
that holds the master and can mint. Operators never see the master.

    token = "mnemop.<operator_id>.<expiry_unix>.<b64url(HMAC_SHA256(secret, '<operator_id>.<expiry_unix>'))>"

`<operator_id>` is an ss58 address (base58 — no '.'); the b64url signature has no '.', so '.' separates
cleanly. `expiry_unix == 0` means no expiry. Revocation: a short expiry + re-mint (re-file the whoami),
or a `denylist` of operator ids the verifier rejects outright.

This module is the ONE algorithm both sides import — the minter (custodian onboarding) and the verifier
(the relay, whose runtime env provides mnem-content). Pure stdlib, no deps.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Iterable, Optional

_PREFIX = "mnemop"


def _sign(secret: str, body: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def mint_operator_relay_token(secret: str, operator_id: str, *,
                              ttl_seconds: Optional[int] = None,
                              issued_at: Optional[float] = None) -> str:
    """Mint a capability token for `operator_id`, keyed by the relay master `secret`. `ttl_seconds=None`
    (or <=0) mints a non-expiring token (`expiry=0`); otherwise expiry = issued_at + ttl_seconds.
    `issued_at` defaults to now — pass it for deterministic tests. Raises on an empty secret/operator_id
    or an operator_id containing the '.' separator (which would break parsing)."""
    secret = (secret or "").strip()
    if not secret:
        raise ValueError("mint requires a non-empty master secret")
    if not operator_id:
        raise ValueError("mint requires an operator_id")
    if "." in operator_id:
        raise ValueError("operator_id must not contain '.' (the token separator)")
    if ttl_seconds and ttl_seconds > 0:
        if issued_at is None:
            import time
            issued_at = time.time()
        expiry = int(issued_at) + int(ttl_seconds)
    else:
        expiry = 0
    body = f"{operator_id}.{expiry}"
    return f"{_PREFIX}.{body}.{_sign(secret, body)}"


def verify_operator_relay_token(supplied: str, secret: str, *, now: float,
                                denylist: Iterable[str] = ()) -> Optional[str]:
    """Return the `operator_id` a capability token authenticates, or None on ANY failure (wrong prefix,
    malformed, bad signature, expired, denylisted). Constant-time signature compare. `secret` is the
    relay master; `now` is the current unix time (caller passes it — testable). A None return is a 401
    at the call site; this function never raises on bad input."""
    secret = (secret or "").strip()
    supplied = (supplied or "").strip()
    if not secret or not supplied:
        return None
    parts = supplied.split(".")
    if len(parts) != 4 or parts[0] != _PREFIX:
        return None
    _, operator_id, expiry_s, sig = parts
    if not operator_id:
        return None
    body = f"{operator_id}.{expiry_s}"
    # Compare as BYTES: hmac.compare_digest raises TypeError on a non-ASCII str operand, and `sig` is
    # attacker-controlled — a bytes compare returns a clean mismatch (→ None → 401), never raises (→ 500).
    if not hmac.compare_digest(sig.encode("utf-8"), _sign(secret, body).encode("ascii")):
        return None
    try:
        expiry = int(expiry_s)
    except ValueError:
        return None
    if expiry != 0 and now > expiry:
        return None
    if operator_id in set(denylist):
        return None
    return operator_id
