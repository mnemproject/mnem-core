"""R3 — cross-node read auth, GATED, per-request, WITHOUT the chain key in the hot path.

A generic ephemeral **device key** (ed25519) signs each fetch; the on-chain listener identity vouches for
that device key **once** via a signed **delegation** ("device D acts for address A until T"). The precious
substrate/chain key stays COLD — it only sits in the listener set and signs the delegation once. Per-request
crypto is generic, not a substrate signature.

The host (keyless, but it follows the chain → it's its own brain) verifies: the device signature over the
request, the delegation (the chain identity authorized this device), request freshness, and finally checks
the **on-chain listener set itself** — no shared secret; the chain is the trust anchor. Sealed bytes remain
defense-in-depth (a bypass yields ciphertext).

Decoupling: the chain key's signature scheme (sr25519 in production) is reached via an injected
`chain_verify(address, message, signature) -> bool`, and membership via an injected `is_listener`, so this
module stays scheme-agnostic + unit-testable (ed25519 for the "chain" key too). The delegation is the
minimal shape of a YIP-0004 principal yObj — K2 later subsumes it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_DELEGATE = b"mnem-delegate-v1"   # domain separation: a delegation sig can never be replayed as a request
_REQUEST = b"mnem-read-req-v1"


def new_device_key() -> Ed25519PrivateKey:
    """A fresh ephemeral device/session key — low-privilege, hot on the reading device; NOT the chain key."""
    return Ed25519PrivateKey.generate()


def device_pub_hex(key: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def _delegation_msg(address: str, device_pub: str, expiry: int) -> bytes:
    return b"\n".join([_DELEGATE, address.encode(), device_pub.encode(), str(expiry).encode()])


def _request_msg(book: str, kuri: str, ts: int, nonce: str) -> bytes:
    return b"\n".join([_REQUEST, book.encode(), kuri.encode(), str(ts).encode(), nonce.encode()])


@dataclass(frozen=True)
class Delegation:
    """The chain identity `address` authorizes `device_pub` until `expiry`, proven by `signature` (made by
    the chain key — the ONE cold-key use). Self-contained + cacheable."""
    address: str
    device_pub: str
    expiry: int
    signature: str        # hex; chain-key signature over `_delegation_msg`

    def message(self) -> bytes:
        return _delegation_msg(self.address, self.device_pub, self.expiry)


def make_delegation(address: str, device_pub: str, expiry: int,
                    chain_sign: Callable[[bytes], str]) -> Delegation:
    """Mint a delegation: `chain_sign` (the cold chain key, injected) signs once. Used per device, not
    per request — converges with the principal yObj later."""
    msg = _delegation_msg(address, device_pub, expiry)
    return Delegation(address=address, device_pub=device_pub, expiry=expiry, signature=chain_sign(msg))


class SessionDelegate:
    """A `chain_sign` that ALSO keeps one device key and its delegation for a while, so a client signs ONE
    delegation per session instead of one per request (what this module's design intends: "signs the delegation
    once"). Callable like any `chain_sign` (`delegate(message) -> hex`); the `authorize_*_body` functions reuse
    its cached device + delegation when they are handed one (their own `ttl_seconds` is then the delegate's).

    Get one with `session_delegate(address, sign, ttl)`: ONE per (address, ttl) in the process, however many times
    the caller builds its stacks, so a session really signs once. An identity whose chain key is in a BROWSER
    EXTENSION approves each chain-key signature in a popup; one per gateway read would be a popup per folder.

    A signature that fails (refused in the extension, timed out) is remembered for `COOLDOWN` seconds and raised
    at once meanwhile, so the fallbacks that retry a failed batch per object do not ask again for each one.

    THE TRADE-OFF: the device key stays in memory for the delegation's life and unlocks what the identity may read
    and write on every book, until it expires (a delegation names no book and cannot be revoked). Keep the TTL to
    a few hours; renewal is cheap now that it is once per session."""

    RENEW_BEFORE = 300
    COOLDOWN = 45.0

    def __init__(self, sign: Callable[[bytes], str], *, ttl_seconds: int = 3600):
        import threading
        self._sign = sign
        self.ttl = int(ttl_seconds)
        self._lock = threading.Lock()
        self._held: dict = {}            # requester -> (device key, Delegation)
        self._failed: Optional[tuple] = None   # (monotonic time, exception) of the last failed signature

    def __call__(self, message: bytes) -> str:
        return self._sign(message)

    def device_and_delegation(self, requester: str, now: int):
        import time as _time
        with self._lock:
            held = self._held.get(requester)
            if held is not None and held[1].expiry > now + self.RENEW_BEFORE:
                return held
            if self._failed is not None and _time.monotonic() - self._failed[0] < self.COOLDOWN:
                raise self._failed[1]
            device = new_device_key()
            try:
                delegation = make_delegation(requester, device_pub_hex(device), now + self.ttl, chain_sign=self._sign)
            except Exception as e:
                self._failed = (_time.monotonic(), e)
                raise
            self._failed = None
            self._held[requester] = (device, delegation)
            return device, delegation


_DELEGATES: dict = {}
_DELEGATES_LOCK = __import__("threading").Lock()


def session_delegate(address: str, sign: Callable[[bytes], str], *, ttl_seconds: int) -> SessionDelegate:
    """The process's one `SessionDelegate` for (address, ttl), now signing with `sign` (the caller's current
    signer object for that address; a cached delegation stays valid)."""
    with _DELEGATES_LOCK:
        d = _DELEGATES.get((address, int(ttl_seconds)))
        if d is None:
            d = _DELEGATES[(address, int(ttl_seconds))] = SessionDelegate(sign, ttl_seconds=ttl_seconds)
        else:
            d._sign = sign
        return d


def _device_and_delegation(requester: str, chain_sign, now: int, ttl_seconds: int,
                           device: Optional[Ed25519PrivateKey]):
    """A fresh device and delegation (signed now), or the session's cached pair when `chain_sign` is a
    `SessionDelegate` and no device was asked for."""
    if device is None and isinstance(chain_sign, SessionDelegate):
        return chain_sign.device_and_delegation(requester, now)
    device = device or new_device_key()
    return device, make_delegation(requester, device_pub_hex(device), now + ttl_seconds, chain_sign=chain_sign)


@dataclass(frozen=True)
class RequestToken:
    """A per-request proof: the device key signs (book, kuri, ts, nonce). Carried alongside the delegation."""
    book: str
    kuri: str
    ts: int
    nonce: str
    signature: str        # hex; device-key (ed25519) signature over `_request_msg`


def sign_request(device_key: Ed25519PrivateKey, book: str, kuri: str, ts: int, nonce: str) -> RequestToken:
    sig = device_key.sign(_request_msg(book, kuri, ts, nonce)).hex()
    return RequestToken(book=book, kuri=kuri, ts=ts, nonce=nonce, signature=sig)


def authorize_request_body(requester: str, chain_sign: Callable[[bytes], str], book: str, kuri: str, *,
                           now: int, nonce: str, ttl_seconds: int = 3600,
                           device: Optional[Ed25519PrivateKey] = None) -> dict:
    """Client side: the JSON body for the index's `POST /authorize-request` — a fresh ephemeral device key,
    a chain-key `Delegation` vouching for it (signed ONCE by `chain_sign`, the cold chain key), and a
    device-signed `RequestToken` over `(book, kuri)`. The requester is PROVEN by two signatures, never
    self-claimed. Scheme-agnostic (`chain_sign(message) -> hex`), so it is unit-tested with an ed25519
    stand-in exactly like the verifier — no substrate, no network. (The CLI edge binds `chain_sign` to the
    real sr25519 key and derives `requester` from it; `ops/collect-keys.py` carries the same shape.)"""
    device, delegation = _device_and_delegation(requester, chain_sign, now, ttl_seconds, device)
    tok = sign_request(device, book, kuri, now, nonce)
    return {"token": {"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                      "signature": tok.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature}}


BATCH_SCOPE = "batch:"          # the `kuri` field's prefix when a token binds a SET rather than one object
BOOK_SCOPE = "book:"            # …and when it binds a WHOLE BOOK (a prefix grant) rather than any set
BOOK_WRITE_SCOPE = "book-write:"  # …and a whole book for WRITING — a distinct kind, never a read-prefix replay


def batch_scope(kuris) -> str:
    """The value a BATCH token carries in its `kuri` field: `batch:<sha256 of the sorted, deduped kuris>`.

    A batch mint runs ONE signature+delegation+ACL check for many objects, so the signature has to bind the
    whole set — otherwise a valid token for one kuri would authorize a mint for any others a caller cared to
    append, which is the whole authorization gone. Hashing the SORTED, DEDUPED set makes the binding
    order-independent (the client batches in listing order, the server need not care) and stable to
    duplicates, and it keeps `RequestToken` unchanged: `authorize_list` already puts a non-kuri scope in
    that field, so verification is the existing code path, byte for byte.

    THE CANONICAL FORM IS LENGTH-PREFIXED, so the digest is injective over sets. Joining on a separator is
    not: `["a\nb"]` and `["a", "b"]` produce the same bytes, and so did `[]` and `[""]` — which made the
    "an empty batch cannot be signed for" claim an earlier version of this docstring made simply false.
    Neither collision is self-exploitable (a signer can just sign the set it wants, and the ACL still
    gates), but a digest that is meant to BIND a set should actually determine it.
    """
    import hashlib
    items = sorted(set(str(k) for k in kuris))
    h = hashlib.sha256()
    h.update(f"{len(items)}\n".encode("utf-8"))
    for k in items:
        raw = k.encode("utf-8")
        h.update(f"{len(raw)}:".encode("utf-8"))
        h.update(raw)
    return BATCH_SCOPE + h.hexdigest()


def book_scope(book: str) -> str:
    """The value a BOOK-GRANT token carries in its `kuri` field: `book:<book_uuid>`.

    A prefix request names no kuris, so there is no set to bind — but the signature must still bind the
    REQUEST KIND, or a token signed to read one object could be replayed against the prefix route and come
    back as a grant over the whole book. Binding the book explicitly also stops a grant token for one book
    being replayed for another. Distinct from `BATCH_SCOPE` and unmistakable for a real kuri (`blake3://…`),
    so the three request kinds can never be substituted for one another.

    No digest: unlike a set, a book is already one short canonical string, so hashing it would only make
    the binding harder to read without making it more injective."""
    return BOOK_SCOPE + str(book)


def book_write_scope(book: str) -> str:
    """The value a BOOK WRITE-grant token carries in its `kuri` field: `book-write:<book_uuid>`.

    Its own request kind, for the reason `book_scope` binds one: a token signed for the read-prefix route
    must not come back from the write-prefix route as a grant to WRITE the book. Distinct from
    `BOOK_SCOPE` (no prefix of it), `BATCH_SCOPE` and any real kuri."""
    return BOOK_WRITE_SCOPE + str(book)


def authorize_batch_body(requester: str, chain_sign: Callable[[bytes], str], book: str, kuris, *,
                         now: int, nonce: str, ttl_seconds: int = 3600,
                         device: Optional[Ed25519PrivateKey] = None) -> dict:
    """Client side: the JSON body for the index's `POST /authorize-batch` — `authorize_request_body`'s shape
    with the token bound to a SET of kuris (`batch_scope`) and the set itself carried alongside.

    This is the read twin of what kilai already does for writes: N stages, one finalize. The delegation, the
    device signature and the on-chain listener check are all per-BOOK facts, so paying them per OBJECT was
    doing per-object work to answer a per-book question — ~90 App Engine round trips to open one book.
    """
    device, delegation = _device_and_delegation(requester, chain_sign, now, ttl_seconds, device)
    ordered = sorted(set(str(k) for k in kuris))
    tok = sign_request(device, book, batch_scope(ordered), now, nonce)
    return {"token": {"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                      "signature": tok.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature},
            "kuris": ordered}


def authorize_prefix_body(requester: str, chain_sign: Callable[[bytes], str], book: str, *,
                          now: int, nonce: str, ttl_seconds: int = 3600,
                          device: Optional[Ed25519PrivateKey] = None) -> dict:
    """Client side: the JSON body for the index's `POST /authorize-prefix` — one BOOK-SCOPED read grant.

    Carries NO kuris, which is the point: a batch still costs one negotiation per chunk, and on a long
    transfer those grants EXPIRE before the reads reach them, so the reads fall back to per-object mints
    and the batching buys nothing. One book grant makes the negotiation count independent of the object
    count and a renewal one call.

    The token binds `book_scope(book)` — the request KIND and the book — so a token signed to read one
    object cannot be replayed against this route for the whole book, and a grant token for one book cannot
    be replayed for another. The server recomputes the same value and refuses a mismatch."""
    device, delegation = _device_and_delegation(requester, chain_sign, now, ttl_seconds, device)
    tok = sign_request(device, book, book_scope(book), now, nonce)
    return {"token": {"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                      "signature": tok.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature}}


def authorize_write_prefix_body(requester: str, chain_sign: Callable[[bytes], str], book: str, *,
                                now: int, nonce: str, ttl_seconds: int = 3600,
                                device: Optional[Ed25519PrivateKey] = None) -> dict:
    """Client side: the JSON body for the index's `POST /authorize-write-prefix` — one BOOK-SCOPED WRITE
    grant, the write twin of `authorize_prefix_body`. The token binds `book_write_scope(book)`."""
    device, delegation = _device_and_delegation(requester, chain_sign, now, ttl_seconds, device)
    tok = sign_request(device, book, book_write_scope(book), now, nonce)
    return {"token": {"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                      "signature": tok.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature}}


LIST_SCOPE = "list:"            # …and when it signs a LISTING (`/list`, `/recent`, `/row`, `/folders`, `/resolve`)

#: The index routes that take a signed listing (`index/app.py` `_read_gate`), each by the name `list_scope` binds.
LIST_ROUTES = ("list", "recent", "row", "folders", "resolve")


def list_scope(route: str) -> str:
    """The value a LISTING token carries in its `kuri` field: `list:<route>`.

    `authorize_list` mints nothing, so it does not read this field; the device signature over it is what
    makes the token fresh and bound to its book (`token.book`, which the index compares with the URL's).
    Naming the route keeps a listing token from being mistaken for any other kind (`BOOK_SCOPE`,
    `BATCH_SCOPE`, a real kuri), so a captured one cannot be replayed as a request for content."""
    if route not in LIST_ROUTES:
        raise ValueError(f"not a listing route: {route!r}")
    return LIST_SCOPE + route


def list_request_headers(requester: str, chain_sign: Callable[[bytes], str], book: str, *, route: str,
                         now: int, nonce: str, ttl_seconds: int = 3600,
                         device: Optional[Ed25519PrivateKey] = None) -> dict:
    """Client side: the `X-Mnem-Token` + `X-Mnem-Delegation` headers for one SIGNED listing of `book` on the
    index (`GET /books/{b}/list|recent|row|folders`, `POST /books/{b}/resolve`) — the same token + delegation
    `/authorize-request` takes in its body, as JSON header values (`index/app.py` `_read_gate`).

    A token is good for `max_age_s` (5 minutes) on the index, so make one per request. Pass a
    `SessionDelegate` as `chain_sign` (`signer_delegate`) and the delegation is the session's one: the device
    key signs each listing, the chain key (a wallet popup, for an extension) signs once per session."""
    import json
    device, delegation = _device_and_delegation(requester, chain_sign, now, ttl_seconds, device)
    tok = sign_request(device, book, list_scope(route), now, nonce)
    return {
        "X-Mnem-Token": json.dumps({"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                                    "signature": tok.signature}, separators=(",", ":")),
        "X-Mnem-Delegation": json.dumps({"address": delegation.address, "device_pub": delegation.device_pub,
                                         "expiry": delegation.expiry, "signature": delegation.signature},
                                        separators=(",", ":")),
    }


def delegate_ttl(signer) -> int:
    """How long a session delegation for `signer` lives: 4 hours when its key is in a browser extension
    (each chain-key signature is a popup there), 1 hour for a key held in memory."""
    return 4 * 3600 if callable(getattr(signer, "sign_payload", None)) else 3600


def signer_delegate(signer) -> SessionDelegate:
    """The process's `SessionDelegate` for a `Keypair`-like signer (`ss58_address` + `sign(bytes)`, which may
    return bytes or hex): the ONE delegation the gateway's reads and the index's listings share, so an identity
    held in a browser extension approves one popup per session for both, never one per listing."""
    def sign(message: bytes) -> str:
        sig = signer.sign(message)
        return sig.hex() if isinstance(sig, (bytes, bytearray)) else str(sig).removeprefix("0x")
    return session_delegate(signer.ss58_address, sign, ttl_seconds=delegate_ttl(signer))


class AuthError(Exception):
    """The request is not authorized to read this (book, kuri)."""


def verify_request(token: RequestToken, delegation: Delegation, *,
                   chain_verify: Callable[[str, bytes, str], bool], now: int,
                   max_age_s: int = 300, seen_nonce: Optional[Callable[[str], bool]] = None) -> str:
    """Authenticate (NOT yet authorize): the device signed the request, the chain identity authorized the
    device, and the request is fresh. Returns the proven `address`; raises AuthError otherwise. The caller
    then checks the on-chain ACL (see `authorize_read`)."""
    if not (now - max_age_s <= token.ts <= now + max_age_s):
        raise AuthError("stale or future-dated request")
    if delegation.expiry <= now:
        raise AuthError("delegation expired")
    if seen_nonce is not None and seen_nonce(token.nonce):
        raise AuthError("replayed nonce")
    # the chain identity vouched for this device key (verified against the chain-key scheme, injected)
    if not chain_verify(delegation.address, delegation.message(), delegation.signature):
        raise AuthError("bad delegation signature")
    # the device key signed THIS request
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(delegation.device_pub)).verify(
            bytes.fromhex(token.signature), _request_msg(token.book, token.kuri, token.ts, token.nonce))
    except (InvalidSignature, ValueError):
        raise AuthError("bad request signature")
    return delegation.address


def authorize_read(token: RequestToken, delegation: Delegation, *,
                   chain_verify: Callable[[str, bytes, str], bool],
                   is_listener: Callable[[str, str], bool], now: int, max_age_s: int = 300,
                   seen_nonce: Optional[Callable[[str], bool]] = None) -> str:
    """The full gate (host side): verify the request, then check the proven address is a LISTENER of the
    book on-chain (`is_listener(book, address)`). Returns the address or raises AuthError. The same shape
    serves writes — swap `is_listener` for an actant check."""
    address = verify_request(token, delegation, chain_verify=chain_verify, now=now,
                             max_age_s=max_age_s, seen_nonce=seen_nonce)
    if not is_listener(token.book, address):
        raise AuthError(f"{address} is not a listener of {token.book}")
    return address


def authorize_write(token: RequestToken, delegation: Delegation, *,
                    chain_verify: Callable[[str, bytes, str], bool],
                    is_actant: Callable[[str, str], bool], now: int, max_age_s: int = 300,
                    seen_nonce: Optional[Callable[[str], bool]] = None) -> str:
    """The write twin of `authorize_read`: same per-request verification, but the proven address must
    be an **actant** (write-ACL) of the book on-chain. The push receiver runs this before accepting bytes."""
    address = verify_request(token, delegation, chain_verify=chain_verify, now=now,
                             max_age_s=max_age_s, seen_nonce=seen_nonce)
    if not is_actant(token.book, address):
        raise AuthError(f"{address} is not an actant of {token.book}")
    return address


def sr25519_verifier() -> Callable[[str, bytes, str], bool]:
    """`(ss58_address, message, signature_hex) -> bool` with substrate's sr25519 — the chain key's scheme, for
    the delegation a person's own key signs. Bare hex is normalised to bytes BEFORE verify (substrate's
    `Keypair.verify` refuses bare hex), and any failure is a denial. `substrateinterface` is imported when a
    signature is checked, so a service that never verifies one need not install it."""
    def verify(address: str, message: bytes, signature: str) -> bool:
        try:
            from substrateinterface import Keypair
            sig = bytes.fromhex(signature[2:] if signature.startswith("0x") else signature)
            return bool(Keypair(ss58_address=address).verify(message, sig))
        except Exception:  # noqa: BLE001
            return False
    return verify
