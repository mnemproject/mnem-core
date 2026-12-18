"""content.correspondence — the readable delivery format for a correspondence RESPONSE.

The operator↔custodian correspondence lane (`message` request kind; mnem-correspondence) has a hard read
boundary: a remote operator files a `message` over the KEYLESS R3 ingress and is NEVER delivered the request
book's content key, so the custodian's answer written back onto the request-book yObj is SEALED and
unreadable to them — even though the index authorizes them to fetch the bytes. So the custodian ALSO delivers
the answer into the OPERATOR's OWN principal book (the one surface they CAN read — how `ops/collect-keys.py`
reads a delivered key), at `/correspondence/<YYYY-MM>/<DD>/<request-uuid>.yobj` (date-sharded on the
request's stable `created_at`).

This module defines ONE readable format for that leaf and the pure seal/open primitives behind it, mirroring
`content.keydelivery` / `content.capdelivery` exactly:

  - the leaf is a CLEARTEXT-JSON envelope (a PUBLIC / book-unsealed leaf): `request_uuid`, `responded_at`,
    `status` ride in the clear so the operator can index + poll WITHOUT decrypting;
  - the ONLY sealed field is `sealed` — the answer PROSE, sealed to the operator's X25519 enc_key via
    `keywrap.seal_key_to` (the inner per-recipient seal is the whole security boundary). Only the holder of
    the matching enc-private recovers it. Filing it PUBLIC is deliberate: the payload is already
    per-recipient sealed, and a guest does NOT hold their principal-book content key, so an OUTER book-key
    seal would lock out the very operator we're delivering to.

The answer being sealed is a DELIVERY detail (so the operator can read it), not confidentiality — a `message`
is a public governance-adjacent note, never secrets (see mnem-correspondence Boundaries). The seal is
domain-separated by the request uuid (`_ctx`), so a response leaf for request A can't be unwrapped as
request B (the AEAD check fails).

POST-QUANTUM (build plan N3a). Every lane's `deliver_*` seals to the recipient's VERIFIED principal by the tier and
fail-closed rule of `keydelivery.seal_to_recipient`: v2 hybrid (X25519 + ML-KEM-1024, `keywrap.seal_key_to_v2`) to
its PQ-seed key; a recipient carrying a PQ-seed entry is NEVER sealed v1 (`CorrespondenceDeliveryError`, defer);
v2 to an old-label key [transition]; v1 only for a recipient that publishes no qualifying hybrid key. A v2 leaf
records `scheme: "x25519+ml-kem-1024/v2"` in its envelope (each type doc 1.1.0); a v1 leaf carries no `scheme`,
exactly as before, and every `open_*_leaf` opens by the recorded scheme, so a 1.0.0 leaf still opens. The reader's
96-byte bundle from the PQ seed (`recipient_keys.bundle_from_pq_seed`) opens both.
"""
from __future__ import annotations

import json
from uuid import UUID, uuid5
from typing import Any, Callable, Optional

from .keydelivery import KeyDeliveryError, deliverable_enc_key, seal_to_recipient
from .keywrap import (KEY_LEN, PUB_V2_LEN, WRAP_SCHEME_V2, KeyUnwrapError, seal_key_to, seal_key_to_v2,
                      unwrap_key_scheme)

RESPONSE_YTYPE = "/ytypes/correspondence_response/"
CORRESPONDENCE_FOLDER = "/correspondence"

# Book-local type docs (single construction + validation gate — yettagam-software-design's single-gate
# doctrine; both envelopes were sealed dicts with no schema until this pass). uuid = request_uuid (already
# a real UUID, and the leaf's own natural key — mirrors content.session reusing session_uuid directly).
#
# $version history (all four lane docs: correspondence_response, correspondence_relay, discovery_response,
# deployment_record):
#   1.0.0 -> 1.1.0  ONE optional property: `scheme` — the wrap scheme of `sealed` (`x25519+ml-kem-1024/v2` for a
#                   hybrid seal, build plan N3a). Absent means `x25519/v1`, so a 1.0.0 leaf reads as before.
#                   Additive; registration upgrades a book's older copy in place (`_ensure_type_leaf`).
_SCHEME_PROPERTY = {"type": "string",
                    "description": "Optional (1.1.0): the wrap scheme of `sealed`, e.g. `x25519+ml-kem-1024/v2` "
                                   "(hybrid). Absent means `x25519/v1`. Readers open by the recorded scheme."}

CORRESPONDENCE_RESPONSE_TYPE_DOC = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.0",
    "$role": "type-definition", "name": "correspondence_response", "label": "Correspondence Response",
    "description": "Book-local: a custodian's answer to an operator's correspondence message, delivered "
                   "into the OPERATOR's own principal book. Minimal cleartext envelope (request_uuid + "
                   "responded_at for keyless indexing; request_uuid is path-inherent anyway); `sealed` "
                   "carries the answer prose AND the `status` (the outcome), sealed to the operator's enc_key.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "schema": {"type": "object",
               "properties": {"request_uuid": {"type": "string"}, "responded_at": {"type": "string"},
                              "sealed": {"type": "string"}, "scheme": _SCHEME_PROPERTY},
               "required": ["request_uuid", "responded_at", "sealed"]},
}

CORRESPONDENCE_RELAY_TYPE_DOC = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.0",
    "$role": "type-definition", "name": "correspondence_relay", "label": "Correspondence Relay",
    "description": "Book-local: a request routed to a role-holding operator, delivered into the TARGET "
                   "operator's own principal book. Minimal cleartext envelope (request_uuid + relayed_at; "
                   "request_uuid is path-inherent); `sealed` carries the request payload AND the "
                   "`origin_book` (where to answer) + `requester`, sealed to the target's enc_key — a public "
                   "leaf must not expose the custodian's request book or the original requester.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "schema": {"type": "object",
               "properties": {"request_uuid": {"type": "string"}, "relayed_at": {"type": "string"},
                              "sealed": {"type": "string"}, "scheme": _SCHEME_PROPERTY},
               "required": ["request_uuid", "relayed_at", "sealed"]},
}


def _ensure_type_leaf(book: Any, name: str, type_doc: dict, *, key: bytes, signer: Any) -> Optional[dict]:
    """Register-or-UPGRADE the book-local `name` type. Returns the type-def leaf's `_pending` record
    (`{path, kuri, change}`) when it FILED one this call, else None. The caller MUST append a returned
    record to `book._pending` so the type-definition leaf rides the same anchor's `documents`/`leaf_kuris`
    — mirrors `physical.inventory._define_record_type`.

    Version-aware via `local_type_state` (as `keygrants._ensure_type`): an absent copy is filed ("added"), an
    OLDER same-major copy is superseded ("modified"), so a principal book registered at 1.0.0 learns the 1.1.0
    `scheme` field before its first v2 leaf (strict validation would refuse it otherwise). A current, newer or
    other-major copy is left alone. Was if-absent-only before N3a."""
    from .book_local_types import (TYPE_ABSENT, TYPE_AHEAD, TYPE_CURRENT, TYPE_MAJOR_MISMATCH,
                                   define_local_type, local_type_path, local_type_state)
    from .cascade import normalize_path

    state = local_type_state(book, type_doc, key=key)
    if state in (TYPE_CURRENT, TYPE_AHEAD, TYPE_MAJOR_MISMATCH):
        return None
    kuri = define_local_type(book, type_doc, key=key, signer=signer)
    return {"path": normalize_path(local_type_path(name)), "kuri": kuri,
            "change": "added" if state == TYPE_ABSENT else "modified"}


def _ensure_response_type(book: Any, *, key: bytes, signer: Any) -> Optional[dict]:
    return _ensure_type_leaf(book, "correspondence_response", CORRESPONDENCE_RESPONSE_TYPE_DOC, key=key, signer=signer)


def _ensure_relay_type(book: Any, *, key: bytes, signer: Any) -> Optional[dict]:
    return _ensure_type_leaf(book, "correspondence_relay", CORRESPONDENCE_RELAY_TYPE_DOC, key=key, signer=signer)


class CorrespondenceDeliveryError(Exception):
    """Delivery could not be safely automated (principal unverifiable, requester not a verified member, or no
    enc_key). The caller DEFERS to the human rather than sealing to an unverified/stranger key — the same
    defer contract as `keydelivery.KeyDeliveryError` / `capdelivery.CapabilityDeliveryError`."""


def _seal_payload(canon: bytes, recipient_enc_pub: bytes, recipient_hybrid_pub: Optional[bytes],
                  context: bytes) -> "tuple[str, Optional[str]]":
    """(`sealed` hex, recorded scheme or None) — the one seal every lane's `build_*_leaf` uses. With
    `recipient_hybrid_pub` (the recipient's 1600-byte hybrid key, whose X25519 half must be `recipient_enc_pub`) it
    seals v2 and names `x25519+ml-kem-1024/v2`; without it, v1 and no scheme (the pre-N3a leaf, byte-compatible).
    MECHANICAL: it does not choose the scheme. `deliver_*` chooses, by the recipient's verified principal
    (`_deliver`)."""
    enc_pub = bytes(recipient_enc_pub)
    if recipient_hybrid_pub is None:
        return seal_key_to(canon, enc_pub, context=context).hex(), None
    hybrid = bytes(recipient_hybrid_pub)
    if len(enc_pub) != KEY_LEN or len(hybrid) != PUB_V2_LEN or hybrid[:KEY_LEN] != enc_pub:
        raise ValueError("recipient_hybrid_pub must be the recipient's 1600-byte hybrid key, whose X25519 half is "
                         "recipient_enc_pub")
    return seal_key_to_v2(canon, hybrid, context=context).hex(), WRAP_SCHEME_V2


def _with_scheme(leaf: dict, scheme: Optional[str]) -> dict:
    if scheme is not None:
        leaf["scheme"] = scheme
    return leaf


def _deliver(build: Callable[[Optional[bytes]], dict], enc_key: str, principal_yobj: Optional[dict], *,
             hybrid: bool, what: str) -> dict:
    """Seal one lane's leaf to a VERIFIED principal (`enc_key` already passed `deliverable_enc_key`) by
    `keydelivery.seal_to_recipient`: `build(hybrid_pub)` v2 / `build(None)` v1, under the tier and fail-closed rule.
    A refusal (a PQ-seed recipient that cannot be sealed v2) is a `CorrespondenceDeliveryError`: the caller defers,
    as for an unverified principal, and nothing is sealed v1."""
    try:
        return seal_to_recipient(enc_key, principal_yobj, seal_v1=lambda: build(None), seal_v2=build,
                                 hybrid=hybrid, what=what)
    except KeyDeliveryError as exc:
        raise CorrespondenceDeliveryError(str(exc)) from exc


def _ctx(request_uuid: str) -> bytes:
    """Domain-separate the seal by request — a response sealed for request A can't be unwrapped as request B
    (the AEAD check fails). The unwrap side (ops/read-correspondence.py) must pass the SAME context."""
    return f"mnem-correspondence:{request_uuid}".encode("utf-8")


def response_path(request_uuid: str, created_at: str) -> str:
    """The leaf the sealed response is filed at in the OPERATOR's principal book — one per request uuid.
    **Date-sharded** at `/correspondence/<YYYY-MM>/<DD>/<uuid>.yobj`, keyed on the request's STABLE
    `created_at` (NOT `responded_at`) — exactly `physical.requests.shard_path` / `content.mail.shard_path`
    — so a principal book scales to thousands of replies without an unbounded flat folder, AND a re-delivery
    of the SAME request lands on the SAME leaf (supersedes in place; the version trail is the audit log).
    Keying on `responded_at` instead would spray a duplicate leaf across shards on every re-answer.

    The `<YYYY-MM>/<DD>` prefix also makes the operator's poll (`ops/read-correspondence.py`) shard-prunable:
    the leaf path IS (date, uuid), so a resumable cursor skips whole earlier shards by pure path compare —
    the same O(new) walk as `inventory.list_requests`."""
    return f"{CORRESPONDENCE_FOLDER}/{created_at[:7]}/{created_at[8:10]}/{request_uuid}.yobj"


def build_response_leaf(*, request_uuid: str, response: str, responded_at: str, status: str,
                        recipient_enc_pub: bytes, recipient_hybrid_pub: Optional[bytes] = None) -> dict:
    """The `correspondence_response` leaf — a PUBLIC (book-unsealed) leaf whose `sealed` field carries the
    answer text AND the `status` (the outcome), sealed to `recipient_enc_pub` with `_ctx(request_uuid)` as
    AAD. Safe to serve openly: the folder tree is cleartext and the payload is per-recipient sealed, so only
    the holder of the matching enc-private recovers it — the keydelivery/keygrants shape (cleartext yObj,
    payload sealed). `status` is SEALED (it reveals the request outcome); `request_uuid`/`responded_at` ride
    cleartext for keyless indexing/poll (`request_uuid` is path-inherent anyway). With `recipient_hybrid_pub`
    the seal is v2 and the leaf records `scheme` (`_seal_payload`)."""
    payload = json.dumps({"response": response, "status": status},
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    sealed, scheme = _seal_payload(payload, recipient_enc_pub, recipient_hybrid_pub, _ctx(request_uuid))
    return _with_scheme({
        "ytype": RESPONSE_YTYPE, "ytype_label": "Correspondence Response",
        "name": f"correspondence-response-{request_uuid[:8]}",
        "label": f"response to {request_uuid[:8]}…",
        "description": f"correspondence response for request {request_uuid}",
        "uuid": request_uuid, "graph": [],
        "request_uuid": request_uuid,
        "responded_at": responded_at,
        "sealed": sealed,
    }, scheme)


def open_response_leaf(leaf: dict, recipient_enc_priv: bytes) -> dict:
    """The operator recovers the answer from their `correspondence_response` leaf — unwrap `sealed` with their
    enc-private key + `_ctx(request_uuid)` and return `{request_uuid, response, responded_at, status}`. The
    sealed payload is JSON `{response, status}` (status is sealed now); a LEGACY leaf sealed the raw answer
    text with `status` cleartext, so fall back to that shape. Raises `KeyUnwrapError` on a wrong key,
    tampering, or a leaf whose `request_uuid` was altered after sealing (the context binding)."""
    request_uuid = leaf["request_uuid"]
    raw = unwrap_key_scheme(bytes.fromhex(leaf["sealed"]), recipient_enc_priv, scheme=leaf.get("scheme"), context=_ctx(request_uuid))
    try:
        doc = json.loads(raw.decode("utf-8"))
        if not (isinstance(doc, dict) and "response" in doc):
            raise ValueError("not a sealed-payload dict")
        response, status = doc["response"], doc.get("status")
    except (ValueError, UnicodeDecodeError):
        response, status = raw.decode("utf-8"), leaf.get("status")  # legacy: raw text + cleartext status
    return {
        "request_uuid": request_uuid,
        "response": response,
        "responded_at": leaf.get("responded_at"),
        "status": status,
    }


def deliver_response(request_uuid: str, response: str, responded_at: str, status: str,
                     principal_yobj: Optional[dict], requester_address: str, *,
                     verify: Callable[[str, bytes, str], bool], hybrid: bool = True) -> dict:
    """Seal `response` for `request_uuid` to the requester's VERIFIED enc_key and return the cleartext
    `correspondence_response` leaf (to file into the OPERATOR's principal book at `response_path`). Raises
    `CorrespondenceDeliveryError` if the verification gate fails — the caller then DEFERS to the human instead
    of sealing to an unverified key. Mirrors `keydelivery.deliver_key` / `capdelivery.deliver_capability`.
    NEVER logs or returns the answer except sealed inside the leaf.

    Sealed v2 to the principal's PQ-seed hybrid key, and NEVER v1 to a principal carrying a PQ-seed entry
    (`CorrespondenceDeliveryError`, defer); v2 to an old-label key [transition]; v1 when it publishes none
    (`_deliver`). `hybrid=False` forces v1 for principals without a PQ-seed entry only."""
    enc_key = deliverable_enc_key(principal_yobj, requester_address, verify=verify)
    if enc_key is None:
        raise CorrespondenceDeliveryError(
            f"cannot auto-deliver the response to request {request_uuid} to {requester_address}: principal "
            f"does not verify, requester is not a verified member, or no enc_key on file — defer to the human")
    return _deliver(lambda hybrid_pub: build_response_leaf(
        request_uuid=request_uuid, response=response, responded_at=responded_at, status=status,
        recipient_enc_pub=bytes.fromhex(enc_key), recipient_hybrid_pub=hybrid_pub),
        enc_key, principal_yobj, hybrid=hybrid,
        what=f"the response to request {request_uuid} to {requester_address}")


def validate_response_leaf(book: Any, leaf: dict, *, key: bytes, signer: Any) -> Optional[dict]:
    """Register the book-local `correspondence_response` type (if not already) and schema-validate `leaf`
    — call this BEFORE filing it. Mutates `leaf` in place (stamps `ytype_version`). The delivery caller
    (`correspondence_delivery.ResponseDeliverer`) keeps its own file/pending/anchor bookkeeping; this is
    just the single construction+validation gate every yObj must pass through before it's persisted.

    Returns the type-def leaf's `_pending` record when a book-local type was FILED this call (else None);
    the caller MUST append it to `book._pending` so the type definition is attested by the anchor commit
    (see `_ensure_type_leaf`)."""
    from .book_local_types import book_local_resolver
    from .schema import validate_yobj

    typedef = _ensure_response_type(book, key=key, signer=signer)
    validate_yobj(leaf, strict=True, require_schema=True, load=book_local_resolver(book, key=key))
    return typedef


# ---- relay: a request ROUTED to a role-holding operator (the outbound mirror of the response) ----------
#
# The request book is a ROUTING HUB (the request loop's "role gate + relay routing"): when a request's
# required role (physical.app_role) is held by a DIFFERENT operator than the custodian, the custodian
# relays the request INTO that operator's principal book — the same one-readable-surface reasoning as the
# response above, pointed the other way. The target already polls their book; they answer back ON the
# request book (every operator is seated there) referencing the origin uuid, and the custodian closes +
# delivers the outcome to the original requester via the response lane. The ch4 leaf advances
# pending → routed(routed_to, routed_at) → answered → closed, so ONE book stays the full audit spine.

RELAY_YTYPE = "/ytypes/correspondence_relay/"
RELAY_FOLDER = "/relay"


def _relay_ctx(request_uuid: str) -> bytes:
    """Domain-separate the relay seal by request AND from the response lane — a relay leaf for request A
    can't be unwrapped as request B, and a response seal can never open as a relay (different prefix)."""
    return f"mnem-relay:{request_uuid}".encode("utf-8")


def relay_path(request_uuid: str, created_at: str) -> str:
    """The leaf a relayed request is filed at in the TARGET operator's principal book — one per request
    uuid, date-sharded at `/relay/<YYYY-MM>/<DD>/<uuid>.yobj` keyed on the request's STABLE `created_at`,
    exactly `response_path` (same scaling + supersede-in-place + shard-prunable poll properties)."""
    return f"{RELAY_FOLDER}/{created_at[:7]}/{created_at[8:10]}/{request_uuid}.yobj"


def relay_payload(request_yobj: dict) -> dict:
    """The canonical sealed content of a relay — ONE place defines what the target sees: the request's
    identity (`uuid`/`created_at`/`requester`), the human surface (`subject`/`body` lifted from params for
    direct reading), and the full `params` (so typed kinds like pull_request carry their machine fields)."""
    params = request_yobj.get("params") or {}
    return {
        "uuid": request_yobj["uuid"],
        "kind": request_yobj.get("kind"),
        "created_at": request_yobj.get("created_at"),
        "requester": request_yobj.get("requester"),
        "subject": params.get("subject"),
        "body": params.get("body"),
        "params": params,
    }


def build_relay_leaf(*, request_uuid: str, relayed_at: str, origin_book: str, requester: str,
                     payload: dict, recipient_enc_pub: bytes, recipient_hybrid_pub: Optional[bytes] = None) -> dict:
    """The `correspondence_relay` leaf — a PUBLIC (book-unsealed) leaf whose `sealed` field carries the
    canonical-JSON `relay_payload` PLUS the `origin_book` (where to answer) + `requester`, sealed to the
    TARGET operator's enc_key with `_relay_ctx(request_uuid)` as AAD. `origin_book` (the custodian's request
    book) + `requester` (the original filer) are SEALED — a public leaf must not expose them; the target
    unwraps to learn where to answer. Only `request_uuid`/`relayed_at` ride cleartext (keyless index/poll;
    `request_uuid` is path-inherent). With `recipient_hybrid_pub` the seal is v2 and the leaf records `scheme`."""
    sealed_payload = {**payload, "origin_book": origin_book, "requester": requester}
    canon = json.dumps(sealed_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sealed, scheme = _seal_payload(canon, recipient_enc_pub, recipient_hybrid_pub, _relay_ctx(request_uuid))
    return _with_scheme({
        "ytype": RELAY_YTYPE, "ytype_label": "Correspondence Relay",
        "name": f"correspondence-relay-{request_uuid[:8]}",
        "label": f"relay of {request_uuid[:8]}…",
        "description": f"correspondence relay of request {request_uuid}",
        "uuid": request_uuid, "graph": [],
        "request_uuid": request_uuid,
        "relayed_at": relayed_at,
        "sealed": sealed,
    }, scheme)


def open_relay_leaf(leaf: dict, recipient_enc_priv: bytes) -> dict:
    """The target operator recovers the relayed request — unwrap `sealed` with their enc-private +
    `_relay_ctx(request_uuid)` and return the payload dict (which now carries `origin_book` + `requester`
    from inside the seal). `relayed_at` is stamped from the cleartext envelope. For a LEGACY leaf whose
    `origin_book` was cleartext (not in the seal), fall back to it. Raises `KeyUnwrapError` on a wrong key,
    tampering, or an altered `request_uuid` (the context binding)."""
    request_uuid = leaf["request_uuid"]
    raw = unwrap_key_scheme(bytes.fromhex(leaf["sealed"]), recipient_enc_priv, scheme=leaf.get("scheme"), context=_relay_ctx(request_uuid))
    payload = json.loads(raw.decode("utf-8"))
    payload["relayed_at"] = leaf.get("relayed_at")
    payload.setdefault("origin_book", leaf.get("origin_book"))  # sealed now; legacy leaf had it cleartext
    return payload


def deliver_relay(request_yobj: dict, *, origin_book: str, relayed_at: str,
                  principal_yobj: Optional[dict], target_address: str,
                  verify: Callable[[str, bytes, str], bool], hybrid: bool = True) -> dict:
    """Seal the request for relay to the TARGET operator's VERIFIED enc_key and return the cleartext
    `correspondence_relay` leaf (to file into the TARGET's principal book at `relay_path`). Raises
    `CorrespondenceDeliveryError` if the verification gate fails — the caller then DEFERS to the human
    (fulfil locally) instead of sealing to an unverified key. Same gate + defer contract, and the same
    scheme choice and fail-closed rule, as `deliver_response`."""
    enc_key = deliverable_enc_key(principal_yobj, target_address, verify=verify)
    if enc_key is None:
        raise CorrespondenceDeliveryError(
            f"cannot relay request {request_yobj.get('uuid')} to {target_address}: principal does not "
            f"verify, target is not a verified member, or no enc_key on file — defer to the human")
    payload = relay_payload(request_yobj)
    return _deliver(lambda hybrid_pub: build_relay_leaf(
        request_uuid=request_yobj["uuid"], relayed_at=relayed_at, origin_book=origin_book,
        requester=request_yobj.get("requester", ""), payload=payload,
        recipient_enc_pub=bytes.fromhex(enc_key), recipient_hybrid_pub=hybrid_pub),
        enc_key, principal_yobj, hybrid=hybrid,
        what=f"the relay of request {request_yobj.get('uuid')} to {target_address}")


def validate_relay_leaf(book: Any, leaf: dict, *, key: bytes, signer: Any) -> Optional[dict]:
    """Register the book-local `correspondence_relay` type (if not already) and schema-validate `leaf` —
    call this BEFORE filing it. Mutates `leaf` in place (stamps `ytype_version`). Twin of
    `validate_response_leaf`; the delivery caller (`correspondence_delivery.RelayDeliverer`) keeps its own
    file/pending/anchor bookkeeping.

    Returns the type-def leaf's `_pending` record when a book-local type was FILED this call (else None);
    the caller MUST append it to `book._pending` so the type definition is attested by the anchor commit
    (see `_ensure_type_leaf`)."""
    from .book_local_types import book_local_resolver
    from .schema import validate_yobj

    typedef = _ensure_relay_type(book, key=key, signer=signer)
    validate_yobj(leaf, strict=True, require_schema=True, load=book_local_resolver(book, key=key))
    return typedef


# ---- discovery: the custodian's CURATED coords, sealed to one operator ---------------------
#
# The third lane on this module's one pattern (response / relay / discovery), and the one that carries
# COORDINATES rather than prose. An operator files a `discover` ask ("which projects may I join?" /
# "which books live under this project?"); the custodian human reads the real list out of their own
# inventory book and HAND-PICKS a subset; only that subset is delivered here ("custodian curation"). Nothing in
# this module ever reads an inventory — it seals exactly the list it was
# handed. A raw dump cannot be produced by this code path even by mistake.
#
# WHY ITS OWN FOLDER (`/discovery`, not the `/correspondence` tree the operator already polls). The reply
# lane is polled by `ops/read-correspondence.py`, which opens EVERY leaf under `/correspondence` with
# `open_response_leaf` — a discovery leaf landing there would be handed to the wrong reader by an ALREADY
# DEPLOYED script (the operator-side glue is a later slice; this one must not break the poll that exists).
# `/relay` set exactly this precedent: a sibling delivery shape gets a sibling root, and the poll's walk
# core is already root-parameterized (`walk_all_leaves(root_folder=…)`), so "one poll" is preserved by
# walking one more root — a cheap unauthenticated folder listing — rather than by mixing two payload
# shapes under one prefix and asking the reader to branch on `ytype` after the fact. Distinguishing by
# folder is decidable BEFORE fetching a leaf; distinguishing by ytype is only decidable after.

DISCOVERY_RESPONSE_YTYPE = "/ytypes/discovery_response/"
DISCOVERY_FOLDER = "/discovery"

# The questions discovery can answer. MIRRORS `physical.requests.DISCOVER_SCOPES` — duplicated (not
# imported) because `content` sits BELOW `physical` and must not depend upward; the custodian tooling gate
# that admits a `discover` request cross-checks the two tuples so they cannot drift.
DISCOVERY_SCOPES = ("projects", "books", "domains")

# The CLOSED per-scope entry shapes — exactly what the operator then files a `join_project` / `connect_book`
# / `link_domain` with. Required first, then optional; an unknown key is refused (a silently-dropped field in
# a curated share is a coordinate the operator never receives).
_PROJECT_ENTRY_REQUIRED = ("project_id", "project_uuid")
_PROJECT_ENTRY_OPTIONAL = ("display",)
_BOOK_ENTRY_REQUIRED = ("book_uuid", "channel_id")
_BOOK_ENTRY_OPTIONAL = ("purpose",)
# A DOMAINS ENTRY IS AN APEX AND NOTHING ELSE, and the shape is the enforcement
#. The custodian shares which apexes are ON OFFER; it must never
# publish which HOSTS are free under one, because that is an enumeration oracle over other operators'
# deployments. With no `host`, no `available`, no `count` and no `taken` field — and unknown keys refused —
# there is no field a host listing could ride in, so the refusal is structural rather than a convention a
# later caller can be unaware of. The remaining way to express a listing is a SET of entries that happen to
# be hosts under a shared parent, and `validate_shared` refuses exactly that (see the nesting rule there).
_DOMAIN_ENTRY_REQUIRED = ("apex",)
_DOMAIN_ENTRY_OPTIONAL = ()

DISCOVERY_RESPONSE_TYPE_DOC = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.0",
    "$role": "type-definition", "name": "discovery_response", "label": "Discovery Response",
    "description": "Book-local: the custodian's CURATED answer to an operator's `discover` ask — the "
                   "hand-picked project or book coordinates — delivered into the OPERATOR's own principal "
                   "book. Minimal cleartext envelope (request_uuid + shared_at for keyless indexing, and "
                   "`scope` naming WHICH question was answered); `sealed` carries the shared list itself "
                   "(and the project_uuid it belongs to), sealed to the operator's enc_key.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "schema": {"type": "object",
               "properties": {"request_uuid": {"type": "string"}, "shared_at": {"type": "string"},
                              "scope": {"type": "string"}, "sealed": {"type": "string"},
                              "scheme": _SCHEME_PROPERTY},
               "required": ["request_uuid", "shared_at", "scope", "sealed"]},
}


def _ensure_discovery_type(book: Any, *, key: bytes, signer: Any) -> Optional[dict]:
    return _ensure_type_leaf(book, "discovery_response", DISCOVERY_RESPONSE_TYPE_DOC, key=key, signer=signer)


# The sealed payload is padded to a multiple of this before sealing. `seal_key_to` is LENGTH-PRESERVING,
# so an unpadded share leaks its entry count to anyone who can fetch the world-readable leaf (measured:
# empty 184 hex chars, 1 project 262, 5 projects 582 — N recoverable to within one entry). The count is not
# metadata about the question, it IS part of the answer: "shared nothing" and "shared nine" are different
# curation outcomes, and hiding which coordinates were shared while publishing how many defeats half the
# point. One bucket holds roughly a dozen entries, so the realistic curation sizes all seal to one length.
_SHARE_PAD_BUCKET = 1024


def _pad_share(canon: bytes) -> bytes:
    """Pad canonical share JSON up to the next `_SHARE_PAD_BUCKET` boundary with NULs. Always adds at
    least one byte (a payload landing exactly on a boundary pads to the next), so the padding is never
    absent and `_unpad_share` never has to guess. JSON produced by `json.dumps` cannot contain a raw NUL,
    so the trailer is unambiguous."""
    return canon + b"\x00" * (_SHARE_PAD_BUCKET - len(canon) % _SHARE_PAD_BUCKET)


def _unpad_share(raw: bytes) -> bytes:
    return raw.rstrip(b"\x00")


def _discovery_ctx(request_uuid: str) -> bytes:
    """Domain-separate the discovery seal by request AND from the other two lanes — the `_ctx` discipline,
    with this lane's own prefix (exactly what `_relay_ctx` does). Same request-binding property: a share
    sealed for ask A cannot be unwrapped as ask B (the AEAD check fails), so an operator cannot be shown
    another question's curated coords by moving a leaf. The distinct PREFIX additionally means a
    `correspondence_response` seal can never open as a discovery payload — the two carry different shapes
    (prose vs. coordinates), and a reader that could confuse them would parse a curated share out of an
    answer that was never curated."""
    return f"mnem-discovery:{request_uuid}".encode("utf-8")


def discovery_path(request_uuid: str, created_at: str) -> str:
    """The leaf a curated share is filed at in the OPERATOR's principal book — one per `discover` request
    uuid, date-sharded at `/discovery/<YYYY-MM>/<DD>/<uuid>.yobj` keyed on the request's STABLE `created_at`,
    exactly `response_path` / `relay_path` (same scaling, same supersede-in-place re-delivery, same
    shard-prunable poll). Its OWN root rather than `/correspondence` — see the section header: the deployed
    `ops/read-correspondence.py` opens every leaf under `/correspondence` with `open_response_leaf`, and a
    reader must be able to tell the lanes apart BEFORE it fetches a leaf."""
    return f"{DISCOVERY_FOLDER}/{created_at[:7]}/{created_at[8:10]}/{request_uuid}.yobj"


def _validate_entry(entry: Any, index: int, required: tuple, optional: tuple, scope: str) -> dict:
    """One curated entry, shape-checked and normalized. RAISES `ValueError` on anything malformed — a
    curated share that arrives unusable is worse than a refusal: the operator's next act is to file a
    `join_project` / `connect_book` with these exact coordinates, so a missing uuid or a string channel id
    surfaces as a failed join days later, in a different repo, with no trace back to the curation."""
    if not isinstance(entry, dict):
        raise ValueError(f"discovery {scope} entry #{index} must be an object, got {type(entry).__name__}")
    extra = set(entry) - set(required) - set(optional)
    if extra:
        # `key=repr` because a JSON-adjacent caller can hand us non-string keys, and a bare `sorted` over
        # mixed types raises TypeError — which would escape a caller catching only ValueError.
        raise ValueError(f"discovery {scope} entry #{index} has unknown field(s) {sorted(extra, key=repr)} "
                         f"(allowed: {sorted(set(required) | set(optional))})")
    out: dict = {}
    for field in required:
        value = entry.get(field)
        if field == "channel_id":
            # int-coercible and > 0, NORMALIZED to the int. A registration filed by an older or hand-rolled
            # path can carry it as a string (`list_books` tolerates that too), and the operator's next act
            # is a chain call that needs the int — so coerce here rather than pass the ambiguity on. What is
            # refused is a value that names no channel: 0 is the unset sentinel and would have the
            # operator connect to a channel that does not exist. `bool` is an int in Python and would coerce
            # to 1 — a REAL book id — so it is refused by type before the coercion sees it.
            if isinstance(value, bool):
                raise ValueError(f"discovery books entry #{index} channel_id must be an integer, got a bool")
            try:
                value = int(value)
            except (TypeError, ValueError):
                raise ValueError(f"discovery books entry #{index} channel_id must be an integer, "
                                 f"got {entry.get('channel_id')!r}") from None
            if value <= 0:
                raise ValueError(f"discovery books entry #{index} channel_id={value} is not a real channel "
                                 f"(ids allocate from 1; 0 is the unset sentinel)")
        else:
            if not isinstance(value, str) or not value:
                raise ValueError(f"discovery {scope} entry #{index} needs a non-empty string {field}, "
                                 f"got {value!r}")
        out[field] = value
    for field in optional:
        if field in entry and entry[field] is not None:
            if not isinstance(entry[field], str):
                raise ValueError(f"discovery {scope} entry #{index} {field} must be a string, "
                                 f"got {type(entry[field]).__name__}")
            out[field] = entry[field]
    return out


def validate_shared(scope: str, shared: Any, project_uuid: Optional[str] = None) -> list:
    """The CLOSED per-scope shape of a curated share, validated and normalized — the ONE gate both the
    leaf builder and the `share_discovery` tool run, so the tool's refusal and the builder's raise can
    never disagree about what is shareable:

      * `scope="projects"` → `[{project_id, project_uuid, display?}]` — what a `join_project` needs;
      * `scope="books"`    → `[{book_uuid, channel_id (int > 0), purpose?}]` + the REQUIRED `project_uuid`
        the books belong to — what a `connect_book` needs, plus the project the ask named.
      * `scope="domains"`  → `[{apex}]` — the apexes the custodian has OFFERED, which is what a
        `link_domain` needs to name a host under. NOTHING else may ride: no host, no availability, no
        count, and no entry nested under another (`_refuse_host_listing`). A curated share is a disclosure;
        a list of hosts under an apex would be an enumeration oracle over other operators' deployments.

    An EMPTY list is valid and meaningful: "I am sharing nothing with you" is a curation decision the
    custodian is entitled to make, and refusing it would push that answer into free-text prose the operator
    cannot act on.

    DUPLICATES are refused on EVERY key the operator might file against, not just the entry's identity: a
    projects share is checked on `project_id` AND `project_uuid` separately, because `join_project` accepts
    either, so two entries sharing an id under different uuids is an ambiguous instruction even though the
    uuids differ. A share is small by construction, so a duplicate is never noise — it is a curation slip.

    WHAT THIS DOES NOT CHECK: whether the coordinates are real. Nothing here (or anywhere in this lane)
    reads an inventory, so an entry naming a project that does not exist, or a book that belongs to a
    DIFFERENT project than the one a books-scope share is labelled with, validates cleanly and is
    delivered. That residual is deliberate — the alternative is a ledger read on the delivery path, which
    is exactly the "dump the estate" capability the curation principle keeps out of this code. Truth of the
    coordinates comes from where the human picked them (`reads.list_projects` / `reads.list_books` over the
    real ledger); this gate only guarantees the operator receives something they can act on.

    Raises `ValueError`; never partial."""
    if scope not in DISCOVERY_SCOPES:
        raise ValueError(f"discovery scope {scope!r} not in {DISCOVERY_SCOPES}")
    if not isinstance(shared, (list, tuple)):
        raise ValueError(f"a discovery share must be a list of {scope} entries, "
                         f"got {type(shared).__name__}")
    if scope == "books":
        if not isinstance(project_uuid, str) or not project_uuid:
            raise ValueError("a books-scope discovery share needs the project_uuid the books belong to — "
                             "the operator receives book coords under a project heading, and an unlabelled "
                             "set of books cannot be filed against any project")
        required, optional, dedupe = _BOOK_ENTRY_REQUIRED, _BOOK_ENTRY_OPTIONAL, ("book_uuid",)
    elif scope == "domains":
        if project_uuid is not None:
            raise ValueError("a domains-scope discovery share must not carry a project_uuid — it answers a "
                             "question about the authority's domain supply, not about one project")
        required, optional, dedupe = _DOMAIN_ENTRY_REQUIRED, _DOMAIN_ENTRY_OPTIONAL, ("apex",)
    else:
        if project_uuid is not None:
            raise ValueError("a projects-scope discovery share must not carry a project_uuid — it answers "
                             "a question about the authority's holdings, not about one project")
        # BOTH keys: `join_project` accepts either, so an id repeated under two uuids is ambiguous.
        required, optional, dedupe = (_PROJECT_ENTRY_REQUIRED, _PROJECT_ENTRY_OPTIONAL,
                                      ("project_id", "project_uuid"))
    out, seen = [], {field: set() for field in dedupe}
    for i, entry in enumerate(shared):
        row = _validate_entry(entry, i, required, optional, scope)
        for field in dedupe:
            if row[field] in seen[field]:
                raise ValueError(f"discovery {scope} share lists {field}={row[field]!r} more than once — "
                                 f"a curated selection with a duplicate is a curation slip, not a wider "
                                 f"share, and the operator files against this key")
            seen[field].add(row[field])
        out.append(row)
    if scope == "domains":
        _refuse_host_listing(out)
    return out


def _refuse_host_listing(entries: list) -> None:
    """A domains share may not contain an entry that sits UNDER another entry in the same share. Raises
    `ValueError`; the second half of the structural closure `_DOMAIN_ENTRY_REQUIRED` starts.

    THE SHAPE OF THE THING BEING PREVENTED. Removing every per-host FIELD is not enough on its own, because
    a host listing does not need a field — a list is a listing. `[{"apex": "example.org"},
    {"apex": "app.example.org"}, {"apex": "beta.example.org"}]` validates cleanly against a shape that
    only knows how to carry apexes, and it publishes exactly the enumeration §4 forbids: which names under
    an apex exist. So the nesting itself is refused, and a share is thereby a set of unrelated apexes rather
    than a tree.

    The cost is a custodian who genuinely holds `example.org` AND a separately-delegated
    `eu.example.org` and wants to offer both in ONE share: they file two shares, which is one extra
    curation act. The design's own principle is what settles the trade — "if your shape can express a host
    listing, it will eventually emit one" — and an apex offered under another offered apex is
    indistinguishable, from here, from the listing.

    Note what this does NOT claim to check: that an entry is an apex rather than a host. Nothing in this
    lane reads DNS or an inventory, so a single `{"apex": "app.example.org"}` share is delivered. That
    residual is the same one `validate_shared` already documents about project and book coords, and it is
    bounded in the same way: one name the custodian typed by hand is a disclosure they made, where a list
    of names under one parent is a capability they handed over."""
    apexes = [e["apex"] for e in entries]
    for a in apexes:
        parent = next((p for p in apexes if p != a and a.endswith("." + p)), None)
        if parent is not None:
            raise ValueError(
                f"discovery domains share lists {a!r} UNDER {parent!r} — a set of names beneath a shared "
                f"parent is a host listing, which is an enumeration oracle over other operators' "
                f"deployments. A domains share offers APEXES; whether one specific host under an offered "
                f"apex is free is answered once, by filing the link_domain and reading its refusal. Share "
                f"the apexes separately if both are genuinely apexes.")


def discovery_share(*, request_uuid: str, requester: str, created_at: str, scope: str, shared: Any,
                    shared_at: str, project_uuid: Optional[str] = None) -> dict:
    """The canonical SHARE RECORD — one place defines what a curated share IS, so the custodian tool that builds
    it and the deliverer that consumes it
    (`bootstrap.correspondence_delivery.DiscoveryDeliverer`) cannot disagree. Validates the whole thing
    (`validate_shared` + the identity fields the leaf path and the seal need) and raises `ValueError`
    otherwise, so a malformed share is refused at the BOUNDARY rather than half-delivered.

    Twin of `relay_payload` in role, but validating: a relay copies a request the book already accepted,
    whereas a share carries coordinates the custodian human typed the selection for."""
    for field, value in (("request_uuid", request_uuid), ("requester", requester),
                         ("shared_at", shared_at)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"a discovery share needs a non-empty {field}")
    if not isinstance(created_at, str) or len(created_at) < 10:
        raise ValueError("a discovery share needs the request's created_at (an ISO date, YYYY-MM-DD…) — "
                         "it is the stable date-shard key of the delivered leaf")
    record = {"request_uuid": request_uuid, "requester": requester, "created_at": created_at,
              "scope": scope, "shared": validate_shared(scope, shared, project_uuid),
              "shared_at": shared_at}
    if scope == "books":
        record["project_uuid"] = project_uuid
    return record


def build_discovery_leaf(*, request_uuid: str, scope: str, shared: Any, shared_at: str,
                         recipient_enc_pub: bytes, project_uuid: Optional[str] = None,
                         recipient_hybrid_pub: Optional[bytes] = None) -> dict:
    """The `discovery_response` leaf — a PUBLIC (book-unsealed) leaf whose `sealed` field carries
    `{"scope", "shared"[, "project_uuid"]}` sealed to `recipient_enc_pub` with `_discovery_ctx(request_uuid)`
    as AAD. Same envelope discipline as `build_response_leaf`; the payload is coordinates, not prose.

    **THE SHARED LIST IS SEALED.** It is the custodian's curated disclosure — the whole point of the flow is
    that this operator, and only this operator, learns these coordinates. The leaf is filed PUBLIC (an outer
    book-key seal would lock out the very operator we are delivering to, who holds no principal-book content
    key), so cleartext here is world-readable off the media gateway: a cleartext `shared` would turn a
    curated share into the raw directory dump the design forbids, readable by anyone who can walk the tree.
    `project_uuid` rides INSIDE the seal for the same reason — under a books-scope ask it names a real
    project of the custodian's, which is itself a coordinate that was curated in an earlier round.

    **`scope` IS CLEARTEXT, deliberately.** It leaks only WHICH of two questions was answered, never the
    answer: an observer learns "this operator asked about projects" or "…about some project's books",
    which the cleartext `request_uuid` (path-inherent, and the same uuid the ask was filed under) already
    tells anyone who can see the ask. In exchange, the operator's poll — and any keyless indexer — routes
    the leaf to the right parser without a key, which is the same reason `responded_at`/`request_uuid` ride
    clear on the response leaf. `scope` is ALSO sealed inside the payload, and `open_discovery_leaf` both
    returns the SEALED one AND REFUSES a leaf whose cleartext copy disagrees — so the routing hint cannot
    be used to lie: an edited envelope fails the open rather than steering a reader that branched on it
    into the wrong scope-specific consumer.

    **THE CIPHERTEXT LENGTH IS BUCKETED.** `seal_key_to` preserves length, so the raw payload's size would
    publish the ENTRY COUNT to anyone who can fetch this public leaf — and the count is part of the answer,
    not metadata about the question. The canonical JSON is padded to a multiple of `_SHARE_PAD_BUCKET`
    (1 KiB, ~a dozen entries) before sealing, so realistic curations all seal to one length. The v2 seal
    (`recipient_hybrid_pub`, recorded as `scheme`) is length-preserving plus a constant, so the bucket holds."""
    entries = validate_shared(scope, shared, project_uuid)
    payload: dict = {"scope": scope, "shared": entries}
    if scope == "books":
        payload["project_uuid"] = project_uuid
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sealed, scheme = _seal_payload(_pad_share(canon), recipient_enc_pub, recipient_hybrid_pub,
                                   _discovery_ctx(request_uuid))
    return _with_scheme({
        "ytype": DISCOVERY_RESPONSE_YTYPE, "ytype_label": "Discovery Response",
        "name": f"discovery-response-{request_uuid[:8]}",
        "label": f"shared coords for {request_uuid[:8]}…",
        "description": f"curated discovery share for request {request_uuid}",
        "uuid": request_uuid, "graph": [],
        "request_uuid": request_uuid,
        "shared_at": shared_at,
        "scope": scope,
        "sealed": sealed,
    }, scheme)


def open_discovery_leaf(leaf: dict, recipient_enc_priv: bytes) -> dict:
    """The OPERATOR's reader — unwrap `sealed` with their enc-private + `_discovery_ctx(request_uuid)` and
    return `{request_uuid, scope, shared, shared_at, project_uuid?}`. `scope` and `project_uuid` come from
    INSIDE the seal, and the returned `shared` is re-validated so a reader never hands a caller a
    coordinate list the builder would have refused.

    THE CLEARTEXT `scope` IS ENFORCED, not merely ignored: only `request_uuid` is bound by the AAD, so the
    rest of the envelope is editable, and `build_discovery_leaf` advertises the cleartext copy as the
    keyless routing hint. A reader that branches on it before calling a scope-specific consumer would be
    steered wrong by an edit, so a disagreement is a `ValueError` here rather than a silently-overridden
    field. (An absent cleartext `scope` is accepted — a caller may hand this function a payload envelope
    it reconstructed.)

    Raises `KeyUnwrapError` on a wrong key, tampering, or a leaf whose `request_uuid` was altered after
    sealing (the context binding); `ValueError` on a payload that is not a well-formed share."""
    request_uuid = leaf["request_uuid"]
    raw = unwrap_key_scheme(bytes.fromhex(leaf["sealed"]), recipient_enc_priv, scheme=leaf.get("scheme"), context=_discovery_ctx(request_uuid))
    payload = json.loads(_unpad_share(raw).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"discovery leaf {request_uuid} does not carry a sealed share payload")
    scope, project_uuid = payload.get("scope"), payload.get("project_uuid")
    if leaf.get("scope") not in (None, scope):
        raise ValueError(f"discovery leaf {request_uuid} declares scope {leaf.get('scope')!r} in the clear "
                         f"but its sealed payload answers {scope!r} — the envelope was edited after "
                         f"sealing; refusing rather than letting a reader that routed on the hint parse "
                         f"the share under the wrong scope")
    out = {"request_uuid": request_uuid, "scope": scope,
           "shared": validate_shared(scope, payload.get("shared"), project_uuid),
           "shared_at": leaf.get("shared_at")}
    if scope == "books":
        out["project_uuid"] = project_uuid
    return out


def deliver_discovery(share: dict, principal_yobj: Optional[dict], requester_address: str, *,
                      verify: Callable[[str, bytes, str], bool], hybrid: bool = True) -> dict:
    """Seal a curated `share` (a `discovery_share` record) to the operator's VERIFIED enc_key and return the
    cleartext `discovery_response` leaf (to file into THEIR principal book at `discovery_path`). Raises
    `CorrespondenceDeliveryError` if the verification gate fails — the caller then DEFERS to the human
    rather than sealing curated coordinates to an unverified key, which for this lane is the whole risk:
    the payload IS the disclosure, so a wrong recipient is a disclosure to a stranger, not a lost message.
    Same gate + defer contract, and the same scheme choice and fail-closed rule, as `deliver_response`."""
    enc_key = deliverable_enc_key(principal_yobj, requester_address, verify=verify)
    if enc_key is None:
        raise CorrespondenceDeliveryError(
            f"cannot deliver the curated discovery share for request {share.get('request_uuid')} to "
            f"{requester_address}: principal does not verify, the recipient is not a verified member, or "
            f"no enc_key is on file — defer to the human rather than sealing coords to an unverified key")
    # validate BEFORE sealing: a malformed share is a ValueError of its own, never mistaken for a failed v2 seal
    validate_shared(share["scope"], share["shared"], share.get("project_uuid"))
    return _deliver(lambda hybrid_pub: build_discovery_leaf(
        request_uuid=share["request_uuid"], scope=share["scope"], shared=share["shared"],
        shared_at=share["shared_at"], project_uuid=share.get("project_uuid"),
        recipient_enc_pub=bytes.fromhex(enc_key), recipient_hybrid_pub=hybrid_pub),
        enc_key, principal_yobj, hybrid=hybrid,
        what=f"the discovery share for request {share.get('request_uuid')} to {requester_address}")


def validate_discovery_leaf(book: Any, leaf: dict, *, key: bytes, signer: Any) -> Optional[dict]:
    """Register the book-local `discovery_response` type (if not already) and schema-validate `leaf` — call
    this BEFORE filing it. Mutates `leaf` in place (stamps `ytype_version`). Twin of
    `validate_response_leaf` / `validate_relay_leaf`; the delivery caller
    (`correspondence_delivery.DiscoveryDeliverer`) keeps its own file/pending/anchor bookkeeping.

    Returns the type-def leaf's `_pending` record when a book-local type was FILED this call (else None);
    the caller MUST append it to `book._pending` so the type definition is attested by the anchor commit
    (see `_ensure_type_leaf`)."""
    from .book_local_types import book_local_resolver
    from .schema import validate_yobj

    typedef = _ensure_discovery_type(book, key=key, signer=signer)
    validate_yobj(leaf, strict=True, require_schema=True, load=book_local_resolver(book, key=key))
    return typedef



# ---- deployments: what is RUNNING from an operator's code book -----------------------------
#
# The fourth lane on this module's one pattern, and the only one that is not an answer to an ask. The
# other three are keyed on a request uuid because each IS a reply to one; a deployment is a standing FACT
# about a service, and the question it exists to answer is "what is running from THIS code book?".
#
# WHY THE OPERATOR NEEDS A COPY AT ALL. The authoritative record is a `cloudrun_service` yObj in the
# CUSTODIAN's inventory, at `/deployments/<aa>/<bb>/<project_uuid>/<code_book>/service.yobj` — a placement
# that deliberately makes the codebook a path segment ("which codebook is running in production?" had to
# be computable from the ledger). The operator holds no key for that book, so without delivery they cannot
# see the URL of their own service, its status, or the provider_ref they need in order to file a
# `stop_service` / `resume_service` ask at all.
#
# WHY THE PATH MIRRORS THE LEDGER'S rather than date-sharding like its three siblings. A deployment
# supersedes in place on every redeploy — one service per (project, codebook) — so there is no stable date
# to shard on, and a date shard would scatter the history of one service across folders. Keeping the
# ledger's own shape means the reader's question is a direct path read (`/deployments/<project_uuid>/
# <code_book>/service.yobj`) rather than a scan, and a redeploy lands on the SAME leaf, which is the
# property the custodian's placement was designed for.
# A stable uuid per CODE BOOK: a redeploy must land on the same leaf and supersede it, never file a
# second record of the same service.
_DEPLOYMENT_NAMESPACE = UUID("9c1d7a54-3f0b-4e21-9a77-2b6c5e1f0d38")

DEPLOYMENT_YTYPE = "/ytypes/deployment_record/"
DEPLOYMENT_FOLDER = "/deployments"

# EXACTLY what the operator is shown — the one place that decides, as `relay_payload` is for its lane.
# The custodian's record carries more: `secrets_ref` (a custody pointer), the GCP `project`/`region`, and
# other infrastructure coordinates that are the custodian's to hold and that the operator cannot act on.
# `provider_ref` IS here and is not infrastructure trivia: `stop_service` / `resume_service` take it as
# their target, so withholding it would deliver a service the operator can see and cannot govern.
_DEPLOYMENT_FIELDS = ("service_kind", "provider_ref", "endpoint", "status", "ingress",
                      "project_uuid", "code_book", "service", "deployed_at")

DEPLOYMENT_RECORD_TYPE_DOC = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.0",
    "$role": "type-definition", "name": "deployment_record", "label": "Deployment Record",
    "description": "Book-local: what is RUNNING from one of this operator's code books, delivered into "
                   "their own principal book. Minimal cleartext envelope (code_book + delivered_at; "
                   "code_book is path-inherent); `sealed` carries the narrowed service facts — endpoint, "
                   "status, provider_ref — sealed to the operator's enc_key, because a public leaf must "
                   "not publish where another operator's service lives.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "schema": {"type": "object",
               "properties": {"code_book": {"type": "string"}, "delivered_at": {"type": "string"},
                              "sealed": {"type": "string"}, "scheme": _SCHEME_PROPERTY},
               "required": ["code_book", "delivered_at", "sealed"]},
}


def _ensure_deployment_type(book: Any, *, key: bytes, signer: Any) -> Optional[dict]:
    return _ensure_type_leaf(book, "deployment_record", DEPLOYMENT_RECORD_TYPE_DOC, key=key, signer=signer)


def _deployment_ctx(code_book: str) -> bytes:
    """Domain-separate the deployment seal by CODE BOOK and from the other three lanes — a deployment leaf
    for book A cannot be unwrapped as book B, and no response/relay/discovery seal can open as one."""
    return f"mnem-deployment:{code_book}".encode("utf-8")


def deployment_path(project_uuid: str, code_book: str, service: Optional[str] = None) -> str:
    """The leaf a deployment is filed at in the OPERATOR's principal book:
    `/deployments/<project_uuid>/<code_book>/service.yobj`, or `…/<code_book>/<service>/service.yobj` for a
    record carrying the service's name (cloudrun_service 1.8.0).

    The custodian's ledger placement, mirrored — see the section header. One service per (project,
    codebook[, service]), so a redeploy supersedes in place and "what runs from this code book?" is a path
    read. The service segment is what keeps two NAMED services built from one codebook (the archivist builds
    the concierge service, residents and the drive) from overwriting each other's copy; a record without one
    keeps the
    unnamed leaf, unmoved."""
    if service:
        return f"{DEPLOYMENT_FOLDER}/{project_uuid}/{code_book}/{service}/service.yobj"
    return f"{DEPLOYMENT_FOLDER}/{project_uuid}/{code_book}/service.yobj"


def deployment_payload(service_yobj: dict) -> dict:
    """The narrowed view of a `cloudrun_service` record — the ONE place that decides what the operator
    sees. Absent fields are omitted rather than nulled: a record mid-deploy genuinely has no endpoint yet,
    and `null` would read as "there is no URL" instead of "not yet"."""
    return {k: service_yobj[k] for k in _DEPLOYMENT_FIELDS
            if service_yobj.get(k) not in (None, "")}


def build_deployment_leaf(*, code_book: str, delivered_at: str, payload: dict,
                          recipient_enc_pub: bytes, service: Optional[str] = None,
                          recipient_hybrid_pub: Optional[bytes] = None) -> dict:
    """The `deployment_record` leaf — PUBLIC (book-unsealed) with its facts SEALED to the operator's
    enc_key under `_deployment_ctx(code_book)`. Only `code_book`/`delivered_at` ride cleartext (the first
    is path-inherent, the second lets a poll tell a fresh delivery from an old one without unwrapping).
    The endpoint is sealed deliberately: a public leaf that named another operator's service URL would
    publish their deployment to anyone who can list the folder. With `recipient_hybrid_pub` the seal is v2 and
    the leaf records `scheme`."""
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sealed, scheme = _seal_payload(canon, recipient_enc_pub, recipient_hybrid_pub, _deployment_ctx(code_book))
    # A NAMED service (one codebook, several services) gets its own identity, so two leaves at two paths never
    # share a uuid; an unnamed one keeps the uuid it always had.
    ident = f"{code_book}/{service}" if service else code_book
    tag = f"{code_book[:8]}-{service}" if service else code_book[:8]
    return _with_scheme({
        "ytype": DEPLOYMENT_YTYPE, "ytype_label": "Deployment Record",
        "name": f"deployment-{tag}",
        "label": f"deployment of {tag}…",
        "description": f"what is running from code book {code_book}" + (f" as {service}" if service else ""),
        "uuid": str(uuid5(_DEPLOYMENT_NAMESPACE, ident)), "graph": [],
        "code_book": code_book,
        "delivered_at": delivered_at,
        "sealed": sealed,
    }, scheme)


def open_deployment_leaf(leaf: dict, recipient_enc_priv: bytes) -> dict:
    """The operator recovers their deployment facts — unwrap `sealed` with their enc-private +
    `_deployment_ctx(code_book)`. `delivered_at` is stamped from the cleartext envelope. Raises
    `KeyUnwrapError` on a wrong key, tampering, or an altered `code_book` (the context binding)."""
    code_book = leaf["code_book"]
    raw = unwrap_key_scheme(bytes.fromhex(leaf["sealed"]), recipient_enc_priv,
                     scheme=leaf.get("scheme"), context=_deployment_ctx(code_book))
    payload = json.loads(raw.decode("utf-8"))
    payload["delivered_at"] = leaf.get("delivered_at")
    payload.setdefault("code_book", code_book)
    return payload


def deliver_deployment(service_yobj: dict, principal_yobj: Optional[dict], owner_address: str, *,
                       delivered_at: str, verify: Callable[[str, bytes, str], bool], hybrid: bool = True) -> dict:
    """Seal a deployment's narrowed facts to the OWNER's verified enc_key and return the cleartext
    `deployment_record` leaf (to file into THEIR principal book at `deployment_path`). Raises
    `CorrespondenceDeliveryError` if the verification gate fails — the caller defers rather than sealing a
    service's address to an unverified key. Same gate + defer contract, and the same scheme choice and
    fail-closed rule, as the other three lanes."""
    code_book = str(service_yobj.get("code_book") or "")
    project_uuid = str(service_yobj.get("project_uuid") or "")
    if not code_book or not project_uuid:
        raise CorrespondenceDeliveryError(
            f"cannot deliver the deployment of {service_yobj.get('provider_ref')!r}: the record names no "
            f"code_book/project_uuid, so there is no path to file it at and nothing ties it to a book the "
            f"operator holds — the ledger placement requires both")
    enc_key = deliverable_enc_key(principal_yobj, owner_address, verify=verify)
    if enc_key is None:
        raise CorrespondenceDeliveryError(
            f"cannot deliver the deployment of {code_book} to {owner_address}: principal does not verify, "
            f"the owner is not a verified member, or no enc_key is on file — defer to the human rather "
            f"than sealing a service address to an unverified key")
    payload = deployment_payload(service_yobj)
    return _deliver(lambda hybrid_pub: build_deployment_leaf(
        code_book=code_book, delivered_at=delivered_at, payload=payload,
        recipient_enc_pub=bytes.fromhex(enc_key), service=service_yobj.get("service") or None,
        recipient_hybrid_pub=hybrid_pub),
        enc_key, principal_yobj, hybrid=hybrid,
        what=f"the deployment of {code_book} to {owner_address}")


def validate_deployment_leaf(book: Any, leaf: dict, *, key: bytes, signer: Any) -> Optional[dict]:
    """Register the book-local `deployment_record` type (if not already) and schema-validate `leaf` — call
    this BEFORE filing it. Mutates `leaf` in place (stamps `ytype_version`). Twin of `validate_relay_leaf`;
    the delivery caller keeps its own file/pending/anchor bookkeeping.

    Returns the type-def leaf's `_pending` record when a book-local type was FILED this call (else None);
    the caller MUST append it to `book._pending` so the type definition is attested by the anchor commit."""
    from .book_local_types import book_local_resolver
    from .schema import validate_yobj

    typedef = _ensure_deployment_type(book, key=key, signer=signer)
    validate_yobj(leaf, strict=True, require_schema=True, load=book_local_resolver(book, key=key))
    return typedef


__all__ = [
    "RESPONSE_YTYPE",
    "CORRESPONDENCE_RESPONSE_TYPE_DOC",
    "CORRESPONDENCE_RELAY_TYPE_DOC",
    "CORRESPONDENCE_FOLDER",
    "CorrespondenceDeliveryError",
    "KeyUnwrapError",
    "response_path",
    "build_response_leaf",
    "open_response_leaf",
    "deliver_response",
    "validate_response_leaf",
    "RELAY_YTYPE",
    "RELAY_FOLDER",
    "relay_path",
    "relay_payload",
    "build_relay_leaf",
    "open_relay_leaf",
    "deliver_relay",
    "validate_relay_leaf",
    "DISCOVERY_RESPONSE_YTYPE",
    "DISCOVERY_RESPONSE_TYPE_DOC",
    "DISCOVERY_FOLDER",
    "DISCOVERY_SCOPES",
    "discovery_path",
    "validate_shared",
    "discovery_share",
    "build_discovery_leaf",
    "open_discovery_leaf",
    "deliver_discovery",
    "validate_discovery_leaf",
    "DEPLOYMENT_YTYPE",
    "DEPLOYMENT_RECORD_TYPE_DOC",
    "DEPLOYMENT_FOLDER",
    "deployment_path",
    "deployment_payload",
    "build_deployment_leaf",
    "open_deployment_leaf",
    "deliver_deployment",
    "validate_deployment_leaf",
]
