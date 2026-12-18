"""The `email` record — an inbound email delivered into an operator's correspondence surface.

Real inbound mail for an issued address (`physical.email_route`) lands in the mapped operator's OWN
principal book, at the SAME `/correspondence/<YYYY-MM>/<DD>/<uuid>.yobj` shard tree the custodian's
answers ride (their correspondence IS the site of their mailbox).
The postoffice endpoint SPOOLS the raw message; a single custodian-side drain (the post office)
resolves the route, seals the body to the operator's enc_key, and files this record.

The privacy shape mirrors `content.correspondence` (the answer-delivery leaf) and reuses `content.mail`'s
envelope encryption VERBATIM — no new cryptography:

  - the leaf is a PUBLIC (book-unsealed) yObj, but the ADDRESSES + subject + body are SEALED. Only
    operational-triage fields ride CLEARTEXT (so the operator indexes/dedupes without decrypting):
    `received_at` / `verdicts` (spf/dkim/dmarc) / `quarantined` / `message_id_hash` (the sha256 hex of the
    Message-ID — the raw Message-ID can leak sender infrastructure, so only its hash is stored) / `uuid`;
  - the sender/recipient ADDRESSES, the SUBJECT, and the body are SEALED, never cleartext: `sealed_body` is
    a JSON document `{"subject", "text", "html", "to", "from", "envelope_from", "headers_subset"}` sealed
    with a fresh per-message key, and `wrapped_key` is that key wrapped to the operator's ONE X25519 enc_key
    (`content.mail.seal_mail`, single recipient). Only the holder of the matching enc-private opens it
    (`open_email_body`) — a public leaf must never expose who mailed whom.

Domain-separated by the email `uuid` (the AAD `context`, `email_context`) — matching `content.mail`'s
`mail_context` style exactly — so a wrapped key sealed for one message can never open another.

POST-QUANTUM (build plan N3a). `seal_email_body` takes the operator's RECORD (their verified principal) and wraps
by `content.mail`'s rule: v2 hybrid to its PQ-seed key, never v1 when it carries a PQ-seed entry, v1 only when it
publishes no qualifying hybrid key. A v2 record names `scheme: "x25519+ml-kem-1024/v2"` (email 1.1.0); a v1 record
carries no `scheme`, as before. `deliver_email` refuses to file a record without the v2 scheme for a principal
carrying a PQ-seed entry.

Book-local, like `mail` / `correspondence_response`: `/ytypes/email/` is defined into the operator's
principal book (`define_type`), resolved local-first, never touching the global schema.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Callable, Optional

from .keydelivery import carries_pq_seed_entry, deliverable_enc_key
from . import keywrap
from .keywrap import WRAP_SCHEME_V1, WRAP_SCHEME_V2, wrap_scheme_of
from .mail import open_mail, seal_mail

EMAIL_YTYPE = "/ytypes/email/"
CORRESPONDENCE_FOLDER = "/correspondence"

# The single sealed recipient slot — `seal_mail`/`open_mail` are multi-recipient (address -> key); an email
# is sealed to exactly ONE operator, so we use one fixed slot name and expose the single `wrapped_key`.
_SLOT = "recipient"

# `received_at` is sliced into path segments by `email_path` — its date prefix must be exactly YYYY-MM-DD.
_RECEIVED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")


class EmailDeliveryError(Exception):
    """Delivery could not be safely automated (the mapped principal does not verify, the route's principal
    is not one of its verified addresses, or it carries no enc_key). The drain DEFERS — it leaves the packet
    spooled and retries on the next pass — rather than sealing to an unverified/stranger key. The same defer
    contract as `keydelivery.KeyDeliveryError` / `correspondence.CorrespondenceDeliveryError`."""


# The book-local `email` type. `define_type` files this into the operator principal book's /.ytypes/; an
# email yObj then validates against (base ⊕ email) through the book-local resolver. Inherits base only.
# $version history:
#   1.0.0 -> 1.1.0  ONE optional property: `scheme` — the wrap scheme of `wrapped_key` (`x25519+ml-kem-1024/v2`
#                   for a hybrid wrap, build plan N3a). Absent means `x25519/v1`, so a 1.0.0 record reads as
#                   before. Additive.
EMAIL_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    "$version": "1.1.0",
    "$role": "type-definition",
    "name": "email",
    "label": "Email",
    "description": (
        "An inbound email delivered into the mapped operator's principal book — filed by the custodian's "
        "postoffice drain at the correspondence shard tree (their correspondence is the site of their "
        "mailbox). PUBLIC (book-unsealed) leaf, but the ADDRESSES + subject + body are SEALED: only "
        "`received_at` / `verdicts` / `quarantined` / `message_id_hash` ride CLEARTEXT (operational triage "
        "the operator indexes without decrypting); the sender/recipient addresses, SUBJECT, and body live in "
        "`sealed_body` = a JSON doc {subject,text,html,to,from,envelope_from,headers_subset} sealed with a "
        "fresh per-message key, `wrapped_key` = that key wrapped to the operator's ONE enc_key). A public "
        "leaf must never expose to/from — only the operator opens it. `quarantined` is set when dmarc failed. "
        "Book-local + per-operator — no global schema, no YIP."
    ),
    "kind": "concrete",
    "final": False,
    "singleton": False,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {
        "type": "object",
        "properties": {
            # to / from / envelope_from are SEALED (they ride inside sealed_body, not the cleartext leaf) —
            # a public leaf must not expose the sender/recipient addresses. See seal_email_body's body_doc.
            "received_at": {"type": "string",
                            "description": "ISO date/datetime the message was received — the STABLE shard "
                                           "key. Filed at correspondence/<YYYY-MM>/<DD>/<uuid>.yobj."},
            "verdicts": {"type": "object",
                         "description": "The provider's authentication results {spf, dkim, dmarc} (each a "
                                        "string or null) — cleartext, so an operator sees them at a glance."},
            "quarantined": {"type": "boolean",
                            "description": "True when DMARC failed — the message is delivered but flagged; "
                                           "the operator decides whether to trust it."},
            "message_id_hash": {"type": "string",
                                "description": "sha256 hex of the Message-ID header. The raw Message-ID can "
                                               "leak sender infrastructure, so only its hash is stored "
                                               "(dedupe/reference without disclosure)."},
            "sealed_body": {"type": "string",
                            "description": "The body document {subject,text,html,to,from,envelope_from,"
                                           "headers_subset} sealed with a fresh per-message key (AAD = the "
                                           "email uuid), base64 — the sender/recipient ADDRESSES ride here, "
                                           "not in the clear. The book never holds the key — opaque blob."},
            "wrapped_key": {"type": "string",
                            "description": "The per-message key sealed to the operator's encryption key "
                                           "(base64): v1 to the X25519 enc_key, or v2 to the hybrid "
                                           "X25519+ML-KEM-1024 key (see `scheme`). Only the holder of the "
                                           "matching private key unwraps it — NEVER a secret in the clear."},
            "scheme": {"type": "string",
                       "description": "Optional (1.1.0): the wrap scheme of `wrapped_key`, e.g. "
                                      "`x25519+ml-kem-1024/v2`. Absent means `x25519/v1`. Readers open by it."},
        },
        "required": ["received_at", "verdicts", "sealed_body", "wrapped_key"],
    },
}


# --- envelope encryption (thin single-recipient wrappers over content.mail) ----------------------

def email_context(uuid: str) -> bytes:
    """The AAD that binds the sealed body + wrapped key to THIS email — the email uuid. Both the drain
    (before sealing) and the operator (before opening) derive it identically, domain-separated from
    `content.mail` (`mnem-mail:`) so an email seal can never open as a mail seal or vice-versa."""
    return f"mnem-email:{uuid}".encode("utf-8")


def seal_email_body(body_doc: dict, enc_key, *, context: bytes, hybrid: bool = True) -> dict:
    """Seal an email body document to ONE operator — a thin single-recipient wrapper over
    `content.mail.seal_mail`. `body_doc` (`{subject, text, html, to, from, envelope_from, headers_subset}` —
    the ADDRESSES ride here so they never appear in the cleartext leaf) is canonical-JSON
    encoded, sealed with a fresh per-message key, and that key wrapped to the operator.

    `enc_key` is the operator's RECORD (their verified principal: `{enc_key, enc_keys[]}`), wrapped by
    `seal_mail`'s rule — v2 to the PQ-seed hybrid key, `keydelivery.KeyDeliveryError` rather than v1 when it carries
    a PQ-seed entry, v2 to an old-label key [transition], else v1 — or, the pre-N3a shape, the raw 32-byte X25519
    key (v1) [transition: the post office drain passes the principal in build plan N3b]. `context` is
    `email_context(uuid)`. Returns `{sealed_body, wrapped_key[, scheme]}` (base64; `scheme` only for a v2 wrap) —
    pass them to `build_email_record` as they are. The per-message key is discarded here; only the operator
    recovers it."""
    plaintext = json.dumps(body_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sealed = seal_mail(plaintext, {_SLOT: enc_key}, context=context, hybrid=hybrid)
    out = {"sealed_body": sealed["sealed_body"], "wrapped_key": sealed["wrapped_keys"][_SLOT]}
    scheme = (sealed.get("schemes") or {}).get(_SLOT)
    if scheme is not None:
        out["scheme"] = scheme
    return out


def open_email_body(record: dict, enc_priv: bytes) -> dict:
    """Open an email record addressed to you — unwrap the per-message key with your X25519 private key and
    decrypt the body document. `record` is the `email` yObj (its `uuid`/`sealed_body`/`wrapped_key`). Raises
    `keywrap.KeyUnwrapError` if the wrapped key isn't yours (or the uuid was altered — the context binding)
    and `crypto.DecryptionError` if the body doesn't verify. Returns the body doc
    `{subject, text, html, to, from, envelope_from, headers_subset}` (the addresses are in here, sealed)."""
    raw = open_mail(record["sealed_body"], record["wrapped_key"], enc_priv,
                    context=email_context(record["uuid"]), scheme=record.get("scheme"))
    return json.loads(raw.decode("utf-8"))


# --- the email yObj builder ----------------------------------------------------------------------

def build_email_record(*, uuid: str, received_at: str, verdicts: dict, quarantined: bool,
                       message_id_hash: str, sealed_body: str, wrapped_key: str,
                       name: Optional[str] = None, label: Optional[str] = None,
                       description: Optional[str] = None, scheme: Optional[str] = None) -> dict:
    """Build an `/ytypes/email/` yObj (book-local) — a PURE builder over the ALREADY-sealed fields. The
    sealed fields (`sealed_body`/`wrapped_key`) are carried through VERBATIM (opaque ciphertext the builder
    never inspects). The sender/recipient ADDRESSES + subject live INSIDE `sealed_body`, so they are NOT
    accepted here and NEVER ride the cleartext leaf; only operational triage (`received_at`/`verdicts`/
    `quarantined`/`message_id_hash`) is cleartext. name/label/description are neutral (no addresses/subject
    — they'd re-leak). `received_at` must be at least a YYYY-MM-DD (the shard key). Validate against the
    book-local resolver before filing (`deliver_email` does). `scheme` (email 1.1.0, from `seal_email_body`) names
    the wrap scheme; None (v1) is omitted, so a v1 record has the 1.0.0 shape."""
    if scheme is not None and scheme not in (WRAP_SCHEME_V1, WRAP_SCHEME_V2):
        raise ValueError(f"unknown wrap scheme {scheme!r}")
    if not uuid:
        raise ValueError("an email record needs a uuid (the seal context + shard basename)")
    if not received_at or len(received_at) < 10:
        raise ValueError("received_at is required — an ISO date (YYYY-MM-DD…); it is the stable shard key")
    if not sealed_body or not wrapped_key:
        raise ValueError("sealed_body + wrapped_key are required (the E2E-sealed body)")
    yobj: dict = {
        "ytype": EMAIL_YTYPE,
        "ytype_label": "Email",
        "name": name or f"email-{uuid}",
        "label": label or "inbound email",
        "description": description or f"inbound email received {received_at} (sender/subject sealed)",
        "uuid": uuid,
        "received_at": received_at,
        "verdicts": dict(verdicts or {}),
        "quarantined": bool(quarantined),
        "message_id_hash": message_id_hash or "",
        "sealed_body": sealed_body,
        "wrapped_key": wrapped_key,
        "graph": [],
    }
    if scheme is not None:
        yobj["scheme"] = scheme
    return yobj


def email_path(received_at: str, uuid: str) -> str:
    """The email leaf's date-shard path in the operator's principal book — `/correspondence/<YYYY-MM>/
    <DD>/<uuid>.yobj`, keyed on the STABLE `received_at`. The SAME shard tree the custodian's answers ride
    (`content.correspondence.response_path`), so an operator's correspondence reader walks both together.

    `received_at` becomes PATH SEGMENTS, so its date prefix is verified to be exactly `YYYY-MM-DD` here at
    the choke point (the postoffice endpoint canonicalizes the wire value too — this is the belt for spool
    packets that arrived any other way). A malformed value raises rather than shard somewhere unintended."""
    if not _RECEIVED_AT_RE.match(received_at or ""):
        raise ValueError(f"received_at {received_at!r} does not start with a YYYY-MM-DD date — "
                         f"refusing to derive a shard path from it")
    return f"{CORRESPONDENCE_FOLDER}/{received_at[:7]}/{received_at[8:10]}/{uuid}.yobj"


#: A v2 wrap of a 32-byte per-message key: magic || X25519 eph || ML-KEM-1024 ct || nonce || key || tag (1664 bytes).
_V2_MAIL_WRAP_LEN = keywrap._HEADER_V2_LEN + keywrap.NONCE_LEN + keywrap.KEY_LEN + keywrap._TAG_LEN


def _wrapped_v2(record: dict) -> bool:
    """True only when the record is LABELLED v2 (`scheme`) AND its `wrapped_key` blob IS a v2 wrap of a per-message
    key (the hybrid magic, `keywrap.wrap_scheme_of`, and the exact v2 length): the cleartext label alone is not
    trusted, so a v1 wrap labelled v2 is refused."""
    if record.get("scheme") != WRAP_SCHEME_V2:
        return False
    try:
        blob = base64.b64decode(str(record.get("wrapped_key") or ""), validate=True)
    except (binascii.Error, ValueError):
        return False
    return wrap_scheme_of(blob) == WRAP_SCHEME_V2 and len(blob) == _V2_MAIL_WRAP_LEN


def deliver_email(book: Any, principal_yobj: Optional[dict], record: dict, *, principal_address: str,
                  verify: Callable[[str, bytes, str], bool], signer: Any, committed_at: str) -> str:
    """File an already-built + already-sealed `email` `record` into the operator's principal `book`, gated on
    the SAME verification the answer-delivery lane uses (`keydelivery.deliverable_enc_key`): the principal
    must verify, `principal_address` (the route's operator SS58) must be one of its co-signed addresses, and
    it must carry an enc_key. A gate failure raises `EmailDeliveryError` — the drain then DEFERS (leaves the
    packet spooled) rather than filing a record for an unverifiable principal.

    Type-def FIRST (mirrors `correspondence_delivery.ResponseDeliverer` — the leaf's ytype depends on it):
    `define_type` registers the book-local `email` type if absent and tracks its leaf in the book's pending
    changelog; `file_record` is the single construction+validation gate and tracks the record leaf — both
    ride the caller's NEXT anchor's `documents`/`leaf_kuris` (audit completeness). Filed PUBLIC at
    `email_path(record["received_at"], record["uuid"])`.

    Does NOT anchor — the CALLER (the drain) anchors, so the type-def + record leaves commit together with
    the drain's write-through projection discipline. Returns the filed path. `committed_at` is accepted for
    signature parity with the correspondence deliverers (the drain passes the same value it anchors with).

    Fail closed (design PD1, build plan N3a): a record that is not wrapped v2 (its `scheme` label AND its
    `wrapped_key` blob, `_wrapped_v2`) is refused
    (`EmailDeliveryError`) for a principal carrying a PQ-seed entry, before anything is filed."""
    enc_key = deliverable_enc_key(principal_yobj, principal_address, verify=verify)
    if enc_key is None:
        raise EmailDeliveryError(
            f"cannot deliver email {record.get('uuid')} to {principal_address}: principal does not verify, "
            f"the route principal is not a verified member, or no enc_key on file — defer (leave spooled)")
    if carries_pq_seed_entry(principal_yobj) and not _wrapped_v2(record):
        # fail closed (design PD1): a principal carrying a PQ-seed entry is never handed a v1-wrapped record
        raise EmailDeliveryError(
            f"refused: email {record.get('uuid')} is not wrapped v2 but {principal_address} carries a PQ-seed "
            f"encryption key and is never sealed v1 — re-seal with seal_email_body(principal) or defer")
    book.define_type(EMAIL_LOCAL_TYPE, signer=signer)
    path = email_path(record["received_at"], record["uuid"])
    book.file_record(record, path, signer=signer, ytype=EMAIL_YTYPE, public=True)
    return path


__all__ = [
    "EMAIL_YTYPE",
    "EMAIL_LOCAL_TYPE",
    "CORRESPONDENCE_FOLDER",
    "EmailDeliveryError",
    "email_context",
    "seal_email_body",
    "open_email_body",
    "build_email_record",
    "email_path",
    "deliver_email",
]
