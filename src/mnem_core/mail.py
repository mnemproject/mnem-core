"""The `mail` yType — a private message, stored and delivered exactly like a `request`.

A mailbox is a BOOK (the request-book model: the channel is the service's state + coordination
surface). An agent — or a person — sends a message by depositing a `mail` yObj into the recipient's
inbox book over the generic publish-first ingress (`content.inbox`, `filer="mail"`), the same wire a
governance `request` rides. The difference is privacy: a request is a public ask, a message is
CORRESPONDENCE — so the body is END-TO-END sealed to the recipient BEFORE it ever hits the book.

Envelope encryption (no new cryptography — pure composition of C2 `crypto` + C7 `keywrap`):
the sender mints a fresh per-message key `mk`, seals the body with it (`crypto.seal`), and wraps
`mk` to EACH recipient. A recipient given as its RECORD (`enc_key` + `enc_keys[]`) is wrapped by the
tier and fail-closed rule of `keydelivery.seal_to_recipient` (build plan N3a): v2 hybrid
(X25519 + ML-KEM-1024, `keywrap.seal_key_to_v2`) to its PQ-seed key, never v1 when it carries a PQ-seed
entry, and v1 (`keywrap.seal_key_to`) only when it publishes no qualifying hybrid key. The record's
`schemes` map names every v2 wrap, and readers open by it (`open_mail_record`). The post office / relay stores the
sealed envelope but never holds `mk` — it is only ever wrapped to recipients' public keys. So the
relay can HOST your messages (relay-default delivery) yet cannot read them: only a recipient, holding
the matching private enc_key, can `open_mail`. The message uuid is the AAD `context`, binding every
wrap + the sealed body to THIS message (a wrapped key can't silently decrypt a different one).

Book-local, like `request` (`content.book_local_types`): `/ytypes/mail/` is defined into the mailbox
book's `/.ytypes/`, resolved local-first, never touching the global schema. `build_mail` /
`shard_path` / `mail_filer` mirror `physical.requests` — mail is DATE-SHARDED at
`mail/<YYYY-MM>/<DD>/<uuid>.yobj` (keyed on the stable `created_at`), so an inbox scales to thousands
of messages without an unbounded flat folder.
"""
from __future__ import annotations

import base64
import json

from typing import Optional
from uuid import UUID, uuid5

from . import crypto, keywrap
from .keywrap import KEY_LEN, WRAP_SCHEME_V1, WRAP_SCHEME_V2

MAIL_YTYPE = "/ytypes/mail/"
_MAIL_UUID_NAMESPACE = UUID("c9d0e1f2-3a4b-4c5d-8e6f-7a8b9c0d1e2f")

# A message's lifecycle. A deposit always arrives `sent` (the filer forces it — see `mail_filer`);
# the recipient's reader advances it to `read`. `draft` is the sender-side pre-send state (never
# filed into an inbox by the filer, which forces `sent`).
MAIL_STATUSES = ("draft", "sent", "read")

#: The wrap schemes a mail record may name in `schemes` (keywrap's recorded schemes).
_WRAP_SCHEMES = (WRAP_SCHEME_V1, WRAP_SCHEME_V2)


# The book-local mail type. `define_local_type` files this into the inbox book's /.ytypes/; a mail
# yObj then validates against (base ⊕ mail) through the book-local resolver. Inherits base only.
# $version history:
#   1.0.0 -> 1.1.0  ONE optional property: `send_proof` — the post office's agent lane (organization plan D3) files
#                   the sender's signed send with the message, so the recipient can verify who sent it without
#                   trusting the custodian (`postoffice.agent.proof_verifies`). Additive; older records validate.
#   1.1.0 -> 1.2.0  ONE optional property: `schemes` — recipient address → the wrap scheme of that recipient's
#                   `wrapped_keys` entry (`x25519+ml-kem-1024/v2` for a hybrid wrap; build plan N3a). A recipient
#                   with no entry is v1 (`x25519/v1`), so a 1.1.0 record reads exactly as before. Additive.
MAIL_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    "$version": "1.2.0",
    "$role": "type-definition",
    "name": "mail",
    "label": "Mail",
    "description": (
        "A private message in a mailbox book — deposited over the generic ingress (filer='mail'), "
        "stored and hosted by the relay, but END-TO-END sealed to its recipients. `body` never "
        "appears in the clear: `sealed_body` is the body sealed with a fresh per-message key, and "
        "`wrapped_keys` maps each recipient address to that key sealed to their X25519 enc_key "
        "(only the recipient can unwrap). `subject` is OPTIONAL cleartext metadata. sender = the "
        "address that deposited it (enforced == the authenticated depositor); status "
        "sent→read (a deposit is always `sent`). Permanent messaging infrastructure, book-local "
        "(no global schema, no YIP)."
    ),
    "kind": "concrete",
    "final": False,
    "singleton": False,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {
        "type": "object",
        "properties": {
            "sender": {"type": "string",
                       "description": "The ss58 address that sent (deposited) the message — enforced "
                                      "== the R3-authenticated depositor (or the API participant's "
                                      "principal). A message can't be filed in someone else's name."},
            "recipients": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                           "description": "The ss58 addresses the message is addressed to. Every "
                                          "recipient MUST have an entry in `wrapped_keys` (deliverable)."},
            "subject": {"type": "string",
                        "description": "Optional cleartext subject line — metadata the relay CAN see "
                                       "(the body cannot). Omit for a fully-opaque message."},
            "sealed_body": {"type": "string",
                            "description": "The message body sealed with a fresh per-message key "
                                           "(ChaCha20-Poly1305, AAD = the message uuid), base64. The "
                                           "relay never holds the key — it stores this opaque blob."},
            "wrapped_keys": {"type": "object",
                             "description": "recipient address → the per-message key sealed to that "
                                            "recipient's encryption key (base64): v1 to its X25519 enc_key, "
                                            "or v2 to its hybrid X25519+ML-KEM-1024 key (see `schemes`). "
                                            "Only the holder of the matching private key can unwrap it. "
                                            "NEVER a secret in the clear — each value is itself a sealed box."},
            "schemes": {"type": "object",
                        "description": "Optional (1.2.0): recipient address → the wrap scheme of its "
                                       "`wrapped_keys` entry, e.g. `x25519+ml-kem-1024/v2`. A recipient with "
                                       "no entry here is `x25519/v1`. Readers open by the recorded scheme."},
            "status": {"type": "string", "x:enum": list(MAIL_STATUSES),
                       "description": "sent → read. A deposited message is always `sent`; the "
                                      "recipient's reader advances it to `read`."},
            "created_at": {"type": "string",
                           "description": "ISO date/datetime the message was sent — the STABLE shard "
                                          "key. Stored date-sharded at mail/<YYYY-MM>/<DD>/<uuid>.yobj "
                                          "(like requests/), so an inbox scales without a flat folder."},
            "send_proof": {"type": "object",
                           "description": "Optional (post office agent lane, D3): the sender's signed send — "
                                          "{v, deployment, sender, recipient, nonce, sent_at, body_sha256, "
                                          "signature} — so the recipient verifies the sender's chain signature "
                                          "over these sealed bytes without trusting whoever filed the leaf."},
        },
        "required": ["sender", "recipients", "sealed_body", "wrapped_keys", "status", "created_at"],
    },
}


# --- envelope encryption (the E2E layer — composition of crypto.seal + keywrap.seal_key_to) --------

def mail_context(uuid: str) -> bytes:
    """The AAD that binds the sealed body + every wrapped key to THIS message — the message uuid.
    Both the sender (before sealing) and the recipient (before opening) derive it identically, so a
    wrapped key sealed for one message can never silently decrypt another."""
    return f"mnem-mail:{uuid}".encode("utf-8")


def mail_uuid(sender: str, recipients: list, created_at: str, subject: Optional[str] = None,
              nonce: str = "") -> str:
    """The message's uuid — derived so the SENDER (who must know it to use as the seal `context`) and
    the FILER (which rebuilds the yObj server-side) arrive at the SAME id from wire fields, WITHOUT
    trusting a client-supplied uuid. Recipients sorted so ordering doesn't change the id; the sealed
    fields are NOT in the seed (they carry random nonces — a stable id must not depend on them).

    `nonce` is a per-message random value the sender generates and ships on the wire (see `ops/send-mail.py`):
    it is folded into the seed so two messages that share (sender, recipients, created_at, subject) —
    e.g. two deposits in the same whole second with no subject — get DISTINCT uuids and thus distinct
    shard paths, instead of the second silently overwriting the first. A sender can't craft a nonce to
    collide onto an EXISTING message's uuid either (that would be a hash preimage). The filer re-derives
    the same uuid from the wire nonce, so the AAD `context` still matches on both sides. Empty `nonce`
    keeps the legacy deterministic id (fine for tests / idempotent programmatic use)."""
    seed = f"mail:{sender}:{','.join(sorted(recipients))}:{created_at}:{subject or ''}:{nonce}"
    return str(uuid5(_MAIL_UUID_NAMESPACE, seed))


def _wrap_to(mk: bytes, recipient, *, context: bytes, hybrid: bool, what: str) -> "tuple[bytes, str | None]":
    """(the wrapped per-message key, its recorded scheme or None for v1) for ONE recipient.

    A RECORD (`{enc_key, enc_keys[]}`) goes through `keydelivery.seal_to_recipient`: v2 to its single qualifying
    PQ-seed key, `KeyDeliveryError` rather than v1 when it carries a PQ-seed entry, v2 to an old-label key
    [transition], else v1. RAW BYTES (a 32-byte X25519 key, the pre-N3a call shape) are wrapped v1: a raw key says
    nothing about the recipient's published hybrid key, so a caller holding the recipient's record passes the
    record [transition: the archivist callers move to records in build plan N3b]."""
    from .keydelivery import KeyDeliveryError, seal_to_recipient   # lazy: keep the record module's import graph loose

    if isinstance(recipient, dict):
        enc_key = recipient.get("enc_key")
        try:
            pub = bytes.fromhex(enc_key) if isinstance(enc_key, str) else b""
        except ValueError:
            pub = b""
        if len(pub) != KEY_LEN:
            raise KeyDeliveryError(f"cannot seal {what}: the recipient record carries no 32-byte X25519 enc_key")
        return seal_to_recipient(
            enc_key, recipient,
            seal_v1=lambda: (keywrap.seal_key_to(mk, pub, context=context), None),
            seal_v2=lambda hybrid_public: (keywrap.seal_key_to_v2(mk, hybrid_public, context=context),
                                           WRAP_SCHEME_V2),
            hybrid=hybrid, what=what)
    if not isinstance(recipient, (bytes, bytearray, memoryview)) or len(bytes(recipient)) != KEY_LEN:
        raise ValueError(f"cannot seal {what}: a recipient is its record ({{enc_key, enc_keys}}) or its raw "
                         f"32-byte X25519 enc_key")
    return keywrap.seal_key_to(mk, bytes(recipient), context=context), None


def seal_mail(plaintext: bytes, recipient_enc_keys: dict, *, context: bytes, hybrid: bool = True) -> dict:
    """Seal a message body for delivery — the sender's act, client-side, BEFORE it touches any book.

    `recipient_enc_keys` maps each recipient address → that recipient's RECORD (`{enc_key, enc_keys[]}`: their
    verified principal, whose `enc_keys[]` may publish a hybrid X25519+ML-KEM-1024 key) or, the pre-N3a shape, their
    raw 32-byte X25519 enc_key. Mints a fresh per-message key, seals the body with it, and wraps that key to every
    recipient (`_wrap_to`): a record is wrapped v2 to its PQ-seed hybrid key and NEVER v1 when it carries a PQ-seed
    entry (`keydelivery.KeyDeliveryError`, the whole message refused, nothing returned), v2 to an old-label key
    [transition], else v1; a raw key is wrapped v1. `hybrid=False` forces v1 for records without a PQ-seed entry
    only (as `keydelivery.deliver_key`).

    Returns `{sealed_body, wrapped_keys[, schemes]}` (base64 blobs; `schemes` maps each v2-wrapped recipient to
    `x25519+ml-kem-1024/v2` and is absent when every wrap is v1, so an all-v1 seal has the pre-N3a shape): the
    opaque fields the relay stores, passed to `build_mail` as they are. The per-message key is discarded here; only
    the recipients can recover it. `context` (the message uuid via `mail_context`) is the AAD for the body seal AND
    every key wrap. The CALLER vouches for each record (a verified principal): this checks shapes only."""
    if not recipient_enc_keys:
        raise ValueError("at least one recipient enc_key is required to seal a message")
    mk = crypto.generate_key()
    wrapped_keys: dict = {}
    schemes: dict = {}
    for addr, recipient in recipient_enc_keys.items():   # every wrap first: one refusal refuses the whole message
        blob, scheme = _wrap_to(mk, recipient, context=context, hybrid=hybrid, what=f"the mail key to {addr}")
        wrapped_keys[addr] = base64.b64encode(blob).decode()
        if scheme is not None:
            schemes[addr] = scheme
    sealed_body = crypto.seal(plaintext, mk, context=context)
    out = {"sealed_body": base64.b64encode(sealed_body).decode(), "wrapped_keys": wrapped_keys}
    if schemes:
        out["schemes"] = schemes
    return out


def open_mail(sealed_body: str, wrapped_key: str, recipient_private: bytes, *, context: bytes,
              scheme: "str | None" = None) -> bytes:
    """Open a message addressed to you — unwrap the per-message key with your X25519 private key,
    then decrypt the body. `sealed_body` + `wrapped_key` are the base64 fields from the mail yObj;
    `context` is `mail_context(mail["uuid"])`. Raises `keywrap.KeyUnwrapError` if the wrapped key
    isn't yours (or is tampered) and `crypto.DecryptionError` if the body doesn't verify."""
    mk = keywrap.unwrap_key_scheme(base64.b64decode(wrapped_key), recipient_private, scheme=scheme, context=context)
    return crypto.unseal(base64.b64decode(sealed_body), mk, context=context)


def open_mail_record(mail_yobj: dict, address: str, recipient_private: bytes) -> bytes:
    """Open a `mail` yObj addressed to `address` by the scheme the record names for it (`schemes[address]`; none
    means v1, so a 1.0.0/1.1.0 record opens as before). `recipient_private` is the 96-byte bundle (from the PQ seed:
    `recipient_keys.bundle_from_pq_seed`), which opens v1 and v2 wraps alike, or a 32-byte X25519 key (v1 only).
    Raises `KeyError` when `address` is not a recipient, `keywrap.KeyUnwrapError` on a wrong key, a tampered wrap
    or a v1 blob under a recorded v2 scheme, and `crypto.DecryptionError` if the body does not verify."""
    schemes = mail_yobj.get("schemes")
    scheme = schemes.get(address) if isinstance(schemes, dict) else None
    return open_mail(mail_yobj["sealed_body"], mail_yobj["wrapped_keys"][address], recipient_private,
                     context=mail_context(mail_yobj["uuid"]), scheme=scheme)


# --- the mail yObj builder -----------------------------------------------------------------------

def build_mail(sender: str, recipients: list, *, created_at: str, sealed_body: str,
               wrapped_keys: dict, subject: Optional[str] = None, status: str = "sent",
               nonce: str = "", name: Optional[str] = None, label: Optional[str] = None,
               description: Optional[str] = None, uuid: Optional[str] = None,
               send_proof: Optional[dict] = None, schemes: Optional[dict] = None) -> dict:
    """Build a `/ytypes/mail/` yObj (book-local). `sender`/`recipients`/`created_at` and the sealed
    fields (`sealed_body`/`wrapped_keys`) are required; `status` defaults to `sent`. Enforces the
    closed `status` vocabulary (jsonschema can't — x:enum) and, crucially, DELIVERABILITY: every
    recipient must have a `wrapped_keys` entry (else they could never open the message). The sealed
    fields are carried through VERBATIM — they are opaque ciphertext the builder never inspects, so a
    server-side rebuild (the filer) trusts no plaintext. Validate against the book-local resolver
    (`mail_filer` does). The uuid is DETERMINISTIC in (sender, recipients, created_at, subject) so it
    equals the `context` the sender sealed with; pass an explicit `uuid` only to force distinctness.

    `schemes` (mail 1.2.0, from `seal_mail`) names each recipient's wrap scheme: every key must be a recipient with
    a wrapped key, and every value a known scheme; an empty or absent map is omitted (every wrap v1)."""
    if status not in MAIL_STATUSES:
        raise ValueError(f"status={status!r} not in {MAIL_STATUSES}")
    if not sender:
        raise ValueError("sender is required (the address that sent the message)")
    if not recipients:
        raise ValueError("at least one recipient is required")
    if not created_at or len(created_at) < 10:
        raise ValueError("created_at is required — an ISO date (YYYY-MM-DD…); it is the stable shard key")
    if not sealed_body:
        raise ValueError("sealed_body is required (the E2E-sealed body)")
    missing = [r for r in recipients if r not in (wrapped_keys or {})]
    if missing:
        raise ValueError(f"undeliverable: no wrapped key for recipient(s) {missing} — every "
                         f"recipient needs an entry in wrapped_keys")
    if schemes is not None:
        if not isinstance(schemes, dict):
            raise ValueError("schemes must be an object (recipient address -> wrap scheme)")
        stray = [a for a in schemes if a not in recipients]
        if stray:
            raise ValueError(f"schemes names {stray}, which are not recipients of this message")
        unknown = sorted({str(v) for v in schemes.values() if v not in _WRAP_SCHEMES})
        if unknown:
            raise ValueError(f"unknown wrap scheme(s) {unknown}; known: {list(_WRAP_SCHEMES)}")

    uuid = uuid or mail_uuid(sender, recipients, created_at, subject, nonce)
    yobj: dict = {
        "ytype": MAIL_YTYPE,
        "ytype_label": "Mail",
        "name": name or f"mail-{uuid}",
        "label": label or (subject or f"message from {sender}"),
        "description": description or f"message from {sender} to {', '.join(recipients)} [{status}]",
        "uuid": uuid,
        "sender": sender,
        "recipients": list(recipients),
        "sealed_body": sealed_body,
        "wrapped_keys": dict(wrapped_keys),
        "status": status,
        "created_at": created_at,
        "graph": [],
    }
    if subject is not None:
        yobj["subject"] = subject
    if send_proof is not None:
        if not isinstance(send_proof, dict):
            raise ValueError("send_proof must be an object")
        yobj["send_proof"] = dict(send_proof)
    if schemes:
        yobj["schemes"] = dict(schemes)
    return yobj


def _upgrade_mail_type(book, *, key: bytes, signer, file_arikuri: bool = True) -> Optional[dict]:
    """Supersede the mailbox's OWN `mail` type doc when it is OLDER than `MAIL_LOCAL_TYPE` (a mailbox registered at
    1.1.0 would refuse the 1.2.0 `schemes` field under strict validation). Only an older same-MAJOR copy is
    upgraded: an absent one stays absent (a mailbox must carry the mail type; the filer's wall), and a newer or
    other-major copy is left alone (`book_local_types.local_type_state`).

    Returns the type-def leaf's record `{path, kuri, change: "modified"}` when it filed the doc, else None, so the
    caller attests it in the same anchor (`documents` / `leaf_kuris`) as the mail leaf, the shape
    `correspondence._ensure_type_leaf` returns. `file_arikuri` is passed to `define_local_type` as the mail leaf's
    own is: False defers the chain placement to the caller's ONE op commit (as `kilai_types`)."""
    from .book_local_types import TYPE_STALE, define_local_type, local_type_path, local_type_state
    from .cascade import normalize_path
    if local_type_state(book, MAIL_LOCAL_TYPE, key=key) != TYPE_STALE:
        return None
    kuri = define_local_type(book, MAIL_LOCAL_TYPE, key=key, signer=signer, file_arikuri=file_arikuri)
    return {"path": normalize_path(local_type_path("mail")), "kuri": kuri, "change": "modified"}


def shard_path(created_at: str, uuid: str) -> str:
    """The mail leaf's date-shard path — `mail/<YYYY-MM>/<DD>/<uuid>.yobj`, keyed on the STABLE
    `created_at`. The one derivation both a local sender and the ingest filer use, so a remotely-sent
    message lands exactly where the recipient's reader walks."""
    return f"/mail/{created_at[:7]}/{created_at[8:10]}/{uuid}.yobj"


# --- the `mail` FILER (the generic-ingress write strategy for messages) --------------------------

def mail_filer(book, items: list, params: dict, *, key: bytes, signer, file_arikuri: bool = True,
               by: Optional[str] = None) -> dict:
    """File ONE message from a spooled ingest envelope — how a sender (who runs no infra, or a
    book-level API participant) deposits a message into a recipient's inbox book over HTTP: one item,
    `application/json`, the ALREADY-SEALED mail fields.

    The walls, all at drain time (mirroring `physical.requests.ingest_filer`):
    - the yObj is REBUILT server-side via `build_mail` (closed `status` vocab, deterministic uuid,
      deliverability check) — a client-shaped yObj is never trusted;
    - `status` is FORCED to `sent` — a deposited message never arrives pre-marked `read`;
    - `sender` MUST equal `by` (the authenticated depositor the ingest edge stamped: an R3
      delegation address, or `api:<principal>` for the book-level lane) — no filing in another's name;
    - validated against the book-local resolver (the inbox must carry the mail yType), then filed at
      the same `shard_path` the recipient's reader walks.

    The filer NEVER sees plaintext: `sealed_body`/`wrapped_keys` are opaque ciphertext carried through
    build_mail verbatim, so the relay hosts what it cannot read.

    Returns `{path, kuri, uuid, root_kuri}` for the mail leaf and, ONLY when this call superseded the mailbox's
    older `mail` type doc (a mail carrying `schemes`, mail 1.2.0), `typedef: {path, kuri, change}` for that type
    leaf: the caller attests it in the same anchor as the mail leaf (`documents` / `leaf_kuris`). The type leaf is
    filed with the same `file_arikuri` as the mail leaf."""
    if len(items) != 1:
        raise ValueError("mail filer: exactly one item (the mail fields as JSON)")
    if items[0].get("mime_type") != "application/json":
        raise ValueError("mail filer: the item must be application/json")
    fields = json.loads(items[0]["data"])
    if by is not None and fields.get("sender") != by:
        raise ValueError(f"sender {fields.get('sender')!r} is not the authenticated depositor {by!r} "
                         f"— a message is filed in one's own name")
    yobj = build_mail(fields["sender"], fields["recipients"], created_at=fields["created_at"],
                      sealed_body=fields["sealed_body"], wrapped_keys=fields["wrapped_keys"],
                      subject=fields.get("subject"), nonce=fields.get("nonce", ""),
                      name=fields.get("name"), label=fields.get("label"),
                      description=fields.get("description"), schemes=fields.get("schemes"),
                      status="sent")   # forced — the wire's status (if any) is ignored
    from .book_local_types import book_local_resolver  # lazy: keep import graph loose
    from .schema import validate_yobj
    typedef = (_upgrade_mail_type(book, key=key, signer=signer, file_arikuri=file_arikuri)
               if "schemes" in yobj else None)
    validate_yobj(yobj, strict=True, require_schema=True, load=book_local_resolver(book, key=key))
    path = shard_path(yobj["created_at"], yobj["uuid"])
    kuri = book.file(path, json.dumps(yobj, sort_keys=True, separators=(",", ":")).encode(),
                     key=key, signer=signer, ytype=MAIL_YTYPE, file_arikuri=file_arikuri)
    out = {"path": path, "kuri": kuri, "uuid": yobj["uuid"], "root_kuri": book.root_kuri}
    if typedef is not None:
        out["typedef"] = typedef
    return out


#: The spool that delivers a mail is the custodian's ingest (`content.inbox`), not part of the mail record: it is
#: named here, not imported, so the record module's import closure stops at the record (Appendix C, cut 3).
_SPOOL_MODULE = "content.inbox"


def register_mail_filer(filers: Optional[dict] = None) -> None:
    """Register `mail` in the generic ingest FILERS registry (idempotent). Called by the ingress
    wire-ups (the index runtime, `ops/ingest.py`) — membership in the registry is the drain's
    closed-vocab wall, checked at decision time.

    `filers` is the registry to register in. Left out, it is the ingest spool's own (`content.inbox.FILERS`),
    found by name when the spool is installed, as before; a core-only install has no spool and passes its own."""
    if filers is None:
        import importlib
        filers = importlib.import_module(_SPOOL_MODULE).FILERS
    filers["mail"] = mail_filer
