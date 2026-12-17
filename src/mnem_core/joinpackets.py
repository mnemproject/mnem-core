"""The `join_request` / `join_response` yTypes — the PRE-identity onboarding handshake (Packet 1 / Packet 2).

The chicken-and-egg the request book can't solve: to file on ch4 you must already be an actant of it, but a
brand-new joiner has NO on-chain identity in the deployment yet. So the FIRST contact rides a different,
deliberately-PUBLIC surface — the intake service — and its two artifacts are these
yObjs:

  join_request  (Packet 1) — the prospect's self-minted, SELF-SIGNED ask: their sr25519 `address` + X25519
                `enc_key` + profile, signed by that address so the custodian's loop can prove the depositor
                controls the keypair WITHOUT trusting them (tamper-evidence on untrusted public infra). It
                also carries a REQUIRED `principal_signature` (the same attestation the principal proof
                needs), verified at the door, so the custodian BUILDS + FILES the joiner's principal at seat
                time — the single onboarding path: deposit → set_principal_channel (the joiner's one
                self-keyed act), no seed-and-hand-back. See `principal_from_join_request`.
  join_response (Packet 2) — the custodian's answer: hosted endpoints, granted channels, the first-acts
                checklist, and the `keyring` of sealed per-book keys (safe at rest — sealed to `enc_key`).

Unlike `cloudrun_service` (per-deployment operational data → book-local) these are a CROSS-DEPLOYMENT
interchange shape: a stranger's tooling produces a `join_request` before it has any book. That is the
graduation case for a YIP (yettagam-yip-submission) — until then they resolve via `standalone_resolver()`
(no book needed), so the keyless public intake can validate a packet at its door. Both are import-light
(stdlib only), so the intake and the offline tests never touch substrate.
"""
from __future__ import annotations

import hashlib
import json
from typing import Callable, Optional
from uuid import UUID, uuid5

from .principal import _claim_msg as _principal_claim_msg
from .principal import build_principal, verify_principal
from .schema import _load, ytype_name

JOIN_REQUEST_YTYPE = "/ytypes/join_request/"
JOIN_RESPONSE_YTYPE = "/ytypes/join_response/"
WHOAMI_YTYPE = "/ytypes/whoami/"
_JOIN_REQUEST_UUID_NAMESPACE = UUID("6d1e2f3a-4b5c-4d6e-8f70-1a2b3c4d5e6f")
_JOIN_RESPONSE_UUID_NAMESPACE = UUID("7e2f3a4b-5c6d-4e7f-9081-2b3c4d5e6f70")
_WHOAMI_UUID_NAMESPACE = UUID("8f3a4b5c-6d7e-4f81-a092-3c4d5e6f7081")

# The intake's poll lifecycle for a Packet 1. `pending` is FORCED at deposit — a joiner can never present a
# pre-accepted packet; only the custodian's intelligence loop advances it (mirrors the ch4 request lifecycle).
JOIN_REQUEST_STATUSES = ("pending", "in_progress", "accepted", "rejected")
# The custodian's verdict on a Packet 1 (the join_response's own status).
JOIN_RESPONSE_STATUSES = ("accepted", "rejected", "needs_info")


#: Packet 1's hybrid key (post-quantum design PD1/PD2, build plan N1b): the ONE `enc_keys[]` entry a born-native
#: joiner carries, as `pq_seed.pq_seed_enc_key_entry` builds it. Literal copies of `keywrap.ENC_KEY_SCHEME_HYBRID`
#: and `pq_seed.ENC_DERIVATION_PQ_SEED` (frozen labels), so this module stays stdlib-only for the keyless intake;
#: `tests/test_joinpackets.py` pins them equal to the originals.
JOIN_HYBRID_SCHEME = "x25519+ml-kem-1024"
JOIN_HYBRID_DERIVATION = "hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1"
#: X25519 public (32) || ML-KEM-1024 public (1,568).
JOIN_HYBRID_KEY_LEN = 1600
_X25519_LEN = 32
#: The fields a Packet 1 `enc_keys[]` entry may carry. `added_at` is tolerated and IGNORED (it is not signed; the
#: principal's entry takes the signed `created_at` instead).
_ENTRY_FIELDS = frozenset({"scheme", "key", "derivation", "added_at"})


class JoinPacketError(ValueError):
    """A Packet 1 that must not be acted on. The message is plain and names no secret (a packet holds none, and
    the message never quotes a key or a signature)."""


def join_claim_msg(deployment: str, address: str, enc_key: str, created_at: str) -> bytes:
    """What the joiner's sr25519 `address` signs to attest control of the keypair it presents (mirrors
    `principal._claim_msg`). Binds every identity fact so a stored packet can't be edited on the public
    intake without breaking the signature — the loop re-checks this before acting on the packet.

    [transition: the join_request 1.1.0 claim (no hybrid key); delete with 1.1.0 support once no pending 1.1.0
    packet remains on any chain, design post-quantum.md section 4 "Transition-only rules"] A packet WITH
    `enc_keys` is signed over `join_claim_msg_v2` instead, and never verifies under this one."""
    return f"mnem-join:{deployment}:{address}:{enc_key}:{created_at}".encode("utf-8")


def hybrid_key_sha256(key_hex: str) -> str:
    """The SHA-256 (hex) of the 1,600-byte hybrid public key named by `key_hex`, the value the v2 claim signs."""
    return hashlib.sha256(bytes.fromhex(key_hex)).hexdigest()


def join_claim_msg_v2(deployment: str, address: str, enc_key: str, created_at: str, *, scheme: str,
                      derivation: str, hybrid_key_sha256: str) -> bytes:
    """The claim a join_request 1.2.0 packet signs (N1b): everything `join_claim_msg` binds, plus the hybrid entry's
    `scheme`, its `derivation` label and the SHA-256 of its 1,600-byte key. The 32-byte `enc_key` alone left the
    1,568-byte ML-KEM half unsigned, so a relay could swap it and have the custodian seal v2 grants to its own
    key; with the hash in the claim that swap breaks `self_signature`. Its own prefix (`mnem-join/v2:`), so a v2
    signature never verifies as a 1.1.0 claim and the reverse."""
    return (f"mnem-join/v2:{deployment}:{address}:{enc_key}:{created_at}:"
            f"{scheme}:{derivation}:{hybrid_key_sha256}").encode("utf-8")


def _packet_entry(yobj: dict) -> Optional[dict]:
    """The packet's ONE hybrid entry, checked for shape, as `{scheme, key, derivation}` (lower-case hex key), or
    None for a packet without `enc_keys` (a 1.1.0 packet). Raises `JoinPacketError` on anything else: a packet
    that carries `enc_keys` claims 1.2.0 and is held to it (fail closed), never read as a 1.1.0 one."""
    if "enc_keys" not in yobj:
        return None
    entries = yobj.get("enc_keys")
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        raise JoinPacketError("the join request's enc_keys must hold exactly one hybrid key entry")
    entry = entries[0]
    if set(entry) - _ENTRY_FIELDS:
        raise JoinPacketError("the join request's hybrid key entry carries fields it may not carry")
    if entry.get("scheme") != JOIN_HYBRID_SCHEME or entry.get("derivation") != JOIN_HYBRID_DERIVATION:
        raise JoinPacketError("the join request's hybrid key entry is not a PQ-seed x25519+ml-kem-1024 key")
    key_hex = entry.get("key")
    try:
        key = bytes.fromhex(key_hex) if isinstance(key_hex, str) else b""
    except ValueError:
        key = b""
    if len(key) != JOIN_HYBRID_KEY_LEN:
        raise JoinPacketError(f"the join request's hybrid key is not {JOIN_HYBRID_KEY_LEN} bytes")
    enc_key = str(yobj.get("enc_key") or "").lower()
    if key[:_X25519_LEN].hex() != enc_key:
        raise JoinPacketError("the join request's hybrid key does not carry its enc_key as the X25519 half")
    return {"scheme": JOIN_HYBRID_SCHEME, "key": key.hex(), "derivation": JOIN_HYBRID_DERIVATION}


def _claim_for(yobj: dict, entry: Optional[dict]) -> bytes:
    if entry is None:
        return join_claim_msg(yobj["deployment"], yobj["address"], yobj["enc_key"], yobj["created_at"])
    return join_claim_msg_v2(yobj["deployment"], yobj["address"], yobj["enc_key"], yobj["created_at"],
                             scheme=entry["scheme"], derivation=entry["derivation"],
                             hybrid_key_sha256=hybrid_key_sha256(entry["key"]))


# ---- the type definitions (embedded schemas; inherit base) ----------------------------------------

JOIN_REQUEST_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    # 1.2.0 (post-quantum build plan N1b): `enc_keys` — the joiner's PQ-seed hybrid key (one entry), and a
    #        self_signature over join_claim_msg_v2, which signs the SHA-256 of that 1,600-byte key. A packet
    #        without `enc_keys` is a 1.1.0 packet and verifies as before [transition]. UPGRADE ORDER: the INTAKE
    #        validates Packet 1 strictly against this type, and an intake on 1.1.0 (core <= 0.23 / e300ed6e)
    #        rejects a 1.2.0 packet ("enc_keys was unexpected"), so the INTAKE must run this version before any
    #        joiner's tool (ops.join_request, the Reading Room) mints born-native packets.
    "$version": "1.2.0",
    "$role": "type-definition",
    "name": "join_request",
    "label": "Join Request",
    "description": (
        "Packet 1 — a prospective joiner's PRE-identity ask, deposited at a custodian's public intake "
        "before they hold any on-chain seat. Carries the joiner's sr25519 `address` + X25519 `enc_key` + "
        "self-declared `profile`, SELF-SIGNED by `address` (self_signature over join_claim_msg) so the "
        "custodian's loop verifies keypair control without trusting the depositor. A born-native joiner (1.2.0) "
        "also carries `enc_keys` (its PQ-seed hybrid key) and signs join_claim_msg_v2, which binds that key's "
        "SHA-256. status "
        "pending→in_progress→accepted/rejected (pending forced at deposit). Cross-deployment interchange "
        "shape (YIP candidate); resolves standalone so the keyless intake can validate it."
    ),
    "kind": "concrete",
    "final": False,
    "singleton": False,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {
        "type": "object",
        "properties": {
            "deployment": {"type": "string",
                           "description": "The archive the joiner is asking to join (one intake may front "
                                          "several); part of the signed claim."},
            "address": {"type": "string",
                        "description": "The joiner's fresh sr25519 ss58 — their on-chain identity-to-be, for "
                                       "actant/listener grants + signing. Self-signs this packet."},
            "enc_key": {"type": "string",
                        "description": "The joiner's X25519 public (hex) — the seal target for the bootstrap "
                                       "content key in the join_response keyring."},
            "enc_keys": {"type": "array",
                         "description": "1.2.0: exactly ONE entry {scheme: x25519+ml-kem-1024, key: X25519 (32) || "
                                        "ML-KEM-1024 (1,568) hex, derivation: hkdf-sha256(pq-seed)/mnem-pq-enc-"
                                        "hybrid/v1} — the joiner's PQ-seed hybrid key, whose X25519 half is "
                                        "enc_key. Its SHA-256, scheme and label are in the signed claim "
                                        "(join_claim_msg_v2). Absent on a 1.1.0 packet."},
            "profile": {"type": "object",
                        "description": "Self-declared who-is-behind-the-keys (full_name/email/role/org/…); "
                                       "self-asserted, never chain-verified."},
            "project_uuid": {"type": "string",
                             "description": "OPTIONAL advisory — the project the joiner would like to join "
                                            "(not in the signed claim; the custodian decides the actual "
                                            "assignment at seat, or gives a personal default when absent)."},
            "self_signature": {"type": "string",
                               "description": "Hex sr25519 signature by `address` over join_claim_msg("
                                              "deployment, address, enc_key, created_at), or, when the packet "
                                              "carries enc_keys, over join_claim_msg_v2 (which adds the hybrid "
                                              "key's scheme, label and SHA-256). The loop verifies "
                                              "it before acting — proves possession, resists tampering on "
                                              "the public store."},
            "principal_signature": {"type": "string",
                                    "description": "REQUIRED. Hex sr25519 signature by `address` over "
                                                   "principal._claim_msg(address) = \"mnem-principal:"
                                                   "{address}\" — the SAME attestation the principal proof "
                                                   "needs. `verify_join_request` checks it alongside "
                                                   "self_signature, so a packet without it is REJECTED at the "
                                                   "intake door. The custodian builds + files the joiner's "
                                                   "principal from it at SEAT time — the single onboarding "
                                                   "path (no seed-and-hand-back, no half-seated state)."},
            "status": {"type": "string", "x:enum": list(JOIN_REQUEST_STATUSES),
                       "description": "pending → in_progress → accepted / rejected. Forced pending at "
                                      "deposit; only the custodian's loop advances it (the poll surface)."},
            "created_at": {"type": "string",
                           "description": "ISO datetime the packet was minted — part of the signed claim and "
                                          "the stable ordering key."},
        },
        "required": ["deployment", "address", "enc_key", "self_signature", "principal_signature",
                     "status", "created_at"],
    },
}

JOIN_RESPONSE_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    # 1.2.0: `grants` — what a pre-approved invite brought (docs/preapproved-invites-plan.md). The intake
    #        validates Packet 2 strictly against this type, so the INTAKE must run this version before a
    #        toolbox that seats invites does.
    "$version": "1.2.0",
    "$role": "type-definition",
    "name": "join_response",
    "label": "Join Response",
    "description": (
        "Packet 2 — the custodian's answer to a join_request, placed back on the intake for the joiner to "
        "poll down. On `accepted` it carries the hosted endpoints (rpc/genesis/media), the granted "
        "`channels`, the joiner's `principal_channel`, the `first_acts` checklist, and the `keyring` of "
        "sealed per-book keys (safe on public infra — each sealed to the joiner's enc_key). On rejected/"
        "needs_info it carries a `reason`. Graph-linked back to the join_request it answers."
    ),
    "kind": "concrete",
    "final": False,
    "singleton": False,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {
        "type": "object",
        "properties": {
            "request_uuid": {"type": "string",
                             "description": "The join_request uuid this answers (the poll key)."},
            "deployment": {"type": "string", "description": "The archive that answered."},
            "status": {"type": "string", "x:enum": list(JOIN_RESPONSE_STATUSES),
                       "description": "accepted / rejected / needs_info — the custodian's verdict."},
            "rpc": {"type": "string", "description": "Hosted chain RPC (accepted)."},
            "genesis": {"type": "string", "description": "Genesis block hash to verify (accepted)."},
            "media": {"type": "string", "description": "Hosted media gateway URL — push bytes (accepted)."},
            "relay_url": {"type": "string",
                          "description": "PUBLIC keyless chain-relay — the operator's write/anchor path "
                                         "(accepted). The operator's whoami is SEALED, so this is where "
                                         "they learn their write endpoint on join. rpc may be private."},
            "content_index": {"type": "string",
                              "description": "Index URL the operator READS the deployment through "
                                             "(accepted) — the whoami/deployment content_index."},
            "relay_token": {"type": "string",
                            "description": "The operator's OWN per-operator capability token (bearer) for "
                                           "relay_url, minted by the custodian at seat time. The relay is "
                                           "keyless of any chain key but bearer-gated; this is how the "
                                           "operator authenticates to it. Durable sealed copy lives in the "
                                           "operator's whoami deployment block."},
            "channels": {"type": "array", "description": "Channel ids the joiner was granted (accepted)."},
            "principal_channel": {"type": "integer",
                                  "description": "The joiner's own principal-book channel (accepted)."},
            "keyring": {"type": "array",
                        "description": "Sealed per-book key entries {bookUUID, channel, sealed_key_b64, "
                                       "sha256} — safe at rest (sealed to the joiner's enc_key)."},
            "first_acts": {"type": "array",
                           "description": "The joiner's self-keyed first acts (set_principal_channel, seed "
                                          "principal) — only their key can do these."},
            "reason": {"type": "string", "description": "Why (rejected / needs_info)."},
            "grants": {"type": "array",
                       "description": "A join through a pre-approved invite: what the seat applied, one row per "
                                      "project ({kind, project_id, role, outcome, books?}) or book ({kind, "
                                      "book_uuid, channel, access, outcome}). Outcome granted / seated_no_key / "
                                      "failed. The keys ride `keyring`."},
            "created_at": {"type": "string", "description": "ISO datetime the answer was written."},
        },
        "required": ["request_uuid", "deployment", "status", "created_at"],
    },
}


# ---- builders (closed-vocab enforced here; x:enum is only a hint to jsonschema) --------------------

def build_join_request(deployment: str, address: str, enc_key: str, *, created_at: str,
                       self_signature: str = "", principal_signature: str = "",
                       profile: Optional[dict] = None, project_uuid: Optional[str] = None,
                       enc_keys: Optional[list] = None,
                       status: str = "pending", name: Optional[str] = None,
                       label: Optional[str] = None, description: Optional[str] = None,
                       uuid: Optional[str] = None) -> dict:
    """A `join_request` yObj (Packet 1). `deployment`/`address`/`enc_key`/`created_at` are required; the
    signatures are filled by `sign_join_request` (or passed if already computed). uuid is deterministic in
    (deployment, address) so a re-deposit supersedes rather than piling up — the joiner can safely retry.

    `project_uuid` is an OPTIONAL, ADVISORY hint (like `profile`, it is NOT in the signed `join_claim_msg`):
    the project the joiner would like to join. The custodian decides the actual assignment at the
    human-gated seat (join-accept → `ops/app.py join`); when absent, the joiner gets their personal default
    project. It never gates admission — a wrong/stale uuid just means the custodian picks the assignment.

    `enc_keys` (join_request 1.2.0, a born-native joiner): the ONE PQ-seed hybrid entry
    (`pq_seed.pq_seed_enc_key_entry`), whose X25519 half must be `enc_key`. Checked here as the verifier checks it,
    so a builder never emits a packet its own verifier refuses. Without it the packet is a 1.1.0 one."""
    if status not in JOIN_REQUEST_STATUSES:
        raise ValueError(f"status={status!r} not in {JOIN_REQUEST_STATUSES}")
    for field, value in (("deployment", deployment), ("address", address), ("enc_key", enc_key)):
        if not value:
            raise ValueError(f"{field} is required")
    if not created_at or len(created_at) < 10:
        raise ValueError("created_at is required — an ISO datetime (the signed claim + ordering key)")
    yobj: dict = {
        "ytype": JOIN_REQUEST_YTYPE, "ytype_label": "Join Request",
        "name": name or f"join-{address}",
        "label": label or f"join_request ({status})",
        "description": description or f"join_request by {address} for {deployment} [{status}]",
        "uuid": uuid or str(uuid5(_JOIN_REQUEST_UUID_NAMESPACE, f"join:{deployment}:{address}")),
        "deployment": deployment, "address": address, "enc_key": enc_key,
        "self_signature": self_signature, "principal_signature": principal_signature,
        "status": status, "created_at": created_at,
        "graph": [],
    }
    if profile:
        # The principal's field names (`content.principal.PROFILE_FIELDS`), whatever spelling a client sent:
        # an older `ops/join-request.py` posted the CLI flags verbatim (`full-name`, `org`), and every reader
        # of `profile.full_name` / `profile.organization` downstream then saw nothing.
        aliases = {"full-name": "full_name", "org": "organization"}
        yobj["profile"] = {aliases.get(k, k): v for k, v in profile.items() if v is not None}
    if project_uuid:
        yobj["project_uuid"] = project_uuid
    if enc_keys is not None:
        yobj["enc_keys"] = [dict(e) if isinstance(e, dict) else e for e in enc_keys]
        _packet_entry(yobj)          # raises JoinPacketError on a malformed entry
    return yobj


def sign_join_request(yobj: dict, sign: Callable[[bytes], str]) -> dict:
    """Fill BOTH self-signatures with the joiner's OWN key (`sign(msg) -> hex`). Returns the same yObj,
    mutated. Called by `ops/join-request.py` after minting the keypair.

      • `self_signature`      — over join_claim_msg(deployment, address, enc_key, created_at): proves
                                keypair control + tamper-evidence for the packet on public infra.
      • `principal_signature` — over principal._claim_msg(address): the SAME attestation seed-principal
                                signs, so the custodian can BUILD + FILE the joiner's principal at seat
                                time (`principal_from_join_request`) — the two-step onboarding path, no
                                separate seed-and-hand-back round-trip.

    A packet carrying `enc_keys` is signed over `join_claim_msg_v2` (it binds the hybrid key's hash); one without
    is signed over `join_claim_msg`, as in 1.1.0."""
    yobj["self_signature"] = sign(_claim_for(yobj, _packet_entry(yobj)))
    yobj["principal_signature"] = sign(_principal_claim_msg(yobj["address"]))
    return yobj


def check_join_request(yobj: dict, *, verify: Callable[[str, bytes, str], bool]) -> Optional[dict]:
    """Verify a Packet 1 or raise `JoinPacketError` with a plain reason. Returns the VERIFIED hybrid entry
    (`{scheme, key, derivation}`, rebuilt from the signed values only) for a 1.2.0 packet, or None for a 1.1.0
    packet [transition] that verified as before.

    Both signatures must check out under the packet's own `address`: `self_signature` over the packet's claim
    (keypair control + tamper-evidence) and `principal_signature` over principal._claim_msg(address). The claim is
    `join_claim_msg_v2` when the packet carries `enc_keys` (so a swapped ML-KEM half, a stripped or an added entry
    all break `self_signature`), else `join_claim_msg` (1.1.0). A packet that carries `enc_keys` is held to 1.2.0:
    a malformed entry or a signature that does not cover its hash is refused, never read as 1.1.0."""
    self_sig = yobj.get("self_signature")
    principal_sig = yobj.get("principal_signature")
    if not self_sig or not principal_sig:
        raise JoinPacketError("the join request is not signed (self_signature and principal_signature are required)")
    for field in ("deployment", "address", "enc_key", "created_at"):
        if not isinstance(yobj.get(field), str) or not yobj.get(field):
            raise JoinPacketError(f"the join request has no {field}")
    entry = _packet_entry(yobj)
    addr = yobj["address"]
    if not verify(addr, _claim_for(yobj, entry), self_sig):
        if entry is not None:
            raise JoinPacketError("the join request's signature does not cover its hybrid key (the key was changed "
                                  "after signing, or the packet was not signed as a 1.2.0 packet); refused")
        raise JoinPacketError("the join request's self_signature does not verify under its address; refused")
    if not verify(addr, _principal_claim_msg(addr), principal_sig):
        raise JoinPacketError("the join request's principal_signature does not verify under its address; refused")
    return entry


def verify_join_request(yobj: dict, *, verify: Callable[[str, bytes, str], bool]) -> bool:
    """True iff `check_join_request` accepts the packet: BOTH self-signatures check out under the packet's own
    `address` (`self_signature` over the packet's claim, which for a 1.2.0 packet binds the hybrid key's hash, AND
    `principal_signature` over principal._claim_msg(address)). The custodian loop calls this BEFORE acting on any
    deposited packet — a packet missing EITHER signature is rejected at the door, so there is no
    seat-without-a-verifiable-principal state. `verify` is scheme-agnostic (sr25519 in prod, ed25519 in tests),
    like principal.py. For the reason a packet is refused, call `check_join_request`."""
    try:
        check_join_request(yobj, verify=verify)
    except JoinPacketError:
        return False
    return True


def principal_from_join_request(yobj: dict, *, verify: Callable[[str, bytes, str], bool],
                                display_name: Optional[str] = None) -> Optional[dict]:
    """Build the joiner's principal yObj DIRECTLY from a verified Packet 1 — the identical record
    `ops/seed-principal.py` produces, but assembled by the CUSTODIAN at seat time (they hold the principal
    book's content key, so they file it; the joiner never hand-backs a second artifact).

    Uses the packet's `principal_signature` (a sig by `address` over principal._claim_msg(address)) as the
    proof, plus the packet's `enc_key` + `profile`. Returns the principal iff the **whole packet** verifies
    (`verify_join_request` — BOTH signatures) and the built principal self-verifies; else **None** (the
    caller falls back to offline hand-seeding). `display_name` defaults from `profile.full_name`.

    **Why verify the whole packet, not just `principal_signature`:** `principal_signature` covers only
    `mnem-principal:{address}` — it does NOT bind `enc_key`. Only `self_signature` (over `join_claim_msg`,
    which includes `enc_key`) does. If we trusted `enc_key` on the strength of `principal_signature` alone,
    an attacker could swap `enc_key` on a public/relayed Packet 1 (leaving the victim's still-valid
    `principal_signature`) and have the custodian file the victim's `principal_id` with an attacker key —
    then `keydelivery` would seal every future book key to the attacker. So we require self_signature too;
    this is self-contained defense (callers need not pre-run `verify_join_request`).

    A 1.2.0 packet's principal carries `enc_keys[]`: the ONE hybrid entry, rebuilt from the VERIFIED values
    (`check_join_request`'s return: scheme, key, label, all bound by the signature) with `added_at` = the signed
    `created_at`; nothing else of the packet's entry is copied. A 1.1.0 packet [transition] gives the principal it
    gave before (no `enc_keys`)."""
    addr = yobj.get("address")
    required = ("deployment", "address", "enc_key", "created_at", "self_signature", "principal_signature")
    if not all(yobj.get(k) for k in required):
        return None
    try:
        # binds enc_key and, for 1.2.0, the hybrid key's hash (self_sig) AND the proof (principal_sig)
        entry = check_join_request(yobj, verify=verify)
    except JoinPacketError:
        return None
    sig = yobj["principal_signature"]
    enc_keys = None
    if entry is not None:
        enc_keys = [{"scheme": entry["scheme"], "key": entry["key"], "derivation": entry["derivation"],
                     "added_at": yobj["created_at"]}]
    principal = build_principal(addr, "person", {addr: (sig, "control")}, algo="sr25519",
                                display_name=display_name, enc_key=yobj.get("enc_key"),
                                enc_keys=enc_keys, profile=yobj.get("profile"))
    return principal if verify_principal(principal, verify=verify) else None


def build_join_response(request_uuid: str, deployment: str, *, status: str, created_at: str,
                        rpc: Optional[str] = None, genesis: Optional[str] = None,
                        media: Optional[str] = None, channels: Optional[list] = None,
                        principal_channel: Optional[int] = None, keyring: Optional[list] = None,
                        first_acts: Optional[list] = None, reason: Optional[str] = None,
                        relay_url: Optional[str] = None, content_index: Optional[str] = None,
                        relay_token: Optional[str] = None, grants: Optional[list] = None,
                        name: Optional[str] = None, label: Optional[str] = None,
                        description: Optional[str] = None, uuid: Optional[str] = None) -> dict:
    """A `join_response` yObj (Packet 2). uuid is deterministic in (deployment, request_uuid) so the
    answer supersedes in place across re-runs. A `rel:answers` graph edge links back to the request.

    Packet 2 is the operator's ENDPOINT BOOTSTRAP — the operator's own /whoami.yobj is SEALED (not
    public), so the operator learns how to reach the deployment from THIS packet, delivered to them on
    join, not from a keyless whoami read. So it carries the full reachability set: `content_index`
    (reads), `relay_url` (the PUBLIC chain-relay = the operator's write/anchor path — keyless of any
    CHAIN key, but bearer-gated), `relay_token` (the operator's OWN per-operator capability token for
    that relay, minted by the custodian at seat time), `media` (push), and `rpc` (may be private/
    colocated). Mirrors the whoami `deployment` block. Packet 2 is poll-token-protected in transit; the
    durable sealed home of `relay_token` is the whoami `deployment` block.

    `grants` (a join through a PRE-APPROVED invite, docs/preapproved-invites-plan.md): what the seat applied,
    one row per project or book (`{kind, project_id, role, outcome, books?}` / `{kind, book_uuid, channel,
    access, outcome}`), so the joiner sees what they were given. Their keys ride `keyring` as usual."""
    if status not in JOIN_RESPONSE_STATUSES:
        raise ValueError(f"status={status!r} not in {JOIN_RESPONSE_STATUSES}")
    if not request_uuid:
        raise ValueError("request_uuid is required (the join_request this answers)")
    if not created_at or len(created_at) < 10:
        raise ValueError("created_at is required — an ISO datetime")
    yobj: dict = {
        "ytype": JOIN_RESPONSE_YTYPE, "ytype_label": "Join Response",
        "name": name or f"join-response-{request_uuid}",
        "label": label or f"join_response ({status})",
        "description": description or f"join_response for {request_uuid} [{status}]",
        "uuid": uuid or str(uuid5(_JOIN_RESPONSE_UUID_NAMESPACE, f"join-response:{deployment}:{request_uuid}")),
        "request_uuid": request_uuid, "deployment": deployment, "status": status,
        "created_at": created_at,
        # The link to the answered Packet 1 is the `request_uuid` field (the poll key); graph stays empty,
        # like every sibling governance type (request / decision_policy / cloudrun_service).
        "graph": [],
    }
    for k, v in (("rpc", rpc), ("genesis", genesis), ("media", media), ("channels", channels),
                 ("principal_channel", principal_channel), ("keyring", keyring),
                 ("first_acts", first_acts), ("reason", reason),
                 ("relay_url", relay_url), ("content_index", content_index),
                 ("relay_token", relay_token), ("grants", grants)):
        if v is not None:
            yobj[k] = v
    return yobj


def build_whoami(operator_address: str, *, principal_book_uuid: str, principal_channel: int,
                 enc_public_hex: str, custodian_address: str, custodian_index_url: str,
                 custodian_principal_book: str, custodian_request_book: str,
                 custodian_request_channel: int, deployment_name: str, genesis: str, rpc: str,
                 media: str, content_index: str, updated_at: str, relay_url: str = "",
                 relay_token: str = "",
                 projects: Optional[list] = None, uuid: Optional[str] = None) -> dict:
    """The operator `whoami` yObj — filed SEALED at `/whoami.yobj` in the operator's OWN principal book so an
    operator (and the agent running it) can always answer "who am I, who is my custodian, how do I reach them,
    what do I run" from an AUTHORITATIVE self-serve source, NOT machine-local scratch. The custodian FILES this
    at SEAT TIME, the
    same moment it files the principal — it holds every field.

    SEALED, not public (a public whoami would let anyone keylessly ENUMERATE every operator's address, enc key,
    principal book, custodian coords, endpoints, and projects — an information-disclosure hole). It is read by
    the operator with their OWN book key, and by the custodian as an actant on the book. The operator's FIRST,
    pre-key knowledge of the deployment endpoints comes from Packet 2 (`build_join_response`, delivered on join),
    NOT from a keyless whoami read.

    uuid is deterministic in (deployment, operator) so the operator's later self-maintained re-files (adding a
    `project_id` to `projects`, bumping `updated_at`) SUPERSEDE the same `/whoami.yobj` leaf. `projects` is
    a list of `{project_id, roles}` — NAMES only (the books are re-askable from the custodian; the list is not).
    The `applications[]` field was dropped in Phase 4 of the naming change.
    """
    # TYPE-CHECK the two relay fields here, because the schema no longer does. They were declared
    # in a LOCAL hand-edit of the bundle at a frozen $version 2.0.0 and never published
    # upstream, so re-mirroring whoami to yettagam 6.1.0 removed the declarations — and with them the
    # only gate standing between a caller bug and the value. This builder (the one the custodian
    # actually files with at SEAT time) has no other validation, and `relay_token` is a BEARER
    # SECRET: a non-string here would slip past `operator_vault._split_out_relay_token`'s
    # `isinstance(v, str)` guard, so it would never be relocated into `keys/relay.token` and would
    # stay embedded in an immutable, content-addressed leaf. Latent today; a hard refusal is cheap.
    for _name, _val in (("relay_url", relay_url), ("relay_token", relay_token)):
        if not isinstance(_val, str):
            raise ValueError(f"build_whoami {_name} must be a string, got {type(_val).__name__}")

    return {
        "ytype": WHOAMI_YTYPE, "ytype_label": "Whoami",
        "name": f"whoami-{operator_address[:8]}",
        "label": f"operator whoami ({operator_address[:8]}…)",
        "description": "operator whoami.",
        "uuid": uuid or str(uuid5(_WHOAMI_UUID_NAMESPACE, f"whoami:{deployment_name}:{operator_address}")),
        "operator_address": operator_address,
        "principal_book": {"channel": principal_channel, "uuid": principal_book_uuid},
        "enc_public_hex": enc_public_hex,
        "custodian": {
            "address": custodian_address, "index_url": custodian_index_url,
            "principal_book": custodian_principal_book,
            "request_book": custodian_request_book, "request_channel": custodian_request_channel,
        },
        "deployment": {
            "name": deployment_name, "genesis": genesis, "rpc": rpc, "media": media,
            "content_index": content_index,
            # PUBLIC chain-write endpoint — a remote operator anchors here (rpc may be private). Keyless of
            # any CHAIN key, but bearer-gated: `relay_token` is this operator's OWN capability token for it.
            # Included only when known; omitted (rather than empty) so the schema-optional field stays clean.
            **({"relay_url": relay_url} if relay_url else {}),
            **({"relay_token": relay_token} if relay_token else {}),
        },
        "projects": projects or [],
        "updated_at": updated_at,
        "graph": [],
    }


# ---- standalone resolution (no book) — so the keyless intake can validate at its door -------------

_LOCAL_TYPES = {"join_request": JOIN_REQUEST_LOCAL_TYPE, "join_response": JOIN_RESPONSE_LOCAL_TYPE}


def standalone_resolver() -> Callable[[str], dict]:
    """A `load` (name -> type-doc) that returns the join packet types, falling back to the global bundle
    (for `base`). Pass to `schema.validate_yobj(..., load=…)` — the intake has no book, so it resolves the
    schema from this instead of a `book_local_resolver`. Mirrors book_local_resolver's shape."""
    def load(name: str) -> dict:
        n = ytype_name(name)
        if n in _LOCAL_TYPES:
            return _LOCAL_TYPES[n]
        return _load(n)   # global fallback (base, …); raises FileNotFoundError if neither
    return load
