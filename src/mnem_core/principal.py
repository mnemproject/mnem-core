"""K2 — principal discovery: address → principal → all the user's books.

A principal (yettagam `principal` 3.1.0) is a stable identity — a person or an org (`principal_kind`) —
that controls addresses (keys). The binding is verifiable because **each controlled address co-signs the
principal id**, recorded in `proof[]` (and referenced by `identity:controls` edges — addresses are NOT
embedded). So no one can fold your address into their principal without your key. From any one address you
find the principal — `find_principal` resolves the on-chain `PrincipalChannelOf[address]` → that
operator's inventory channel → its principal yObj — verify it, and "my books" = the union of
`books_for_address` over the principal's **verified** addresses (a user with several keys sees one
merged catalog).

Crypto is scheme-agnostic via an injected `verify(address, message, signature)` — sr25519 in production,
ed25519 in tests (each proof item records its `algo`). An optional X25519 `enc_key` is the target for
sealed read-grant key handoff. Secret custody lives on `credential`; endpoints/peer_id on `service`.
"""
from __future__ import annotations

import re
from typing import Callable
from uuid import UUID, uuid5

PRINCIPAL_YTYPE = "/ytypes/principal/"
_PRINCIPAL_UUID_NAMESPACE = UUID("2f1a7b9c-3d4e-4a5b-8c6d-7e8f90a1b2c3")


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", s).strip("_") or "principal"


def _claim_msg(principal_id: str) -> bytes:
    """What each controlled address signs to attest control of this principal."""
    return f"mnem-principal:{principal_id}".encode("utf-8")


# Self-declared profile fields (the "human/org behind the keys", GECOS-like). Free-form + self-asserted —
# NOT verified by the chain (only the key co-signatures are). Suggested keys; extras are allowed.
PROFILE_FIELDS = ("full_name", "email", "role", "organization", "contact", "timezone", "bio")


def build_principal(principal_id: str, principal_kind: str, signatures: dict, *,
                    algo: str = "ed25519", display_name: str | None = None,
                    enc_key: str | None = None, enc_keys: list | None = None, profile: dict | None = None,
                    mailbox: dict | None = None, default_domain: str | None = None,
                    default_bootstrap_template: str | None = None) -> dict:
    """A canonical principal yObj (yettagam `principal` 3.1.0).

    `principal_kind` is "person" or "org". `signatures` maps each controlled address to either its hex
    co-signature over the claim, or a `(signature_hex, key_class)` tuple (`key_class` defaults to
    "control"). Each entry becomes a `proof[]` item `{signed_by, algo, signature, key_class}` — the
    self-verifying, forgery-proof binding (addresses are referenced via `identity:controls`, never
    embedded). `enc_key` (X25519, optional) is the sealed read-grant handoff target; `enc_keys[]` (YIP-0038,
    optional) publishes further encryption keys by scheme (the hybrid X25519+ML-KEM-1024 key, see
    `keywrap.hybrid_enc_key_entry`) beside it.

    `profile` is the principal's SELF-DECLARED info (like a unix user's GECOS) — `PROFILE_FIELDS`
    (full_name/email/role/organization/contact/timezone/bio) so there's a recognisable human/org behind the
    keys and the operator panel can answer "who". It is self-asserted (NOT chain-verified — only the key
    proofs are); `display_name` defaults from `profile.full_name`. (Stored as a `profile` object; pending
    graduation to a declared schema field via a YIP — it validates today as an allowed extra property.)

    `mailbox` is the principal's SELF-DECLARED "how to deposit" descriptor for the post office — where a
    sender drops a message TO this principal: `{deposit_endpoint, inbox_book_uuid, accepts}`
    (`accepts` ⊆ {"substrate","api"}). A sender resolves recipient → principal → `mailbox` + `enc_key`
    (the E2E target). Absent `deposit_endpoint`, the sender falls back to the well-known relay hosting
    the inbox (relay-default). Self-asserted, like `profile` (an allowed extra property today).

    `default_domain` is a CUSTODIAN principal's registered DEFAULT apex (e.g. `example.org`) — the domain
    testnet app hosts are derived under (`domain_mapping.derive_testnet_host`) and the fallback apex for a
    publish, so no host is hardcoded to any one domain. Self-declared like `profile`; DNS control is proven
    separately (the held-domains gate at mapping time — `domain_mapping.held_domains`). Normalized
    (lowercased, trailing dot stripped) so it is a canonical apex. An allowed extra property today.
    """
    proof = []
    for address, value in signatures.items():
        signature, key_class = value if isinstance(value, tuple) else (value, "control")
        proof.append({"signed_by": address, "algo": algo, "signature": signature,
                      "key_class": key_class})
    display_name = display_name or (profile or {}).get("full_name")
    obj: dict = {"ytype": PRINCIPAL_YTYPE, "ytype_label": "Principal",
                 "name": _safe_name(display_name or principal_id),
                 "label": display_name or principal_id,
                 "description": f"{principal_kind} principal.",
                 "uuid": str(uuid5(_PRINCIPAL_UUID_NAMESPACE, principal_id)),
                 "principal_id": principal_id, "principal_kind": principal_kind, "proof": proof}
    if display_name is not None:
        obj["display_name"] = display_name
    if enc_key is not None:
        obj["enc_key"] = enc_key
    if enc_keys:
        for e in enc_keys:
            if not (isinstance(e, dict) and e.get("scheme") and e.get("key")):
                raise ValueError("each enc_keys[] entry needs a scheme and a key")
        obj["enc_keys"] = [dict(e) for e in enc_keys]
    if profile:
        obj["profile"] = {k: v for k, v in profile.items() if v is not None}
    if mailbox:
        obj["mailbox"] = {k: v for k, v in mailbox.items() if v is not None}
    if default_domain:
        obj["default_domain"] = default_domain.strip().rstrip(".").lower()   # canonical apex
    if default_bootstrap_template:
        obj["default_bootstrap_template"] = default_bootstrap_template        # a bootstrap_template.template_id
    return obj


def principal_default_domain(principal_yobj: dict) -> "str | None":
    """The custodian's registered default apex (`default_domain`), or None. Used to derive testnet app
    hosts and as the fallback publish apex — the source of truth that replaces any hardcoded domain."""
    return (principal_yobj or {}).get("default_domain")


def principal_default_bootstrap_template(principal_yobj: dict) -> "str | None":
    """The custodian's DEFAULT forkable-template id (`default_bootstrap_template` → a bootstrap_template
    `template_id`), or None. The app-creator forks this template when a new app names no explicit source.
    Self-declared like `default_domain`; resolved to the template book's coordinates via the inventory's
    `bootstrap_template` record (Stack.resolve_bootstrap_template)."""
    return (principal_yobj or {}).get("default_bootstrap_template")


def verified_addresses(principal_yobj: dict, *, verify: Callable[[str, bytes, str], bool]) -> list:
    """The controlled addresses whose co-signature over the principal id checks out — the genuine members."""
    msg = _claim_msg(principal_yobj["principal_id"])
    return [p["signed_by"] for p in principal_yobj.get("proof", [])
            if verify(p["signed_by"], msg, p.get("signature", ""))]


def verify_principal(principal_yobj: dict, *, verify: Callable[[str, bytes, str], bool]) -> bool:
    """True iff the principal has proof entries and **every** one co-signed (the whole binding holds)."""
    proof = principal_yobj.get("proof", [])
    return bool(proof) and len(verified_addresses(principal_yobj, verify=verify)) == len(proof)


def books_for_principal(principal_yobj: dict, *, verify: Callable[[str, bytes, str], bool],
                        books_for_address: Callable[[str], list]) -> list:
    """"My books" = the union of `books_for_address` over the principal's VERIFIED addresses, deduped by
    channel (the first role seen wins). Only genuinely-co-signed addresses contribute — a forged claim
    can't pull in someone else's books."""
    seen: dict = {}
    for addr in verified_addresses(principal_yobj, verify=verify):
        for channel_id, role in books_for_address(addr):
            seen.setdefault(channel_id, role)
    return sorted(seen.items())


def find_principal(address: str, *, principal_channel_of: Callable[[str], "int | None"],
                   read_principal: Callable[[int], "dict | None"],
                   verify: Callable[[str, bytes, str], bool]) -> "dict | None":
    """Resolve an `address` to its verified principal yObj via the on-chain inventory map.

    `principal_channel_of(address) -> channel_id | None` is the on-chain `PrincipalChannelOf` read
    (e.g. `MnembookClient.principal_channel_of`); `read_principal(channel_id) -> principal_yobj | None`
    reads the operator's principal from that channel's inventory book (INJECTED — the index/content read
    path; Phase 3's persisted inventory book provides the real reader). Returns the principal yObj ONLY
    if its co-signature binding holds AND `address` is a verified member; otherwise None. None also means
    "inventory not bootstrapped for this address" — the caller routes that to onboarding.
    """
    channel_id = principal_channel_of(address)
    if channel_id is None:
        return None
    principal_yobj = read_principal(channel_id)
    if not principal_yobj or not verify_principal(principal_yobj, verify=verify):
        return None
    if address not in verified_addresses(principal_yobj, verify=verify):
        return None
    return principal_yobj


def make_resolve_principal(*, principal_channel_of: Callable[[str], "int | None"],
                           read_principal: Callable[[int], "dict | None"],
                           verify: Callable[[str, bytes, str], bool]) -> Callable[[str], list]:
    """Compose the index read-ACL's `resolve_principal` hook from the inventory read path.

    Returns `resolve(address) -> [addresses]`: every address co-controlled by `address`'s principal (so
    the index's listener check admits ANY of a multi-key user's keys), or `[]` when inventory isn't
    bootstrapped / the principal doesn't verify. Wires `find_principal` + `verified_addresses` over the
    injected on-chain `principal_channel_of` and inventory-book `read_principal`."""
    def resolve(address: str) -> list:
        principal = find_principal(address, principal_channel_of=principal_channel_of,
                                   read_principal=read_principal, verify=verify)
        return verified_addresses(principal, verify=verify) if principal else []
    return resolve
