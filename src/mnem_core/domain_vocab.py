"""The `domain_mapping` VOCABULARY: the tiers, the resource kinds, and how a host is spelled.

Split from the archivist's `physical.domain_mapping` (B11 wave b, `docs/b11-split-plan.md` there). The record
layer stays in the archivist: the permanence gate (`mapping_change_refusal`), occupancy, the carry-forwards,
`resolve_mapping_write` and `audit_cnames` are the custodian's DNS authority, and `physical.domain_mapping`
imports these names back from here. What moved is what a second product must agree on byte for byte to file a
request that names a host (`request_record`'s `link_domain` params are checked against these): the closed
`tier` and `resource_kind` vocabularies, the FQDN shape, and the canonical form of a host, which the mapping's
uuid5 identity is keyed on.
"""
from __future__ import annotations

import re

# tiers — DEFAULT testnet (mutable); mainnet is IMMUTABLE +
# append-only. Promotion testnet→mainnet is one-way; once mainnet, the URL binding is permanent.
TIERS = ("testnet", "mainnet")

# WHAT `resource_id` IS. It has always been an untyped union of three different things — a
# `cloudrun_service` `provider_ref`, a book uuid, or a bare service endpoint — with nothing on the record
# saying which, so every reader guessed from the shape of the string. `resource_kind` is the
# discriminator. `service` covers both deploy platforms for the same reason ONE `cloudrun_service` record
# type does (physical.cloudrun): the platform is the service record's business, not the cname's.
RESOURCE_KINDS = ("service", "book", "endpoint")

# a syntactically valid FQDN label sequence — labels 1-63 chars, alnum + internal hyphens, dot-joined.
_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def normalize_host(host: str) -> str:
    """The canonical form of a host — lowercased + trailing-dot stripped. The uuid5 identity is keyed
    on this, so `Project-X.Example.ORG` and `project-x.example.org.` are ONE mapping."""
    return (host or "").strip().rstrip(".").lower()
