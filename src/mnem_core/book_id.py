"""A book's stable, globally-unique identity — a real UUID, NOT the human label.

The human label ("family-opening") is display-only and **collides** — two books can share a name, on the
same chain or different chains, with no uniqueness check. The durable identity is a UUID derived from the
book's chain coordinates: `uuid5(genesis-hash : channel_id)`. That is:

- **globally unique** — different (chain, channel) → different UUID (the genesis hash is the chain identity,
  the channel id is unique within it);
- **deterministic / reproducible** — the same book always yields the same UUID, derivable from its
  coordinates (so an ingest is idempotent and a new operator can recompute it);

so permalinks/QRs key on this UUID, never the label. Resolution back to the channel is the on-chain
`BookUuidOf` map (`bookUUID → channel`); this module is just the identity, decoupled from any chain client.
"""
from __future__ import annotations

from uuid import UUID, uuid5

_BOOK_NS = UUID("6f3c1d2e-9a4b-5c7d-8e1f-2a3b4c5d6e7f")


def book_uuid(chain_id: str, channel_id: int) -> str:
    """The unique, deterministic book UUID for the book at (`chain_id`, `channel_id`). `chain_id` is the
    chain's genesis hash (its permanent identity). The human label is SEPARATE + display-only."""
    if not chain_id:
        raise ValueError("chain_id (the genesis hash) is required for a globally-unique book UUID")
    return str(uuid5(_BOOK_NS, f"{chain_id}:{int(channel_id)}"))
