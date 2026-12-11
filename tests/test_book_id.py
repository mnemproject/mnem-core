"""B1: a book's real, globally-unique UUID (NOT the human label, which collides). Derived from its chain
coordinates: uuid5(genesis-hash : channel) — unique across chains/channels + deterministic/reproducible."""
import uuid

import pytest

from mnem_core.book_id import book_uuid


def test_unique_across_channels_and_chains():
    gA, gB = "0xGENESIS_A", "0xGENESIS_B"
    assert book_uuid(gA, 1) != book_uuid(gA, 2)            # different channel, same chain
    assert book_uuid(gA, 1) != book_uuid(gB, 1)            # SAME channel id, different chain — no collision
    uuid.UUID(book_uuid(gA, 1))                            # a valid UUID


def test_deterministic_reproducible_from_coordinates():
    assert book_uuid("0xG", 5) == book_uuid("0xG", 5)     # same (chain, channel) → same UUID (idempotent)


def test_requires_a_chain_id():
    with pytest.raises(ValueError):
        book_uuid("", 1)                                  # no chain → not globally unique → refuse
