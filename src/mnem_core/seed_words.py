"""How many words a NEW recovery phrase has, and the one place a new phrase is minted.

Every identity, custodian or eval key the archivist mints comes from `new_mnemonic()`: a BIP-39 phrase of
`MNEMONIC_WORDS` (24) words, so the sr25519 key behind it carries 256 bits of entropy rather than the 128 of
a 12-word phrase (docs/post-quantum-plan.md). The owner's decision (2026-12-05): only NEW mints change.
Identities minted earlier keep their 12 words and their addresses, so everything that READS a phrase back
(restore, recovery, vault import, a word check) accepts any standard BIP-39 length, `ACCEPTED_WORD_COUNTS`.
"""
from __future__ import annotations

#: The length of every phrase minted from now on.
MNEMONIC_WORDS = 24

#: The phrase lengths a read-back accepts: every standard BIP-39 length (12 is what older identities have).
ACCEPTED_WORD_COUNTS = (12, 15, 18, 21, 24)


def new_mnemonic() -> str:
    """A fresh BIP-39 English phrase of `MNEMONIC_WORDS` words (substrate-interface's generator)."""
    from substrateinterface import Keypair
    return Keypair.generate_mnemonic(words=MNEMONIC_WORDS)


def word_count(phrase: str) -> int:
    """How many words `phrase` has, whitespace-insensitive."""
    return len(str(phrase or "").split())


def is_accepted_length(phrase: str) -> bool:
    """True when `phrase` has one of the standard BIP-39 lengths (the checksum is NOT checked here)."""
    return word_count(phrase) in ACCEPTED_WORD_COUNTS
