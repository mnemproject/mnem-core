"""The private key a READER opens wrapped keys with (post-quantum plan Q1.3, step P4b).

A v1 grant opens with the identity's 32-byte X25519 private key; a v2 (hybrid) grant needs the 96-byte bundle
(X25519 private || ML-KEM-1024 seed). Both come from the same sr25519 mini secret (`keywrap.derive_recipient_keypair_v2`),
so a keyfile that holds the words can always produce the bundle. `recipient_private(keys)` is the one place every reader
tool gets its private key from, so a v2 grant never meets a reader that can only open v1.

It never logs, prints or returns the mnemonic, and it returns the 32-byte key unchanged when the bundle cannot be made
(no words in the keyfile, no ML-KEM in this environment, or an enc key that was generated beside its words rather than
derived from them): such a reader still opens every v1 grant, exactly as before.

PQ seed (design PD1, build plan N1): an identity's current encryption keys come from its separate 24-word PQ seed;
`bundle_from_pq_seed(pq_seed)` gives the 96-byte bundle from that seed ALONE (same layout, so the same unwrap code opens
its grants). The functions over the account's own seed stay, to open the identity's old content with its retired key.
"""
from __future__ import annotations

from typing import Optional

from .keywrap import KEY_LEN, derive_recipient_keypair_v2
from .pq_seed import bundle_from_pq_seed as _bundle_from_pq_seed


def bundle_from_seed(seed: bytes, enc_private: bytes) -> Optional[bytes]:
    """The 96-byte hybrid private key for the identity whose sr25519 mini secret is `seed` (a keypair's `seed_hex`),
    or None when it cannot stand in for `enc_private` (its X25519 half must equal `enc_private`, so v1 grants keep
    opening) or cannot be derived here (no ML-KEM)."""
    try:
        bundle, _pub = derive_recipient_keypair_v2(bytes(seed))
    except Exception:  # noqa: BLE001 — wrong-length seed / no ML-KEM: fall back to v1-only
        return None
    return bundle if bundle[:KEY_LEN] == bytes(enc_private) else None


def bundle_from_pq_seed(pq_seed) -> bytes:
    """The 96-byte v2 private bundle from the PQ seed alone (`pq_seed` = its 32-byte sr25519 mini secret, or the 24 PQ
    words): X25519 private || ML-KEM-1024 seed, derived under the PQ-seed salt and infos (`pq_seed` module). Unlike
    `bundle_from_seed` it needs no `enc_private` to match: the PQ seed IS the source of the current `enc_key`."""
    return _bundle_from_pq_seed(pq_seed)


def bundle_from_mnemonic(mnemonic: str, enc_private: bytes) -> Optional[bytes]:
    """`bundle_from_seed` for the identity behind `mnemonic`. A bad phrase never leaks: it falls back to None."""
    try:
        from substrateinterface import Keypair
        seed = bytes(Keypair.create_from_mnemonic(str(mnemonic), ss58_format=42).seed_hex)
    except Exception:  # noqa: BLE001 — a bad phrase must never leak the phrase
        return None
    return bundle_from_seed(seed, enc_private)


def recipient_private(keys: dict) -> bytes:
    """`keys` is a join-keys dict (`enc_private_hex`, optional `sr25519_mnemonic`). Returns the 96-byte hybrid private
    key when it can be derived and matches, else the 32-byte `enc_private_hex` key."""
    enc_private = bytes.fromhex(str(keys["enc_private_hex"]))
    mnemonic = keys.get("sr25519_mnemonic")
    if mnemonic:
        bundle = bundle_from_mnemonic(mnemonic, enc_private)
        if bundle is not None:
            return bundle
    return enc_private
