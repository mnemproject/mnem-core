"""Content encryption — the read boundary.

Content is sealed at rest; only a holder of the content key can open it, so giving a
listener the key *is* granting read access. Encryption is authenticated (AEAD): a wrong
key, any tampering with the ciphertext, or a mismatched binding context fails loudly
rather than returning garbage.

This is the symmetric primitive — one content key per sealed blob. Distributing that key
to a specific principal/listener (sealing it to *their* key so only they can unwrap it) is
a later slice (multi-principal exchange, C7); here we provide seal / unseal / key gen.

ChaCha20-Poly1305: a 32-byte key, a fresh 12-byte random nonce prepended to each token.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KEY_LEN = 32
NONCE_LEN = 12


class DecryptionError(Exception):
    """Wrong key, tampered ciphertext, or a mismatched binding context."""


def generate_key() -> bytes:
    """A fresh 32-byte content key."""
    return ChaCha20Poly1305.generate_key()


def _check_key(key: bytes) -> None:
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes, got {len(key)}")


def seal(plaintext: bytes, key: bytes, *, context: bytes = b"") -> bytes:
    """Encrypt + authenticate. ``context`` (AAD) binds the token to a context (e.g. the kuri
    or channel id) without encrypting it — opening with a different context fails. Returns
    ``nonce || ciphertext+tag`` with a fresh random nonce per call, so identical plaintext
    yields different tokens."""
    _check_key(key)
    nonce = os.urandom(NONCE_LEN)
    ct = ChaCha20Poly1305(key).encrypt(nonce, bytes(plaintext), context)
    return nonce + ct


def unseal(token: bytes, key: bytes, *, context: bytes = b"") -> bytes:
    """Decrypt + verify. Raises ``DecryptionError`` on a wrong key, tampered ciphertext, or a
    mismatched ``context``."""
    _check_key(key)
    if len(token) < NONCE_LEN:
        raise DecryptionError("token shorter than the nonce")
    nonce, ct = token[:NONCE_LEN], token[NONCE_LEN:]
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ct, context)
    except InvalidTag as exc:
        raise DecryptionError(
            "authentication failed (wrong key, tampered ciphertext, or context mismatch)"
        ) from exc
