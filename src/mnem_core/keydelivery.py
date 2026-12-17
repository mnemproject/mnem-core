"""Verified key delivery — seal a book's content key to a requester's ON-CHAIN-VERIFIED principal.

This retires the manual Packet-2 paste as the steady state. The manual seal existed because sealing a
secret to an inbound public key is a "read-secret-then-encrypt-to-a-stranger" shape — so a human eyeballed
"I am sealing book X's key to person Y whom I meant to grant." But that check is exactly what the grant
approval + the principal binding already capture: the recipient's `enc_key` lives as part of their
CO-SIGNED principal (content.principal), so it is not a free-floating stranger key — it is the verified
identity the grant was approved for.

So delivery is safe to automate WHEN it is gated on principal verification:

  1. the principal must verify (`verify_principal` — every controlled address co-signed);
  2. the `requester` must be one of its VERIFIED addresses (not just named);
  3. the principal must carry an `enc_key` (the X25519 seal target).

Only then do we `keygrants.add_grant` the content key to that enc_key and file the grants yObj into the
recipient's principal book. The leaf is filed **PUBLIC (unsealed)** — deliberately: the payload is ALREADY
per-recipient sealed to the enc_key (the INNER seal is the whole security boundary), and a guest does NOT
hold their principal-book content key, so an OUTER book-key seal would lock out the very recipient we are
delivering to. The folder tree is cleartext, so the recipient walks to the leaf from the on-chain root, reads
its bytes RAW (never `retrieve`, which unseals), and `unwrap_content_key`s with their enc-private
(`ops/collect-keys.py`). Any gate failure raises `KeyDeliveryError`, and the caller DEFERS to the intelligence
loop (the genuine "a human should look" case: missing/unverifiable enc_key). The one delivery this does NOT
cover is the bootstrap seal (a brand-new joiner has no verified principal yet — that rides Packet 2).
"""
from __future__ import annotations

from typing import Callable, Optional

from . import keygrants
from .principal import verified_addresses, verify_principal


class KeyDeliveryError(Exception):
    """Delivery could not be safely automated (principal unverifiable, requester not a verified member,
    or no enc_key). The caller defers to the intelligence loop rather than sealing to an unverified key."""


def deliverable_enc_key(principal_yobj: Optional[dict], requester_address: str, *,
                        verify: Callable[[str, bytes, str], bool]) -> Optional[str]:
    """The requester's verified X25519 `enc_key` if — and only if — auto-delivery is safe: the principal
    verifies, `requester_address` is one of its co-signed addresses, and it carries an enc_key. Returns
    the enc_key hex, or None (defer). Pure — the caller decides what to do with a None."""
    if not principal_yobj:
        return None
    if not verify_principal(principal_yobj, verify=verify):
        return None
    if requester_address not in verified_addresses(principal_yobj, verify=verify):
        return None
    return principal_yobj.get("enc_key")


def deliverable_hybrid_key(principal_yobj: Optional[dict], requester_address: str, *,
                           verify: Callable[[str, bytes, str], bool]) -> Optional[bytes]:
    """The requester's published hybrid (X25519+ML-KEM-1024) public key, 1600 bytes, under the same gate as
    `deliverable_enc_key`, or None. Only an `enc_keys[]` entry of scheme `x25519+ml-kem-1024` derived from the
    identity's PQ seed (`derivation == pq_seed.ENC_DERIVATION_PQ_SEED`, design PD1) with a well-formed key whose
    X25519 half EQUALS the principal's `enc_key` counts: a hybrid key for a different X25519 key would not open the
    identity's v1 grants, and the grant is keyed by `enc_key`. An entry with the old own-seed label
    (`keywrap.ENC_DERIVATION_MLKEM`) is never a candidate: its keys come from the account's own words (D12)."""
    from .keywrap import ENC_KEY_SCHEME_HYBRID, PUB_V2_LEN  # noqa: PLC0415
    from .pq_seed import ENC_DERIVATION_PQ_SEED  # noqa: PLC0415

    enc_key = deliverable_enc_key(principal_yobj, requester_address, verify=verify)
    if not enc_key:
        return None
    entries = principal_yobj.get("enc_keys")
    if not isinstance(entries, list):
        return None
    # Only an entry derived from the PQ seed counts (`derivation == ENC_DERIVATION_PQ_SEED`), and exactly one
    # distinct key may match: a stale or foreign ML-KEM half beside the reader's own X25519 half would seal a v2
    # grant the reader cannot open, so more than one candidate falls back to v1 [transition].
    found: set = set()
    for entry in entries:
        if (not isinstance(entry, dict) or entry.get("scheme") != ENC_KEY_SCHEME_HYBRID
                or entry.get("derivation") != ENC_DERIVATION_PQ_SEED):
            continue
        try:
            key = bytes.fromhex(str(entry.get("key", "")))
        except ValueError:
            continue
        if len(key) == PUB_V2_LEN and key[:32].hex() == enc_key.lower():
            found.add(key)
    return next(iter(found)) if len(found) == 1 else None


try:   # the errors a v2 seal can raise on a bad key or a build without ML-KEM; v1 is the fallback for all of them
    from cryptography.exceptions import UnsupportedAlgorithm as _UnsupportedAlgorithm
    _HYBRID_SEAL_ERRORS: tuple = (ValueError, ImportError, _UnsupportedAlgorithm)
except ImportError:    # pragma: no cover
    _HYBRID_SEAL_ERRORS = (ValueError, ImportError)


def deliver_key(book_uuid: str, content_key: bytes, principal_yobj: Optional[dict],
                requester_address: str, *, verify: Callable[[str, bytes, str], bool],
                grants_yobj: Optional[dict] = None, hybrid: bool = True) -> dict:
    """Seal `content_key` for `book_uuid` to the requester's verified enc_key and return the updated
    key-grants yObj (to file into the book). Extends an existing `grants_yobj` (add another recipient) or
    starts an empty one. Raises `KeyDeliveryError` if the verification gate fails — the caller then defers
    to the intelligence loop instead of sealing to an unverified key.

    The returned yObj is cleartext + per-recipient sealed (safe to store openly in the book); only the
    holder of the recipient enc-private recovers the content key. NEVER logs or returns the raw key.

    By default (`hybrid=True`, PQ plan F4) the grant is sealed v2 (post-quantum) wherever the requester has
    published a valid PQ-seed hybrid `enc_keys[]` key (`deliverable_hybrid_key`), and `schemes[recipient]` records it; a requester with no such
    key gets a v1 grant, as before. `hybrid=False` forces v1 (an explicit opt-out)."""
    enc_key = deliverable_enc_key(principal_yobj, requester_address, verify=verify)
    if enc_key is None:
        raise KeyDeliveryError(
            f"cannot auto-deliver book {book_uuid} key to {requester_address}: principal does not verify, "
            f"requester is not a verified member, or no enc_key on file — defer to the intelligence loop")
    base = grants_yobj if grants_yobj is not None else keygrants.empty_grants(book_uuid)
    if base.get("book_uuid") != book_uuid:
        raise KeyDeliveryError(f"grants yObj is for book {base.get('book_uuid')!r}, not {book_uuid!r}")
    hybrid_public = (deliverable_hybrid_key(principal_yobj, requester_address, verify=verify)
                     if hybrid else None)      # v2 wherever the reader published a key; `hybrid=False` opts out
    try:
        return keygrants.add_grant(base, content_key, bytes.fromhex(enc_key), hybrid_public=hybrid_public)
    except _HYBRID_SEAL_ERRORS:
        if hybrid_public is None:
            raise
        # a published hybrid key that is not a valid ML-KEM key, or a writer without ML-KEM: do not fail the
        # delivery, seal v1 to the verified enc_key
        return keygrants.add_grant(base, content_key, bytes.fromhex(enc_key))
