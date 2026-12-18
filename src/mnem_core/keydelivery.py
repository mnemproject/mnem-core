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

from typing import Any, Callable, Optional

from . import keygrants
from .keywrap import ENC_DERIVATION_MLKEM, ENC_KEY_SCHEME_HYBRID, PUB_V2_LEN
from .pq_seed import ENC_DERIVATION_PQ_SEED
from .principal import verified_addresses, verify_principal

#: The `enc_keys[].derivation` labels `deliverable_hybrid_key` accepts, in TIER order: the first tier with a
#: qualifying entry decides. Tier 1 is the PQ-seed label (design PD1). Tier 2 is the RETIRED own-seed label, a
#: TRANSITION fallback so an identity that already published an own-seed entry (seeded 6-17 Dec 2026, before N1)
#: keeps getting v2 grants instead of silently dropping to v1; new identities never publish it
#: (`pq_seed.pq_seed_enc_key_entry` builds PQ-seed entries only). With no qualifying entry in any tier: v1.
HYBRID_DELIVERY_TIERS: tuple = (
    ENC_DERIVATION_PQ_SEED,
    ENC_DERIVATION_MLKEM,   # [transition: delete when no old-seed entry remains published, design post-quantum.md PD1/transition table]
)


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


def carries_pq_seed_entry(record: Optional[dict]) -> bool:
    """True when `record` (a principal, or any record with `enc_keys[]`, such as a verified Packet 1) carries ANY
    `enc_keys[]` entry labelled with the PQ-seed derivation (`pq_seed.ENC_DERIVATION_PQ_SEED`), whether or not it
    qualifies. Such a recipient is never sealed v1 (the fail-closed rule, `deliver_key`). Never raises."""
    entries = record.get("enc_keys") if isinstance(record, dict) else None
    if not isinstance(entries, list):
        return False
    return any(isinstance(e, dict) and e.get("derivation") == ENC_DERIVATION_PQ_SEED for e in entries)


def _hybrid_key_by_tier(enc_key, entries) -> "tuple[Optional[bytes], Optional[str]]":
    """(the hybrid key, the tier label that decided) from `enc_keys[]` entries by the tier rule of
    `deliverable_hybrid_key`, or (None, None). Pure: the caller vouches that `enc_key` and `entries` are verified."""
    if not enc_key or not isinstance(enc_key, str) or not isinstance(entries, list):
        return None, None
    for label in HYBRID_DELIVERY_TIERS:
        found: set = set()
        for entry in entries:
            if (not isinstance(entry, dict) or entry.get("scheme") != ENC_KEY_SCHEME_HYBRID
                    or entry.get("derivation") != label):
                continue
            try:
                key = bytes.fromhex(str(entry.get("key", "")))
            except ValueError:
                continue
            if len(key) == PUB_V2_LEN and key[:32].hex() == enc_key.lower():
                found.add(key)
        if found:   # ambiguous winning tier: v1 (None), never a lower tier
            return (next(iter(found)), label) if len(found) == 1 else (None, label)
    return None, None


def deliverable_hybrid_key(principal_yobj: Optional[dict], requester_address: str, *,
                           verify: Callable[[str, bytes, str], bool]) -> Optional[bytes]:
    """The requester's published hybrid (X25519+ML-KEM-1024) public key, 1600 bytes, under the same gate as
    `deliverable_enc_key`, or None (the caller seals v1).

    A CANDIDATE is an `enc_keys[]` entry of scheme `x25519+ml-kem-1024` whose `derivation` is one of
    `HYBRID_DELIVERY_TIERS` and whose key is well-formed (1600 bytes) with an X25519 half EQUAL to the principal's
    `enc_key`: a hybrid key for a different X25519 key would not open the identity's v1 grants, and the grant is keyed
    by `enc_key`. Candidates are taken in TIERS, by label:

      1. the PQ-seed label `pq_seed.ENC_DERIVATION_PQ_SEED` (design PD1);
      2. [transition] the retired own-seed label `keywrap.ENC_DERIVATION_MLKEM`, so an identity that published an
         own-seed entry before N1 keeps getting v2 grants (it opens them with its own-seed bundle,
         `keywrap.derive_recipient_keypair_v2`); delete the tier when no such entry remains published.

    The FIRST tier holding any candidate decides, and it must hold exactly ONE distinct key. Two or more distinct
    keys in that tier give None (v1), and the next tier is NOT tried: a stale or foreign ML-KEM half beside the
    reader's own X25519 half would seal a v2 grant the reader cannot open, and an ambiguous PQ-seed tier must never
    hand the decision to an own-seed key, which the identity is moving away from (D12) and which may be the very
    stale key the ambiguity is about. v1 is always safe: it opens with the X25519 half the reader holds. A lower tier
    is used only when every higher tier holds no candidate at all. Hostile entries are skipped, never raised on."""
    enc_key = deliverable_enc_key(principal_yobj, requester_address, verify=verify)
    return _hybrid_key_by_tier(enc_key, principal_yobj.get("enc_keys") if enc_key else None)[0]


try:   # the errors a v2 seal can raise on a bad key or a build without ML-KEM (v1 fallback only without a PQ-seed entry)
    from cryptography.exceptions import UnsupportedAlgorithm as _UnsupportedAlgorithm
    _HYBRID_SEAL_ERRORS: tuple = (ValueError, ImportError, _UnsupportedAlgorithm)
except ImportError:    # pragma: no cover
    _HYBRID_SEAL_ERRORS = (ValueError, ImportError)


def _sealing_choice(enc_key: str, record: Optional[dict], *, hybrid: bool, what: str) -> Optional[bytes]:
    """The hybrid key to seal v2 to, or None for v1, under the FAIL-CLOSED rule (design PD1): a recipient carrying a
    PQ-seed entry gets v2 to its single qualifying PQ-SEED key or nothing; `KeyDeliveryError` when `hybrid` is off,
    or when no single PQ-seed key qualifies (an ambiguous PQ-seed tier, or only an old-label key qualifying beside
    it). A recipient without one keeps the tier rule: v2 to an old-label key [transition], else v1."""
    entries = record.get("enc_keys") if isinstance(record, dict) else None
    pq = carries_pq_seed_entry(record)
    if not hybrid:
        if pq:
            raise KeyDeliveryError(f"refused: {what}: the recipient carries a PQ-seed encryption key and is never "
                                   f"sealed v1, but hybrid (v2) sealing is turned off; defer")
        return None
    key, tier = _hybrid_key_by_tier(enc_key, entries)
    if pq and (key is None or tier != ENC_DERIVATION_PQ_SEED):
        raise KeyDeliveryError(f"refused: {what}: the recipient carries a PQ-seed encryption entry but no single "
                               f"PQ-seed key qualifies (X25519 half = enc_key, 1600 bytes); it is never sealed v1; "
                               f"defer")
    return key


def _seal_fail_closed(seal_v2: Callable[[], Any], seal_v1: Callable[[], Any], hybrid_public: Optional[bytes],
                      pq: bool, what: str) -> Any:
    if hybrid_public is None:
        return seal_v1()
    try:
        return seal_v2()
    except _HYBRID_SEAL_ERRORS as exc:
        if pq:     # never a silent v1 for a PQ-seed recipient
            raise KeyDeliveryError(f"refused: {what}: the v2 seal failed ({type(exc).__name__}) and the recipient "
                                   f"carries a PQ-seed encryption key, so it is not sealed v1; defer") from exc
        # [transition] an old-label key that is not a valid ML-KEM key, or a writer without ML-KEM: seal v1
        return seal_v1()


def seal_to_recipient(enc_key: str, record: Optional[dict], *, seal_v1: Callable[[], Any],
                      seal_v2: Callable[[bytes], Any], hybrid: bool = True, what: str) -> Any:
    """The ONE scheme choice for any sealer that seals to a recipient RECORD (a verified principal, or any record with
    `enc_key` and `enc_keys[]`): the tier rule and the fail-closed rule of `deliver_key`, for sealers that are not key
    grants (mail, the inbound email envelope and the correspondence lanes, build plan N3a).

    `seal_v2(hybrid_public)` seals to the chosen 1600-byte key and `seal_v1()` to the X25519 `enc_key`; each returns
    whatever the caller's record needs, and exactly one result is returned:
      - a recipient carrying a PQ-seed entry (`carries_pq_seed_entry`): `seal_v2` to its single qualifying PQ-SEED
        key, else `KeyDeliveryError` (no qualifying PQ-seed key, only an old-label key beside it, `hybrid=False`, or
        `seal_v2` raising): it is NEVER sealed v1;
      - a recipient without one: `seal_v2` to a qualifying old-label key [transition], else `seal_v1`; `hybrid=False`
        forces `seal_v1`, and a `seal_v2` that raises falls back to `seal_v1`.
    The caller vouches for `record` (a verified principal, or a signed packet that covers `enc_keys[]`); this checks
    shapes only. `seal_v2` should do the sealing alone: a `ValueError` it raises counts as a failed v2 seal."""
    hybrid_public = _sealing_choice(enc_key, record, hybrid=hybrid, what=what)
    return _seal_fail_closed(lambda: seal_v2(hybrid_public), seal_v1, hybrid_public, carries_pq_seed_entry(record),
                             what)


def join_keyring_entry(book_uuid: str, channel, content_key: bytes, recipient: dict, *, hybrid: bool = True,
                       book_label: Optional[str] = None) -> dict:
    """The Packet-2 `keyring` entry sealing `content_key` to a joiner, chosen BY THE JOINER'S ENTRY under the same
    tier and fail-closed rules as `deliver_key`: v2 when `recipient` (the joiner's VERIFIED Packet 1, or any record
    with `enc_key` and `enc_keys[]`) carries a PQ-seed entry, v1 only when it carries none (v2 to an old-label entry
    [transition], else v1). Raises `KeyDeliveryError` rather than sealing v1 to a PQ-seed joiner.

    THE CALLER MUST HAVE VERIFIED Packet 1 with a signature that COVERS THE HYBRID KEY (JOIN_REQUEST 1.2.0, whose
    signed claim hashes the 1600-byte entry: the join-packet half of N1b). This function checks shapes only. In a
    1.1.0 packet only `enc_key` is signed and `enc_keys[]` is NOT, so a relay could strip the PQ-seed entry (and
    get a v1 seal) or inject one with its own ML-KEM half; never pass an unverified or 1.1.0 `enc_keys[]` here as
    if it were the joiner's."""
    enc_key = recipient.get("enc_key") if isinstance(recipient, dict) else None
    if not enc_key or not isinstance(enc_key, str):
        raise KeyDeliveryError(f"cannot seal book {book_uuid} key to the joiner: no enc_key in its packet")
    what = f"book {book_uuid} key to joiner enc_key {enc_key[:12]}…"
    hybrid_public = _sealing_choice(enc_key, recipient, hybrid=hybrid, what=what)
    return _seal_fail_closed(
        lambda: keygrants.seal_keyring_entry(book_uuid, channel, content_key, enc_key, hybrid_public=hybrid_public,
                                             book_label=book_label),
        lambda: keygrants.seal_keyring_entry(book_uuid, channel, content_key, enc_key, book_label=book_label),
        hybrid_public, carries_pq_seed_entry(recipient), what)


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
    published a valid hybrid `enc_keys[]` key (`deliverable_hybrid_key`: PQ-seed first, an old own-seed entry as a
    transition fallback), and `schemes[recipient]` records it; a requester with no such
    key gets a v1 grant, as before. `hybrid=False` forces v1 (an explicit opt-out), for those requesters only.

    FAIL-CLOSED RULE (design PD1, build plan N1b). A requester whose principal carries ANY PQ-seed-labelled
    `enc_keys[]` entry (`carries_pq_seed_entry`, qualifying or not) is NEVER sealed v1. If v2 to its single
    qualifying PQ-seed key cannot be produced this raises `KeyDeliveryError` (the caller defers, as for an
    unverified principal) and writes nothing, in each case:
      - `hybrid=False` (the archivist's rollback switch `MNEM_KEY_DELIVERY_HYBRID=0` keeps its meaning only for
        requesters without a PQ-seed entry);
      - no single PQ-seed key qualifies (none with the X25519 half = `enc_key` and 1600 bytes, two distinct ones, or
        only an old-label key qualifying beside the PQ-seed entry);
      - the v2 seal raises (an invalid ML-KEM key, a build without ML-KEM).
    A requester without a PQ-seed entry keeps the earlier behaviour: v2 to a qualifying old-label key
    [transition], else v1, and v1 when that v2 seal raises. `join_keyring_entry` applies the same rule to the
    Packet-2 keyring entry."""
    enc_key = deliverable_enc_key(principal_yobj, requester_address, verify=verify)
    if enc_key is None:
        raise KeyDeliveryError(
            f"cannot auto-deliver book {book_uuid} key to {requester_address}: principal does not verify, "
            f"requester is not a verified member, or no enc_key on file — defer to the intelligence loop")
    base = grants_yobj if grants_yobj is not None else keygrants.empty_grants(book_uuid)
    if base.get("book_uuid") != book_uuid:
        raise KeyDeliveryError(f"grants yObj is for book {base.get('book_uuid')!r}, not {book_uuid!r}")
    what = f"book {book_uuid} key to {requester_address}"
    # v2 wherever the reader published a key; `hybrid=False` opts out, except for a PQ-seed recipient (fail closed)
    hybrid_public = _sealing_choice(enc_key, principal_yobj, hybrid=hybrid, what=what)
    return _seal_fail_closed(
        lambda: keygrants.add_grant(base, content_key, bytes.fromhex(enc_key), hybrid_public=hybrid_public),
        lambda: keygrants.add_grant(base, content_key, bytes.fromhex(enc_key)),
        hybrid_public, carries_pq_seed_entry(principal_yobj), what)
