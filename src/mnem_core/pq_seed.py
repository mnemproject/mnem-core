"""An identity's encryption keys from its separate 24-word PQ seed (post-quantum design PD1, row PQ2; build plan N1).

Under PD1 an identity's whole ENCRYPTION identity, the X25519 `enc_key` and the ML-KEM-1024 key, comes from its
separate 24-word PQ seed (decisions D11/D12), never from the account's own words. The account's own words keep
signing sr25519 and stay a permanent backup for the identity's OLD content (PD6); the keys they derive
(`keywrap.derive_recipient_keypair(_v2)`, `keywrap.hybrid_enc_key_entry`) still open that old content, but are never
published again.

THE DERIVATION (frozen in `contracts/pq-seed-identity-v1.json`; once published, fixed for good). The input is the
PQ seed's 32-byte sr25519 MINI SECRET (substrate-bip39 of the 24 words, what `pqbind.mini_secret` returns), and:

    X25519       = HKDF-SHA256(ikm=mini_secret, salt="mnem/pq-seed", info="mnem/pq-seed/enc-x25519/v1",    32)
    ML-KEM-1024  = HKDF-SHA256(ikm=mini_secret, salt="mnem/pq-seed", info="mnem/pq-seed/enc-mlkem1024/v1", 64)
                   -> FIPS 203 keygen seed (d || z)

Both keys have their OWN salt and info: today's identity strings (`mnem/identity`, `mnem/enc-x25519/v1`,
`mnem/enc-mlkem1024/v1`) applied to the PQ words would give the same keys as restoring those words as an ordinary
identity. Each key has its own info, so the two are independent (changing one string changes only its key). The
ML-DSA-87 signing key is NOT here: it keeps `mnem/sig-mldsa87/v1` (`pqkeys`, `pqbind.PqSigner.from_words`), because
bindings already on chain were made with it.

THE ENTRY. The principal's `enc_keys[]` entry (YIP-0038) for the PQ seed is

    {"scheme": "x25519+ml-kem-1024", "key": X25519 (32) || ML-KEM-1024 (1,568) hex,
     "derivation": "hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1"}

published in the same principal update that sets `enc_key` to the PQ-seed X25519 key, so the entry's X25519 half
equals `enc_key` by construction. The label is the one PD1 records; `keydelivery.deliverable_hybrid_key` prefers
entries carrying it. An entry with the old own-seed label `keywrap.ENC_DERIVATION_MLKEM` is a TRANSITION fallback
only (identities that published one before N1), used when no PQ-seed entry qualifies; nothing here builds one.

THE PRIVATE BUNDLE a reader opens v2 grants with is the same 96-byte layout as `keywrap.derive_recipient_keypair_v2`
(X25519 private 32 || ML-KEM-1024 seed 64), so the existing unwrap code (`keywrap.unwrap_key_scheme`,
`keygrants.unwrap_content_key`) opens grants with `bundle_from_pq_seed(pq_seed)` unchanged.

Secrets: functions take the seed in memory and never log, print, keep or return the words; `PqIdentity`'s repr shows
public halves only.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keywrap import ENC_KEY_SCHEME_HYBRID, KEY_LEN, MLKEM_SEED_LEN, _mlkem, _mlkem_pub_raw, _raw_priv, _raw_pub

#: The `enc_keys[].derivation` label of an entry derived from the PQ seed (PD1). Frozen: published entries carry it.
ENC_DERIVATION_PQ_SEED = "hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1"

PQ_SEED_SALT = b"mnem/pq-seed"
PQ_SEED_INFO_X25519 = b"mnem/pq-seed/enc-x25519/v1"
PQ_SEED_INFO_MLKEM = b"mnem/pq-seed/enc-mlkem1024/v1"

MINI_SECRET_LEN = 32
#: A PQ seed is a separate 24-word phrase (D8/D11), as `pqbind.PQ_WORDS`.
PQ_WORDS = 24


@dataclass(frozen=True)
class PqIdentity:
    """The encryption keys of one PQ seed: the X25519 keypair and the ML-KEM-1024 keypair (its 64-byte FIPS 203
    seed and its 1,568-byte public key). `repr` shows public material only."""
    x25519_private: bytes = field(repr=False)
    x25519_public: bytes
    mlkem_seed: bytes = field(repr=False)
    mlkem_public: bytes = field(repr=False)

    def __repr__(self) -> str:
        return f"PqIdentity(x25519_public={self.x25519_public.hex()}, mlkem_public=<{len(self.mlkem_public)} bytes>)"

    @property
    def private_bundle(self) -> bytes:
        """The 96-byte v2 private bundle: X25519 private (32) || ML-KEM-1024 seed (64)."""
        return self.x25519_private + self.mlkem_seed

    @property
    def public_bundle(self) -> bytes:
        """The 1,600-byte v2 public bundle: X25519 public (32) || ML-KEM-1024 public (1,568)."""
        return self.x25519_public + self.mlkem_public


def _normal(words: str) -> str:
    return " ".join(str(words or "").split())


def pq_mini_secret(pq_seed) -> bytes:
    """The 32-byte sr25519 mini secret every PQ-seed key starts from. `pq_seed` is that mini secret already (bytes),
    or the 24 PQ words (str; any whitespace). Anything else is refused: `bytes(n)` of an int would be n zero bytes,
    a publicly computable seed. An all-zero 32-byte mini secret is refused too (an unset buffer, never a real seed)."""
    if isinstance(pq_seed, str):
        words = _normal(pq_seed)
        if len(words.split()) != PQ_WORDS:
            raise ValueError(f"the PQ seed must be a separate {PQ_WORDS}-word phrase")
        from .pqbind import mini_secret  # noqa: PLC0415 — needs substrate-interface (the chain extra)
        return _not_all_zero(bytes(mini_secret(words)))
    if not isinstance(pq_seed, (bytes, bytearray, memoryview)):
        raise TypeError(f"pq_seed must be the 32-byte mini secret or the {PQ_WORDS} words, "
                        f"got {type(pq_seed).__name__}")
    seed = bytes(pq_seed)
    if len(seed) != MINI_SECRET_LEN:
        raise ValueError(f"pq_seed must be the {MINI_SECRET_LEN}-byte sr25519 mini secret, got {len(seed)} bytes")
    return _not_all_zero(seed)


def _not_all_zero(seed: bytes) -> bytes:
    if seed == bytes(MINI_SECRET_LEN):
        raise ValueError("pq_seed is all zero bytes: an unset buffer, not a mini secret; derive it from the 24 PQ words")
    return seed


def _hkdf(seed: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=PQ_SEED_SALT, info=info).derive(seed)


def derive_pq_identity(pq_seed) -> PqIdentity:
    """The X25519 keypair and the ML-KEM-1024 keypair of a PQ seed (the module note gives the derivation).
    Deterministic: the same PQ words always give the same keys."""
    seed = pq_mini_secret(pq_seed)
    x_priv = X25519PrivateKey.from_private_bytes(_hkdf(seed, PQ_SEED_INFO_X25519, KEY_LEN))
    m_seed = _hkdf(seed, PQ_SEED_INFO_MLKEM, MLKEM_SEED_LEN)
    m_priv = _mlkem().MLKEM1024PrivateKey.from_seed_bytes(m_seed)
    return PqIdentity(_raw_priv(x_priv), _raw_pub(x_priv.public_key()), m_seed, _mlkem_pub_raw(m_priv))


def bundle_from_pq_seed(pq_seed) -> bytes:
    """The 96-byte v2 private bundle from the PQ seed ALONE (X25519 private || ML-KEM-1024 seed, the layout of
    `keywrap.derive_recipient_keypair_v2`), so `keywrap.unwrap_key_scheme` / `keygrants.unwrap_content_key` open a v2
    grant sealed to the PQ-seed entry, and a v1 grant sealed to the PQ-seed `enc_key`, with it."""
    return derive_pq_identity(pq_seed).private_bundle


def _sr25519_public(seed: bytes) -> bytes:
    from substrateinterface import Keypair, KeypairType  # noqa: PLC0415 — the chain extra
    return bytes(Keypair.create_from_seed(seed.hex(), crypto_type=KeypairType.SR25519).public_key)


def pq_seed_enc_key_entry(pq_seed, *, account_public: bytes, enc_key_hex: "str | None" = None,
                          added_at: "str | None" = None) -> dict:
    """The principal `enc_keys[]` entry (YIP-0038) publishing an identity's hybrid public key derived from its PQ seed:
    `{scheme, key (1600 bytes hex: X25519 32 || ML-KEM-1024 1568), derivation: ENC_DERIVATION_PQ_SEED[, added_at]}`.
    PUBLIC material only; the seed is read and never kept.

    `account_public` (REQUIRED, the account's 32-byte sr25519 public key) is how the account's OWN seed is refused
    (D11/D12: the PQ seed is a separate one): the sr25519 public key the PQ seed would give as an account must not
    equal it. The comparison is by KEY, as `pqbind.PqSigner.from_words` does, so any spelling of the same words (or
    their mini secret) is refused too. Raises `ValueError`.

    `enc_key_hex`, when given, is the `enc_key` the same principal update publishes: it must equal the PQ-seed X25519
    key (the entry's X25519 half), else `ValueError`; delivery would never qualify the entry otherwise."""
    if not isinstance(account_public, (bytes, bytearray, memoryview)):
        raise TypeError(f"account_public must be the 32-byte sr25519 public key, got {type(account_public).__name__}")
    account_public = bytes(account_public)
    if len(account_public) != 32:
        raise ValueError(f"account_public must be the 32-byte sr25519 public key, got {len(account_public)} bytes")
    seed = pq_mini_secret(pq_seed)
    if _sr25519_public(seed) == account_public:
        raise ValueError("the PQ seed is the account's own seed; encryption keys need a separate 24-word PQ seed "
                         "(D11/D12)")
    ident = derive_pq_identity(seed)
    if enc_key_hex is not None and str(enc_key_hex).lower() != ident.x25519_public.hex():
        raise ValueError("enc_key is not this PQ seed's X25519 key; publish the PQ-seed X25519 key as enc_key in the "
                         "same principal update as this entry")
    entry = {"scheme": ENC_KEY_SCHEME_HYBRID, "key": ident.public_bundle.hex(), "derivation": ENC_DERIVATION_PQ_SEED}
    if added_at:
        entry["added_at"] = added_at
    return entry
