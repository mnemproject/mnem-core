"""Key handoff for the read boundary — seal a content key TO a recipient principal.

Content is sealed once with a symmetric content key. To let a LISTENER read it, that content
key is sealed to the listener's encryption public key — only the holder of the matching
private key can unwrap it. This is the read-boundary handoff that makes Eval-2 ("download content
uploaded by another user") work: granting read == handing over a key only the recipient can open.

Scheme — a sealed box (anonymous sender, recipient-only-open): a fresh **ephemeral** X25519 keypair
per seal → ECDH with the recipient's public key → HKDF-SHA256 → ChaCha20-Poly1305 over the secret,
with the ephemeral public key (+ optional `context`) as AAD. Substrate principals *sign* with
sr25519/ed25519; for encryption a principal advertises an X25519 key (principal.keys[], open
schemes) — this wraps to that.

Security properties (audited): this provides **confidentiality to the recipient only** — NOT sender
authentication and NOT, by itself, binding to a specific content object. Anyone who knows a listener's
public key can seal *some* key to them. To bind a wrapped key to the content/channel it unlocks, pass
that identity (e.g. the channel id or kuri) as `context`; to prove WHO granted read, have the granting
actant sign the grant on-chain. The content itself is independently bound to its channel by the C2
`seal(..., context=...)` AAD, so a substituted key can't silently decrypt the wrong content.

v2 (post-quantum plan Q1.1, docs/post-quantum-plan.md) — a HYBRID sealed box: the same ephemeral X25519
exchange AND an ML-KEM-1024 encapsulation to the recipient, both shared secrets fed into one HKDF, so a
v2 wrap stays secret if EITHER X25519 or ML-KEM holds. v1 grants already published can be harvested and
opened by a future quantum computer; v2 is what new grants should use. v1 functions are unchanged and
still open every existing grant; `unwrap_key_any` opens both. A v2 identity keeps its v1 X25519 key
(the same derived key) and adds an ML-KEM-1024 key derived from the same recovery words.

Under design PD1 an identity's CURRENT encryption keys (X25519 and ML-KEM-1024) come from its separate 24-word PQ
seed instead (`mnem_core.pq_seed`); the own-seed derivations here stay to open the identity's old content.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_LEN = 32
NONCE_LEN = 12
INFO = b"mnem-archivist/keywrap/v1"


class KeyUnwrapError(Exception):
    """Wrong recipient key, malformed input, or a tampered wrapped key."""


def _raw_priv(p: X25519PrivateKey) -> bytes:
    return p.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())


def _raw_pub(p: X25519PublicKey) -> bytes:
    return p.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


#: How an identity's X25519 key is derived from its recovery words, 12 or 24 (key-recovery-audit R2). `seed` is the
#: substrate sr25519 MINI SECRET of the mnemonic (what `subkey inspect` prints as "Secret seed"; py
#: `Keypair.create_from_mnemonic(m).seed_hex`), so the key can be rebuilt with any substrate tool + HKDF.
ENC_DERIVATION = "hkdf-sha256(sr25519-mini-secret)/mnem-enc-x25519/v1"
_ENC_SALT = b"mnem/identity"
_ENC_INFO = b"mnem/enc-x25519/v1"


def derive_recipient_keypair(seed: bytes) -> tuple[bytes, bytes]:
    """An identity's X25519 keypair DERIVED from its sr25519 mini secret → (private, public), raw 32 bytes
    each. Deterministic: the same words give the same key, so the words alone recover the identity.
    Domain-separated from signing (own salt + info), so the enc key reveals nothing about the signer."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("seed must be the 32-byte sr25519 mini secret")
    raw = HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=_ENC_SALT, info=_ENC_INFO).derive(bytes(seed))
    priv = X25519PrivateKey.from_private_bytes(raw)
    return _raw_priv(priv), _raw_pub(priv.public_key())


def generate_recipient_keypair() -> tuple[bytes, bytes]:
    """A recipient (listener) X25519 encryption keypair → (private, public), raw 32 bytes each."""
    priv = X25519PrivateKey.generate()
    return _raw_priv(priv), _raw_pub(priv.public_key())


def _derive(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=None,
                info=INFO + eph_pub + recipient_pub).derive(shared)


def seal_key_to(secret: bytes, recipient_public: bytes, *, context: bytes = b"") -> bytes:
    """Seal `secret` (e.g. a 32-byte content key) to a recipient's X25519 public key. Only the holder
    of the matching private key can unwrap, and only with the same `context` (AAD — bind the wrap to
    its content/channel id). Returns ``ephemeral_pub(32) || nonce(12) || ct+tag``."""
    if len(recipient_public) != KEY_LEN:
        raise ValueError(f"recipient_public must be {KEY_LEN} bytes, got {len(recipient_public)}")
    recipient = X25519PublicKey.from_public_bytes(recipient_public)
    eph = X25519PrivateKey.generate()
    eph_pub = _raw_pub(eph.public_key())
    key = _derive(eph.exchange(recipient), eph_pub, recipient_public)
    nonce = os.urandom(NONCE_LEN)
    ct = ChaCha20Poly1305(key).encrypt(nonce, bytes(secret), eph_pub + context)  # AAD: ephemeral pub + context
    return eph_pub + nonce + ct


def unwrap_key(wrapped: bytes, recipient_private: bytes, *, context: bytes = b"") -> bytes:
    """Unwrap a sealed key with the recipient's X25519 private key (and matching `context`). Raises
    ``KeyUnwrapError`` on a wrong key, malformed/attacker-supplied input, or tampering."""
    if len(recipient_private) != KEY_LEN:
        raise ValueError(f"recipient_private must be {KEY_LEN} bytes, got {len(recipient_private)}")
    if len(wrapped) < KEY_LEN + NONCE_LEN:
        raise KeyUnwrapError("wrapped key too short")
    eph_pub, nonce, ct = wrapped[:KEY_LEN], wrapped[KEY_LEN:KEY_LEN + NONCE_LEN], wrapped[KEY_LEN + NONCE_LEN:]
    priv = X25519PrivateKey.from_private_bytes(recipient_private)
    # eph_pub is attacker-controlled (it rides the wrapped blob): a low-order point / bad input makes
    # from_public_bytes or exchange() raise ValueError — surface it as the documented KeyUnwrapError.
    try:
        shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        key = _derive(shared, eph_pub, _raw_pub(priv.public_key()))
        return ChaCha20Poly1305(key).decrypt(nonce, ct, eph_pub + context)
    except (InvalidTag, ValueError) as exc:
        raise KeyUnwrapError("unwrap failed (wrong recipient key, malformed input, or tampered)") from exc


# ── v2: hybrid X25519 + ML-KEM-1024 (post-quantum plan Q1.1) ────────────────────────────────────────
#
# Wire format:  MAGIC_V2(4) || eph_x25519_pub(32) || mlkem_ciphertext(1568) || nonce(12) || ct+tag
# Key:          HKDF-SHA256(ikm = ss_mlkem || ss_x25519, salt=None,
#                           info = INFO_V2 || eph_pub || recipient_x25519_pub
#                                  || sha256(mlkem_ciphertext) || sha256(recipient_mlkem_pub))
# AEAD:         ChaCha20-Poly1305, AAD = the 1604-byte header || context
#
# The combiner follows X-Wing's shape (both secrets, plus the X25519 transcript, into one KDF); it also
# binds the ML-KEM ciphertext and public key, which costs nothing and keeps the binding explicit. A v2
# recipient key is a BUNDLE: public = x25519_pub(32) || mlkem1024_pub(1568); private = x25519_priv(32) ||
# mlkem1024_seed(64). v2 needs cryptography >= 50 (pinned in pyproject); ML-KEM is imported lazily so a
# stale environment fails on v2 calls only, not on every import of this module.

INFO_V2 = b"mnem-archivist/keywrap/v2"
MAGIC_V2 = b"MKW\x02"
MLKEM_PUB_LEN = 1568
MLKEM_CT_LEN = 1568
MLKEM_SEED_LEN = 64
PUB_V2_LEN = KEY_LEN + MLKEM_PUB_LEN          # 1600
PRIV_V2_LEN = KEY_LEN + MLKEM_SEED_LEN        # 96
_HEADER_V2_LEN = len(MAGIC_V2) + KEY_LEN + MLKEM_CT_LEN   # 1604
_TAG_LEN = 16

#: Scheme labels a grant leaf / envelope records next to a wrapped key (plan principle "schemes are named").
WRAP_SCHEME_V1 = "x25519/v1"
WRAP_SCHEME_V2 = "x25519+ml-kem-1024/v2"

#: How an identity's ML-KEM-1024 key is derived from its recovery words (12 or 24): the same sr25519 mini secret and salt
#: as the X25519 key, its own info string, 64 bytes out = the FIPS 203 keygen seed (d || z).
#: RETIRED label (design PD1, decision D12): kept so old content stays readable and old entries are recognised;
#: `keydelivery.deliverable_hybrid_key` accepts it only as a TRANSITION fallback tier, below the PQ-seed label. New
#: entries carry `pq_seed.ENC_DERIVATION_PQ_SEED`.
ENC_DERIVATION_MLKEM = "hkdf-sha256(sr25519-mini-secret)/mnem-enc-mlkem1024/v1"
_MLKEM_INFO = b"mnem/enc-mlkem1024/v1"


def _mlkem():
    from cryptography.hazmat.primitives.asymmetric import mlkem
    return mlkem


def _mlkem_pub_raw(priv) -> bytes:
    return priv.public_key().public_bytes_raw()


def derive_recipient_keypair_v2(seed: bytes) -> tuple[bytes, bytes]:
    """An identity's v2 (hybrid) keypair DERIVED from its sr25519 mini secret → (private 96, public 1600).
    The X25519 half IS `derive_recipient_keypair(seed)`, so v1 grants to this identity keep opening; the
    ML-KEM-1024 half comes from the same seed with its own HKDF info. The recovery words recover both.

    Strength: a DERIVED key is no stronger than its seed. 12 words carry 128 bits, so a key derived from an
    older 12-word identity is bounded at roughly NIST level 1 (like AES-128) against a search over the words,
    not ML-KEM-1024's level 5. Identities minted now have 24 words (256 bits, `content.seed_words`), which
    lifts that bound to the full level, an arann custodian's 24-word child of a 24-word root included (plan D9);
    `generate_recipient_keypair_v2` keys get it too."""
    x_priv, x_pub = derive_recipient_keypair(seed)          # validates the seed
    m_seed = HKDF(algorithm=hashes.SHA256(), length=MLKEM_SEED_LEN, salt=_ENC_SALT,
                  info=_MLKEM_INFO).derive(bytes(seed))
    m_priv = _mlkem().MLKEM1024PrivateKey.from_seed_bytes(m_seed)
    return x_priv + m_seed, x_pub + _mlkem_pub_raw(m_priv)


#: The `enc_keys[].scheme` value (YIP-0038) a hybrid key is published under. NOT the sealed-blob scheme
#: (`WRAP_SCHEME_V2`): that names how a wrapped key is built, this names what the published public key is.
ENC_KEY_SCHEME_HYBRID = "x25519+ml-kem-1024"


def hybrid_enc_key_entry(seed: bytes, *, enc_key_hex: "str | None", added_at: "str | None" = None) -> dict:
    """DEPRECATED (design PD1, decision D12): publishing an encryption key derived from the account's OWN seed is
    forbidden. Use `pq_seed.pq_seed_enc_key_entry`, which derives from the separate 24-word PQ seed. An entry built
    here carries the retired label `ENC_DERIVATION_MLKEM`, which `keydelivery.deliverable_hybrid_key` accepts only as
    a transition fallback (used when no PQ-seed entry qualifies); the function stays only so existing tooling and
    tests that READ old entries keep working. Its keys (`derive_recipient_keypair_v2`) still open the identity's old content.

    The principal `enc_keys[]` entry (YIP-0038) publishing an identity's hybrid public key, derived from its
    sr25519 mini secret: `{scheme, key (1600 bytes, hex: X25519 32 || ML-KEM-1024 1568), derivation[, added_at]}`.
    PUBLIC material only; the seed is read and never kept.

    `enc_key_hex` is REQUIRED (pass None only for an identity that publishes no `enc_key`): the identity's published X25519 `enc_key`. When given, it must equal the derived X25519 half:
    an older identity whose enc key was generated beside its words (not derived) would publish a hybrid key whose
    X25519 half is a different key, so v1 grants to its `enc_key` would stop opening with the derived bundle.
    That is refused with `ValueError` rather than published."""
    _priv, pub = derive_recipient_keypair_v2(seed)
    if enc_key_hex is not None and enc_key_hex.lower() != pub[:KEY_LEN].hex():
        raise ValueError("this identity's enc_key was not derived from its seed, so a hybrid key derived from the "
                         "seed would not match it; rotate the identity's encryption key first")
    entry = {"scheme": ENC_KEY_SCHEME_HYBRID, "key": pub.hex(), "derivation": ENC_DERIVATION_MLKEM}
    if added_at:
        entry["added_at"] = added_at
    return entry


def generate_recipient_keypair_v2() -> tuple[bytes, bytes]:
    """A random v2 (hybrid) recipient keypair → (private 96, public 1600)."""
    x_priv, x_pub = generate_recipient_keypair()
    m_priv = _mlkem().MLKEM1024PrivateKey.generate()
    return x_priv + m_priv.private_bytes_raw(), x_pub + _mlkem_pub_raw(m_priv)


def public_from_private_v2(recipient_private: bytes) -> bytes:
    """The 1600-byte v2 public bundle for a 96-byte v2 private bundle."""
    if len(recipient_private) != PRIV_V2_LEN:
        raise ValueError(f"v2 private key must be {PRIV_V2_LEN} bytes, got {len(recipient_private)}")
    x_priv = X25519PrivateKey.from_private_bytes(recipient_private[:KEY_LEN])
    m_priv = _mlkem().MLKEM1024PrivateKey.from_seed_bytes(recipient_private[KEY_LEN:])
    return _raw_pub(x_priv.public_key()) + _mlkem_pub_raw(m_priv)


def _derive_v2(ss_mlkem: bytes, ss_x: bytes, eph_pub: bytes, x_pub: bytes,
               mlkem_ct: bytes, mlkem_pub: bytes) -> bytes:
    def h(b: bytes) -> bytes:
        d = hashes.Hash(hashes.SHA256())
        d.update(b)
        return d.finalize()
    info = INFO_V2 + eph_pub + x_pub + h(mlkem_ct) + h(mlkem_pub)
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=None, info=info).derive(ss_mlkem + ss_x)


def seal_key_to_v2(secret: bytes, recipient_public: bytes, *, context: bytes = b"") -> bytes:
    """Seal `secret` to a recipient's 1600-byte v2 public bundle. Only the holder of the matching v2
    private bundle can unwrap, only with the same `context`, and the wrap stays secret if EITHER X25519 or
    ML-KEM-1024 holds. Returns the v2 wire format (see the section note)."""
    if len(recipient_public) != PUB_V2_LEN:
        raise ValueError(f"v2 recipient_public must be {PUB_V2_LEN} bytes, got {len(recipient_public)}")
    x_pub, m_pub = recipient_public[:KEY_LEN], recipient_public[KEY_LEN:]
    recipient_x = X25519PublicKey.from_public_bytes(x_pub)
    recipient_m = _mlkem().MLKEM1024PublicKey.from_public_bytes(m_pub)   # ValueError on a malformed key
    eph = X25519PrivateKey.generate()
    eph_pub = _raw_pub(eph.public_key())
    ss_x = eph.exchange(recipient_x)
    ss_m, m_ct = recipient_m.encapsulate()
    key = _derive_v2(ss_m, ss_x, eph_pub, x_pub, m_ct, m_pub)
    header = MAGIC_V2 + eph_pub + m_ct
    nonce = os.urandom(NONCE_LEN)
    return header + nonce + ChaCha20Poly1305(key).encrypt(nonce, bytes(secret), header + context)


def _x25519_shared(priv: X25519PrivateKey, peer_public: bytes) -> bytes:
    return priv.exchange(X25519PublicKey.from_public_bytes(peer_public))


def _mlkem_shared(priv, ciphertext: bytes) -> bytes:
    return priv.decapsulate(ciphertext)


def unwrap_key_v2(wrapped: bytes, recipient_private: bytes, *, context: bytes = b"") -> bytes:
    """Unwrap a v2 sealed key with the recipient's 96-byte v2 private bundle (and matching `context`).
    Raises ``KeyUnwrapError`` on a wrong key, a v1 or malformed blob, or tampering. ML-KEM decapsulation
    rejects implicitly (a bad ciphertext yields a random secret), so tampering surfaces as an AEAD failure."""
    if len(recipient_private) != PRIV_V2_LEN:
        raise ValueError(f"v2 recipient_private must be {PRIV_V2_LEN} bytes, got {len(recipient_private)}")
    wrapped, context = bytes(wrapped), bytes(context)
    if len(wrapped) < _HEADER_V2_LEN + NONCE_LEN + _TAG_LEN or not wrapped.startswith(MAGIC_V2):
        raise KeyUnwrapError("not a v2 wrapped key (too short or wrong magic)")
    header = wrapped[:_HEADER_V2_LEN]
    eph_pub = header[len(MAGIC_V2):len(MAGIC_V2) + KEY_LEN]
    m_ct = header[len(MAGIC_V2) + KEY_LEN:]
    nonce = wrapped[_HEADER_V2_LEN:_HEADER_V2_LEN + NONCE_LEN]
    ct = wrapped[_HEADER_V2_LEN + NONCE_LEN:]
    x_priv = X25519PrivateKey.from_private_bytes(recipient_private[:KEY_LEN])
    m_priv = _mlkem().MLKEM1024PrivateKey.from_seed_bytes(recipient_private[KEY_LEN:])
    try:
        ss_x = _x25519_shared(x_priv, eph_pub)          # eph_pub is attacker-supplied
        ss_m = _mlkem_shared(m_priv, m_ct)
        key = _derive_v2(ss_m, ss_x, eph_pub, _raw_pub(x_priv.public_key()), m_ct, _mlkem_pub_raw(m_priv))
        return ChaCha20Poly1305(key).decrypt(nonce, ct, header + context)
    except (InvalidTag, ValueError) as exc:
        raise KeyUnwrapError("unwrap failed (wrong recipient key, malformed input, or tampered)") from exc


def wrap_scheme_of(wrapped: bytes) -> str:
    """The scheme a wrapped key LOOKS like, from its magic. A hint for logging and migration counts; a
    grant leaf's recorded scheme is the authority (a v1 blob starts with a random X25519 point, so it can
    collide with the 4-byte magic about once in 2**32)."""
    return WRAP_SCHEME_V2 if wrapped.startswith(MAGIC_V2) else WRAP_SCHEME_V1


def unwrap_key_scheme(wrapped: bytes, recipient_private: bytes, *, scheme: "str | None" = None,
                      context: bytes = b"") -> bytes:
    """Open a wrapped key by the scheme its leaf RECORDS (post-quantum plan Q1.3: readers call the matching
    unwrap, not `unwrap_key_any`, so a v1 blob swapped into a leaf recorded as v2 is refused).

    - ``scheme`` None or ``"x25519/v1"``: the v1 sealed box. A leaf written before schemes were recorded has
      no scheme, and that means v1. `recipient_private` may be the 32-byte v1 key or a 96-byte v2 bundle
      (whose first 32 bytes are the identity's v1 key).
    - ``"x25519+ml-kem-1024/v2"``: the hybrid box; needs the 96-byte bundle, and a blob without the v2 magic
      is refused (no fallback to v1).
    - anything else: refused with `KeyUnwrapError` (a newer scheme this build does not know).
    """
    if scheme is None or scheme == WRAP_SCHEME_V1:
        priv = bytes(recipient_private)
        if len(priv) == PRIV_V2_LEN:
            priv = priv[:KEY_LEN]
        return unwrap_key(bytes(wrapped), priv, context=context)
    if scheme == WRAP_SCHEME_V2:
        if len(recipient_private) != PRIV_V2_LEN:
            raise KeyUnwrapError("a v2 grant needs the recipient's hybrid private key (no ML-KEM key held)")
        return unwrap_key_v2(wrapped, recipient_private, context=context)
    raise KeyUnwrapError(f"unknown wrap scheme {scheme!r}")


def unwrap_key_any(wrapped: bytes, recipient_private: bytes, *, context: bytes = b"") -> bytes:
    """Open a v1 OR v2 wrapped key. `recipient_private` is a 96-byte v2 bundle (opens both, since its
    X25519 half is the identity's v1 key) or a 32-byte v1 X25519 key (opens v1 only). A blob with the v2
    magic that fails as v2 is tried as v1, covering the rare v1 blob whose first bytes match the magic.

    Use this only where the scheme is unknown. Where a grant leaf records its scheme, call the matching
    `unwrap_key` / `unwrap_key_v2`, so a v1 blob swapped into a leaf recorded as v2 is refused."""
    wrapped = bytes(wrapped)
    if len(recipient_private) == PRIV_V2_LEN:
        if wrapped.startswith(MAGIC_V2):
            try:
                return unwrap_key_v2(wrapped, recipient_private, context=context)
            except KeyUnwrapError:
                pass
        return unwrap_key(wrapped, recipient_private[:KEY_LEN], context=context)
    if len(recipient_private) == KEY_LEN:
        return unwrap_key(wrapped, recipient_private, context=context)
    raise ValueError(f"recipient_private must be {KEY_LEN} (v1) or {PRIV_V2_LEN} (v2) bytes, "
                     f"got {len(recipient_private)}")
