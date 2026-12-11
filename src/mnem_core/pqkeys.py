"""An identity's post-quantum SIGNING key: ML-DSA-87 (FIPS 204), derived from its recovery words.

Post-quantum plan F1 (docs/post-quantum-plan.md, D1 + D2). Every identity already has an sr25519 key (its
chain signer) and, since keywrap v2, an X25519 + ML-KEM-1024 encryption key, both rebuilt from the same
sr25519 mini secret. This adds the third key the hybrid signatures need: ML-DSA-87, rebuilt the same way,

    xi = HKDF-SHA256(ikm = mini_secret, salt = b"mnem/identity", info = b"mnem/sig-mldsa87/v1", length = 32)
    key = ML-DSA-87.KeyGen_internal(xi)          # pyca: MLDSA87PrivateKey.from_seed_bytes(xi)

so the recovery words (12 or 24) recover it, and any FIPS 204 library given `xi` rebuilds the same key. The
salt is the identity salt the encryption keys use; the info string is this key's own, so knowing one derived
key (or the expanded sr25519 scalar a quantum attack on sr25519 would yield) reveals nothing about the others.
The words and the mini secret are the single root: whoever holds them holds every key, both halves of a
hybrid signature included.

The private key travels as its 32-byte FIPS 204 seed (`xi`), never the expanded form. Signing is pure
ML-DSA under a FIPS 204 context string (1..255 bytes) the caller must name: one key signs for several
purposes (commits, releases, key binding), and a per-purpose context keeps a signature made for one from
verifying for another. Signing is hedged (randomized), so two signatures over the same message differ; both
verify. Inputs must be bytes-like; anything else is a TypeError, never coerced (`bytes(32)` is 32 zeros). The shared vectors
(`tests/vectors/pq-identity-v1.json`) therefore pin keys exactly and carry signatures to VERIFY.

Strength: a derived key is no stronger than its seed. A 12-word phrase carries 128 bits, which bounds an
older identity's derived key at roughly NIST level 1 against a search over the words; 24-word identities
(`content.seed_words`) get the full level 5 (plan D8/D9). Needs cryptography >= 50 (pinned in pyproject);
ML-DSA is imported lazily, as ML-KEM is in `content.keywrap`.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: How an identity's ML-DSA-87 key is derived from its recovery words (12 or 24): the sr25519 mini secret
#: (`Keypair.create_from_mnemonic(m).seed_hex`), the identity salt, this key's own info, 32 bytes out = the
#: FIPS 204 keygen seed. Recorded next to a published key, like `keywrap.ENC_DERIVATION_MLKEM`.
SIG_DERIVATION_MLDSA = "hkdf-sha256(sr25519-mini-secret)/mnem-sig-mldsa87/v1"
#: The scheme label a signature or a published key records (plan principle "schemes are named").
SIG_SCHEME_MLDSA87 = "ml-dsa-87"

_ID_SALT = b"mnem/identity"            # the same identity salt as keywrap's X25519 + ML-KEM keys
_MLDSA_INFO = b"mnem/sig-mldsa87/v1"

MINI_SECRET_LEN = 32
MLDSA87_SEED_LEN = 32
MLDSA87_PUB_LEN = 2592
MLDSA87_SIG_LEN = 4627
MAX_CONTEXT_LEN = 255                  # FIPS 204: ctx is at most 255 bytes


def _mldsa():
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return mldsa


def _as_bytes(name: str, value) -> bytes:
    """`value` as bytes, refusing anything not bytes-like: `bytes(n)` of an int is n zero bytes, which would
    silently derive or sign with a publicly computable key."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    return bytes(value)


def _check_len(name: str, value: bytes, want: int) -> bytes:
    value = _as_bytes(name, value)
    if len(value) != want:
        raise ValueError(f"{name} must be {want} bytes, got {len(value)}")
    return value


def _check_context(context: bytes) -> bytes:
    context = _as_bytes("context", context)
    if not 1 <= len(context) <= MAX_CONTEXT_LEN:
        raise ValueError(f"context must be 1..{MAX_CONTEXT_LEN} bytes, got {len(context)}")
    return context


def derive_signing_seed(seed: bytes) -> bytes:
    """The 32-byte ML-DSA-87 keygen seed for an identity's 32-byte sr25519 mini secret."""
    seed = _check_len("seed (sr25519 mini secret)", seed, MINI_SECRET_LEN)
    return HKDF(algorithm=hashes.SHA256(), length=MLDSA87_SEED_LEN, salt=_ID_SALT,
                info=_MLDSA_INFO).derive(seed)


def _private_key(private: bytes):
    return _mldsa().MLDSA87PrivateKey.from_seed_bytes(_check_len("ML-DSA-87 private seed", private,
                                                                 MLDSA87_SEED_LEN))


def public_from_private(private: bytes) -> bytes:
    """The 2592-byte ML-DSA-87 public key for a 32-byte private seed."""
    return _private_key(private).public_key().public_bytes_raw()


def derive_signing_keypair(seed: bytes) -> tuple[bytes, bytes]:
    """An identity's ML-DSA-87 keypair DERIVED from its sr25519 mini secret → (private seed 32, public 2592).
    Deterministic: the same words always give the same key."""
    private = derive_signing_seed(seed)
    return private, public_from_private(private)


def generate_signing_keypair() -> tuple[bytes, bytes]:
    """A random ML-DSA-87 keypair → (private seed 32, public 2592), for a key not tied to recovery words."""
    import os
    private = os.urandom(MLDSA87_SEED_LEN)
    return private, public_from_private(private)


def sign(private: bytes, message: bytes, *, context: bytes) -> bytes:
    """An ML-DSA-87 signature (4627 bytes) over `message` under the FIPS 204 `context` (1..255 bytes,
    required: name the purpose). Hedged: not deterministic, every call gives a different valid signature."""
    return _private_key(private).sign(_as_bytes("message", message), _check_context(context))


def verify(public: bytes, signature: bytes, message: bytes, *, context: bytes) -> bool:
    """True only when `signature` is a valid ML-DSA-87 signature by `public` over `message` under
    `context`. A wrong-length public key or a non-bytes argument raises (a caller bug); any bad signature,
    and a context over 255 bytes, returns False (as RustCrypto's verify_with_context does). An EMPTY context
    verifies a signature made with none, which `sign` never makes."""
    pub = _mldsa().MLDSA87PublicKey.from_public_bytes(_check_len("ML-DSA-87 public key", public,
                                                                 MLDSA87_PUB_LEN))
    signature, message = _as_bytes("signature", signature), _as_bytes("message", message)
    context = _as_bytes("context", context)
    if len(context) > MAX_CONTEXT_LEN:
        return False
    try:
        pub.verify(signature, message, context)
    except InvalidSignature:
        return False
    return True
