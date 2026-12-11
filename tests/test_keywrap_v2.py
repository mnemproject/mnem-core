"""Post-quantum plan Q1.1: keywrap v2, a hybrid X25519 + ML-KEM-1024 sealed box.

v2 must open only for the recipient, bind its context, fail closed on any tampering, keep every v1 grant
opening (the v2 identity's X25519 half IS its v1 key), and derive deterministically from the 12 words."""
import hashlib

import pytest

from mnem_core import keywrap
from mnem_core.crypto import generate_key, seal, unseal
from mnem_core.keywrap import (
    KeyUnwrapError, MAGIC_V2, PRIV_V2_LEN, PUB_V2_LEN, WRAP_SCHEME_V1, WRAP_SCHEME_V2,
    derive_recipient_keypair, derive_recipient_keypair_v2, generate_recipient_keypair,
    generate_recipient_keypair_v2, public_from_private_v2, seal_key_to, seal_key_to_v2, unwrap_key,
    unwrap_key_any, unwrap_key_v2, wrap_scheme_of,
)

FIXED_SEED = bytes(range(32))
FROZEN_X25519_PUB = "f2ec3ccc87305745804ad8166f715feb990331d6c41674b793dc3b714c578021"   # = the v1 vector
FROZEN_MLKEM_PUB_SHA256 = "bb98c4d015c64be9ce39dac7d4cec5ba872c5a8a14186eb7e7baae8485edacdb"

HEADER = len(MAGIC_V2) + 32 + 1568     # magic | eph x25519 pub | ML-KEM ciphertext
WRAPPED_LEN = HEADER + 12 + 32 + 16    # + nonce + 32-byte secret + tag


@pytest.fixture(scope="module")
def pair():
    return generate_recipient_keypair_v2()


def test_keypair_shapes(pair):
    priv, pub = pair
    assert len(priv) == PRIV_V2_LEN == 96 and len(pub) == PUB_V2_LEN == 1600
    assert public_from_private_v2(priv) == pub


def test_round_trip_and_wire_shape(pair):
    priv, pub = pair
    secret = generate_key()
    w = seal_key_to_v2(secret, pub)
    assert w.startswith(MAGIC_V2) and len(w) == WRAPPED_LEN
    assert unwrap_key_v2(w, priv) == secret
    assert wrap_scheme_of(w) == WRAP_SCHEME_V2


def test_only_the_recipient_can_unwrap(pair):
    _, pub = pair
    other_priv, _ = generate_recipient_keypair_v2()
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(seal_key_to_v2(generate_key(), pub), other_priv)


def test_both_halves_of_the_key_are_needed(pair):
    """Swapping in another identity's X25519 half, or its ML-KEM half, must fail: neither alone opens."""
    priv, pub = pair
    other_priv, _ = generate_recipient_keypair_v2()
    w = seal_key_to_v2(generate_key(), pub)
    wrong_x = other_priv[:32] + priv[32:]
    wrong_m = priv[:32] + other_priv[32:]
    for bad in (wrong_x, wrong_m):
        with pytest.raises(KeyUnwrapError):
            unwrap_key_v2(w, bad)


@pytest.mark.parametrize("offset", [
    4,                 # ephemeral X25519 public key
    4 + 32 + 100,      # ML-KEM ciphertext (implicit rejection → random secret → AEAD fails)
    HEADER + 3,        # nonce
    HEADER + 12 + 5,   # ciphertext
    -1,                # tag
])
def test_tampering_anywhere_fails(pair, offset):
    priv, pub = pair
    w = bytearray(seal_key_to_v2(generate_key(), pub))
    w[offset] ^= 0x01
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(bytes(w), priv)


def test_fresh_randomness_each_seal(pair):
    priv, pub = pair
    secret = generate_key()
    w1, w2 = seal_key_to_v2(secret, pub), seal_key_to_v2(secret, pub)
    assert w1 != w2
    assert unwrap_key_v2(w1, priv) == unwrap_key_v2(w2, priv) == secret


def test_context_binds_the_wrap(pair):
    priv, pub = pair
    secret = generate_key()
    w = seal_key_to_v2(secret, pub, context=b"mnem-content-key:book-1")
    assert unwrap_key_v2(w, priv, context=b"mnem-content-key:book-1") == secret
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(w, priv, context=b"mnem-content-key:book-2")
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(w, priv)


def test_bad_lengths_and_keys_rejected(pair):
    priv, pub = pair
    with pytest.raises(ValueError):
        seal_key_to_v2(b"k" * 32, pub[:32])            # a v1-sized key is not a v2 bundle
    with pytest.raises(ValueError):
        seal_key_to_v2(b"k" * 32, pub[:32] + b"\x00" * 10 + pub[42:-1])   # wrong total length
    with pytest.raises(ValueError):
        unwrap_key_v2(b"x" * WRAPPED_LEN, priv[:32])
    with pytest.raises(ValueError):
        public_from_private_v2(b"short")


def test_short_or_unmagicked_blobs_raise_keyunwraperror(pair):
    priv, pub = pair
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(b"tiny", priv)
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(MAGIC_V2 + b"\x00" * 50, priv)   # magic but truncated
    v1 = seal_key_to(generate_key(), pub[:32])
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(v1, priv)                         # a v1 blob is not v2


def test_low_order_ephemeral_point_raises_keyunwraperror(pair):
    priv, pub = pair
    w = bytearray(seal_key_to_v2(generate_key(), pub))
    w[4:36] = b"\x00" * 32                              # all-zero X25519 point: exchange() raises ValueError
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(bytes(w), priv)


# ── v1 compatibility: one identity, both generations of grant ──

def test_v2_identity_keeps_its_v1_key():
    v1_priv, v1_pub = derive_recipient_keypair(FIXED_SEED)
    v2_priv, v2_pub = derive_recipient_keypair_v2(FIXED_SEED)
    assert v2_priv[:32] == v1_priv and v2_pub[:32] == v1_pub


def test_unwrap_any_opens_v1_and_v2_with_the_v2_bundle():
    priv, pub = derive_recipient_keypair_v2(FIXED_SEED)
    s1, s2 = generate_key(), generate_key()
    old = seal_key_to(s1, pub[:32], context=b"book")    # an existing v1 grant to this identity
    new = seal_key_to_v2(s2, pub, context=b"book")
    assert wrap_scheme_of(old) == WRAP_SCHEME_V1
    assert unwrap_key_any(old, priv, context=b"book") == s1
    assert unwrap_key_any(new, priv, context=b"book") == s2


def test_unwrap_any_with_a_v1_key_opens_v1_only():
    priv, pub = derive_recipient_keypair_v2(FIXED_SEED)
    v1_priv = priv[:32]
    assert unwrap_key_any(seal_key_to(b"a" * 32, pub[:32]), v1_priv) == b"a" * 32
    with pytest.raises(KeyUnwrapError):
        unwrap_key_any(seal_key_to_v2(b"b" * 32, pub), v1_priv)


def test_unwrap_any_falls_back_to_v1_when_a_v1_blob_starts_with_the_magic(monkeypatch):
    """A v1 blob begins with a random X25519 point, so about 1 in 2**32 start with the v2 magic. Forging
    one is impractical, so check the fallback directly: a magic-prefixed blob that fails as v2 goes to v1."""
    priv, _ = derive_recipient_keypair_v2(FIXED_SEED)
    seen = {}

    def fake_v1(wrapped, key, *, context=b""):
        seen["key"], seen["wrapped"] = key, wrapped
        return b"v1-opened"
    monkeypatch.setattr(keywrap, "unwrap_key", fake_v1)
    blob = MAGIC_V2 + b"\x01" * 80                      # magic, but not a valid v2 wrap
    assert keywrap.unwrap_key_any(blob, priv) == b"v1-opened"
    assert seen == {"key": priv[:32], "wrapped": blob}


def test_unwrap_any_rejects_odd_key_sizes():
    with pytest.raises(ValueError):
        unwrap_key_any(b"x" * 100, b"k" * 50)


# ── the 12 words recover the v2 key ──

def test_derived_v2_key_is_deterministic_and_frozen():
    priv, pub = derive_recipient_keypair_v2(FIXED_SEED)
    assert (priv, pub) == derive_recipient_keypair_v2(FIXED_SEED)
    assert derive_recipient_keypair_v2(bytes(31) + b"\x01")[1] != pub
    # frozen: changing salt/info/KDF silently would orphan every v2 grant made to a derived identity
    assert pub[:32].hex() == FROZEN_X25519_PUB
    assert hashlib.sha256(pub[32:]).hexdigest() == FROZEN_MLKEM_PUB_SHA256


def test_derived_v2_key_refuses_a_wrong_sized_seed():
    with pytest.raises(ValueError):
        derive_recipient_keypair_v2(b"short")


def test_read_boundary_composition_with_v2():
    """The Eval-2 core again, with a v2 grant: B reads A's content; C, holding only a v1-style key or
    another v2 bundle, cannot."""
    content_key = generate_key()
    sealed = seal(b"another user's document", content_key, context=b"mnembook:7")
    b_priv, b_pub = generate_recipient_keypair_v2()
    grant = seal_key_to_v2(content_key, b_pub, context=b"mnem-content-key:7")
    key = unwrap_key_any(grant, b_priv, context=b"mnem-content-key:7")
    assert unseal(sealed, key, context=b"mnembook:7") == b"another user's document"
    c_priv, _ = generate_recipient_keypair_v2()
    c_v1, _ = generate_recipient_keypair()
    for bad in (c_priv, c_v1):
        with pytest.raises(KeyUnwrapError):
            unwrap_key_any(grant, bad, context=b"mnem-content-key:7")


# ── review findings: the combiner must use BOTH secrets; the wire format is frozen ──

@pytest.mark.parametrize("helper", ["_x25519_shared", "_mlkem_shared"])
def test_unwrap_depends_on_each_shared_secret(pair, monkeypatch, helper):
    """With the public keys unchanged, a wrong X25519 secret OR a wrong ML-KEM secret must stop the unwrap.
    Guards against a refactor that silently drops one half of the hybrid (the HKDF info alone would not
    catch it, since a wrong KEY also changes the public keys bound there)."""
    priv, pub = pair
    w = seal_key_to_v2(generate_key(), pub)
    monkeypatch.setattr(keywrap, helper, lambda *a: b"\x42" * 32)
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(w, priv)


VECTOR_PATH = __import__("pathlib").Path(__file__).with_name("keywrap_v2_vector.hex")


def test_frozen_v2_vector_still_opens():
    """A v2 wrap sealed once to the FIXED_SEED identity. If the combiner, info/IKM order, AAD layout or
    wire format changes, this fails: every v2 grant already published would become unopenable."""
    priv, _ = derive_recipient_keypair_v2(FIXED_SEED)
    w = bytes.fromhex(VECTOR_PATH.read_text().strip())
    assert len(w) == WRAPPED_LEN
    assert unwrap_key_v2(w, priv, context=b"mnem-content-key:frozen-vector") == b"\x11" * 32


def test_bytearray_and_memoryview_inputs(pair):
    priv, pub = pair
    secret = generate_key()
    w = seal_key_to_v2(secret, pub, context=b"c")
    assert unwrap_key_v2(bytearray(w), priv, context=bytearray(b"c")) == secret
    assert unwrap_key_any(memoryview(w), priv, context=b"c") == secret
    with pytest.raises(KeyUnwrapError):
        unwrap_key_v2(bytearray(b"tiny"), priv)
