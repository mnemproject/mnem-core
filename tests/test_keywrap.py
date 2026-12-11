"""Slice C7 (handoff): seal a content key TO a recipient (the read boundary). Includes the
C2+C7 composition — only a key-holder can read another user's sealed content."""
import pytest

from mnem_core.crypto import generate_key, seal, unseal
from mnem_core import keywrap
from mnem_core.keywrap import KeyUnwrapError, generate_recipient_keypair, seal_key_to, unwrap_key


def test_keypair_shapes():
    priv, pub = generate_recipient_keypair()
    assert len(priv) == 32 and len(pub) == 32 and priv != pub


def test_seal_unwrap_round_trip():
    priv, pub = generate_recipient_keypair()
    secret = generate_key()  # a 32-byte content key
    assert unwrap_key(seal_key_to(secret, pub), priv) == secret


def test_only_the_recipient_can_unwrap():
    _, b_pub = generate_recipient_keypair()
    a_priv, _ = generate_recipient_keypair()           # a different principal
    wrapped = seal_key_to(generate_key(), b_pub)        # sealed to B
    with pytest.raises(KeyUnwrapError):
        unwrap_key(wrapped, a_priv)                     # A cannot open it


def test_tampered_wrapped_fails():
    priv, pub = generate_recipient_keypair()
    w = bytearray(seal_key_to(generate_key(), pub))
    w[-1] ^= 0x01
    with pytest.raises(KeyUnwrapError):
        unwrap_key(bytes(w), priv)


def test_fresh_ephemeral_each_seal():
    priv, pub = generate_recipient_keypair()
    secret = generate_key()
    w1, w2 = seal_key_to(secret, pub), seal_key_to(secret, pub)
    assert w1 != w2                                     # ephemeral key + nonce differ
    assert unwrap_key(w1, priv) == unwrap_key(w2, priv) == secret


def test_bad_key_lengths_rejected():
    with pytest.raises(ValueError):
        seal_key_to(b"x", b"short")
    with pytest.raises(ValueError):
        unwrap_key(b"x" * 64, b"short")


def test_short_wrapped_rejected():
    priv, _ = generate_recipient_keypair()
    with pytest.raises(KeyUnwrapError):
        unwrap_key(b"tiny", priv)


def test_malformed_or_low_order_eph_pub_raises_keyunwraperror():
    # eph_pub rides the attacker-supplied wrapped blob; a low-order point (all-zero) makes the X25519
    # exchange raise ValueError internally — it must surface as the documented KeyUnwrapError.
    priv, _ = generate_recipient_keypair()
    wrapped = b"\x00" * 32 + b"\x00" * 12 + b"x" * 16
    with pytest.raises(KeyUnwrapError):
        unwrap_key(wrapped, priv)


def test_context_binds_the_wrap():
    priv, pub = generate_recipient_keypair()
    secret = generate_key()
    wrapped = seal_key_to(secret, pub, context=b"mnembook:7")
    assert unwrap_key(wrapped, priv, context=b"mnembook:7") == secret
    with pytest.raises(KeyUnwrapError):
        unwrap_key(wrapped, priv, context=b"mnembook:9")  # wrong context
    with pytest.raises(KeyUnwrapError):
        unwrap_key(wrapped, priv)                          # missing context


def test_read_boundary_composition_c2_plus_c7():
    """The Eval-2 core: A seals content with a content key, then seals that key to listener B.
    B unwraps the content key and reads the content; a non-listener cannot."""
    content_key = generate_key()
    sealed_content = seal(b"another user's document", content_key, context=b"mnembook:7")

    b_priv, b_pub = generate_recipient_keypair()        # listener B's encryption key
    wrapped_for_b = seal_key_to(content_key, b_pub)     # grant B read by sealing the key to them

    # B: unwrap the content key, then decrypt the content
    recovered_key = unwrap_key(wrapped_for_b, b_priv)
    assert unseal(sealed_content, recovered_key, context=b"mnembook:7") == b"another user's document"

    # a non-listener C (different key) cannot get the content key, so cannot read the content
    c_priv, _ = generate_recipient_keypair()
    with pytest.raises(KeyUnwrapError):
        unwrap_key(wrapped_for_b, c_priv)


# ── R2: the enc key derived from the 12 words ──

FIXED_SEED = bytes(range(32))
FROZEN_PUB = "f2ec3ccc87305745804ad8166f715feb990331d6c41674b793dc3b714c578021"


def test_derived_enc_key_is_deterministic_and_frozen():
    priv, pub = keywrap.derive_recipient_keypair(FIXED_SEED)
    assert (priv, pub) == keywrap.derive_recipient_keypair(FIXED_SEED)
    assert keywrap.derive_recipient_keypair(bytes(31) + b"\x01")[1] != pub
    # frozen: changing salt/info/KDF silently would orphan every derived identity's grants
    assert pub.hex() == FROZEN_PUB


def test_derived_enc_key_opens_what_was_sealed_to_it():
    priv, pub = keywrap.derive_recipient_keypair(FIXED_SEED)
    w = keywrap.seal_key_to(b"k" * 32, pub, context=b"book")
    assert keywrap.unwrap_key(w, priv, context=b"book") == b"k" * 32


def test_derived_enc_key_refuses_a_wrong_sized_seed():
    with pytest.raises(ValueError):
        keywrap.derive_recipient_keypair(b"short")


def test_mnemonic_alone_recovers_the_enc_key():
    sub = pytest.importorskip("substrateinterface")
    m = sub.Keypair.generate_mnemonic()
    a = keywrap.derive_recipient_keypair(bytes(sub.Keypair.create_from_mnemonic(m).seed_hex))
    b = keywrap.derive_recipient_keypair(bytes(sub.Keypair.create_from_mnemonic(m).seed_hex))
    assert a == b
