"""Slice C2: content encryption (the read boundary). Authenticated symmetric encryption —
key-holding == read access; wrong key / tamper / context-mismatch must all fail loudly."""
import pytest

from mnem_core.crypto import KEY_LEN, NONCE_LEN, DecryptionError, generate_key, seal, unseal


def test_roundtrip():
    k = generate_key()
    assert unseal(seal(b"secret content", k), k) == b"secret content"


def test_generate_key_is_fresh_and_right_length():
    assert len(generate_key()) == KEY_LEN
    assert generate_key() != generate_key()


def test_wrong_key_fails():
    token = seal(b"secret", generate_key())
    with pytest.raises(DecryptionError):
        unseal(token, generate_key())  # a different key cannot read


def test_tampered_ciphertext_fails():
    k = generate_key()
    token = bytearray(seal(b"secret content", k))
    token[-1] ^= 0x01  # flip a tag byte
    with pytest.raises(DecryptionError):
        unseal(bytes(token), k)


def test_nonce_randomized_but_both_open():
    k = generate_key()
    t1, t2 = seal(b"same", k), seal(b"same", k)
    assert t1 != t2  # fresh nonce per seal (no deterministic ciphertext leak)
    assert unseal(t1, k) == unseal(t2, k) == b"same"


def test_context_binds_the_token():
    k = generate_key()
    token = seal(b"payload", k, context=b"kuri:abc")
    assert unseal(token, k, context=b"kuri:abc") == b"payload"
    with pytest.raises(DecryptionError):
        unseal(token, k, context=b"kuri:xyz")  # AAD mismatch is rejected


def test_bad_key_length_rejected():
    with pytest.raises(ValueError):
        seal(b"x", b"shortkey")
    with pytest.raises(ValueError):
        unseal(b"x" * 32, b"shortkey")


def test_short_token_fails():
    with pytest.raises(DecryptionError):
        unseal(b"abc", generate_key())  # shorter than the nonce


def test_nonce_prefix_length():
    token = seal(b"x", generate_key())
    assert len(token) >= NONCE_LEN + 16  # nonce + at least the 16-byte poly1305 tag
