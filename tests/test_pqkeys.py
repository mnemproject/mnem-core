"""Post-quantum plan F1: an identity's ML-DSA-87 signing key, derived from its recovery words.

The key must be deterministic from the sr25519 mini secret, separate from the encryption keys, recoverable
from 12 or 24 words, sign and verify, refuse every wrong key / message / context, and match the shared
vector file the runtime (pallet-pq-keys) will read."""
import hashlib
import hmac
import json
from pathlib import Path

import pytest

from mnem_core import keywrap, pqkeys
from mnem_core.pqkeys import (
    MLDSA87_PUB_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN, SIG_DERIVATION_MLDSA, SIG_SCHEME_MLDSA87,
    derive_signing_keypair, derive_signing_seed, generate_signing_keypair, public_from_private, sign, verify,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "pq-identity-v1.json").read_text())
MESSAGE = bytes.fromhex(VECTORS["message_hex"])
FIXED_SEED = bytes(range(32))
FROZEN_X25519_PUB = "f2ec3ccc87305745804ad8166f715feb990331d6c41674b793dc3b714c578021"   # = the v1/v2 vectors
FROZEN_MLKEM_PUB_SHA256 = "bb98c4d015c64be9ce39dac7d4cec5ba872c5a8a14186eb7e7baae8485edacdb"
PHRASE_12 = "bottom drive obey lake curtain smoke basket hold race lonely fit walk"   # public substrate dev phrase
PHRASE_24 = " ".join(["abandon"] * 23 + ["art"])                                     # BIP-39 zero entropy
CTX = b"mnem/test"


def _mini_secret(phrase: str) -> bytes:
    from substrateinterface import Keypair
    s = Keypair.create_from_mnemonic(phrase).seed_hex
    return bytes.fromhex(s.removeprefix("0x")) if isinstance(s, str) else bytes(s)


def _rfc5869(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 from the RFC, on the stdlib: an independent check of the derivation recipe."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out, i = out + block, i + 1
    return out[:length]


@pytest.fixture(scope="module")
def pair():
    return derive_signing_keypair(FIXED_SEED)


# ── derivation ──

def test_derivation_is_deterministic_and_shaped(pair):
    priv, pub = pair
    assert len(priv) == MLDSA87_SEED_LEN == 32 and len(pub) == MLDSA87_PUB_LEN == 2592
    assert derive_signing_keypair(FIXED_SEED) == pair
    assert public_from_private(priv) == pub
    assert derive_signing_keypair(bytes(31) + b"\x01")[1] != pub


def test_derivation_recipe_is_the_documented_one():
    """salt b"mnem/identity", info b"mnem/sig-mldsa87/v1", 32 bytes: pinned against an independent HKDF."""
    for seed in (FIXED_SEED, bytes(32), b"\xff" * 32):
        assert derive_signing_seed(seed) == _rfc5869(seed, b"mnem/identity", b"mnem/sig-mldsa87/v1", 32)
    assert SIG_DERIVATION_MLDSA == "hkdf-sha256(sr25519-mini-secret)/mnem-sig-mldsa87/v1"
    assert SIG_SCHEME_MLDSA87 == "ml-dsa-87"
    assert pqkeys._ID_SALT == keywrap._ENC_SALT          # one identity salt for every derived key


def test_signing_key_is_separate_from_the_encryption_keys():
    """Same seed, same salt, different info: the ML-DSA seed equals neither encryption key's seed."""
    xi = derive_signing_seed(FIXED_SEED)
    x_priv, _ = keywrap.derive_recipient_keypair(FIXED_SEED)
    v2_priv, _ = keywrap.derive_recipient_keypair_v2(FIXED_SEED)
    assert xi != x_priv and xi not in v2_priv and xi != FIXED_SEED


@pytest.mark.parametrize("bad", [b"", b"short", bytes(31), bytes(33), bytes(64)])
def test_derivation_refuses_a_wrong_sized_seed(bad):
    with pytest.raises(ValueError):
        derive_signing_seed(bad)
    with pytest.raises(ValueError):
        derive_signing_keypair(bad)


@pytest.mark.parametrize("phrase", [PHRASE_12, PHRASE_24], ids=["12-words", "24-words"])
def test_recovery_words_of_either_length_derive_the_key(phrase):
    seed = _mini_secret(phrase)
    priv, pub = derive_signing_keypair(seed)
    assert derive_signing_keypair(_mini_secret(phrase)) == (priv, pub)
    assert verify(pub, sign(priv, MESSAGE, context=CTX), MESSAGE, context=CTX)


def test_12_and_24_word_phrases_give_different_keys():
    assert derive_signing_keypair(_mini_secret(PHRASE_12))[1] != derive_signing_keypair(_mini_secret(PHRASE_24))[1]


# ── sign / verify ──

def test_sign_verify_round_trip(pair):
    priv, pub = pair
    sig = sign(priv, MESSAGE, context=CTX)
    assert len(sig) == MLDSA87_SIG_LEN == 4627
    assert verify(pub, sig, MESSAGE, context=CTX) is True
    ctx_sig = sign(priv, MESSAGE, context=b"mnem/commit")
    assert verify(pub, ctx_sig, MESSAGE, context=b"mnem/commit")


def test_signing_is_hedged_and_both_signatures_verify(pair):
    priv, pub = pair
    a, b = sign(priv, MESSAGE, context=CTX), sign(priv, MESSAGE, context=CTX)
    assert a != b and verify(pub, a, MESSAGE, context=CTX) and verify(pub, b, MESSAGE, context=CTX)


def test_wrong_key_message_context_or_signature_fails(pair):
    priv, pub = pair
    sig = sign(priv, MESSAGE, context=b"ctx")
    _, other_pub = generate_signing_keypair()
    _, near_pub = derive_signing_keypair(bytes(31) + b"\x01")
    assert verify(pub, sig, MESSAGE, context=b"ctx")
    assert not verify(other_pub, sig, MESSAGE, context=b"ctx")
    assert not verify(near_pub, sig, MESSAGE, context=b"ctx")
    assert not verify(pub, sig, MESSAGE + b"!", context=b"ctx")
    assert not verify(pub, sig, MESSAGE, context=b"")
    assert not verify(pub, sig, MESSAGE, context=b"ctx2")
    flipped = bytes([sig[0] ^ 1]) + sig[1:]
    for bad in (flipped, sig[:-1], sig + b"\x00", b"", bytes(MLDSA87_SIG_LEN)):
        assert not verify(pub, bad, MESSAGE, context=b"ctx")


def test_malformed_keys_and_contexts_raise(pair):
    priv, pub = pair
    sig = sign(priv, MESSAGE, context=CTX)
    for bad_pub in (b"", pub[:-1], pub + b"\x00"):
        with pytest.raises(ValueError):
            verify(bad_pub, sig, MESSAGE, context=CTX)
    for bad_priv in (b"", priv[:-1], priv + b"\x00"):
        with pytest.raises(ValueError):
            sign(bad_priv, MESSAGE, context=CTX)
    with pytest.raises(ValueError):
        sign(priv, MESSAGE, context=bytes(256))
    assert verify(pub, sign(priv, MESSAGE, context=bytes(255)), MESSAGE, context=bytes(255))
    # over-long context on VERIFY is a reject, not an error, as in RustCrypto's verify_with_context
    assert verify(pub, sig, MESSAGE, context=CTX + bytes(256 - len(CTX))) is False


def test_context_is_required_and_never_empty_when_signing(pair):
    """One key signs for several purposes; a signature must name its purpose, so it cannot be replayed
    as another's. An empty context only ever verifies a signature made with none, which sign never makes."""
    priv, pub = pair
    with pytest.raises(TypeError):
        sign(priv, MESSAGE)                                   # no default context
    with pytest.raises(TypeError):
        verify(pub, sign(priv, MESSAGE, context=CTX), MESSAGE)
    with pytest.raises(ValueError):
        sign(priv, MESSAGE, context=b"")
    assert not verify(pub, sign(priv, MESSAGE, context=CTX), MESSAGE, context=b"")


@pytest.mark.parametrize("bad", [32, 0, "00" * 32, None, [0] * 32], ids=["int32", "int0", "str", "none", "list"])
def test_non_bytes_inputs_are_refused_never_coerced(pair, bad):
    """bytes(32) is 32 zero bytes: coercing an int would derive the all-zero seed's PUBLIC key, or sign with it."""
    priv, pub = pair
    sig = sign(priv, MESSAGE, context=CTX)
    calls = [
        lambda: derive_signing_seed(bad), lambda: derive_signing_keypair(bad), lambda: public_from_private(bad),
        lambda: sign(bad, MESSAGE, context=CTX), lambda: sign(priv, bad, context=CTX),
        lambda: sign(priv, MESSAGE, context=bad),
        lambda: verify(bad, sig, MESSAGE, context=CTX), lambda: verify(pub, bad, MESSAGE, context=CTX),
        lambda: verify(pub, sig, bad, context=CTX), lambda: verify(pub, sig, MESSAGE, context=bad),
    ]
    for call in calls:
        with pytest.raises(TypeError):
            call()
    assert derive_signing_seed(bytearray(FIXED_SEED)) == derive_signing_seed(memoryview(FIXED_SEED))


def test_random_keypair_works():
    priv, pub = generate_signing_keypair()
    assert len(priv) == 32 and public_from_private(priv) == pub
    assert verify(pub, sign(priv, b"m", context=CTX), b"m", context=CTX)


# ── the shared vectors (the runtime reads the same file) ──

def test_vector_file_shape():
    assert VECTORS["version"] == 1
    d = VECTORS["derivations"]["mldsa87"]
    assert (d["label"], d["salt"], d["info"], d["length"]) == (
        SIG_DERIVATION_MLDSA, "mnem/identity", "mnem/sig-mldsa87/v1", 32)
    assert VECTORS["derivations"]["mlkem1024"]["label"] == keywrap.ENC_DERIVATION_MLKEM
    assert VECTORS["derivations"]["x25519"]["label"] == keywrap.ENC_DERIVATION
    names = [v["name"] for v in VECTORS["vectors"]]
    assert names == ["counting-seed", "substrate-dev-phrase-12", "bip39-zero-entropy-24"]
    counting = VECTORS["vectors"][0]
    assert counting["mini_secret_hex"] == FIXED_SEED.hex()
    assert counting["x25519_pub_hex"] == FROZEN_X25519_PUB
    assert counting["mlkem1024_pub_sha256"] == FROZEN_MLKEM_PUB_SHA256


@pytest.mark.parametrize("v", VECTORS["vectors"], ids=lambda v: v["name"])
def test_vectors_match(v):
    seed = bytes.fromhex(v["mini_secret_hex"])
    if "phrase" in v:
        assert _mini_secret(v["phrase"]) == seed
    _, x_pub = keywrap.derive_recipient_keypair(seed)
    _, v2_pub = keywrap.derive_recipient_keypair_v2(seed)
    priv, pub = derive_signing_keypair(seed)
    assert x_pub.hex() == v["x25519_pub_hex"]
    assert hashlib.sha256(v2_pub[keywrap.KEY_LEN:]).hexdigest() == v["mlkem1024_pub_sha256"]
    assert priv.hex() == v["mldsa87_seed_hex"]
    assert pub.hex() == v["mldsa87_pub_hex"]
    assert hashlib.sha256(pub).hexdigest() == v["mldsa87_pub_sha256"]
    assert len(v["mldsa87_signatures"]) >= 2
    for s in v["mldsa87_signatures"]:
        sig, ctx = bytes.fromhex(s["signature_hex"]), bytes.fromhex(s["context_hex"])
        assert verify(pub, sig, MESSAGE, context=ctx) is True
        assert not verify(pub, sig, MESSAGE + b"x", context=ctx)
    assert {len(bytes.fromhex(s["context_hex"])) for s in v["mldsa87_signatures"]} >= {255}
    assert len(v["must_fail"]) >= 8
    for case in v["must_fail"]:
        assert case["expect"] == "reject"
        assert verify(pub, bytes.fromhex(case["signature_hex"]), bytes.fromhex(case["message_hex"]),
                      context=bytes.fromhex(case["context_hex"])) is False, case["reason"]


@pytest.mark.parametrize("v", VECTORS["vectors"], ids=lambda v: v["name"])
def test_keygen_is_fips204_final_not_just_pycas(v):
    """Independent of the library under test: in FIPS 204 (final) KeyGen_internal, rho = the first 32 bytes
    of SHAKE256(xi || k || l), k=8 l=7 for ML-DSA-87, and the public key starts with rho."""
    xi, pub = bytes.fromhex(v["mldsa87_seed_hex"]), bytes.fromhex(v["mldsa87_pub_hex"])
    assert pub[:32] == hashlib.shake_256(xi + b"\x08\x07").digest(128)[:32]


def test_mini_secret_recipe_is_the_documented_one():
    """The phrase -> mini secret step, checked without substrateinterface: substrate-bip39 is
    PBKDF2-HMAC-SHA512(password = ENTROPY, salt = "mnemonic", 2048)[:32]. The 24-word vector is the
    zero-entropy phrase (32 zero bytes); the 12-word one is substrate's public dev seed (Alice)."""
    by_name = {v["name"]: v for v in VECTORS["vectors"]}
    assert by_name["bip39-zero-entropy-24"]["phrase"] == PHRASE_24
    assert by_name["bip39-zero-entropy-24"]["mini_secret_hex"] == \
        hashlib.pbkdf2_hmac("sha512", bytes(32), b"mnemonic", 2048)[:32].hex()
    assert by_name["substrate-dev-phrase-12"]["mini_secret_hex"] == \
        "fac7959dbfe72f052e5a0c3c8d6530f202b02fd8f9f5ca3580ec8deb7797479e"
    assert "ENTROPY" in VECTORS["derivations"]["mini_secret"]["recipe"]
