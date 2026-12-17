"""PQ-seed encryption keys (design PD1, build plan N1): derivation, the 96-byte bundle, the `enc_keys[]` entry with
its own-seed refusal, and `deliverable_hybrid_key` taking the PQ-seed label first and the old own-seed label only as a
transition fallback tier (N1c).

Every seed and phrase in this file is generated at run time (throwaway) or is the public vector material in
`contracts/pq-seed-identity-v1.json`. No real key, word list or secret."""
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from mnem_core import keygrants, pq_seed
from mnem_core.keydelivery import HYBRID_DELIVERY_TIERS, KeyDeliveryError, deliver_key, deliverable_hybrid_key
from mnem_core.keywrap import (ENC_DERIVATION_MLKEM, ENC_KEY_SCHEME_HYBRID, PRIV_V2_LEN, PUB_V2_LEN,
                               WRAP_SCHEME_V1, WRAP_SCHEME_V2, KeyUnwrapError, derive_recipient_keypair_v2,
                               hybrid_enc_key_entry, seal_key_to_v2, unwrap_key_v2, wrap_scheme_of)
from mnem_core.pq_seed import (ENC_DERIVATION_PQ_SEED, bundle_from_pq_seed, derive_pq_identity,
                               pq_seed_enc_key_entry)
from mnem_core.principal import _claim_msg, build_principal
from mnem_core.recipient_keys import bundle_from_pq_seed as rk_bundle_from_pq_seed

substrateinterface = pytest.importorskip("substrateinterface")
Keypair = substrateinterface.Keypair

BOOK = "e4104f18-dc82-51af-98ff-f7f4293eb5bf"
CONTRACTS = Path(__file__).resolve().parent.parent / "contracts"
VECTORS = json.loads((CONTRACTS / "pq-seed-identity-v1.json").read_text())

# Pinned literally (not only through the file), so a change to the code AND the file together still fails here.
FROZEN_LABEL = "hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1"
FROZEN_COUNTING_X25519_PUB = "550384fb22ecf6df1a7ef70384bc527cd82139a6862615f4cfac125a1882f065"
FROZEN_COUNTING_MLKEM_PUB_SHA256 = "6a4a6510db002a5c"   # prefix; the full value is in the vector file


# ---- helpers ---------------------------------------------------------------------------------------------------

def _verify(addr, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr)).verify(bytes.fromhex(sig), msg)
        return True
    except Exception:
        return False


def _principal(enc_key_hex, enc_keys=None):
    sk = Ed25519PrivateKey.generate()
    addr = sk.public_key().public_bytes_raw().hex()
    pid = f"principal-{addr[:8]}"
    return build_principal(pid, "person", {addr: sk.sign(_claim_msg(pid)).hex()}, algo="ed25519",
                           enc_key=enc_key_hex, enc_keys=enc_keys), addr


def _words24():
    return Keypair.generate_mnemonic(24)


def _account():
    """A throwaway account: (words, sr25519 public key)."""
    words = _words24()
    return words, bytes(Keypair.create_from_mnemonic(words).public_key)


def _pq_reader():
    """A throwaway identity that published its PQ-seed entry: (principal, addr, pq_seed, x25519 public)."""
    _, account_public = _account()
    seed = os.urandom(32)
    ident = derive_pq_identity(seed)
    entry = pq_seed_enc_key_entry(seed, account_public=account_public, enc_key_hex=ident.x25519_public.hex())
    p, addr = _principal(ident.x25519_public.hex(), [entry])
    return p, addr, seed, ident.x25519_public


def _hkdf_sha256(ikm, salt, info, length):
    """RFC 5869 by hand, independent of the library under test."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out, i = out + t, i + 1
    return out[:length]


# ---- the derivation ----------------------------------------------------------------------------------------------

def test_the_strings_are_the_frozen_literals():
    assert pq_seed.PQ_SEED_SALT == b"mnem/pq-seed"
    assert pq_seed.PQ_SEED_INFO_X25519 == b"mnem/pq-seed/enc-x25519/v1"
    assert pq_seed.PQ_SEED_INFO_MLKEM == b"mnem/pq-seed/enc-mlkem1024/v1"
    assert ENC_DERIVATION_PQ_SEED == FROZEN_LABEL
    assert ENC_DERIVATION_PQ_SEED != ENC_DERIVATION_MLKEM


def test_derivation_matches_an_independent_hkdf():
    seed = os.urandom(32)
    ident = derive_pq_identity(seed)
    x_raw = _hkdf_sha256(seed, b"mnem/pq-seed", b"mnem/pq-seed/enc-x25519/v1", 32)
    x_priv = X25519PrivateKey.from_private_bytes(x_raw)
    assert ident.x25519_private == x_priv.private_bytes_raw()
    assert ident.x25519_public == x_priv.public_key().public_bytes_raw()
    assert ident.mlkem_seed == _hkdf_sha256(seed, b"mnem/pq-seed", b"mnem/pq-seed/enc-mlkem1024/v1", 64)
    assert len(ident.mlkem_public) == 1568
    assert len(ident.private_bundle) == PRIV_V2_LEN and len(ident.public_bundle) == PUB_V2_LEN


def test_pq_seed_keys_are_not_the_own_seed_keys():
    """The same 32 bytes under the old identity strings give other keys: a PQ seed restored as an ordinary
    identity does not reproduce its encryption keys."""
    seed = os.urandom(32)
    ident = derive_pq_identity(seed)
    own_priv, own_pub = derive_recipient_keypair_v2(seed)
    assert ident.x25519_public != own_pub[:32]
    assert ident.mlkem_public != own_pub[32:]
    assert bundle_from_pq_seed(seed) != own_priv


def test_each_key_has_its_own_info(monkeypatch):
    seed = os.urandom(32)
    base = derive_pq_identity(seed)
    monkeypatch.setattr(pq_seed, "PQ_SEED_INFO_MLKEM", b"mnem/pq-seed/enc-mlkem1024/v2")
    m = derive_pq_identity(seed)
    assert m.x25519_public == base.x25519_public and m.x25519_private == base.x25519_private
    assert m.mlkem_public != base.mlkem_public and m.mlkem_seed != base.mlkem_seed
    monkeypatch.undo()
    monkeypatch.setattr(pq_seed, "PQ_SEED_INFO_X25519", b"mnem/pq-seed/enc-x25519/v2")
    x = derive_pq_identity(seed)
    assert x.mlkem_public == base.mlkem_public and x.mlkem_seed == base.mlkem_seed
    assert x.x25519_public != base.x25519_public


def test_words_and_their_mini_secret_give_the_same_identity():
    words = _words24()
    seed = pq_seed.pq_mini_secret(words)
    assert derive_pq_identity(words) == derive_pq_identity(seed)
    assert derive_pq_identity("  " + words.replace(" ", "\n  ") + "\t") == derive_pq_identity(seed)
    assert bundle_from_pq_seed(words) == bundle_from_pq_seed(seed) == rk_bundle_from_pq_seed(seed)


@pytest.mark.parametrize("bad", [32, None, [0] * 32, b"\x00" * 31, b"\x00" * 33, "two words"],
                         ids=["int", "none", "list", "short", "long", "not-24-words"])
def test_a_malformed_pq_seed_is_refused(bad):
    with pytest.raises((TypeError, ValueError)):
        derive_pq_identity(bad)


@pytest.mark.parametrize("zero", [bytes(32), bytearray(32), memoryview(bytes(32))], ids=["bytes", "bytearray", "view"])
def test_an_all_zero_mini_secret_is_refused(zero):
    with pytest.raises(ValueError, match="all zero"):
        pq_seed.pq_mini_secret(zero)
    with pytest.raises(ValueError, match="all zero"):
        derive_pq_identity(zero)
    with pytest.raises(ValueError, match="all zero"):
        pq_seed_enc_key_entry(zero, account_public=b"\x11" * 32)
    # one non-zero byte is a seed (the check is all-zero, not "low entropy"); the vectors' seeds all pass unchanged
    assert len(derive_pq_identity(bytes(31) + b"\x01").public_bundle) == PUB_V2_LEN
    for v in VECTORS["vectors"]:
        assert pq_seed.pq_mini_secret(bytes.fromhex(v["mini_secret_hex"])) == bytes.fromhex(v["mini_secret_hex"])


def test_a_twelve_word_phrase_is_not_a_pq_seed():
    with pytest.raises(ValueError):
        derive_pq_identity(Keypair.generate_mnemonic(12))


def test_repr_shows_no_private_material():
    ident = derive_pq_identity(os.urandom(32))
    r = repr(ident)
    assert ident.x25519_private.hex() not in r and ident.mlkem_seed.hex() not in r
    assert ident.x25519_public.hex() in r


# ---- a v2 grant sealed to a PQ-seed entry opens from the PQ seed alone ---------------------------------------------

def test_a_v2_grant_to_the_pq_seed_entry_opens_from_the_pq_seed_alone():
    p, addr, seed, x_pub = _pq_reader()
    key = os.urandom(32)
    g = deliver_key(BOOK, key, p, addr, verify=_verify)
    assert g["schemes"][x_pub.hex()] == WRAP_SCHEME_V2
    assert wrap_scheme_of(keygrants.grant_for(g, x_pub)) == WRAP_SCHEME_V2
    assert keygrants.unwrap_content_key(g, bundle_from_pq_seed(seed), x_pub) == key
    with pytest.raises(KeyUnwrapError):                                       # another PQ seed does not open it
        keygrants.unwrap_content_key(g, bundle_from_pq_seed(os.urandom(32)), x_pub)


def test_the_bundle_opens_a_direct_v2_seal_and_a_v1_grant_to_the_pq_enc_key():
    seed = os.urandom(32)
    ident = derive_pq_identity(seed)
    bundle = bundle_from_pq_seed(seed)
    secret = os.urandom(32)
    assert unwrap_key_v2(seal_key_to_v2(secret, ident.public_bundle, context=b"c"), bundle, context=b"c") == secret
    p, addr = _principal(ident.x25519_public.hex())                       # no entry yet: a v1 grant
    g = deliver_key(BOOK, secret, p, addr, verify=_verify)
    assert wrap_scheme_of(keygrants.grant_for(g, ident.x25519_public)) == WRAP_SCHEME_V1
    assert keygrants.unwrap_content_key(g, bundle, ident.x25519_public) == secret


def test_the_words_alone_open_the_grant():
    _, account_public = _account()
    words = _words24()
    ident = derive_pq_identity(words)
    entry = pq_seed_enc_key_entry(words, account_public=account_public, enc_key_hex=ident.x25519_public.hex())
    p, addr = _principal(ident.x25519_public.hex(), [entry])
    key = os.urandom(32)
    g = deliver_key(BOOK, key, p, addr, verify=_verify)
    assert keygrants.unwrap_content_key(g, bundle_from_pq_seed(words), ident.x25519_public) == key


# ---- the entry builder ----------------------------------------------------------------------------------------------

def test_the_entry_shape():
    seed = os.urandom(32)
    _, account_public = _account()
    ident = derive_pq_identity(seed)
    e = pq_seed_enc_key_entry(seed, account_public=account_public, added_at="2026-12-17T00:00:00Z")
    assert e == {"scheme": ENC_KEY_SCHEME_HYBRID, "key": ident.public_bundle.hex(),
                 "derivation": FROZEN_LABEL, "added_at": "2026-12-17T00:00:00Z"}
    assert bytes.fromhex(e["key"])[:32] == ident.x25519_public


def test_the_entry_refuses_the_accounts_own_seed_by_public_key():
    words, account_public = _account()
    own_seed = pq_seed.pq_mini_secret(words)
    forms = [words, words.replace(" ", "  "), "\n" + words.replace(" ", "\t") + "\n", own_seed,
             bytearray(own_seed), memoryview(own_seed)]
    for form in forms:
        with pytest.raises(ValueError, match="own seed"):
            pq_seed_enc_key_entry(form, account_public=account_public)
    # a different 24-word phrase is fine against the same account
    assert pq_seed_enc_key_entry(_words24(), account_public=account_public)["derivation"] == FROZEN_LABEL


def test_the_own_seed_check_is_by_key_not_by_text():
    """An account whose key is the PQ words' key is refused although no words were given for it."""
    words = _words24()
    public = bytes(Keypair.create_from_seed(pq_seed.pq_mini_secret(words).hex()).public_key)
    with pytest.raises(ValueError, match="own seed"):
        pq_seed_enc_key_entry(words, account_public=public)


@pytest.mark.parametrize("bad", [None, "11" * 32, b"\x11" * 31], ids=["none", "hex-str", "short"])
def test_the_entry_needs_the_account_public_key(bad):
    with pytest.raises((TypeError, ValueError)):
        pq_seed_enc_key_entry(os.urandom(32), account_public=bad)


def test_the_entry_refuses_an_enc_key_that_is_not_the_pq_x25519_key():
    seed = os.urandom(32)
    _, account_public = _account()
    with pytest.raises(ValueError, match="enc_key"):
        pq_seed_enc_key_entry(seed, account_public=account_public, enc_key_hex=os.urandom(32).hex())
    ident = derive_pq_identity(seed)
    assert pq_seed_enc_key_entry(seed, account_public=account_public,
                                 enc_key_hex=ident.x25519_public.hex().upper())["key"][:64] == \
        ident.x25519_public.hex()


# ---- delivery: PQ-seed label first, the old own-seed label as a transition tier (N1c) ----------------------------

def _old_reader():
    """A throwaway identity that published ONLY the old own-seed entry (before N1): (principal, addr, seed, own
    private bundle, own public bundle)."""
    seed = os.urandom(32)
    priv, pub = derive_recipient_keypair_v2(seed)
    p, addr = _principal(pub[:32].hex(), [hybrid_enc_key_entry(seed, enc_key_hex=pub[:32].hex())])
    return p, addr, seed, priv, pub


def test_the_tiers_are_the_pq_seed_label_then_the_old_label():
    assert HYBRID_DELIVERY_TIERS == (FROZEN_LABEL, "hkdf-sha256(sr25519-mini-secret)/mnem-enc-mlkem1024/v1")


def test_an_old_label_entry_alone_still_gets_a_v2_grant_that_the_own_seed_bundle_opens():
    """[transition] An identity that published only an own-seed entry keeps getting v2, not a silent drop to v1."""
    p, addr, seed, old_priv, old_pub = _old_reader()
    x_pub = old_pub[:32]
    assert p["enc_keys"][0]["derivation"] == ENC_DERIVATION_MLKEM
    assert deliverable_hybrid_key(p, addr, verify=_verify) == old_pub
    key = os.urandom(32)
    g = deliver_key(BOOK, key, p, addr, verify=_verify)
    assert g["schemes"][x_pub.hex()] == WRAP_SCHEME_V2
    assert wrap_scheme_of(keygrants.grant_for(g, x_pub)) == WRAP_SCHEME_V2
    assert keygrants.unwrap_content_key(g, old_priv, x_pub) == key           # the retired bundle opens it
    with pytest.raises(KeyUnwrapError):                                       # the X25519 half alone does not
        keygrants.unwrap_content_key(g, old_priv[:32] + os.urandom(64), x_pub)


def test_with_both_labels_the_pq_seed_entry_wins():
    """Both entries qualify (same X25519 half = enc_key): the grant goes to the PQ-seed key, so the PQ-seed bundle
    opens it and a bundle holding the old entry's ML-KEM key does not."""
    p, addr, seed, x_pub = _pq_reader()
    pq_entry = p["enc_keys"][0]
    own_seed = os.urandom(32)
    own_priv, own_pub = derive_recipient_keypair_v2(own_seed)
    old = {"scheme": ENC_KEY_SCHEME_HYBRID, "key": (x_pub + own_pub[32:]).hex(), "derivation": ENC_DERIVATION_MLKEM}
    pq_priv = bundle_from_pq_seed(seed)
    old_bundle = pq_priv[:32] + own_priv[32:]           # the reader's X25519 private + the old entry's ML-KEM seed
    for order in ([old, pq_entry], [pq_entry, old]):
        p2, addr2 = _principal(x_pub.hex(), order)
        assert deliverable_hybrid_key(p2, addr2, verify=_verify) == bytes.fromhex(pq_entry["key"])
        key = os.urandom(32)
        g = deliver_key(BOOK, key, p2, addr2, verify=_verify)
        assert g["schemes"][x_pub.hex()] == WRAP_SCHEME_V2
        assert keygrants.unwrap_content_key(g, pq_priv, x_pub) == key
        for wrong in (old_bundle, own_priv):
            with pytest.raises(KeyUnwrapError):
                keygrants.unwrap_content_key(g, wrong, x_pub)


def test_two_distinct_pq_seed_entries_never_fall_to_the_old_entry():
    """An ambiguous winning tier gives no key; it never hands the decision to a lower tier. Delivery to such a
    reader is refused (it carries a PQ-seed entry: never v1, N1b)."""
    p, addr, seed, x_pub = _pq_reader()
    pq_entry = p["enc_keys"][0]
    second = {**pq_entry, "key": (x_pub + derive_pq_identity(os.urandom(32)).mlkem_public).hex()}
    _, own_pub = derive_recipient_keypair_v2(os.urandom(32))
    old = {"scheme": ENC_KEY_SCHEME_HYBRID, "key": (x_pub + own_pub[32:]).hex(), "derivation": ENC_DERIVATION_MLKEM}
    p2, addr2 = _principal(x_pub.hex(), [old, pq_entry, second])
    assert deliverable_hybrid_key(p2, addr2, verify=_verify) is None
    with pytest.raises(KeyDeliveryError, match="no single PQ-seed key qualifies"):
        deliver_key(BOOK, os.urandom(32), p2, addr2, verify=_verify)


def test_two_distinct_old_label_entries_and_no_pq_entry_fall_back_to_v1():
    p, addr, seed, old_priv, old_pub = _old_reader()
    old = p["enc_keys"][0]
    foreign = derive_pq_identity(os.urandom(32)).mlkem_public
    second = {**old, "key": (old_pub[:32] + foreign).hex()}
    p2, addr2 = _principal(old_pub[:32].hex(), [old, second])
    assert deliverable_hybrid_key(p2, addr2, verify=_verify) is None
    g = deliver_key(BOOK, os.urandom(32), p2, addr2, verify=_verify)
    assert wrap_scheme_of(keygrants.grant_for(g, old_pub[:32])) == WRAP_SCHEME_V1
    p3, addr3 = _principal(old_pub[:32].hex(), [old, dict(old)])               # the same key twice is one key
    assert deliverable_hybrid_key(p3, addr3, verify=_verify) == old_pub


def test_an_old_label_entry_whose_x25519_half_is_not_enc_key_is_not_a_candidate():
    p, addr, seed, old_priv, old_pub = _old_reader()
    other = derive_pq_identity(os.urandom(32)).x25519_public
    p2, addr2 = _principal(other.hex(), p["enc_keys"])                       # enc_key moved, the old entry did not
    assert deliverable_hybrid_key(p2, addr2, verify=_verify) is None
    g = deliver_key(BOOK, os.urandom(32), p2, addr2, verify=_verify)
    assert wrap_scheme_of(keygrants.grant_for(g, other)) == WRAP_SCHEME_V1
    # and the usual move: enc_key is now the PQ-seed key, the stale old entry beside the new PQ entry plays no part
    pq_p, _, _, x_pub = _pq_reader()
    p3, addr3 = _principal(x_pub.hex(), p["enc_keys"] + pq_p["enc_keys"])
    assert deliverable_hybrid_key(p3, addr3, verify=_verify) == bytes.fromhex(pq_p["enc_keys"][0]["key"])


def test_a_pq_entry_that_does_not_qualify_leaves_the_old_tier_in_play():
    """Only QUALIFYING entries make a tier non-empty: a PQ-seed entry for another X25519 key does not block the old
    entry that matches enc_key."""
    p, addr, seed, old_priv, old_pub = _old_reader()
    stray = pq_seed_enc_key_entry(os.urandom(32), account_public=_account()[1])   # its X25519 half != enc_key
    p2, addr2 = _principal(old_pub[:32].hex(), [stray] + p["enc_keys"])
    assert deliverable_hybrid_key(p2, addr2, verify=_verify) == old_pub


_HOSTILE = [None, 5, "x", [], {"scheme": ENC_KEY_SCHEME_HYBRID}, {"derivation": None},
            {"scheme": ENC_KEY_SCHEME_HYBRID, "key": None}, {"scheme": ENC_KEY_SCHEME_HYBRID, "key": 12345},
            {"scheme": ENC_KEY_SCHEME_HYBRID, "key": "zz" * 1600}, {"scheme": ENC_KEY_SCHEME_HYBRID, "key": "abc"},
            {"scheme": ENC_KEY_SCHEME_HYBRID, "key": ["00"] * 1600}, {"scheme": ENC_KEY_SCHEME_HYBRID, "key": "00" * 1599},
            {"scheme": ENC_KEY_SCHEME_HYBRID, "key": {"a": 1}}, {"scheme": ["x"], "derivation": {"a": 1}},
            {"scheme": ENC_KEY_SCHEME_HYBRID, "key": "00" * 1600, "derivation": ["list"]}]


@pytest.mark.parametrize("label", [FROZEN_LABEL, "hkdf-sha256(sr25519-mini-secret)/mnem-enc-mlkem1024/v1"],
                         ids=["pq-seed", "old"])
def test_hostile_entries_never_raise(label):
    p, addr, seed, old_priv, old_pub = _old_reader()
    hostile = [e if not isinstance(e, dict) else {**e, "derivation": e.get("derivation", label)} for e in _HOSTILE]
    p2, addr2 = _principal(old_pub[:32].hex())
    p2["enc_keys"] = hostile                         # set after building: a principal read off chain is not checked
    assert deliverable_hybrid_key(p2, addr2, verify=_verify) is None
    if label == FROZEN_LABEL:                        # a PQ-seed-labelled entry, even a junk one: refused, never v1
        with pytest.raises(KeyDeliveryError, match="no single PQ-seed key qualifies"):
            deliver_key(BOOK, os.urandom(32), p2, addr2, verify=_verify)
    else:
        g = deliver_key(BOOK, os.urandom(32), p2, addr2, verify=_verify)
        assert wrap_scheme_of(keygrants.grant_for(g, old_pub[:32])) == WRAP_SCHEME_V1
    p3, addr3 = _principal(old_pub[:32].hex())
    p3["enc_keys"] = hostile + p["enc_keys"] + hostile                          # junk around a good old entry
    assert deliverable_hybrid_key(p3, addr3, verify=_verify) == old_pub
    for bad_enc_key in (5, ["x"], {"a": 1}):                                  # a non-string enc_key: None, no raise
        p3["enc_key"] = bad_enc_key
        assert deliverable_hybrid_key(p3, addr3, verify=_verify) is None


def test_two_distinct_qualifying_entries_give_no_key_and_are_refused():
    p, addr, seed, x_pub = _pq_reader()
    pq_entry = p["enc_keys"][0]
    foreign = derive_pq_identity(os.urandom(32)).mlkem_public
    second = {**pq_entry, "key": (x_pub + foreign).hex()}                      # same label, another ML-KEM half
    p2, addr2 = _principal(x_pub.hex(), [pq_entry, second])
    assert deliverable_hybrid_key(p2, addr2, verify=_verify) is None
    with pytest.raises(KeyDeliveryError, match="no single PQ-seed key qualifies"):
        deliver_key(BOOK, os.urandom(32), p2, addr2, verify=_verify)
    p3, addr3 = _principal(x_pub.hex(), [pq_entry, dict(pq_entry)])           # the same key twice is one key
    assert deliverable_hybrid_key(p3, addr3, verify=_verify) == bytes.fromhex(pq_entry["key"])


def test_an_entry_whose_x25519_half_is_not_enc_key_is_refused():
    p, addr, seed, x_pub = _pq_reader()
    other = derive_pq_identity(os.urandom(32)).x25519_public
    p2, addr2 = _principal(other.hex(), p["enc_keys"])                        # enc_key moved, entry did not
    assert deliverable_hybrid_key(p2, addr2, verify=_verify) is None
    with pytest.raises(KeyDeliveryError, match="no single PQ-seed key qualifies"):
        deliver_key(BOOK, os.urandom(32), p2, addr2, verify=_verify)


def test_the_retired_own_seed_key_still_opens_old_content():
    """Old content stays readable: a v2 grant made to an old own-seed key (before N1) opens with the own-seed bundle."""
    seed = os.urandom(32)
    old_priv, old_pub = derive_recipient_keypair_v2(seed)
    g = keygrants.add_grant(keygrants.empty_grants(BOOK), key := os.urandom(32), old_pub[:32], hybrid_public=old_pub)
    assert keygrants.unwrap_content_key(g, old_priv, old_pub[:32]) == key
    with pytest.raises(KeyUnwrapError):                                       # and the PQ-seed bundle does not
        keygrants.unwrap_content_key(g, bundle_from_pq_seed(seed), old_pub[:32])


# ---- the frozen vectors ---------------------------------------------------------------------------------------------

def _generator():
    spec = importlib.util.spec_from_file_location("make_pq_seed_identity_v1", CONTRACTS / "make_pq_seed_identity_v1.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_vector_file_is_frozen():
    """Regenerating gives byte-for-byte the committed file: any change to the derivation, label or entry fails."""
    assert _generator().build() == VECTORS


def test_the_vector_header():
    assert (VECTORS["format"], VECTORS["version"]) == ("mnem-core/pq-seed-identity", 1)
    assert VECTORS["entry_label"] == FROZEN_LABEL
    assert VECTORS["derivations"]["x25519"] == {"salt": "mnem/pq-seed", "info": "mnem/pq-seed/enc-x25519/v1",
                                               "length": 32}
    assert VECTORS["derivations"]["mlkem1024"]["info"] == "mnem/pq-seed/enc-mlkem1024/v1"
    assert [v["name"] for v in VECTORS["vectors"]] == ["counting-seed", "repeated-a5-seed", "bip39-zero-entropy-24"]
    counting = VECTORS["vectors"][0]
    assert counting["mini_secret_hex"] == bytes(range(32)).hex()
    assert counting["x25519_pub_hex"] == FROZEN_COUNTING_X25519_PUB
    assert counting["mlkem1024_pub_sha256"].startswith(FROZEN_COUNTING_MLKEM_PUB_SHA256)


@pytest.mark.parametrize("v", VECTORS["vectors"], ids=lambda v: v["name"])
def test_vectors_match(v):
    seed = bytes.fromhex(v["mini_secret_hex"])
    if "phrase" in v:
        assert pq_seed.pq_mini_secret(v["phrase"]) == seed
    ident = derive_pq_identity(seed)
    sha = lambda b: hashlib.sha256(b).hexdigest()                              # noqa: E731
    assert ident.x25519_public.hex() == v["x25519_pub_hex"]
    assert sha(ident.mlkem_public) == v["mlkem1024_pub_sha256"]
    assert sha(bundle_from_pq_seed(seed)) == v["private_bundle_sha256"]
    assert sha(ident.public_bundle) == v["public_bundle_sha256"]
    assert bytes(Keypair.create_from_seed(seed.hex()).public_key).hex() == v["sr25519_public_hex"]
    _, own = derive_recipient_keypair_v2(seed)
    assert own[:32].hex() == v["not_own_seed_x25519_pub_hex"] != v["x25519_pub_hex"]
    assert sha(own[32:]) == v["not_own_seed_mlkem1024_pub_sha256"] != v["mlkem1024_pub_sha256"]
    entry = pq_seed_enc_key_entry(seed, account_public=bytes.fromhex(VECTORS["account_public_hex"]),
                                  enc_key_hex=v["x25519_pub_hex"])
    assert entry == v["entry"]
    assert entry["derivation"] == FROZEN_LABEL and sha(bytes.fromhex(entry["key"])) == v["public_bundle_sha256"]
    # the vector's own account is refused for the vector's own seed
    with pytest.raises(ValueError, match="own seed"):
        pq_seed_enc_key_entry(seed, account_public=bytes.fromhex(v["sr25519_public_hex"]))
