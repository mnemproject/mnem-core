"""PQ plan F4: new grants are sealed v2 BY DEFAULT wherever the reader has published a hybrid enc_keys[] key.

Invented seeds only. A "hybrid reader" publishes its PQ-seed entry (design PD1, `pq_seed`): delivery prefers that label
since mnem-core 0.24.0 (N1), with the old own-seed label only as a transition fallback tier (N1c, `test_pq_seed.py`). The mutation set in the PR body (default flipped back to v1, scheme tag dropped, combiner
inputs dropped) fails these tests."""
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from mnem_core import keygrants
from mnem_core.keydelivery import KeyDeliveryError, deliver_key
from mnem_core.keywrap import (WRAP_SCHEME_V1, WRAP_SCHEME_V2, KeyUnwrapError, derive_recipient_keypair,
                               derive_recipient_keypair_v2, hybrid_enc_key_entry, unwrap_key_scheme, wrap_scheme_of)
from mnem_core.pq_seed import derive_pq_identity, pq_seed_enc_key_entry
from mnem_core.principal import _claim_msg, build_principal
from mnem_core.recipient_keys import bundle_from_pq_seed

BOOK = "e4104f18-dc82-51af-98ff-f7f4293eb5bf"
SEED = bytes(range(32))                # invented
ACCOUNT = b"\x11" * 32                 # an invented account public key (not SEED's), for the own-seed check


def _pq_pair(seed):
    """The PQ-seed bundle pair (private 96, public 1600): what a hybrid reader publishes since N1. Named apart from
    `keywrap.derive_recipient_keypair_v2` (the retired own-seed pair) so the two are never confused."""
    ident = derive_pq_identity(seed)
    return ident.private_bundle, ident.public_bundle


def _pq_entry(seed, *, enc_key_hex):
    """The PQ-seed `enc_keys[]` entry (not `keywrap.hybrid_enc_key_entry`, which builds the retired own-seed one)."""
    return pq_seed_enc_key_entry(seed, account_public=ACCOUNT, enc_key_hex=enc_key_hex)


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


def _hybrid_reader():
    priv, pub = _pq_pair(SEED)
    x_pub = pub[:32].hex()
    p, addr = _principal(x_pub, [_pq_entry(SEED, enc_key_hex=x_pub)])
    return p, addr, priv, bytes.fromhex(x_pub)


def _old_label_reader():
    """[transition] A reader that published only the retired own-seed entry (no PQ-seed entry): the one kind of
    hybrid reader that may still be sealed v1 (opt-out, seal error)."""
    seed = bytes(range(3, 35))
    priv, pub = derive_recipient_keypair_v2(seed)
    p, addr = _principal(pub[:32].hex(), [hybrid_enc_key_entry(seed, enc_key_hex=pub[:32].hex())])
    return p, addr, priv, pub[:32]


def _v1_reader():
    x_priv, x_pub = derive_recipient_keypair(bytes(range(1, 33)))
    p, addr = _principal(x_pub.hex())
    return p, addr, x_priv, x_pub


def test_reader_with_a_published_hybrid_key_gets_v2_by_default():
    p, addr, priv, x_pub = _hybrid_reader()
    key = os.urandom(32)
    g = deliver_key(BOOK, key, p, addr, verify=_verify)                 # no hybrid= argument: the default
    assert g["schemes"][x_pub.hex()] == WRAP_SCHEME_V2
    assert wrap_scheme_of(keygrants.grant_for(g, x_pub)) == WRAP_SCHEME_V2
    assert keygrants.unwrap_content_key(g, priv, x_pub) == key


def test_reader_without_a_published_key_gets_v1_and_no_scheme_label():
    p, addr, x_priv, x_pub = _v1_reader()
    key = os.urandom(32)
    g = deliver_key(BOOK, key, p, addr, verify=_verify)
    assert x_pub.hex() not in (g.get("schemes") or {})
    assert wrap_scheme_of(keygrants.grant_for(g, x_pub)) == WRAP_SCHEME_V1
    assert keygrants.unwrap_content_key(g, x_priv, x_pub) == key


def test_hybrid_false_is_the_explicit_opt_out_to_v1_only_without_a_pq_seed_entry():
    p, addr, priv, x_pub = _old_label_reader()
    g = deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify, hybrid=False)
    assert wrap_scheme_of(keygrants.grant_for(g, x_pub)) == WRAP_SCHEME_V1
    assert x_pub.hex() not in (g.get("schemes") or {})
    # fail closed (N1b): a reader with a PQ-seed entry is never sealed v1, even with v2 turned off
    p, addr, priv, x_pub = _hybrid_reader()
    with pytest.raises(KeyDeliveryError, match="never sealed v1"):
        deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify, hybrid=False)


def test_a_v1_blob_swapped_into_a_leaf_recorded_v2_is_refused():
    p, addr, priv, x_pub = _hybrid_reader()
    key = os.urandom(32)
    v2 = deliver_key(BOOK, key, p, addr, verify=_verify)
    v1 = keygrants.add_grant(keygrants.empty_grants(BOOK), key, x_pub)       # a v1 blob, built directly
    swapped = {**v2, "grants": {**v2["grants"], x_pub.hex(): v1["grants"][x_pub.hex()]}}   # scheme label stays v2
    assert swapped["schemes"][x_pub.hex()] == WRAP_SCHEME_V2
    with pytest.raises(KeyUnwrapError):
        keygrants.unwrap_content_key(swapped, priv, x_pub)


def test_a_v2_blob_swapped_into_a_leaf_recorded_v1_is_refused():
    p, addr, priv, x_pub = _hybrid_reader()
    key = os.urandom(32)
    v2 = deliver_key(BOOK, key, p, addr, verify=_verify)
    swapped = {**v2, "schemes": {}}                                     # label dropped: read as v1
    with pytest.raises(Exception):
        keygrants.unwrap_content_key(swapped, priv[:32], x_pub)


def test_a_published_hybrid_key_for_another_x25519_key_is_never_used():
    _, pub = _pq_pair(SEED)
    other_priv, other_pub = derive_recipient_keypair(bytes(range(2, 34)))
    p, addr = _principal(other_pub.hex(), [_pq_entry(SEED, enc_key_hex=pub[:32].hex())])
    with pytest.raises(KeyDeliveryError, match="no single PQ-seed key qualifies"):   # a PQ-seed entry that does not qualify: refused, never v1 (N1b)
        deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify)
    old_entry = _old_label_reader()[0]["enc_keys"][0]
    p, addr = _principal(other_pub.hex(), [old_entry])                       # an old-label one: ignored, v1
    g = deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify)
    assert wrap_scheme_of(keygrants.grant_for(g, other_pub)) == WRAP_SCHEME_V1


def test_the_reading_room_key_path_opens_a_default_v2_grant():
    """A reader holding the PQ seed reads with `bundle_from_pq_seed` (the 96-byte bundle from the PQ seed alone),
    then `unwrap_content_key`: the same objects the Room uses."""
    p, addr, priv, x_pub = _hybrid_reader()
    key = os.urandom(32)
    g = deliver_key(BOOK, key, p, addr, verify=_verify)
    room_priv = bundle_from_pq_seed(SEED)
    x_pub_priv = priv[:32]
    assert room_priv is not None and len(room_priv) == 96
    assert keygrants.unwrap_content_key(g, room_priv, x_pub) == key
    # a reader holding only the 32-byte v1 key (no words) cannot open it: it must never be published a hybrid key
    with pytest.raises(Exception):
        keygrants.unwrap_content_key(g, x_pub_priv, x_pub)


def test_the_recorded_scheme_is_the_frozen_literal_not_just_the_constant():
    p, addr, priv, x_pub = _hybrid_reader()
    g = deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify)
    assert g["schemes"][x_pub.hex()] == "x25519+ml-kem-1024/v2"        # written into published leaves: never renamed
    assert WRAP_SCHEME_V1 == "x25519/v1"


# ---- hardening (review of #29) ------------------------------------------------------------------------------

from mnem_core.keydelivery import deliverable_hybrid_key                       # noqa: E402
from mnem_core.keywrap import ENC_DERIVATION_MLKEM, ENC_KEY_SCHEME_HYBRID      # noqa: E402
from mnem_core.pq_seed import ENC_DERIVATION_PQ_SEED                            # noqa: E402


def _entry_with(x_pub_hex, mlkem_half: bytes, **extra):
    return {"scheme": ENC_KEY_SCHEME_HYBRID, "key": (bytes.fromhex(x_pub_hex) + mlkem_half).hex(),
            "derivation": ENC_DERIVATION_PQ_SEED, **extra}


def test_an_invalid_mlkem_half_is_refused_for_a_pq_seed_entry_and_v1_only_for_an_old_label():
    _, pub = _pq_pair(SEED)
    x_pub = pub[:32].hex()
    p, addr = _principal(x_pub, [_entry_with(x_pub, b"\xff" * 1568)])          # right X25519 half, junk ML-KEM half
    assert deliverable_hybrid_key(p, addr, verify=_verify) is not None          # passes the shape gate...
    with pytest.raises(KeyDeliveryError, match="v2 seal failed"):              # ...and is refused, never v1 (N1b)
        deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify)
    p, addr = _principal(x_pub, [_entry_with(x_pub, b"\xff" * 1568, derivation=ENC_DERIVATION_MLKEM)])
    g = deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify)             # [transition] old label: v1 saves it
    assert wrap_scheme_of(keygrants.grant_for(g, bytes.fromhex(x_pub))) == WRAP_SCHEME_V1
    assert x_pub not in (g.get("schemes") or {})


def test_a_writer_without_mlkem_refuses_a_pq_seed_reader_and_seals_v1_only_to_an_old_label_one(monkeypatch):
    def boom(*a, **k):
        raise ImportError("no ML-KEM in this build")
    monkeypatch.setattr(keygrants, "seal_key_to_v2", boom)
    p, addr, priv, x_pub = _hybrid_reader()
    existing = keygrants.empty_grants(BOOK)
    with pytest.raises(KeyDeliveryError, match="not sealed v1"):
        deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify, grants_yobj=existing)
    assert existing["grants"] == {}                                           # nothing written
    p, addr, priv, x_pub = _old_label_reader()
    g = deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify)
    assert wrap_scheme_of(keygrants.grant_for(g, x_pub)) == WRAP_SCHEME_V1


def test_deliverable_hybrid_key_pins_the_x25519_half_check():
    _, pub = _pq_pair(SEED)
    _, other_pub = derive_recipient_keypair(bytes(range(7, 39)))
    ok_p, ok_addr = _principal(pub[:32].hex(), [_pq_entry(SEED, enc_key_hex=pub[:32].hex())])
    assert deliverable_hybrid_key(ok_p, ok_addr, verify=_verify) == pub
    bad_p, bad_addr = _principal(other_pub.hex(), [_pq_entry(SEED, enc_key_hex=pub[:32].hex())])
    assert deliverable_hybrid_key(bad_p, bad_addr, verify=_verify) is None       # X25519 half != enc_key


@pytest.mark.parametrize("bad", [5, True, "x", {"a": 1}])
def test_a_non_list_enc_keys_is_none_not_a_crash(bad):
    _, pub = _pq_pair(SEED)
    p, addr = _principal(pub[:32].hex())
    p["enc_keys"] = bad
    assert deliverable_hybrid_key(p, addr, verify=_verify) is None


def test_an_entry_without_the_mnem_derivation_is_not_accepted():
    _, pub = _pq_pair(SEED)
    e = _pq_entry(SEED, enc_key_hex=pub[:32].hex())
    for mutated in ({**e, "derivation": "something-else"}, {k: v for k, v in e.items() if k != "derivation"}):
        p, addr = _principal(pub[:32].hex(), [mutated])
        assert deliverable_hybrid_key(p, addr, verify=_verify) is None
    # the retired own-seed label is the one other label delivery takes, as the transition fallback tier (N1c)
    p, addr = _principal(pub[:32].hex(), [{**e, "derivation": ENC_DERIVATION_MLKEM}])
    assert deliverable_hybrid_key(p, addr, verify=_verify) == pub


def test_two_different_hybrid_keys_for_one_x25519_half_are_none_and_refused():
    _, pub = _pq_pair(SEED)
    x_pub = pub[:32].hex()
    _, foreign = _pq_pair(bytes(range(9, 41)))
    stale = _entry_with(x_pub, foreign[32:])                                  # reader's X25519 + someone else's ML-KEM
    p, addr = _principal(x_pub, [_pq_entry(SEED, enc_key_hex=x_pub), stale])
    assert deliverable_hybrid_key(p, addr, verify=_verify) is None
    with pytest.raises(KeyDeliveryError, match="no single"):                  # PQ-seed reader: refused, never v1
        deliver_key(BOOK, os.urandom(32), p, addr, verify=_verify)
    dup, dupaddr = _principal(x_pub, [_pq_entry(SEED, enc_key_hex=x_pub)] * 2)   # same key twice is fine
    assert deliverable_hybrid_key(dup, dupaddr, verify=_verify) == pub
