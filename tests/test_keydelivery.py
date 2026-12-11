"""Verified key delivery — auto-seal a book key ONLY to a requester's on-chain-verified principal.

Proves the security property that lets us retire the manual paste: delivery round-trips (the recipient
unwraps the exact content key) WHEN the principal verifies and carries the requester's enc_key, and raises
(→ the caller defers) in every unsafe case. ed25519 for the principal co-signature (content-test
convention), X25519 for the actual seal target (keywrap).
"""
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from mnem_core.keydelivery import KeyDeliveryError, deliver_key, deliverable_enc_key
from mnem_core.keygrants import unwrap_content_key
from mnem_core.principal import _claim_msg, build_principal

BOOK = "e4104f18-dc82-51af-98ff-f7f4293eb5bf"


def _verify(addr, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr)).verify(bytes.fromhex(sig), msg)
        return True
    except Exception:
        return False


def _member(enc_key_hex=None):
    """A principal controlling one ed25519 address, optionally advertising an X25519 enc_key."""
    sk = Ed25519PrivateKey.generate()
    addr = sk.public_key().public_bytes_raw().hex()
    pid = f"principal-{addr[:8]}"
    sig = sk.sign(_claim_msg(pid)).hex()
    p = build_principal(pid, "person", {addr: sig}, algo="ed25519", enc_key=enc_key_hex)
    return p, addr


def _x25519():
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes_raw()
    return priv.private_bytes_raw(), pub


def test_deliver_round_trips_to_verified_principal():
    enc_priv, enc_pub = _x25519()
    principal, addr = _member(enc_key_hex=enc_pub.hex())
    content_key = os.urandom(32)

    grants = deliver_key(BOOK, content_key, principal, addr, verify=_verify)
    # the recipient recovers the EXACT content key with their enc-private
    assert unwrap_content_key(grants, enc_priv, enc_pub) == content_key


def test_deliver_extends_existing_grants_for_second_recipient():
    ep1, eb1 = _x25519(); p1, a1 = _member(eb1.hex())
    ep2, eb2 = _x25519(); p2, a2 = _member(eb2.hex())
    key = os.urandom(32)
    g = deliver_key(BOOK, key, p1, a1, verify=_verify)
    g = deliver_key(BOOK, key, p2, a2, verify=_verify, grants_yobj=g)
    assert unwrap_content_key(g, ep1, eb1) == key
    assert unwrap_content_key(g, ep2, eb2) == key
    assert len(g["grants"]) == 2


def test_defer_when_no_enc_key():
    principal, addr = _member(enc_key_hex=None)
    assert deliverable_enc_key(principal, addr, verify=_verify) is None
    try:
        deliver_key(BOOK, os.urandom(32), principal, addr, verify=_verify)
        assert False, "must raise when no enc_key"
    except KeyDeliveryError:
        pass


def test_defer_when_principal_does_not_verify():
    _, enc_pub = _x25519()
    principal, addr = _member(enc_pub.hex())
    principal["proof"][0]["signature"] = "00" * 64          # break the co-signature
    assert deliverable_enc_key(principal, addr, verify=_verify) is None
    try:
        deliver_key(BOOK, os.urandom(32), principal, addr, verify=_verify)
        assert False, "must raise when principal fails to verify"
    except KeyDeliveryError:
        pass


def test_defer_when_requester_not_a_verified_member():
    _, enc_pub = _x25519()
    principal, _addr = _member(enc_pub.hex())
    stranger = "de" * 32
    assert deliverable_enc_key(principal, stranger, verify=_verify) is None
    try:
        deliver_key(BOOK, os.urandom(32), principal, stranger, verify=_verify)
        assert False, "must raise when requester is not a verified address of the principal"
    except KeyDeliveryError:
        pass


def test_defer_when_no_principal():
    assert deliverable_enc_key(None, "addr", verify=_verify) is None


def test_grants_book_uuid_mismatch_rejected():
    ep, eb = _x25519(); principal, addr = _member(eb.hex())
    wrong = deliver_key("other-book-uuid", os.urandom(32), principal, addr, verify=_verify)
    try:
        deliver_key(BOOK, os.urandom(32), principal, addr, verify=_verify, grants_yobj=wrong)
        assert False, "must reject a grants yObj for a different book"
    except KeyDeliveryError:
        pass
