"""K2: principal discovery — a self-signed multi-key identity where each address co-signs, so 'my books'
is the verified union. A forged membership claim can't pull in another user's books. Canonical shape =
yettagam `principal` 3.1.0 (`principal_kind` + `proof[]`; addresses referenced, not embedded)."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mnem_core.principal import (PRINCIPAL_YTYPE, _claim_msg, books_for_principal, build_principal,
                               verified_addresses, verify_principal)

PID = "principal-abc"


def _verify(addr, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr)).verify(bytes.fromhex(sig), msg)
        return True
    except Exception:
        return False


def _key():
    sk = Ed25519PrivateKey.generate()
    addr = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return addr, sk


def _cosign(*keys, principal_id=PID, principal_kind="person"):
    msg = _claim_msg(principal_id)
    return build_principal(principal_id, principal_kind,
                           {addr: sk.sign(msg).hex() for addr, sk in keys})


def test_a_fully_cosigned_principal_verifies():
    a, b = _key(), _key()
    p = _cosign(a, b)
    assert p["ytype"] == PRINCIPAL_YTYPE
    assert p["principal_kind"] == "person"
    assert verify_principal(p, verify=_verify)
    assert set(verified_addresses(p, verify=_verify)) == {a[0], b[0]}


def test_canonical_proof_item_shape():
    a = _key()
    p = _cosign(a)
    item = p["proof"][0]
    assert set(item) >= {"signed_by", "algo", "signature"}   # the schema-required proof fields
    assert item["signed_by"] == a[0] and item["algo"] == "ed25519"
    assert "keys" not in p                                    # addresses are NOT embedded (3.1.0)


def test_principal_kind_and_optional_facets():
    a = _key()
    msg = _claim_msg(PID)
    p = build_principal(PID, "org", {a[0]: a[1].sign(msg).hex()},
                        display_name="Acme", enc_key="aa" * 32)
    assert p["principal_kind"] == "org"
    assert p["display_name"] == "Acme" and p["enc_key"] == "aa" * 32
    # optional facets are omitted when not given
    bare = _cosign(a)
    assert "display_name" not in bare and "enc_key" not in bare


def test_key_class_defaults_and_overrides():
    addr, sk = _key()
    msg = _claim_msg(PID)
    sig = sk.sign(msg).hex()
    assert build_principal(PID, "person", {addr: sig})["proof"][0]["key_class"] == "control"
    assert build_principal(PID, "person", {addr: (sig, "operational")})["proof"][0]["key_class"] == "operational"


def test_a_forged_membership_claim_is_rejected():
    a = _key()
    victim_addr, _victim_sk = _key()          # the attacker claims the victim WITHOUT their key
    p = _cosign(a)
    p["proof"].append({"signed_by": victim_addr, "algo": "ed25519", "signature": "00" * 64})
    assert not verify_principal(p, verify=_verify)                        # the whole binding fails
    assert verified_addresses(p, verify=_verify) == [a[0]]               # only the genuine signer counts


def test_my_books_is_the_union_over_verified_addresses():
    a, b = _key(), _key()
    p = _cosign(a, b)
    catalog = {a[0]: [(1, "actant"), (2, "listener")], b[0]: [(2, "listener"), (3, "actant")]}
    books = books_for_principal(p, verify=_verify, books_for_address=lambda addr: catalog.get(addr, []))
    assert books == [(1, "actant"), (2, "listener"), (3, "actant")]      # union, deduped by channel


def test_a_forged_address_contributes_no_books():
    a = _key()
    intruder_addr, _ = _key()
    p = _cosign(a)
    p["proof"].append({"signed_by": intruder_addr, "algo": "ed25519", "signature": "00" * 64})
    catalog = {a[0]: [(1, "actant")], intruder_addr: [(9, "actant")]}     # book 9 must NOT appear
    books = books_for_principal(p, verify=_verify, books_for_address=lambda addr: catalog.get(addr, []))
    assert books == [(1, "actant")]


def test_empty_principal_does_not_verify():
    assert not verify_principal(
        {"ytype": PRINCIPAL_YTYPE, "principal_id": PID, "principal_kind": "person", "proof": []},
        verify=_verify)
