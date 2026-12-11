"""`content.drive_sign` — the envelope a writer's room signs for the drive, and the walls on its three bodies."""
from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mnem_core import drive_link as dl
from mnem_core import drive_sign as ds
from mnem_core import reqauth

KEY = Ed25519PrivateKey.generate()
PUB = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
NOW = 1_790_000_000
NONCE = "n" * 24
BODY = {"drive": "https://d.example", "book": "BK", "channel": 7, "mode": "upload", "path": "/u/a",
        "for": "a@example.org", "ttl_days": 30}


def _sign(message: bytes) -> str:
    return KEY.sign(message).hex()


def _verify(address, message, signature):
    try:
        Ed25519PublicKey.from_public_bytes(PUB).verify(bytes.fromhex(signature), message)
        return address == "ada1"
    except Exception:  # noqa: BLE001
        return False


def test_AN_ENVELOPE_VERIFIES_AND_BINDS_ITS_BOOK_SCOPE_AND_BODY():
    env = ds.signed_envelope("ada1", _sign, ds.MINT_SCOPE, dict(BODY), now=NOW, nonce=NONCE)
    tok, deleg, body = ds.credential(env)
    assert reqauth.verify_request(tok, deleg, chain_verify=_verify, now=NOW, max_age_s=ds.MAX_AGE_SECONDS) == "ada1"
    assert tok.book == "BK" and tok.kuri == ds.scoped(ds.MINT_SCOPE, body)
    assert tok.kuri != ds.scoped(ds.REVOKE_SCOPE, body) and tok.kuri != ds.scoped(ds.MINT_SCOPE, {**body, "path": "/x"})
    assert deleg.expiry == NOW + ds.DELEGATION_TTL_SECONDS
    assert ds.credential(ds.from_header(ds.to_header(env)))[2] == body


def test_THE_SCOPES_ARE_THIS_LANES_OWN():
    from mnem_core import residents_copy as rc
    assert not set(ds.SCOPES) & set(rc.SCOPES)
    assert all(s.startswith("mnembyte-link:") for s in ds.SCOPES)
    with pytest.raises(ValueError):
        ds.scoped(rc.ASSIGN_SCOPE, BODY)
    with pytest.raises(ValueError):
        ds.signed_envelope("ada1", _sign, "book:", dict(BODY), now=NOW, nonce=NONCE)


def test_A_JTI_IS_DERIVED_FROM_THE_SIGNER_AND_THE_NONCE():
    a = ds.jti_for("ada1", NONCE)
    assert a == ds.jti_for("ada1", NONCE) and len(a) == 22 and dl.link_path(a).endswith(f"/{a}.yobj")
    assert a != ds.jti_for("bob1", NONCE) and a != ds.jti_for("ada1", "m" * 24)
    with pytest.raises(ValueError):
        ds.jti_for("ada1", "short")


@pytest.mark.parametrize("env", [None, [], {}, {"token": {}, "delegation": {}}, "x"])
def test_A_MALFORMED_ENVELOPE_IS_REFUSED(env):
    with pytest.raises(ValueError):
        ds.credential(env)


def test_AN_ENVELOPE_CARRIES_NOTHING_BUT_ITS_THREE_PARTS():
    env = ds.signed_envelope("ada1", _sign, ds.MINT_SCOPE, dict(BODY), now=NOW, nonce=NONCE)
    with pytest.raises(ValueError):
        ds.credential({**env, "also": 1})
    with pytest.raises(ValueError):
        ds.credential({**env, "body": "text"})


@pytest.mark.parametrize("change", [
    {"mode": "site"}, {"mode": "delete"}, {"ttl_days": 7}, {"ttl_days": True}, {"channel": 0}, {"channel": "7"},
    {"channel": True}, {"book": ""}, {"drive": 5}, {"path": "/"}, {"path": "/.links/x"}, {"path": "/a/../b"},
    {"for": 5}, {"by": "x"}, {"issued_by_address": "eve1"},
])
def test_A_MINT_BODY_OUTSIDE_THE_WALL_IS_REFUSED(change):
    with pytest.raises(ValueError):
        ds.check_mint({**BODY, **change})


def test_A_MINT_BODY_NEEDS_EVERY_REQUIRED_FIELD():
    for k in ("drive", "book", "channel", "mode", "path", "for", "ttl_days"):
        with pytest.raises(ValueError):
            ds.check_mint({x: v for x, v in BODY.items() if x != k})
    assert ds.mint_body(drive="https://d.example", book="BK", channel=7, mode="read", path="/u", who="a",
                        ttl_days=1, reason="why")["reason"] == "why"


def test_LIST_AND_REVOKE_BODIES():
    assert ds.list_scope(ds.list_body(drive="d", book="BK", channel=7)) is None
    assert ds.list_scope(ds.list_body(drive="d", book="BK", channel=7, path="/a/b/")) == "/a/b"
    for bad in ({"path": "/.links"}, {"path": 3}, {"extra": 1}):
        with pytest.raises(ValueError):
            ds.check_list({"drive": "d", "book": "BK", "channel": 7, "path": "/", **bad})
    jti = ds.jti_for("ada1", NONCE)
    assert ds.revoke_body(drive="d", book="BK", channel=7, jti=jti, reason="r")["reason"] == "r"
    for bad in ({"jti": "../x"}, {"jti": 3}, {"reason": 3}, {"path": "/a"}):
        with pytest.raises(ValueError):
            ds.check_revoke({"drive": "d", "book": "BK", "channel": 7, "jti": jti, **bad})


def _link(**kw):
    args = dict(jti="j" * 22, mode="upload", book_uuid="BK", channel=7, path="/u", now=NOW, ttl_days=1,
                issued_for="a")
    args.update(kw)
    return dl.build_drive_link(**args)


def test_THE_RECORD_CARRIES_THE_VERIFIED_MAKER_AND_THE_VIEW_SHOWS_IT():
    rec = _link(issued_by=ds.ISSUED_BY, issued_by_address="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY")
    assert dl.public_view(rec)["issued_by_address"].startswith("5Grwva") and rec["issued_by"] == "room"
    assert "issued_by_address" not in _link()
    for bad in ("", "has space", "x" * 200, 5, "a\nb"):
        with pytest.raises(ValueError):
            _link(issued_by_address=bad)


def test_LIVE_AND_THE_HOURLY_COUNT():
    rec = _link(issued_by_address="ada1")
    assert ds.is_live(rec, now=NOW) and not ds.is_live(rec, now=NOW + 86400)
    assert not ds.is_live(dl.revoke(rec, now=NOW + 5), now=NOW + 6) and not ds.is_live({}, now=NOW)
    recs = [rec, _link(jti="k" * 22, issued_by_address="bob1"), _link(jti="m" * 22), {"issued_by_address": "ada1"}]
    assert ds.made_within(recs, "ada1", now=NOW + 10) == 1            # hers; an undated plant in her name is not
    assert ds.made_within(recs, "ada1", now=NOW + 3601) == 0
    assert ds.made_within([dl.revoke(rec, now=NOW + 5)], "ada1", now=NOW + 10) == 1     # revoking frees nothing
