"""Per-operator relay capability tokens — mint/verify contract."""
from mnem_core.relay_tokens import mint_operator_relay_token, verify_operator_relay_token

SECRET = "master-relay-secret"
OP = "5H6t7magUov7LwUUQgSgk7AEMA1KZa7nZ8ygxW3UpADurrVb"


def test_round_trip_no_expiry():
    tok = mint_operator_relay_token(SECRET, OP)
    assert tok.startswith("mnemop.")
    assert verify_operator_relay_token(tok, SECRET, now=1_000_000) == OP
    # a far-future now still verifies a non-expiring token
    assert verify_operator_relay_token(tok, SECRET, now=9_999_999_999) == OP


def test_expiry_enforced():
    tok = mint_operator_relay_token(SECRET, OP, ttl_seconds=100, issued_at=1000)
    assert verify_operator_relay_token(tok, SECRET, now=1099) == OP      # before expiry
    assert verify_operator_relay_token(tok, SECRET, now=1100) == OP      # exactly at expiry (not past)
    assert verify_operator_relay_token(tok, SECRET, now=1101) is None    # past expiry


def test_wrong_secret_rejected():
    tok = mint_operator_relay_token(SECRET, OP)
    assert verify_operator_relay_token(tok, "other-secret", now=1000) is None


def test_tampered_rejected():
    tok = mint_operator_relay_token(SECRET, OP)
    parts = tok.split(".")
    forged = ".".join([parts[0], "5EVIL", parts[2], parts[3]])   # swap the operator id, keep the sig
    assert verify_operator_relay_token(forged, SECRET, now=1000) is None


def test_denylist_rejected():
    tok = mint_operator_relay_token(SECRET, OP)
    assert verify_operator_relay_token(tok, SECRET, now=1000, denylist=[OP]) is None
    assert verify_operator_relay_token(tok, SECRET, now=1000, denylist=["5Someone-else"]) == OP


def test_non_ascii_signature_returns_none_not_raise():
    # the sig segment is attacker-controlled; a non-ASCII char must yield None (→ 401), never TypeError
    # (→ 500). Regression for the byte-compare fix.
    for bad in ("mnemop.op.0.é", "mnemop.op.0.Āabc", "mnemop.op.0.\U0001F600"):
        assert verify_operator_relay_token(bad, SECRET, now=1000) is None


def test_malformed_and_master_are_not_capabilities():
    # a raw (master) token is NOT a capability — verify returns None (the relay matches the master separately)
    assert verify_operator_relay_token(SECRET, SECRET, now=1000) is None
    for bad in ("", "mnemop.", "mnemop.a.b", "notaprefix.a.0.sig", "mnemop.op.notanint.sig"):
        assert verify_operator_relay_token(bad, SECRET, now=1000) is None


def test_bearer_prefix_tolerated_at_verify_via_caller_strip():
    # verify expects the bare token; the relay strips "Bearer " before calling. Confirm a bare token round-trips.
    tok = mint_operator_relay_token(SECRET, OP)
    assert verify_operator_relay_token(tok, SECRET, now=1000) == OP


def test_mint_rejects_bad_inputs():
    for args in [("", OP), (SECRET, ""), (SECRET, "has.dot")]:
        try:
            mint_operator_relay_token(*args)
            assert False, f"mint should reject {args!r}"
        except ValueError:
            pass
