"""join_request / join_response (Packet 1 / Packet 2) — the pre-identity onboarding handshake yTypes.

Proves: both packets validate against the REAL resolved (base ⊕ type) schema via the standalone resolver
(no book — the keyless intake's path); Packet 1's self-signature round-trips and catches tampering; closed
vocabularies are enforced at build; the deterministic uuid supersedes on retry. Crypto is ed25519 (the
content-test convention), injected as `verify` exactly like principal.py.
"""
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from mnem_core.joinpackets import (JOIN_REQUEST_STATUSES, JOIN_RESPONSE_STATUSES, build_join_request,
                                 build_join_response, join_claim_msg, principal_from_join_request,
                                 sign_join_request, standalone_resolver, verify_join_request)
from mnem_core.principal import _claim_msg, verified_addresses, verify_principal
from mnem_core.schema import validate_yobj

DEP = "example-archives-testnet"


def _verify(addr, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr)).verify(bytes.fromhex(sig), msg)
        return True
    except Exception:
        return False


def _key():
    sk = Ed25519PrivateKey.generate()
    return sk.public_key().public_bytes_raw().hex(), sk


def _signed_p1(deployment=DEP, enc="aa" * 32, created="2026-07-05T10:00:00Z", profile=None):
    addr, sk = _key()
    p1 = build_join_request(deployment, addr, enc, created_at=created, profile=profile)
    sign_join_request(p1, lambda m: sk.sign(m).hex())
    return p1, addr, sk


# ---- Packet 1 -------------------------------------------------------------------------------------

def test_packet1_validates_standalone():
    p1, _, _ = _signed_p1(profile={"full_name": "Test Joiner", "role": "member"})
    validate_yobj(p1, strict=True, require_schema=True, load=standalone_resolver())  # no book needed


def test_packet1_self_signature_round_trips():
    p1, _, _ = _signed_p1()
    assert verify_join_request(p1, verify=_verify)


def test_packet1_tamper_breaks_signature():
    p1, _, _ = _signed_p1()
    for field, val in (("enc_key", "bb" * 32), ("deployment", "other"), ("address", "de" * 32),
                       ("created_at", "2026-07-06T00:00:00Z")):
        assert not verify_join_request({**p1, field: val}, verify=_verify), f"{field} tamper must break sig"


def test_packet1_unsigned_is_rejected():
    addr, _ = _key()
    p1 = build_join_request(DEP, addr, "cc" * 32, created_at="2026-07-05T10:00:00Z")
    assert p1["self_signature"] == "" and p1["principal_signature"] == ""
    assert not verify_join_request(p1, verify=_verify)


def test_packet1_missing_principal_signature_rejected_at_door():
    # a packet with a valid self_signature but NO principal_signature (an old client) is rejected —
    # principal_signature is REQUIRED, verified alongside self_signature (the clean-break enforcement).
    p1, _, _ = _signed_p1()
    assert verify_join_request(p1, verify=_verify)                       # fully signed passes
    assert not verify_join_request({**p1, "principal_signature": ""}, verify=_verify)
    assert not verify_join_request({**p1, "principal_signature": "00" * 64}, verify=_verify)


def test_packet1_status_forced_vocab():
    addr, _ = _key()
    for bad in ("done", "approved", "granted"):
        try:
            build_join_request(DEP, addr, "cc" * 32, created_at="2026-07-05T10:00:00Z", status=bad)
            assert False, f"status {bad!r} must be rejected"
        except ValueError:
            pass
    assert "pending" in JOIN_REQUEST_STATUSES


def test_packet1_requires_core_fields():
    for kwargs in ({"deployment": "", "address": "a", "enc_key": "b"},
                   {"deployment": "d", "address": "", "enc_key": "b"},
                   {"deployment": "d", "address": "a", "enc_key": ""}):
        try:
            build_join_request(created_at="2026-07-05T10:00:00Z", **kwargs)
            assert False, "missing core field must raise"
        except ValueError:
            pass


def test_packet1_deterministic_uuid_supersedes():
    addr, _ = _key()
    a = build_join_request(DEP, addr, "aa" * 32, created_at="2026-07-05T10:00:00Z")
    b = build_join_request(DEP, addr, "dd" * 32, created_at="2026-07-05T11:30:00Z")  # later, diff enc
    assert a["uuid"] == b["uuid"], "same (deployment, address) → same leaf (retry supersedes)"
    c = build_join_request("other-deployment", addr, "aa" * 32, created_at="2026-07-05T10:00:00Z")
    assert c["uuid"] != a["uuid"], "different deployment → distinct packet"


def test_claim_msg_binds_all_identity_facts():
    m = join_claim_msg(DEP, "addr1", "enc1", "2026-07-05T10:00:00Z")
    assert m != join_claim_msg("other", "addr1", "enc1", "2026-07-05T10:00:00Z")
    assert m != join_claim_msg(DEP, "addr2", "enc1", "2026-07-05T10:00:00Z")
    assert m != join_claim_msg(DEP, "addr1", "enc2", "2026-07-05T10:00:00Z")


# ---- Packet 1 → principal at seat time (two-step onboarding) --------------------------------------

def test_sign_fills_both_signatures():
    p1, addr, sk = _signed_p1()
    assert p1["self_signature"] and p1["principal_signature"], "sign_join_request fills both"
    # the principal_signature is over principal._claim_msg(address), a DIFFERENT message than the packet's
    assert p1["principal_signature"] != p1["self_signature"]
    assert _verify(addr, _claim_msg(addr), p1["principal_signature"])


def test_principal_from_join_request_builds_verified_principal():
    p1, addr, _ = _signed_p1(profile={"full_name": "Test Joiner", "role": "streamer"})
    principal = principal_from_join_request(p1, verify=_verify)
    assert principal is not None
    assert principal["principal_id"] == addr
    assert principal["enc_key"] == p1["enc_key"]           # the packet's already-verified enc_key
    assert principal["profile"]["full_name"] == "Test Joiner"
    assert verify_principal(principal, verify=_verify)      # the built record self-verifies
    assert addr in verified_addresses(principal, verify=_verify)


def test_principal_from_join_request_none_without_signature():
    # legacy client / old packet: no principal_signature → None → caller falls back to hand-seed
    addr, _ = _key()
    p1 = build_join_request(DEP, addr, "cc" * 32, created_at="2026-07-05T10:00:00Z")
    assert p1["principal_signature"] == ""
    assert principal_from_join_request(p1, verify=_verify) is None


def test_principal_from_join_request_rejects_forged_signature():
    p1, _, _ = _signed_p1()
    # a signature that doesn't check out under `address` must not yield a principal
    assert principal_from_join_request({**p1, "principal_signature": "00" * 64}, verify=_verify) is None
    # nor may a swapped address ride the original signature (proof would not verify)
    other, _ = _key()
    assert principal_from_join_request({**p1, "address": other}, verify=_verify) is None


def test_principal_from_join_request_rejects_tampered_enc_key():
    # principal_signature covers only mnem-principal:{address} — NOT enc_key. So a swapped enc_key leaves
    # principal_signature valid but breaks self_signature (which binds enc_key). The helper must verify the
    # WHOLE packet and refuse, else key-delivery would seal future book keys to an attacker-swapped enc_key.
    p1, addr, _ = _signed_p1(enc="aa" * 32)
    tampered = {**p1, "enc_key": "bb" * 32}
    assert _verify(addr, _claim_msg(addr), tampered["principal_signature"]), "principal_signature still valid"
    assert not verify_join_request(tampered, verify=_verify), "self_signature must break on enc_key swap"
    assert principal_from_join_request(tampered, verify=_verify) is None


def test_principal_from_join_request_incomplete_packet_is_none():
    # a hand-built packet missing self_signature can't verify the enc_key binding → no principal
    p1, _, _ = _signed_p1()
    assert principal_from_join_request({**p1, "self_signature": ""}, verify=_verify) is None


def test_packet1_with_principal_signature_validates_standalone():
    p1, _, _ = _signed_p1(profile={"full_name": "Test Joiner"})
    validate_yobj(p1, strict=True, require_schema=True, load=standalone_resolver())  # field is schema-legal


# ---- Packet 2 -------------------------------------------------------------------------------------

def test_packet2_accepted_validates():
    p1, _, _ = _signed_p1()
    p2 = build_join_response(p1["uuid"], DEP, status="accepted", created_at="2026-07-05T10:05:00Z",
                             rpc="wss://rpc-testnet.example.net", genesis="0x42ab",
                             media="https://media-testnet.example.net", channels=[6], principal_channel=6,
                             keyring=[{"bookUUID": "u", "channel": 6, "sealed_key_b64": "x", "sha256": "y"}],
                             first_acts=["set_principal_channel(6)", "seed principal yObj"])
    validate_yobj(p2, strict=True, require_schema=True, load=standalone_resolver())
    assert p2["request_uuid"] == p1["uuid"]


def test_packet2_carries_relay_url_and_content_index():
    """Packet 2 is the operator's ENDPOINT BOOTSTRAP (the whoami is sealed) — it must carry relay_url
    (the operator's write/anchor path) + content_index (reads) alongside rpc/media, and validate."""
    p1, _, _ = _signed_p1()
    p2 = build_join_response(p1["uuid"], DEP, status="accepted", created_at="2026-07-05T10:05:00Z",
                             rpc="ws://10.0.0.3:9944", genesis="0x42ab",
                             media="https://media.example", channels=[6], principal_channel=6,
                             keyring=[{"bookUUID": "u", "channel": 6, "sealed_key_b64": "x", "sha256": "y"}],
                             first_acts=["set_principal_channel(6)"],
                             relay_url="https://chain-relay.example", content_index="https://index.example")
    validate_yobj(p2, strict=True, require_schema=True, load=standalone_resolver())
    assert p2["relay_url"] == "https://chain-relay.example"
    assert p2["content_index"] == "https://index.example"


def test_packet2_carries_relay_token():
    """The operator's per-operator relay capability token rides in Packet 2 (bootstrap) and validates."""
    p2 = build_join_response("req-tok", DEP, status="accepted", created_at="2026-07-05T10:05:00Z",
                             rpc="ws://n:9944", genesis="0x1", media="https://m", channels=[1],
                             principal_channel=1, keyring=[], first_acts=[],
                             relay_url="https://chain-relay.example",
                             relay_token="mnemop.5Op.0.sig")
    validate_yobj(p2, strict=True, require_schema=True, load=standalone_resolver())
    assert p2["relay_token"] == "mnemop.5Op.0.sig"


def test_packet2_omits_endpoints_when_unset():
    """Backward-compat: unset relay_url/content_index/relay_token are omitted, not emitted empty."""
    p2 = build_join_response("req-x", DEP, status="accepted", created_at="2026-07-05T10:05:00Z",
                             rpc="ws://n:9944", genesis="0x1", media="https://m", channels=[1],
                             principal_channel=1, keyring=[], first_acts=[])
    assert "relay_url" not in p2 and "content_index" not in p2 and "relay_token" not in p2


def test_packet2_rejected_and_needs_info_validate():
    p1, _, _ = _signed_p1()
    for status, reason in (("rejected", "unrecognized referral"), ("needs_info", "confirm your org")):
        p2 = build_join_response(p1["uuid"], DEP, status=status, created_at="2026-07-05T10:06:00Z",
                                 reason=reason)
        validate_yobj(p2, strict=True, require_schema=True, load=standalone_resolver())
        assert p2["reason"] == reason


def test_packet2_status_vocab_enforced():
    for bad in ("pending", "in_progress", "done"):
        try:
            build_join_response("u", DEP, status=bad, created_at="2026-07-05T10:06:00Z")
            assert False, f"response status {bad!r} must be rejected"
        except ValueError:
            pass
    assert set(JOIN_RESPONSE_STATUSES) == {"accepted", "rejected", "needs_info"}


def test_packet2_deterministic_uuid_supersedes():
    a = build_join_response("req-1", DEP, status="needs_info", created_at="2026-07-05T10:06:00Z")
    b = build_join_response("req-1", DEP, status="accepted", created_at="2026-07-05T12:00:00Z")
    assert a["uuid"] == b["uuid"], "same (deployment, request_uuid) → answer supersedes in place"


def test_build_whoami_carries_relay_url_and_marks_rpc_internal():
    """join_accept's whoami builder emits the PUBLIC relay_url (operator's anchor path) alongside the
    (internal) rpc, and the result validates against the whoami schema."""
    from mnem_core.joinpackets import build_whoami
    common = dict(principal_book_uuid="b-uuid", principal_channel=7, enc_public_hex="ab" * 32,
                  custodian_address="5Cust", custodian_index_url="https://index.example",
                  custodian_principal_book="cust-pb", custodian_request_book="cust-rb",
                  custodian_request_channel=2, deployment_name="dep", genesis="0xabc",
                  rpc="ws://10.0.0.3:9944", media="https://media.example",
                  content_index="https://index.example", updated_at="2026-01-01T00:00:00Z")
    w = build_whoami("5Op", relay_url="https://chain-relay.example", **common)
    assert w["deployment"]["relay_url"] == "https://chain-relay.example"
    assert w["deployment"]["rpc"] == "ws://10.0.0.3:9944"        # internal, still carried
    validate_yobj(w, strict=True, require_schema=True)

    # omitted (not empty) when not supplied — old-shape whoami still validates
    w2 = build_whoami("5Op", **common)
    assert "relay_url" not in w2["deployment"]
    assert "relay_token" not in w2["deployment"]
    validate_yobj(w2, strict=True, require_schema=True)


def test_build_whoami_carries_relay_token_in_deployment():
    """The operator's per-operator relay token is sealed in the whoami deployment block (durable home)."""
    from mnem_core.joinpackets import build_whoami
    common = dict(principal_book_uuid="b-uuid", principal_channel=7, enc_public_hex="ab" * 32,
                  custodian_address="5Cust", custodian_index_url="https://index.example",
                  custodian_principal_book="cust-pb", custodian_request_book="cust-rb",
                  custodian_request_channel=2, deployment_name="dep", genesis="0xabc",
                  rpc="ws://10.0.0.3:9944", media="https://media.example",
                  content_index="https://index.example", updated_at="2026-01-01T00:00:00Z")
    w = build_whoami("5Op", relay_url="https://chain-relay.example",
                     relay_token="mnemop.5Op.0.sig", **common)
    assert w["deployment"]["relay_token"] == "mnemop.5Op.0.sig"
    validate_yobj(w, strict=True, require_schema=True)


def test_the_endpoint_null_rejection_set_is_pinned():
    """WHICH deployment endpoints the strict gate refuses to null — the split, pinned.

    This is load-bearing for the operator vault's endpoint TOMBSTONE (a deployment endpoint
    present with value null means "retracted"; merely absent falls back). `operator_vault`'s
    merge policy shipped as a CONSUMER with no producer, on the stated grounds that the schema
    rejected every null so no conformant tombstone could exist yet.

    Re-mirroring the bundle to yettagam 6.1.0 changed that WITHOUT a decision: `relay_url` and
    `relay_token` were only ever declared in a local hand-edit at a frozen $version 2.0.0
    (#347, #370) and were never published upstream, so restoring whoami as a true mirror took
    their declarations with it. A tombstone for those two is now schema-conformant; one for
    rpc/media/content_index is still refused.

    That split is not a design; it is a residue. Pin it so the next schema move has to state
    which way it is moving instead of moving the wall in silence."""
    from mnem_core.joinpackets import build_whoami
    common = dict(principal_book_uuid="b-uuid", principal_channel=7, enc_public_hex="ab" * 32,
                  custodian_address="5Cust", custodian_index_url="https://index.example",
                  custodian_principal_book="cust-pb", custodian_request_book="cust-rb",
                  custodian_request_channel=2, deployment_name="dep", genesis="0xabc",
                  rpc="ws://10.0.0.3:9944", media="https://media.example",
                  content_index="https://index.example", updated_at="2026-01-01T00:00:00Z")
    base = build_whoami("5Op", relay_url="https://chain-relay.example",
                        relay_token="mnemop.5Op.0.sig", **common)

    def _nulled(field):
        w = json.loads(json.dumps(base))
        w["deployment"][field] = None
        return w

    # STILL WALLED — a tombstone for these cannot be filed conformantly today.
    for field in ("rpc", "media", "content_index"):
        with pytest.raises(Exception) as ei:
            validate_yobj(_nulled(field), strict=True, require_schema=True)
        assert "not of type" in str(ei.value), f"{field}: expected a type refusal, got {ei.value}"

    # NO LONGER WALLED — undeclared since the 6.1.0 re-mirror, so a null passes the gate.
    for field in ("relay_url", "relay_token"):
        validate_yobj(_nulled(field), strict=True, require_schema=True)


def test_build_whoami_refuses_a_non_string_relay_field():
    """The check the SCHEMA used to provide. `relay_url`/`relay_token` lost their declarations when
    whoami was restored as a true mirror, and this builder — the one the custodian files with at seat
    time — had no validation of its own. `relay_token` is a bearer secret: a non-string would slip past
    `operator_vault._split_out_relay_token`'s isinstance guard and stay embedded in an immutable leaf
    instead of being relocated to `keys/relay.token`."""
    from mnem_core.joinpackets import build_whoami
    common = dict(principal_book_uuid="b-uuid", principal_channel=7, enc_public_hex="ab" * 32,
                  custodian_address="5Cust", custodian_index_url="https://index.example",
                  custodian_principal_book="cust-pb", custodian_request_book="cust-rb",
                  custodian_request_channel=2, deployment_name="dep", genesis="0xabc",
                  rpc="ws://10.0.0.3:9944", media="https://media.example",
                  content_index="https://index.example", updated_at="2026-01-01T00:00:00Z")
    for field in ("relay_url", "relay_token"):
        with pytest.raises(ValueError, match=field):
            build_whoami("5Op", **{field: 12345}, **common)
    # the ordinary shapes still build: both set, and both omitted
    assert build_whoami("5Op", **common)["deployment"].get("relay_url") is None
    assert build_whoami("5Op", relay_url="https://r", relay_token="t",
                        **common)["deployment"]["relay_token"] == "t"
