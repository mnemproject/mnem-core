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


# ---- join_request 1.2.0: the PQ-seed hybrid key in Packet 1 (post-quantum build plan N1b) ------------------------
#
# Every PQ seed below is os.urandom (throwaway) or the public counting seed of the frozen vector. No real key.

import hashlib  # noqa: E402
import importlib.util  # noqa: E402
import os  # noqa: E402
from pathlib import Path  # noqa: E402

from mnem_core import joinpackets, keywrap, pq_seed  # noqa: E402
from mnem_core.joinpackets import (JoinPacketError, check_join_request, hybrid_key_sha256,  # noqa: E402
                                   join_claim_msg_v2)

CONTRACTS = Path(__file__).resolve().parent.parent / "contracts"
JOIN_VECTOR = json.loads((CONTRACTS / "join-request-1.2.0.json").read_text())


def _pq_entry(sk, seed=None):
    seed = seed or os.urandom(32)
    ident = pq_seed.derive_pq_identity(seed)
    entry = pq_seed.pq_seed_enc_key_entry(seed, account_public=sk.public_key().public_bytes_raw(),
                                          enc_key_hex=ident.x25519_public.hex())
    return ident.x25519_public.hex(), entry


def _signed_p1_v2(deployment=DEP, created="2026-12-17T10:00:00Z", profile=None):
    addr, sk = _key()
    enc, entry = _pq_entry(sk)
    p1 = build_join_request(deployment, addr, enc, created_at=created, profile=profile, enc_keys=[entry])
    sign_join_request(p1, lambda m: sk.sign(m).hex())
    return p1, addr, sk, entry


def _swap_mlkem(p1):
    """The relay attack: keep the signed X25519 half (= enc_key) and swap the 1,568-byte ML-KEM half for another."""
    other = pq_seed.derive_pq_identity(os.urandom(32)).mlkem_public.hex()
    entry = dict(p1["enc_keys"][0])
    entry["key"] = entry["key"][:64] + other
    return {**p1, "enc_keys": [entry]}


def test_join_request_type_is_1_2_0():
    assert joinpackets.JOIN_REQUEST_LOCAL_TYPE["$version"] == "1.2.0"
    assert "enc_keys" in joinpackets.JOIN_REQUEST_LOCAL_TYPE["schema"]["properties"]
    assert "enc_keys" not in joinpackets.JOIN_REQUEST_LOCAL_TYPE["schema"]["required"]   # 1.1.0 packets stay valid


def test_hybrid_labels_are_the_frozen_originals():
    assert joinpackets.JOIN_HYBRID_SCHEME == keywrap.ENC_KEY_SCHEME_HYBRID
    assert joinpackets.JOIN_HYBRID_DERIVATION == pq_seed.ENC_DERIVATION_PQ_SEED
    assert joinpackets.JOIN_HYBRID_KEY_LEN == keywrap.PUB_V2_LEN


def test_packet1_v2_validates_standalone_and_verifies():
    p1, _, _, entry = _signed_p1_v2(profile={"full_name": "PQ Joiner"})
    validate_yobj(p1, strict=True, require_schema=True, load=standalone_resolver())
    assert verify_join_request(p1, verify=_verify)
    assert check_join_request(p1, verify=_verify) == {k: entry[k] for k in ("scheme", "key", "derivation")}


def test_packet1_v2_claim_binds_the_hybrid_key_hash():
    p1, addr, sk, entry = _signed_p1_v2()
    msg = join_claim_msg_v2(p1["deployment"], addr, p1["enc_key"], p1["created_at"], scheme=entry["scheme"],
                            derivation=entry["derivation"], hybrid_key_sha256=hybrid_key_sha256(entry["key"]))
    assert hashlib.sha256(bytes.fromhex(entry["key"])).hexdigest().encode() in msg
    assert _verify(addr, msg, p1["self_signature"])
    # the 1.1.0 claim over the same facts is NOT what a 1.2.0 packet signs
    assert not _verify(addr, join_claim_msg(p1["deployment"], addr, p1["enc_key"], p1["created_at"]),
                       p1["self_signature"])


def test_packet1_with_swapped_mlkem_half_fails_verification():
    """RED on 0.23 code: verify_join_request signed and checked only the 32-byte enc_key, so a relay could swap
    the unsigned ML-KEM half and the packet still verified."""
    p1, _, _, _ = _signed_p1_v2()
    swapped = _swap_mlkem(p1)
    assert swapped["enc_keys"][0]["key"][:64] == p1["enc_key"]          # the X25519 half still matches enc_key
    assert not verify_join_request(swapped, verify=_verify)
    with pytest.raises(JoinPacketError) as e:
        check_join_request(swapped, verify=_verify)
    msg = str(e.value)
    assert "hybrid key" in msg and swapped["enc_keys"][0]["key"][64:128] not in msg   # plain; no key in the message
    assert principal_from_join_request(swapped, verify=_verify) is None


def test_packet1_v2_stripped_or_added_entry_fails():
    p1, _, _, entry = _signed_p1_v2()
    stripped = {k: v for k, v in p1.items() if k != "enc_keys"}       # read as 1.1.0: the v2 signature fails it
    assert not verify_join_request(stripped, verify=_verify)
    old, addr, sk = _signed_p1(enc=p1["enc_key"])                     # a 1.1.0 packet, then an entry added
    assert verify_join_request(old, verify=_verify)
    assert not verify_join_request({**old, "enc_keys": [entry]}, verify=_verify)


def test_packet1_1_1_0_still_verifies():
    """[transition] a packet without enc_keys verifies exactly as before, and gives the same principal."""
    p1, addr, _ = _signed_p1()
    assert "enc_keys" not in p1
    assert check_join_request(p1, verify=_verify) is None
    principal = principal_from_join_request(p1, verify=_verify)
    assert principal is not None and "enc_keys" not in principal and principal["enc_key"] == p1["enc_key"]
    vec = JOIN_VECTOR["packet_1_1_0"]
    assert verify_join_request(vec, verify=_verify) and check_join_request(vec, verify=_verify) is None


@pytest.mark.parametrize("mutate,reason", [
    (lambda e: [e, dict(e)], "exactly one"),
    (lambda e: [], "exactly one"),
    (lambda e: [{**e, "derivation": keywrap.ENC_DERIVATION_MLKEM}], "PQ-seed"),
    (lambda e: [{**e, "scheme": "x25519"}], "PQ-seed"),
    (lambda e: [{**e, "key": e["key"][:-2]}], "1600 bytes"),
    (lambda e: [{**e, "key": "zz" * 1600}], "1600 bytes"),
    (lambda e: [{**e, "key": "00" * 32 + e["key"][64:]}], "X25519 half"),
    (lambda e: [{**e, "note": "x"}], "may not carry"),
    (lambda e: "not-a-list", "exactly one"),
])
def test_packet1_malformed_entry_is_refused(mutate, reason):
    p1, _, _, entry = _signed_p1_v2()
    bad = {**p1, "enc_keys": mutate(entry)}
    with pytest.raises(JoinPacketError, match=reason):
        check_join_request(bad, verify=_verify)
    assert not verify_join_request(bad, verify=_verify)
    assert principal_from_join_request(bad, verify=_verify) is None


def test_build_join_request_refuses_an_entry_for_another_enc_key():
    addr, sk = _key()
    _, entry = _pq_entry(sk)
    with pytest.raises(JoinPacketError):
        build_join_request(DEP, addr, "cc" * 32, created_at="2026-12-17T10:00:00Z", enc_keys=[entry])


def test_principal_from_join_request_carries_the_verified_pq_entry():
    """RED on 0.23 code: the principal carried enc_key only, no enc_keys[]."""
    p1, addr, _, entry = _signed_p1_v2()
    # an unsigned `added_at` on the packet's entry is ignored: the principal takes the SIGNED created_at
    p1["enc_keys"][0]["added_at"] = "1999-01-01T00:00:00Z"
    principal = principal_from_join_request(p1, verify=_verify)
    assert principal is not None and verify_principal(principal, verify=_verify)
    assert principal["enc_key"] == p1["enc_key"] == entry["key"][:64]
    assert principal["enc_keys"] == [{"scheme": keywrap.ENC_KEY_SCHEME_HYBRID, "key": entry["key"], "derivation": pq_seed.ENC_DERIVATION_PQ_SEED,
                                      "added_at": p1["created_at"]}]


def test_principal_entry_is_built_from_verified_values_only():
    """The entry in the principal is rebuilt from the verified scheme/key/label, never copied from the packet: an
    upper-case spelling of the same key (equal bytes, so the signature holds) lands normalised, and nothing else of
    the packet's entry rides along."""
    p1, _, _, entry = _signed_p1_v2()
    p1["enc_keys"][0]["key"] = entry["key"].upper()
    principal = principal_from_join_request(p1, verify=_verify)
    assert principal is not None
    assert principal["enc_keys"][0]["key"] == entry["key"]          # lower-case, as verified
    assert set(principal["enc_keys"][0]) == {"scheme", "key", "derivation", "added_at"}


def test_principal_with_pq_entry_is_what_delivery_seals_v2_to():
    """The principal built from a 1.2.0 packet qualifies for v2 delivery (keydelivery's PQ-seed tier)."""
    from mnem_core.keydelivery import deliverable_hybrid_key
    p1, addr, _, entry = _signed_p1_v2()
    principal = principal_from_join_request(p1, verify=_verify)
    assert deliverable_hybrid_key(principal, addr, verify=_verify) == bytes.fromhex(entry["key"])


# ---- the frozen vector ---------------------------------------------------------------------------------------------

def _join_vector_generator():
    spec = importlib.util.spec_from_file_location("make_join_request_1_2_0", CONTRACTS / "make_join_request_1_2_0.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_join_vector_is_frozen():
    """Regenerating the vector gives the file byte for byte (as data): a change to the claim, the entry, the packet
    shape or the principal's entry is a contract change (CONTRIBUTING.md)."""
    assert _join_vector_generator().build() == JOIN_VECTOR


def test_join_vector_contents():
    v = JOIN_VECTOR
    assert v["ytype_version"] == "1.2.0"
    p2 = v["packet_1_2_0"]
    assert verify_join_request(p2, verify=_verify)
    entry = p2["enc_keys"][0]
    assert entry["derivation"] == "hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1"
    assert v["hybrid_key_sha256"] == hashlib.sha256(bytes.fromhex(entry["key"])).hexdigest()
    assert v["claim_v2_utf8"].startswith("mnem-join/v2:vector-archive:")
    assert v["claim_v2_utf8"].endswith(":x25519+ml-kem-1024:hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1:"
                                       + v["hybrid_key_sha256"])
    assert v["claim_v1_utf8"].startswith("mnem-join:vector-archive:")
    # the vector's PQ seed is the public counting seed of pq-seed-identity-v1.json, whose X25519 key enc_key is
    assert p2["enc_key"] == pq_seed.derive_pq_identity(bytes.fromhex(v["pq_seed_mini_secret_hex"])).x25519_public.hex()
    assert v["principal_enc_key"] == p2["enc_key"]
    assert v["principal_enc_keys"][0]["key"] == entry["key"]
    assert not verify_join_request(_swap_mlkem(p2), verify=_verify)


def test_join_vector_generator_refuses_to_overwrite():
    import subprocess
    import sys
    out = subprocess.run([sys.executable, str(CONTRACTS / "make_join_request_1_2_0.py")], capture_output=True,
                         text=True)
    assert out.returncode != 0 and "frozen" in out.stderr
