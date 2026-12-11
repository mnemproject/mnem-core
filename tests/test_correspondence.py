"""content.correspondence — the readable correspondence-response leaf (mnem-correspondence delivery format).

Proves:
  - build_response_leaf → serialize → open_response_leaf round-trips the answer TEXT, and the leaf is a
    cleartext JSON envelope (request_uuid/responded_at/status in the clear; only `sealed` is opaque);
  - the raw answer NEVER appears in the leaf cleartext (only sealed);
  - a WRONG enc-private can't open it; TAMPERING the sealed bytes fails; the seal is bound to the
    request_uuid (a leaf for uuid A can't open under uuid B — the `_ctx` AAD);
  - deliver_response gates on the verified principal (defers when no enc_key / not a verified member /
    principal doesn't verify), exactly like keydelivery/capdelivery.
"""
import json

import pytest

from mnem_core.correspondence import (CORRESPONDENCE_FOLDER, CorrespondenceDeliveryError, RESPONSE_YTYPE, _ctx,
                                     build_response_leaf, deliver_response, open_response_leaf, response_path)
from mnem_core.keywrap import KeyUnwrapError, generate_recipient_keypair

UUID = "b7c8d9e0-1a2b-4c3d-8e4f-5a6b7c8d9e01"
ANSWER = "Filed your principal into the channel — you're clear to create_book."
AT = "2026-07-08T12:00:00Z"
CREATED_AT = "2026-07-05T09:30:00Z"


def _principal(enc_pub_hex, *, address="5Operator"):
    """A minimal principal yObj verify_principal accepts (one co-signed proof entry)."""
    return {"ytype": "/ytypes/principal/", "principal_id": "pid-op", "enc_key": enc_pub_hex,
            "proof": [{"signed_by": address, "signature": f"sig-{address}"}]}


def _verify(addr, msg, sig):
    return sig == f"sig-{addr}"


def test_round_trip_recovers_the_answer_text():
    enc_priv, enc_pub = generate_recipient_keypair()
    leaf = build_response_leaf(request_uuid=UUID, response=ANSWER, responded_at=AT, status="closed",
                               recipient_enc_pub=enc_pub)
    # the leaf survives a serialize/deserialize (it is filed as canonical JSON in the operator's book)
    leaf = json.loads(json.dumps(leaf))

    assert leaf["ytype"] == RESPONSE_YTYPE
    assert leaf["request_uuid"] == UUID and leaf["responded_at"] == AT
    assert "status" not in leaf                                # status is SEALED now, not cleartext

    got = open_response_leaf(leaf, enc_priv)
    assert got == {"request_uuid": UUID, "response": ANSWER, "responded_at": AT, "status": "closed"}


def test_answer_text_and_status_never_appear_in_the_leaf_cleartext():
    _, enc_pub = generate_recipient_keypair()
    leaf = build_response_leaf(request_uuid=UUID, response=ANSWER, responded_at=AT, status="closed",
                               recipient_enc_pub=enc_pub)
    # the answer AND the status live ONLY sealed inside `sealed` — the envelope is safe to serve openly
    blob = json.dumps(leaf)
    assert ANSWER not in blob and "closed" not in blob


def test_wrong_enc_private_cannot_open():
    _, enc_pub = generate_recipient_keypair()
    other_priv, _ = generate_recipient_keypair()
    leaf = build_response_leaf(request_uuid=UUID, response=ANSWER, responded_at=AT, status="closed",
                               recipient_enc_pub=enc_pub)
    with pytest.raises(KeyUnwrapError):
        open_response_leaf(leaf, other_priv)


def test_tampered_sealed_bytes_fail():
    enc_priv, enc_pub = generate_recipient_keypair()
    leaf = build_response_leaf(request_uuid=UUID, response=ANSWER, responded_at=AT, status="closed",
                               recipient_enc_pub=enc_pub)
    raw = bytearray(bytes.fromhex(leaf["sealed"]))
    raw[-1] ^= 0x01                                        # flip a ciphertext/tag bit → AEAD check fails
    tampered = dict(leaf, sealed=bytes(raw).hex())
    with pytest.raises(KeyUnwrapError):
        open_response_leaf(tampered, enc_priv)


def test_context_binds_to_the_request_uuid():
    enc_priv, enc_pub = generate_recipient_keypair()
    leaf = build_response_leaf(request_uuid=UUID, response=ANSWER, responded_at=AT, status="closed",
                               recipient_enc_pub=enc_pub)
    # a leaf sealed for uuid A cannot be opened under uuid B — the `_ctx(request_uuid)` AAD changes
    forged = dict(leaf, request_uuid="00000000-0000-0000-0000-000000000000")
    with pytest.raises(KeyUnwrapError):
        open_response_leaf(forged, enc_priv)


def test_deliver_response_round_trips_to_a_verified_principal():
    enc_priv, enc_pub = generate_recipient_keypair()
    leaf = deliver_response(UUID, ANSWER, AT, "closed", _principal(enc_pub.hex()), "5Operator", verify=_verify)
    assert leaf["ytype"] == RESPONSE_YTYPE
    assert open_response_leaf(leaf, enc_priv)["response"] == ANSWER


def test_deliver_response_defers_when_no_enc_key():
    principal = _principal("deadbeef")
    principal.pop("enc_key")
    with pytest.raises(CorrespondenceDeliveryError):
        deliver_response(UUID, ANSWER, AT, "closed", principal, "5Operator", verify=_verify)


def test_deliver_response_defers_when_requester_not_a_verified_member():
    _, enc_pub = generate_recipient_keypair()
    with pytest.raises(CorrespondenceDeliveryError):
        deliver_response(UUID, ANSWER, AT, "closed", _principal(enc_pub.hex()), "5SomeoneElse", verify=_verify)


def test_deliver_response_defers_when_principal_does_not_verify():
    _, enc_pub = generate_recipient_keypair()
    principal = _principal(enc_pub.hex())
    principal["proof"] = []                                # no proof entries → verify_principal is False
    with pytest.raises(CorrespondenceDeliveryError):
        deliver_response(UUID, ANSWER, AT, "closed", principal, "5Operator", verify=_verify)


def test_helpers():
    # date-sharded on the request's created_at (2026-07-05 → 2026-07/05), mirroring requests.shard_path
    assert response_path(UUID, CREATED_AT) == f"{CORRESPONDENCE_FOLDER}/2026-07/05/{UUID}.yobj"
    assert _ctx(UUID) == f"mnem-correspondence:{UUID}".encode()


def test_response_path_supersedes_in_place_across_redelivery():
    # a re-delivery keys on the SAME stable created_at (NOT the changing responded_at), so both deliveries
    # resolve to the SAME leaf — the version trail there is the audit log, never a duplicate across shards.
    first = response_path(UUID, CREATED_AT)
    redelivered = response_path(UUID, CREATED_AT)   # answered again later; created_at unchanged
    assert first == redelivered
    # and the shard is keyed on created_at's day, independent of when the answer was written
    assert "/2026-07/05/" in first


# ---- deployments: what is RUNNING from an operator's code book ----------------------------

_SERVICE = {
    "ytype": "/ytypes/cloudrun_service/", "uuid": "svc-1",
    "service_kind": "app", "provider_ref": "projects/example-proj/services/starter",
    "endpoint": "https://starter-abc.a.run.app", "status": "running", "ingress": "public",
    "project_uuid": "proj-9", "code_book": "edab4a74-8438-5144-bd8a-39893a1fddaf",
    "deployed_at": "2026-09-14T10:00:00Z",
    # CUSTODIAN infrastructure — must not cross
    "secrets_ref": "secrets/starter.yobj", "project": "example-proj", "region": "asia-southeast1",
    "state_book": "some-state-book",
}


def test_a_deployment_round_trips_and_names_where_it_runs():
    from mnem_core.correspondence import (DEPLOYMENT_YTYPE, build_deployment_leaf, deployment_path,
                                        deployment_payload, open_deployment_leaf)

    enc_priv, enc_pub = generate_recipient_keypair()
    leaf = build_deployment_leaf(code_book=_SERVICE["code_book"], delivered_at=AT,
                                 payload=deployment_payload(_SERVICE), recipient_enc_pub=enc_pub)
    leaf = json.loads(json.dumps(leaf))
    assert leaf["ytype"] == DEPLOYMENT_YTYPE and leaf["code_book"] == _SERVICE["code_book"]

    got = open_deployment_leaf(leaf, enc_priv)
    assert got["endpoint"] == "https://starter-abc.a.run.app" and got["status"] == "running"
    # the provider_ref rides, and is not trivia: stop_service / resume_service take it as their target,
    # so withholding it would deliver a service the operator can see and cannot govern
    assert got["provider_ref"] == _SERVICE["provider_ref"]
    # the ledger's own placement, mirrored — "what runs from THIS code book" is a path read, and a
    # redeploy supersedes in place rather than scattering one service across date shards
    assert deployment_path("proj-9", _SERVICE["code_book"]) == \
        f"/deployments/proj-9/{_SERVICE['code_book']}/service.yobj"


def test_two_named_services_from_one_code_book_land_at_two_paths_with_two_identities():
    """services V2: the archivist codebook builds several services (the hands, residents, the drive). Their
    operator copies must not overwrite each other — the optional service segment, mirrored from the ledger's
    `…/<code_book>/<service>/service.yobj` — and a record without a service keeps the unnamed leaf."""
    from mnem_core.correspondence import build_deployment_leaf, deployment_path, deployment_payload, \
        open_deployment_leaf

    book = _SERVICE["code_book"]
    assert deployment_path("proj-9", book, "concierge-hands") == \
        f"/deployments/proj-9/{book}/concierge-hands/service.yobj"
    assert deployment_path("proj-9", book, "residents") != deployment_path("proj-9", book, "concierge-hands")
    assert deployment_path("proj-9", book, None) == f"/deployments/proj-9/{book}/service.yobj"

    enc_priv, enc_pub = generate_recipient_keypair()
    named = {**_SERVICE, "service": "concierge-hands"}
    a = build_deployment_leaf(code_book=book, delivered_at=AT, payload=deployment_payload(named),
                              recipient_enc_pub=enc_pub, service="concierge-hands")
    b = build_deployment_leaf(code_book=book, delivered_at=AT, payload=deployment_payload(named),
                              recipient_enc_pub=enc_pub, service="residents")
    plain = build_deployment_leaf(code_book=book, delivered_at=AT, payload=deployment_payload(_SERVICE),
                                  recipient_enc_pub=enc_pub)
    assert len({a["uuid"], b["uuid"], plain["uuid"]}) == 3
    assert open_deployment_leaf(a, enc_priv)["service"] == "concierge-hands"


def test_the_custodian_s_infrastructure_does_not_cross():
    """`deployment_payload` is the ONE place that decides what the operator sees. The custodian's record
    carries a custody pointer and GCP coordinates that are theirs to hold and that the operator cannot act
    on; a narrowed view is the difference between delivering a fact and copying a ledger row."""
    from mnem_core.correspondence import deployment_payload

    out = deployment_payload(_SERVICE)
    for withheld in ("secrets_ref", "project", "region", "state_book"):
        assert withheld not in out, withheld


def test_the_endpoint_is_sealed_not_published():
    """The leaf is PUBLIC (book-unsealed) so an operator with no book key can still poll it — which is
    exactly why the URL must be inside the seal. A cleartext endpoint would publish another operator's
    service to anyone who can list the folder."""
    from mnem_core.correspondence import build_deployment_leaf, deployment_payload

    _priv, enc_pub = generate_recipient_keypair()
    leaf = build_deployment_leaf(code_book=_SERVICE["code_book"], delivered_at=AT,
                                 payload=deployment_payload(_SERVICE), recipient_enc_pub=enc_pub)
    assert "starter-abc" not in json.dumps(leaf).replace(leaf["sealed"], "")
    assert "provider_ref" not in leaf and "endpoint" not in leaf


def test_the_seal_is_bound_to_its_code_book():
    """A deployment leaf for book A must not open as book B — the `_deployment_ctx` AAD. Without it a
    custodian (or a mis-sorted poll) could show one book's service as another's."""
    from mnem_core.correspondence import build_deployment_leaf, deployment_payload, open_deployment_leaf

    enc_priv, enc_pub = generate_recipient_keypair()
    leaf = build_deployment_leaf(code_book=_SERVICE["code_book"], delivered_at=AT,
                                 payload=deployment_payload(_SERVICE), recipient_enc_pub=enc_pub)
    leaf["code_book"] = "c0a2ba46-04de-504e-a03f-25458e834c3c"
    with pytest.raises(KeyUnwrapError):
        open_deployment_leaf(leaf, enc_priv)


def test_delivery_defers_rather_than_sealing_to_an_unverified_key():
    from mnem_core.correspondence import deliver_deployment

    _priv, enc_pub = generate_recipient_keypair()
    ok = deliver_deployment(_SERVICE, _principal(enc_pub.hex()), "5Operator",
                            delivered_at=AT, verify=_verify)
    assert ok["code_book"] == _SERVICE["code_book"]

    # an unverifiable principal is a DEFER, never a seal to a stranger — the other three lanes' contract
    with pytest.raises(CorrespondenceDeliveryError, match="defer to the human"):
        deliver_deployment(_SERVICE, _principal(enc_pub.hex()), "5SomeoneElse",
                           delivered_at=AT, verify=_verify)


def test_a_record_with_no_code_book_is_refused_by_name():
    """The ledger placement requires both coordinates; without them there is no path to file at and
    nothing ties the service to a book the operator holds."""
    from mnem_core.correspondence import deliver_deployment

    _priv, enc_pub = generate_recipient_keypair()
    with pytest.raises(CorrespondenceDeliveryError, match="names no code_book"):
        deliver_deployment({**_SERVICE, "code_book": ""}, _principal(enc_pub.hex()), "5Operator",
                           delivered_at=AT, verify=_verify)
