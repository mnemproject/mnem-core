"""The machine-invite request kinds (docs/actants-and-invites-design.md §10 row C, request 1.23.0; and
`decline_machine_deposit`, request 1.24.0): each one's CLOSED params wall, checked where every request is built
(`build_request`)."""
import pytest

from mnem_core import request_record as r

A = "5DiEt6DHD1ArCM1e6wVrUHZ99eroThQoHTdeXJQV6CvckJru"
B = "5E7GhASSD63jubkvMibTTA1gRhnGatC3VsAyPuQkovDSAN7n"
AT = "2026-12-11T09:00:00Z"
INV = "inv_MACHINE001"
SIG = "ab" * 64


def _ask(kind="invite_machine", **over):
    params = {"namespaces": ["/research", "/research/lab"], "expires_at": "2026-12-12T09:00:00Z",
              "nonce": "n0nce-0123456789ab"}
    if kind == "invite_actant":
        params["machine_kind"] = "cloud_vm"
    params.update(over)
    return params


def test_the_four_kinds_are_in_the_vocabulary():
    for k in ("invite_machine", "invite_actant", "confirm_machine", "revoke_machine_invite",
              "decline_machine_deposit"):
        assert k in r.REQUEST_KINDS
    assert r.REQUEST_LOCAL_TYPE["$version"] == "1.25.0"


@pytest.mark.parametrize("kind", ["invite_machine", "invite_actant"])
def test_an_invite_ask_is_only_for_the_requesters_own_person(kind):
    out = r.build_request(kind, A, A, created_at=AT, params=_ask(kind))
    assert out["kind"] == kind and out["target"] == A and "link" not in str(out)
    with pytest.raises(ValueError, match="target must be the requester"):
        r.build_request(kind, B, A, created_at=AT, params=_ask(kind))
    with pytest.raises(ValueError, match="ss58"):
        r.build_request(kind, "/research", A, created_at=AT, params=_ask(kind))


@pytest.mark.parametrize("kind", ["invite_machine", "invite_actant"])
@pytest.mark.parametrize("over, why", [
    ({"tier": "actant"}, "unknown field"),
    ({"machine_of": "abcdefgh"}, "unknown field"),
    ({"namespaces": "/research"}, "list"),
    ({"namespaces": ["/research", "/research"]}, "twice"),
    ({"namespaces": ["research"]}, "namespace"),
    ({"expires_at": "2026-12-12"}, "UTC instant"),
    ({"expires_at": "2026-12-12T09:00:00+05:30"}, "UTC instant"),
    ({"nonce": "short"}, "nonce"),
])
def test_an_invite_ask_outside_its_shape_is_refused(kind, over, why):
    with pytest.raises(ValueError, match=why):
        r.build_request(kind, A, A, created_at=AT, params=_ask(kind, **over))


def test_an_invite_ask_with_no_namespace_is_a_plain_join():
    assert r.build_request("invite_machine", A, A, created_at=AT, params=_ask(namespaces=[]))["params"]["namespaces"] == []


def test_invite_machine_asks_no_kind_and_invite_actant_asks_a_headless_one():
    with pytest.raises(ValueError, match="unknown field"):
        r.build_request("invite_machine", A, A, created_at=AT, params=_ask(machine_kind="cloud_vm"))
    for bad in ("workstation", "unclassified", "laptop"):
        with pytest.raises(ValueError, match="machine_kind"):
            r.build_request("invite_actant", A, A, created_at=AT, params=_ask("invite_actant", machine_kind=bad))
    with pytest.raises(ValueError, match="missing"):
        p = _ask("invite_actant")
        p.pop("machine_kind")
        r.build_request("invite_actant", A, A, created_at=AT, params=p)


def _conf(**over):
    c = {"invite_id": INV, "address": B, "confirmer": A, "signature": SIG}
    c.update(over)
    return c


def test_confirm_machine_carries_the_confirmation_filed_by_its_confirmer():
    out = r.build_request("confirm_machine", INV, A, created_at=AT, params=_conf())
    assert out["params"] == _conf()
    with pytest.raises(ValueError, match="confirmer is the requester"):
        r.build_request("confirm_machine", INV, B, created_at=AT, params=_conf())
    with pytest.raises(ValueError, match="never confirms itself"):
        r.build_request("confirm_machine", INV, A, created_at=AT, params=_conf(address=A))
    with pytest.raises(ValueError, match="target must be params.invite_id"):
        r.build_request("confirm_machine", "inv_OTHER0001", A, created_at=AT, params=_conf())
    with pytest.raises(ValueError, match="signature"):
        r.build_request("confirm_machine", INV, A, created_at=AT, params=_conf(signature="xyz"))
    with pytest.raises(ValueError, match="unknown field"):
        r.build_request("confirm_machine", INV, A, created_at=AT, params={**_conf(), "note": "hi"})
    with pytest.raises(ValueError, match="invite id"):
        r.build_request("confirm_machine", "x", A, created_at=AT, params=_conf(invite_id="x"))


def test_revoke_machine_invite_names_the_invite_and_an_optional_reason():
    out = r.build_request("revoke_machine_invite", INV, A, created_at=AT, params={"invite_id": INV})
    assert out["target"] == INV
    r.build_request("revoke_machine_invite", INV, A, created_at=AT, params={"invite_id": INV, "reason": "not mine"})
    with pytest.raises(ValueError, match="target must be"):
        r.build_request("revoke_machine_invite", A, A, created_at=AT, params={"invite_id": INV})
    with pytest.raises(ValueError, match="reason"):
        r.build_request("revoke_machine_invite", INV, A, created_at=AT, params={"invite_id": INV, "reason": "x" * 501})
    with pytest.raises(ValueError, match="unknown field"):
        r.build_request("revoke_machine_invite", INV, A, created_at=AT, params={"invite_id": INV, "by": A})


def test_decline_machine_deposit_names_one_deposit_of_an_invite():
    ok = {"invite_id": INV, "address": B}
    out = r.build_request("decline_machine_deposit", INV, A, created_at=AT, params=ok)
    assert out["kind"] == "decline_machine_deposit" and out["target"] == INV and out["params"] == ok
    r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={**ok, "reason": "not mine"})
    with pytest.raises(ValueError, match="target must be"):
        r.build_request("decline_machine_deposit", A, A, created_at=AT, params=ok)          # the target is the invite
    with pytest.raises(ValueError, match="missing address"):
        r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={"invite_id": INV})
    with pytest.raises(ValueError, match="ss58"):
        r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={**ok, "address": "not-an-address"})
    with pytest.raises(ValueError, match="does not decline itself"):
        r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={"invite_id": INV, "address": A})
    with pytest.raises(ValueError, match="reason"):
        r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={**ok, "reason": "x" * 501})
    with pytest.raises(ValueError, match="unknown field"):
        r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={**ok, "by": A})
    with pytest.raises(ValueError, match="object"):
        r.build_request("decline_machine_deposit", INV, A, created_at=AT, params=None)


def test_two_deposits_of_one_invite_are_two_declines_and_a_retry_is_the_same_one():
    """`params` is in the uuid seed, so declining address B and then address C through the same invite are two
    requests that coexist, and re-filing the same decline (a retry) is the same uuid."""
    C = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
    one = r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={"invite_id": INV, "address": B})
    two = r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={"invite_id": INV, "address": C})
    again = r.build_request("decline_machine_deposit", INV, A, created_at=AT, params={"invite_id": INV, "address": B})
    assert one["uuid"] != two["uuid"] and one["uuid"] == again["uuid"]


def test_a_status_advance_re_files_the_same_leaf():
    """build_request runs the wall again on every advance: nothing in it reads the clock, so a leaf filed today
    still advances after its expiry has passed."""
    first = r.build_request("invite_machine", A, A, created_at=AT, params=_ask())
    done = r.build_request("invite_machine", A, A, created_at=AT, params=_ask(), status="done", uuid=first["uuid"])
    assert done["uuid"] == first["uuid"]
