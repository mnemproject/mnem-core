"""`invite_address` (request 1.26.0): let one address into namespaces; its CLOSED params wall."""
import pytest

from mnem_core import request_record as r

A = "5DiEt6DHD1ArCM1e6wVrUHZ99eroThQoHTdeXJQV6CvckJru"
B = "5E7GhASSD63jubkvMibTTA1gRhnGatC3VsAyPuQkovDSAN7n"
AT = "2026-12-29T09:00:00Z"


def _ask(**over):
    return {"address": B, "namespaces": [{"path": "/research", "seat": "listener"}, {"path": "/research/lab", "seat": "actant"}],
            "expires_at": "2027-01-05T09:00:00Z", "nonce": "n0nce-0123456789ab", **over}


def _build(params, *, target=B, requester=A, **kw):
    return r.build_request("invite_address", target, requester, created_at=AT, params=params, **kw)


def test_an_ask_names_the_address_and_what_it_gets():
    out = _build(_ask())
    assert "invite_address" in r.REQUEST_KINDS and out["kind"] == "invite_address"
    assert out["target"] == B and out["params"] == _ask()


def test_the_address_is_the_target_and_may_be_the_askers_own():
    with pytest.raises(ValueError, match="target must be"):
        _build(_ask(), target=A)
    assert _build(_ask(address=A), target=A)["target"] == A


def _respell(address, prefix):
    """The same key under another network prefix: a valid ss58 string, and not the spelling this chain uses."""
    import hashlib
    abc = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for c in address:
        n = n * 58 + abc.index(c)
    body = bytes([prefix]) + n.to_bytes(35, "big")[1:33]
    full = int.from_bytes(body + hashlib.blake2b(b"SS58PRE" + body, digest_size=64).digest()[:2], "big")
    out = ""
    while full:
        full, i = divmod(full, 58)
        out = abc[i] + out
    return "1" * (prefix == 0) + out


@pytest.mark.parametrize("bad", ["", None, 7, "/research", B[:-1], B + " ", B[:-1] + ("a" if B[-1] != "a" else "b"),
                                 _respell(B, 0), _respell(B, 2)])
def test_only_the_one_spelling_of_a_whole_address(bad):
    with pytest.raises(ValueError, match="address"):
        _build(_ask(address=bad), target=bad if bad and isinstance(bad, str) else B)


def test_the_respelling_helper_is_right():
    assert _respell(B, 42) == B


@pytest.mark.parametrize("over, why", [
    ({"tier": "actant"}, "unknown field"), ({"link": "https://x"}, "unknown field"), ({"note": "hi"}, "unknown field"),
    ({"namespaces": []}, "1 to 32"), ({"namespaces": "/research"}, "1 to 32"),
    ({"namespaces": [{"path": f"/n{i}", "seat": "listener"} for i in range(33)]}, "1 to 32"),
    ({"namespaces": ["/research"]}, "exactly"), ({"namespaces": [{"path": "/research"}]}, "exactly"),
    ({"namespaces": [{"path": "/research", "seat": "listener", "channel": 4}]}, "exactly"),
    ({"namespaces": [{"path": 4, "seat": "listener"}]}, "path"),
    ({"namespaces": [{"path": "research", "seat": "listener"}]}, "namespace"),
    ({"namespaces": [{"path": "/research", "seat": "writer"}]}, "seat"),
    ({"namespaces": [{"path": "/research", "seat": ["actant"]}]}, "seat"),
    ({"namespaces": [{"path": "/research", "seat": "listener"}, {"path": "/research", "seat": "actant"}]}, "twice"),
    ({"expires_at": "2027-01-05"}, "UTC instant"), ({"expires_at": "2027-01-05T09:00:00+05:30"}, "UTC instant"),
    ({"reason": ""}, "reason"), ({"reason": " "}, "reason"), ({"reason": None}, "reason"), ({"reason": "x" * 501}, "reason"),
    ({"nonce": "short"}, "nonce"), ({"nonce": "x" * 65}, "nonce"),
])
def test_an_ask_outside_its_shape_is_refused(over, why):
    with pytest.raises(ValueError, match=why):
        _build(_ask(**over))


def test_the_asker_may_say_why_in_their_own_words():
    assert _build(_ask(reason="to help with the survey"))["params"]["reason"] == "to help with the survey"


@pytest.mark.parametrize("gone", ["address", "namespaces", "expires_at", "nonce"])
def test_every_field_is_needed(gone):
    with pytest.raises(ValueError, match="missing"):
        _build({k: v for k, v in _ask().items() if k != gone})


def test_two_asks_are_two_leaves_and_an_old_one_still_advances():
    """Nothing in the wall reads the clock, so a leaf still advances after its expiry has passed."""
    one, two = _build(_ask()), _build(_ask(nonce="another-nonce-0123"))
    assert one["uuid"] != two["uuid"]
    assert _build(_ask(), status="done", uuid=one["uuid"])["uuid"] == one["uuid"]


@pytest.mark.parametrize("reason", ["ok \u202etnatca", "a\x1b[2Jb", "a\rb", "a\u2028b", "a\u2066b", "\ud800", "\n\n", "\u3164", "\u200b", 7, ["x"]])
def test_a_reason_the_custodian_could_misread_is_refused(reason):
    with pytest.raises(ValueError, match="reason"):
        _build(_ask(reason=reason))


@pytest.mark.parametrize("reason", ["two\nlines", "\u0b95\u0bb3 \u0b86\u0baf\u0bcd\u0bb5\u0bc1", "\u0645\u0631\u062d\u0628\u0627", "x" * 500,
                                    "\u0d28\u0d4d\u200d\u0d31\u0d46", "\u0915\u094d\u200c\u0937", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\U0001f469\u200d\U0001f52c"])  # joiners inside a word or an emoji
def test_plain_words_in_any_script_are_kept_as_written(reason):
    assert _build(_ask(reason=reason))["params"]["reason"] == reason
