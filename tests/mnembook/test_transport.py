"""mnem_core.mnembook.transport — the sign-locally, submit-over-the-best-path chain-submit transport.

Every I/O seam is mocked: NO real network, NO substrate, NO key material on the wire (gate-safe/inert).
Covers the whole path-selection tree + the reachability probe + the keys-never-sent guarantee.
"""
import pytest

from mnem_core.mnembook.transport import (Call, RelayerConfig, SubmitResult, TransportError, http_post_json,
                                 probe_reachable, set_principal_channel_call, submit_extrinsic,
                                 submit_via_relayer)

CALL = set_principal_channel_call(11)


# --- fakes ------------------------------------------------------------------------------------------------
class FakeReceipt:
    def __init__(self, ok=True, block_hash="0xblk", exhash="0xtx"):
        self.is_success = ok
        self.block_hash = block_hash
        self.extrinsic_hash = exhash
        self.error_message = None if ok else "boom"


class FakeClient:
    """Stands in for a connected MnembookClient — records the generic submit_call."""
    def __init__(self, receipt=None):
        self.calls = []
        self._receipt = receipt or FakeReceipt()

    def submit_call(self, module, call_function, params, *, signer, sudo=False):
        self.calls.append((module, call_function, params, signer, sudo))
        return self._receipt

    def build_signed_extrinsic(self, module, call_function, params, signer, *, sudo=False, nonce=None):
        # a "signed" hex derived from public inputs only — the seed/key is NEVER serialized here
        assert signer is SIGNER  # the local signer holds the key; it never crosses a wire
        return "0x" + "ab" * 8


SIGNER = object()  # opaque keypair stand-in


def _reachable(*_a, **_k):
    return True


def _unreachable(*_a, **_k):
    return False


# --- reachability probe -----------------------------------------------------------------------------------
def test_probe_reachable_true_when_connect_succeeds():
    assert probe_reachable("ws://127.0.0.1:9944", connect_probe=_reachable) is True


def test_probe_unreachable_private_addr_fails_fast(monkeypatch):
    """A private ws://10.x the joiner can't route to → False, and the probe must honour the SHORT timeout
    (not the 60s hang). We assert the timeout handed to the connect attempt is the short probe budget."""
    seen = {}

    def probe(host, port, timeout):
        seen["host"], seen["port"], seen["timeout"] = host, port, timeout
        return False  # simulate a blackholed private address

    assert probe_reachable("ws://10.128.0.7:9944", timeout=2.5, connect_probe=probe) is False
    assert (seen["host"], seen["port"]) == ("10.128.0.7", 9944)
    assert seen["timeout"] == 2.5  # short — never the full ws handshake wait


def test_probe_refused_port_is_unreachable():
    """conn-refused on a real closed localhost port → False, deterministically and fast (real socket)."""
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()  # nothing listening now → connect refused
    assert probe_reachable(f"ws://127.0.0.1:{closed_port}", timeout=2.0) is False


def test_probe_list_any_reachable():
    calls = []

    def probe(host, port, timeout):
        calls.append(host)
        return host == "good"

    assert probe_reachable(["ws://bad:9944", "ws://good:9944"], connect_probe=probe) is True
    assert calls == ["bad", "good"]


# --- RPC-reachable → RPC path ----------------------------------------------------------------------------
def test_rpc_reachable_chooses_rpc():
    fake = FakeClient()
    res = submit_extrinsic(CALL, signer=SIGNER, rpc_url="ws://127.0.0.1:9944",
                           connect_probe=_reachable, connect_fn=lambda url, auto_sign: fake)
    assert isinstance(res, SubmitResult) and res.via == "rpc" and res.success
    assert fake.calls == [("Metarium", "set_principal_channel", {"channel_id": 11}, SIGNER, False)]
    assert res.block_hash == "0xblk"


def test_rpc_only_reachable_no_relayer_needed():
    fake = FakeClient()
    res = submit_extrinsic(CALL, signer=SIGNER, rpc_url="ws://127.0.0.1:9944",
                           connect_probe=_reachable, connect_fn=lambda url, auto_sign: fake)
    assert res.via == "rpc"


# --- RPC private/unreachable → relayer fallback ----------------------------------------------------------
def _relayer_seams():
    """A relayer that records exactly what was POSTed, returning a `_receipt_dict`-shaped success."""
    posted = {}

    def http_get(url):
        posted["ctx_url"] = url
        return {"genesis": "0xgen", "spec_version": 5, "transaction_version": 1,
                "metadata_hex": "0xmeta", "nonce": 3}

    def http_post(url, body):
        posted["submit_url"] = url
        posted["body"] = body
        return 202, {"success": True, "block_hash": "0xrelayblk", "extrinsic_hash": "0xrelaytx",
                     "block_number": 42, "events": [{"event_id": "PrincipalChannelSet", "attributes": [11]}]}

    def sign(call, signer, context):
        posted["signed_ctx"] = context
        assert signer is SIGNER
        return "0x" + "cd" * 8

    return posted, http_get, http_post, sign


def test_rpc_unreachable_falls_back_to_relayer():
    posted, http_get, http_post, sign = _relayer_seams()
    res = submit_extrinsic(CALL, signer=SIGNER, rpc_url="ws://10.128.0.7:9944",
                           relayer_url="https://relay.example", sign_extrinsic=sign,
                           connect_probe=_unreachable, http_get=http_get, http_post=http_post)
    assert res.via == "relayer" and res.success
    assert res.block_hash == "0xrelayblk" and res.tx_hash == "0xrelaytx" and res.block_number == 42
    assert posted["submit_url"] == "https://relay.example/chain/submit"


def test_relayer_only_no_rpc():
    posted, http_get, http_post, sign = _relayer_seams()
    res = submit_extrinsic(CALL, signer=SIGNER, relayer_url="https://relay.example",
                           sign_extrinsic=sign, http_get=http_get, http_post=http_post)
    assert res.via == "relayer" and res.success


# --- both present → prefer reachable RPC -----------------------------------------------------------------
def test_both_present_prefers_reachable_rpc():
    fake = FakeClient()
    posted, http_get, http_post, sign = _relayer_seams()
    res = submit_extrinsic(CALL, signer=SIGNER, rpc_url="ws://127.0.0.1:9944",
                           relayer_url="https://relay.example", sign_extrinsic=sign,
                           connect_probe=_reachable, connect_fn=lambda url, auto_sign: fake,
                           http_get=http_get, http_post=http_post)
    assert res.via == "rpc"
    assert "submit_url" not in posted  # the relayer was never touched


def test_both_present_unreachable_rpc_uses_relayer():
    fake = FakeClient()
    posted, http_get, http_post, sign = _relayer_seams()
    res = submit_extrinsic(CALL, signer=SIGNER, rpc_url="ws://10.128.0.7:9944",
                           relayer_url="https://relay.example", sign_extrinsic=sign,
                           connect_probe=_unreachable, connect_fn=lambda url, auto_sign: fake,
                           http_get=http_get, http_post=http_post)
    assert res.via == "relayer"
    assert not fake.calls  # the dead RPC was never dialed for a submit


# --- neither / misconfig → clear errors, never a hang ----------------------------------------------------
def test_no_path_raises():
    with pytest.raises(TransportError, match="no submit path"):
        submit_extrinsic(CALL, signer=SIGNER)


def test_unreachable_rpc_no_relayer_refuses_to_hang():
    with pytest.raises(TransportError, match="not reachable"):
        submit_extrinsic(CALL, signer=SIGNER, rpc_url="ws://10.128.0.7:9944", connect_probe=_unreachable)


def test_relayer_without_signer_raises():
    with pytest.raises(TransportError, match="local signer"):
        submit_extrinsic(CALL, signer=SIGNER, relayer_url="https://relay.example",
                         connect_probe=_unreachable)


# --- the keys-never-sent guarantee -----------------------------------------------------------------------
def test_relayer_posts_only_signed_extrinsic_never_key_material():
    """The ONLY thing POSTed to the relayer is the signed hex under the configured field. No mnemonic,
    seed, private key, or the signer object itself ever appears in the request body."""
    posted, http_get, http_post, sign = _relayer_seams()
    submit_extrinsic(CALL, signer=SIGNER, relayer_url="https://relay.example",
                     sign_extrinsic=sign, http_get=http_get, http_post=http_post)
    body = posted["body"]
    assert body == {"extrinsic_hex": "0x" + "cd" * 8}
    blob = repr(body).lower()
    for forbidden in ("mnemonic", "seed", "private", "secret", "keypair"):
        assert forbidden not in blob
    assert SIGNER not in body.values()


def test_relayer_config_paths_are_configurable():
    posted = {}

    def http_get(url):
        posted["ctx_url"] = url
        return {"nonce": 0}

    def http_post(url, body):
        posted["submit_url"], posted["body"] = url, body
        return 200, {"success": True}

    cfg = RelayerConfig(base_url="https://r.example/api", context_path="/ctx", submit_path="/send",
                        extrinsic_field="signed_tx")
    submit_via_relayer(CALL, signer=SIGNER, config=cfg, sign_extrinsic=lambda c, s, ctx: "0xdead",
                       address="5Addr", http_get=http_get, http_post=http_post)
    assert posted["ctx_url"] == "https://r.example/api/ctx?address=5Addr"
    assert posted["submit_url"] == "https://r.example/api/send"
    assert posted["body"] == {"signed_tx": "0xdead"}


def test_relayer_reports_failure_raises():
    def http_get(url):
        return {}

    def http_post(url, body):
        return 202, {"success": False, "error": "1010: Invalid Transaction"}

    with pytest.raises(TransportError, match="extrinsic failure"):
        submit_via_relayer(CALL, signer=SIGNER, config=RelayerConfig(base_url="https://r"),
                           sign_extrinsic=lambda c, s, ctx: "0xok", http_get=http_get, http_post=http_post)


def test_local_signer_must_return_hex():
    with pytest.raises(TransportError, match="signed extrinsic hex"):
        submit_via_relayer(CALL, signer=SIGNER, config=RelayerConfig(base_url="https://r"),
                           sign_extrinsic=lambda c, s, ctx: "not-hex",
                           http_get=lambda u: {}, http_post=lambda u, b: (202, {"success": True}))


def test_http_post_json_wraps_non_json_error_body():
    """http_post_json (shared with file-request) returns a non-2xx text body under `detail`."""
    import urllib.error
    import io

    def boom(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 500, "err", {}, io.BytesIO(b"plain text boom"))

    import mnem_core.mnembook.transport as t
    orig = t.urllib.request.urlopen
    t.urllib.request.urlopen = boom
    try:
        status, out = http_post_json("https://x/y", {"a": 1})
    finally:
        t.urllib.request.urlopen = orig
    assert status == 500 and out == {"detail": "plain text boom"}


def test_call_sudo_flag_flows_to_rpc():
    fake = FakeClient()
    submit_extrinsic(Call("x", {}, sudo=True), signer=SIGNER, rpc_url="ws://127.0.0.1:9944",
                     connect_probe=_reachable, connect_fn=lambda url, auto_sign: fake)
    assert fake.calls[0][4] is True  # sudo propagated
