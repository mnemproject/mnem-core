"""RelayMnembook — the node-less, relay-backed MnembookClient the remote-actant kilai push anchors
through. Offline: a FAKE relay transport (injected `http_get`/`http_post`) + a fake operator keypair.
Pins the WIRING — every write goes PREPARE -> sign-locally -> SUBMIT-PREPARED, the receipt maps through,
the anchor-path reads hit the right endpoints, and an unexposed read fails LOUD (never a wrong answer)."""
import pytest

from mnem_core.mnembook.client import ApprovalDenied, ChainError
from mnem_core.mnembook.relay_client import RelayMnembook

BASE = "https://relay.test"
OP = "5OperatorAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
SIG = bytes(range(64))


class FakeKeypair:
    def __init__(self, address=OP, sig=SIG):
        self.ss58_address = address
        self._sig = sig
        self.signed = []

    def sign(self, payload):
        self.signed.append(payload)
        return self._sig


class FakeRelay:
    """Records POSTs, answers GETs by path substring. `prepare`/`submit` are the two POST responses."""

    def __init__(self, *, get_map=None, prepare=None, submit=None):
        self.gets, self.posts = [], []
        self._get_map = get_map or {}
        self._prepare = prepare if prepare is not None else {
            "payload_hex": "0xPAYLOAD", "nonce": 3, "era": None, "tip": 0}
        self._submit = submit if submit is not None else {
            "success": True, "block_hash": "0xB", "extrinsic_hash": "0xE",
            "block_number": 9, "events": []}

    def get(self, url):
        self.gets.append(url)
        for key, val in self._get_map.items():
            if key in url:
                return val
        return {}

    def post(self, url, body):
        self.posts.append((url, body))
        if url.endswith("/chain/prepare"):
            return self._prepare
        if url.endswith("/chain/submit-prepared"):
            return self._submit
        return {}


def _client(fake, **kw):
    return RelayMnembook(BASE, keypair=FakeKeypair(), http_get=fake.get, http_post=fake.post, **kw)


# ---- writes: PREPARE -> sign locally -> SUBMIT-PREPARED --------------------------------------------

def test_write_prepares_signs_locally_and_submits_prepared():
    fake = FakeRelay()
    kp = FakeKeypair()
    rm = RelayMnembook(BASE, keypair=kp, http_get=fake.get, http_post=fake.post)
    rm.update_custodian_metadata(1, from_kuri="", to_kuri="blake3://to",
                                 commit_kuri="blake3://c", commit_size=5,
                                 release_lock=False, signer=kp)
    # two POSTs: prepare then submit-prepared
    prep_url, prep_body = fake.posts[0]
    sub_url, sub_body = fake.posts[1]
    assert prep_url == BASE + "/chain/prepare"
    assert sub_url == BASE + "/chain/submit-prepared"
    # the relay composes the EXACT call spec (the param shaping is MnembookClient's, reused verbatim)
    assert prep_body["module"] == "Metarium"
    assert prep_body["call"] == "channel_custodian_metadata_updated"
    assert prep_body["params"]["to_kuri"] == "blake3://to"
    assert prep_body["params"]["from_kuri"] == ""
    assert prep_body["address"] == kp.ss58_address and prep_body["sudo"] is False
    # the operator signed the relay's payload LOCALLY (only the signature crosses the wire)
    assert kp.signed == ["0xPAYLOAD"]
    assert sub_body["signature"] == "0x" + SIG.hex()
    assert sub_body["nonce"] == 3 and sub_body["call"] == "channel_custodian_metadata_updated"
    # the receipt maps through to the ExtrinsicReceipt shape callers expect (captured on last_receipt,
    # since update_custodian_metadata returns None exactly like MnembookClient's)
    receipt = rm.last_receipt
    assert receipt.is_success is True
    assert receipt.extrinsic_hash == "0xE" and receipt.block_number == 9


def test_batch_commit_write_carries_arikuris():
    fake = FakeRelay()
    kp = FakeKeypair()
    rm = RelayMnembook(BASE, keypair=kp, http_get=fake.get, http_post=fake.post)
    rm.update_custodian_metadata_with_arikuris(
        2, from_kuri="blake3://base", to_kuri="blake3://to", commit_kuri="blake3://c",
        arikuris=["blake3://a", "blake3://b"], commit_size=7, release_lock=False, signer=kp)
    _, prep_body = fake.posts[0]
    assert prep_body["call"] == "channel_custodian_metadata_updated_with_arikuris"
    assert prep_body["params"]["arikuris"] == ["blake3://a", "blake3://b"]


def test_receipt_events_flow_through_for_create_channel():
    # create_channel reads ChannelCreated's id off the receipt events — a relay-driven write must expose them
    submit = {"success": True, "block_hash": "0xB", "extrinsic_hash": "0xE", "block_number": 1,
              "events": [{"event_id": "ChannelCreated", "attributes": [77]}]}
    fake = FakeRelay(submit=submit)
    cid = _client(fake).create_channel("5Cfg", signer=FakeKeypair())
    assert cid == 77


def test_failed_submit_raises_chain_error():
    fake = FakeRelay(submit={"success": False, "error": "ChannelCustodianMetadataMismatch"})
    with pytest.raises(ChainError, match="Mismatch"):
        _client(fake).update_custodian_metadata(1, from_kuri="x", to_kuri="blake3://y",
                                                commit_kuri="blake3://c", commit_size=1,
                                                release_lock=False, signer=FakeKeypair())


def test_add_arikuri_idempotent_swallows_already_added():
    fake = FakeRelay(submit={"success": False, "error": "ArikuriAlreadyAdded"})
    out = _client(fake).add_arikuri("blake3://k", 1, signer=FakeKeypair(), idempotent=True)
    assert out is None  # the post-condition (kuri on-chain) already holds — a no-op, not a failure


def test_sudo_write_sets_sudo_flag():
    fake = FakeRelay()
    _client(fake).force_add_scribe("5Node", signer=FakeKeypair())
    _, prep_body = fake.posts[0]
    assert prep_body["sudo"] is True
    assert prep_body["call"] == "force_add_node_to_scribe_set"


def test_bearer_token_not_required_for_injected_transport():
    # token only affects the DEFAULT urllib transport; an injected transport is used as-is
    fake = FakeRelay()
    rm = RelayMnembook(BASE, keypair=FakeKeypair(), token="secret",
                       http_get=fake.get, http_post=fake.post)
    rm.add_arikuri("blake3://k", 1, signer=FakeKeypair())
    assert fake.posts  # went through the injected transport


# ---- the approval gate (manual signing mode) ------------------------------------------------------

def test_manual_mode_denial_never_touches_the_relay():
    fake = FakeRelay()
    rm = RelayMnembook(BASE, keypair=FakeKeypair(), http_get=fake.get, http_post=fake.post,
                       auto_sign=False, approver=lambda *_a: False)
    with pytest.raises(ApprovalDenied):
        rm.update_custodian_metadata(1, from_kuri="", to_kuri="blake3://to",
                                     commit_kuri="blake3://c", commit_size=1,
                                     release_lock=False, signer=FakeKeypair())
    assert fake.posts == []  # refused before prepare/submit — the key never signed


def test_auto_mode_write_is_audited():
    fake = FakeRelay()
    rm = _client(fake)
    rm.add_arikuri("blake3://k", 1, signer=FakeKeypair())
    assert rm.audit and rm.audit[-1]["call"] == "arikuri_added" and rm.audit[-1]["via"] == "relay"


# ---- reads served by the relay --------------------------------------------------------------------

def test_channel_custodian_metadata_hits_endpoint():
    fake = FakeRelay(get_map={"/chain/channel-metadata": {"channel": 1, "root_kuri": "blake3://root"}})
    assert _client(fake).channel_custodian_metadata(1) == "blake3://root"
    assert any("/chain/channel-metadata?channel=1" in u for u in fake.gets)


def test_channel_custodian_metadata_empty_is_none():
    fake = FakeRelay(get_map={"/chain/channel-metadata": {"channel": 1, "root_kuri": ""}})
    assert _client(fake).channel_custodian_metadata(1) is None


def test_channel_commit_policy_normalizes():
    fake = FakeRelay(get_map={"/chain/commit-policy": {"policy": {
        "granularity": "Content", "authorized_committer": "5Comm", "max_anchor_lag": 100}}})
    pol = _client(fake).channel_commit_policy(3)
    assert pol == {"granularity": "Content", "authorized_committer": "5Comm", "max_anchor_lag": 100}
    assert any("/chain/commit-policy?channel=3" in u for u in fake.gets)


def test_channel_commit_policy_fieldless_enum_and_default():
    fake = FakeRelay(get_map={"/chain/commit-policy": {"policy": {"granularity": {"Minimal": None}}}})
    assert _client(fake).channel_commit_policy(1)["granularity"] == "Minimal"
    empty = FakeRelay(get_map={"/chain/commit-policy": {}})
    assert _client(empty).channel_commit_policy(1)["granularity"] == "AdHoc"  # legacy default


def test_channel_functional_metadata_from_relay():
    fake = FakeRelay(get_map={"/chain/functional-metadata": {
        "channel": 3, "functional_metadata": "blake3://cfg"}})
    assert _client(fake).channel_functional_metadata(3) == "blake3://cfg"
    assert any("/chain/functional-metadata?channel=3" in u for u in fake.gets)


def test_channel_functional_metadata_unpublished_is_none():
    # null (never published) and "" (the empty-bytes spelling) both mean "no config pointer"
    for body in ({"channel": 1, "functional_metadata": None},
                 {"channel": 1, "functional_metadata": ""}, {}):
        assert _client(FakeRelay(get_map={"/chain/functional-metadata": body})
                       ).channel_functional_metadata(1) is None


BOOK = "5f0c2e1a-9b7d-5c3e-8a41-2d6f0e9b7c13"


def test_channel_for_book_from_relay():
    fake = FakeRelay(get_map={"/chain/book-channel": {"book": BOOK, "channel": 6}})
    assert _client(fake).channel_for_book(BOOK) == 6
    assert any(f"/chain/book-channel?book={BOOK}" in u for u in fake.gets)


def test_channel_for_book_unbound_is_none():
    for body in ({"book": BOOK, "channel": None}, {"book": BOOK, "channel": 0}, {}):
        assert _client(FakeRelay(get_map={"/chain/book-channel": body})).channel_for_book(BOOK) is None


def test_channel_for_book_refuses_an_answer_about_another_book():
    other = "00000000-0000-5000-8000-000000000000"
    fake = FakeRelay(get_map={"/chain/book-channel": {"book": other, "channel": 6}})
    with pytest.raises(ChainError, match="answered for"):
        _client(fake).channel_for_book(BOOK)


def test_channel_for_book_on_a_relay_without_the_endpoint_is_loud():
    """A relay deployed before /chain/book-channel answers 404: that must raise, never read as unbound."""
    def get(url):
        raise ChainError(f"relay GET {url} -> HTTP 404")
    c = RelayMnembook(BASE, keypair=FakeKeypair(), http_get=get, http_post=FakeRelay().post)
    with pytest.raises(ChainError, match="404"):
        c.channel_for_book(BOOK)


def test_commit_thread_head_and_size():
    fake = FakeRelay(get_map={"/chain/commit-thread": {
        "channel": 1, "latest_commit_kuri": "blake3://head", "latest_commit_size": 42}})
    rm = _client(fake)
    assert rm.channel_commit_head(1) == "blake3://head"
    assert rm.channel_commit_size(1) == 42


def test_supports_batch_flag():
    fake = FakeRelay()
    assert _client(fake).supports_batch_commit() is True                     # default: v6 chain
    assert _client(fake, supports_batch=False).supports_batch_commit() is False


def test_genesis_hash_from_signing_context():
    fake = FakeRelay(get_map={"/chain/signing-context": {"genesis": "0xGEN"}})
    assert _client(fake).genesis_hash() == "0xGEN"


def test_channel_adhoc_allowed_derived_from_policy():
    fake = FakeRelay(get_map={"/chain/commit-policy": {"policy": {"granularity": "Minimal"}}})
    assert _client(fake).channel_adhoc_arikuri_allowed(1) is False  # derived: granularity == Minimal


# ---- reads the relay does NOT expose fail LOUD (never a silent wrong answer) -----------------------

def test_has_arikuri_is_loud():
    with pytest.raises(ChainError, match="has_arikuri"):
        _client(FakeRelay()).has_arikuri("blake3://k", 1)


def test_unexposed_inherited_read_is_loud():
    # an inherited read the relay does not back (e.g. channel_actants -> _client.query) must fail clearly,
    # naming the missing endpoint — not return a wrong/empty answer
    with pytest.raises(ChainError, match="no node connection"):
        _client(FakeRelay()).channel_actants(1)


# ---- an identity held in a browser extension: signPayload from the relay's fields ------------------

class ExtensionSigner:
    def __init__(self):
        self.ss58_address = OP
        self.asked = []

    def sign(self, payload):
        raise AssertionError("an extrinsic was signed raw")

    def sign_payload(self, payload_bytes, fields, what=""):
        self.asked.append((payload_bytes, fields, what))
        return b"\x05" * 64


def test_an_extension_signer_signs_from_the_fields_the_relay_offers():
    fields = {"method": "0x01", "nonce": "0x00000003", "address": OP, "era": "0x00", "tip": "0x" + "0" * 32}
    fake = FakeRelay(prepare={"payload_hex": "0xabcd", "nonce": 3, "era": None, "tip": 0, "extension": fields})
    signer = ExtensionSigner()
    rm = RelayMnembook(BASE, keypair=FakeKeypair(), http_get=fake.get, http_post=fake.post)
    rm.update_custodian_metadata(1, from_kuri="", to_kuri="blake3://to", commit_kuri="blake3://c", commit_size=5,
                                 release_lock=False, signer=signer)
    raw, got, what = signer.asked[0]
    assert raw == bytes.fromhex("abcd") and got == fields and what == "channel_custodian_metadata_updated"
    assert fake.posts[1][1]["signature"] == "0x" + "05" * 64


def test_an_older_relay_says_it_cannot_ask_an_extension():
    from mnem_core.mnembook.client import ChainError
    fake = FakeRelay(prepare={"payload_hex": "0xabcd", "nonce": 3, "era": None, "tip": 0})
    rm = RelayMnembook(BASE, keypair=FakeKeypair(), http_get=fake.get, http_post=fake.post)
    import pytest
    with pytest.raises(ChainError, match="cannot ask a browser extension"):
        rm.update_custodian_metadata(1, from_kuri="", to_kuri="blake3://to", commit_kuri="blake3://c",
                                     commit_size=5, release_lock=False, signer=ExtensionSigner())
    assert len(fake.posts) == 1                          # nothing submitted



def test_relay_fields_that_disagree_with_its_payload_are_not_shown_to_the_extension():
    from mnem_core.mnembook.client import ChainError
    import pytest
    bad = {"method": "0x01", "nonce": "0x00000009", "address": OP, "era": "0x00", "tip": "0x0"}
    fake = FakeRelay(prepare={"payload_hex": "0xabcd", "nonce": 3, "era": None, "tip": 0, "extension": bad})
    signer = ExtensionSigner()
    rm = RelayMnembook(BASE, keypair=FakeKeypair(), http_get=fake.get, http_post=fake.post)
    with pytest.raises(ChainError, match="do not match"):
        rm.update_custodian_metadata(1, from_kuri="", to_kuri="blake3://to", commit_kuri="blake3://c",
                                     commit_size=5, release_lock=False, signer=signer)
    assert signer.asked == []
