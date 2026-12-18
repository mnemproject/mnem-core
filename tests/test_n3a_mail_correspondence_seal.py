"""Post-quantum build plan N3a: the mail sealer (`mail.seal_mail`), the inbound email envelope
(`envelope.seal_email_body` / `deliver_email`) and the four correspondence lanes (`correspondence.deliver_*`) seal to
a recipient's HYBRID key (X25519 + ML-KEM-1024, keywrap v2) by the tier and fail-closed rule of N1b
(`keydelivery.seal_to_recipient`): PQ-seed label first, the old own-seed label [transition], then v1; a recipient
carrying a PQ-seed entry is NEVER sealed v1. Records name their scheme (mail 1.2.0 `schemes`; email and the lanes
1.1.0 `scheme`), and the frozen vector `contracts/mail-correspondence-seal-v2.json` keeps opening with the bundle of
the PQ seed.

Every seed here is generated at run time (throwaway) or is public test material. No real key, word list or secret."""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path

import pytest

from mnem_core import correspondence as corr
from mnem_core import envelope, keydelivery, keywrap, mail
from mnem_core.book_local_types import local_type_path
from mnem_core.crypto import generate_key
from mnem_core.keydelivery import KeyDeliveryError, seal_to_recipient
from mnem_core.keywrap import (ENC_DERIVATION_MLKEM, ENC_KEY_SCHEME_HYBRID, WRAP_SCHEME_V1, WRAP_SCHEME_V2,
                               KeyUnwrapError, derive_recipient_keypair, derive_recipient_keypair_v2,
                               hybrid_enc_key_entry, wrap_scheme_of)
from mnem_core.navigate import NotInTree
from mnem_core.pq_seed import ENC_DERIVATION_PQ_SEED, derive_pq_identity
from mnem_core.recipient_keys import bundle_from_pq_seed
from mnem_core.schema import YObjValidationError, _load, validate_yobj, ytype_name

ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / "contracts" / "mail-correspondence-seal-v2.json"
UUID = "b7c8d9e0-1a2b-4c3d-8e4f-5a6b7c8d9e01"
AT = "2026-12-18T00:00:00Z"
ADDR = "5Operator"


# ---- recipients --------------------------------------------------------------------------------------------------

def _entry(key: bytes, derivation=ENC_DERIVATION_PQ_SEED) -> dict:
    return {"scheme": ENC_KEY_SCHEME_HYBRID, "key": key.hex(), "derivation": derivation}


def _pq():
    """A PQ-native recipient: (record {enc_key, enc_keys}, the PQ seed, its 96-byte bundle, its 32-byte X25519 priv)."""
    seed = os.urandom(32)
    ident = derive_pq_identity(seed)
    rec = {"enc_key": ident.x25519_public.hex(), "enc_keys": [_entry(ident.public_bundle)]}
    return rec, seed, bundle_from_pq_seed(seed), ident.x25519_private


def _old_label():
    """[transition] A recipient that published only the retired own-seed entry: (record, its own-seed bundle)."""
    seed = os.urandom(32)
    priv, pub = derive_recipient_keypair_v2(seed)
    return {"enc_key": pub[:32].hex(), "enc_keys": [hybrid_enc_key_entry(seed, enc_key_hex=pub[:32].hex())]}, priv


def _v1():
    priv, pub = derive_recipient_keypair(os.urandom(32))
    return {"enc_key": pub.hex()}, priv, pub


def _principal(rec: dict, address: str = ADDR) -> dict:
    """A principal yObj `verify_principal` accepts under `_verify`, carrying `rec`'s enc_key and enc_keys."""
    out = {"ytype": "/ytypes/principal/", "principal_id": "pid-op", "enc_key": rec["enc_key"],
           "proof": [{"signed_by": address, "signature": f"sig-{address}"}]}
    if "enc_keys" in rec:
        out["enc_keys"] = copy.deepcopy(rec["enc_keys"])
    return out


def _verify(addr, msg, sig):
    return sig == f"sig-{addr}"


def _no_mlkem(monkeypatch):
    def boom(*a, **k):
        raise ImportError("no ML-KEM in this build")
    monkeypatch.setattr(keywrap, "seal_key_to_v2", boom)
    monkeypatch.setattr(corr, "seal_key_to_v2", boom)


def _resolver(*docs):
    """A `load` that resolves the given book-local type docs by name and everything else from the bundle."""
    local = {d["name"]: d for d in docs}

    def load(name):
        n = ytype_name(name)
        return local[n] if n in local else _load(n)
    return load


class _Book:
    """A minimal book: `retrieve(path, key=)`, `resolve(path)`, `file(...)`, as the type registration and the mail
    filer use them. Records every filed path."""
    root_kuri = "kuri-root"

    def __init__(self, leaves=None):
        self.leaves = dict(leaves or {})
        self.filed = []

    def retrieve(self, path, key=None):
        if path not in self.leaves:
            raise NotInTree(path)
        return self.leaves[path]

    def resolve(self, path):
        if path not in self.leaves:
            raise NotInTree(path)
        return path

    def file(self, path, data, *, key, signer, ytype, file_arikuri=True):
        self.leaves[path] = data
        self.filed.append(path)
        self.arikuri = getattr(self, "arikuri", {})
        self.arikuri[path] = file_arikuri
        return f"kuri-{len(self.filed)}"


def _doc_at(doc: dict, version: str, drop: str = None) -> dict:
    old = copy.deepcopy(doc)
    old["$version"] = version
    if drop:
        old["schema"]["properties"].pop(drop, None)
    return old


# ---- keydelivery.seal_to_recipient: the one choice ---------------------------------------------------------------

def test_seal_to_recipient_calls_exactly_one_sealer_and_passes_the_pq_seed_key():
    rec, *_ = _pq()
    calls = []
    out = seal_to_recipient(rec["enc_key"], rec, seal_v1=lambda: calls.append("v1") or "one",
                            seal_v2=lambda h: calls.append(h) or "two", what="t")
    assert out == "two" and calls == [bytes.fromhex(rec["enc_keys"][0]["key"])]
    calls.clear()
    v1rec, _, _ = _v1()
    assert seal_to_recipient(v1rec["enc_key"], v1rec, seal_v1=lambda: calls.append("v1") or "one",
                             seal_v2=lambda h: calls.append(h) or "two", what="t") == "one"
    assert calls == ["v1"]


def test_seal_to_recipient_refuses_and_never_calls_v1_for_a_pq_recipient():
    rec, *_ = _pq()
    called = []
    with pytest.raises(KeyDeliveryError, match="never sealed v1"):
        seal_to_recipient(rec["enc_key"], rec, seal_v1=lambda: called.append(1),
                          seal_v2=lambda h: called.append(2), hybrid=False, what="t")
    assert called == []

    def v2_fails(h):
        raise ValueError("bad ML-KEM key")
    with pytest.raises(KeyDeliveryError, match="v2 seal failed"):
        seal_to_recipient(rec["enc_key"], rec, seal_v1=lambda: called.append(1), seal_v2=v2_fails, what="t")
    assert called == []


# ---- mail.seal_mail ----------------------------------------------------------------------------------------------

def _ctx():
    return mail.mail_context(mail.mail_uuid("5Sender", ["5A"], AT))


def test_mail_v2_round_trip_for_a_pq_seed_recipient():
    rec, seed, bundle, x_priv = _pq()
    ctx = _ctx()
    sealed = mail.seal_mail(b"hello pq", {"5A": rec}, context=ctx)
    assert sealed["schemes"] == {"5A": WRAP_SCHEME_V2}
    assert wrap_scheme_of(base64.b64decode(sealed["wrapped_keys"]["5A"])) == WRAP_SCHEME_V2
    assert mail.open_mail(sealed["sealed_body"], sealed["wrapped_keys"]["5A"], bundle, context=ctx,
                          scheme=WRAP_SCHEME_V2) == b"hello pq"
    with pytest.raises(KeyUnwrapError):     # the X25519 half alone cannot open a v2 wrap
        mail.open_mail(sealed["sealed_body"], sealed["wrapped_keys"]["5A"], x_priv, context=ctx,
                       scheme=WRAP_SCHEME_V2)


def test_mail_v1_for_a_record_without_a_pq_seed_entry_and_for_a_raw_key():
    rec, priv, pub = _v1()
    ctx = _ctx()
    for recipient in (rec, pub):
        sealed = mail.seal_mail(b"hello v1", {"5A": recipient}, context=ctx)
        assert "schemes" not in sealed and set(sealed) == {"sealed_body", "wrapped_keys"}
        assert wrap_scheme_of(base64.b64decode(sealed["wrapped_keys"]["5A"])) == WRAP_SCHEME_V1
        assert mail.open_mail(sealed["sealed_body"], sealed["wrapped_keys"]["5A"], priv, context=ctx) == b"hello v1"


def test_mail_v1_to_the_pq_seed_enc_key_opens_with_the_pq_seed_bundle():
    rec, seed, bundle, _ = _pq()
    ctx = _ctx()
    sealed = mail.seal_mail(b"x", {"5A": {"enc_key": rec["enc_key"]}}, context=ctx)
    assert "schemes" not in sealed
    assert mail.open_mail(sealed["sealed_body"], sealed["wrapped_keys"]["5A"], bundle, context=ctx) == b"x"


def test_mail_mixed_recipients_record_only_the_v2_scheme():
    pq, _, bundle, _ = _pq()
    v1rec, v1priv, _ = _v1()
    ctx = _ctx()
    sealed = mail.seal_mail(b"both", {"5A": pq, "5B": v1rec}, context=ctx)
    assert sealed["schemes"] == {"5A": WRAP_SCHEME_V2}
    y = mail.build_mail("5S", ["5A", "5B"], created_at=AT, uuid="u-1", **sealed)
    y = dict(y, uuid=mail.mail_uuid("5Sender", ["5A"], AT))   # the context the seal used
    assert mail.open_mail_record(y, "5A", bundle) == b"both"
    assert mail.open_mail_record(y, "5B", v1priv) == b"both"


def test_mail_never_v1_for_a_pq_seed_recipient_and_refuses_the_whole_message(monkeypatch):
    pq, *_ = _pq()
    v1rec, _, _ = _v1()
    with pytest.raises(KeyDeliveryError, match="never sealed v1"):
        mail.seal_mail(b"x", {"5B": v1rec, "5A": pq}, context=_ctx(), hybrid=False)
    _no_mlkem(monkeypatch)
    with pytest.raises(KeyDeliveryError, match="v2 seal failed"):
        mail.seal_mail(b"x", {"5B": v1rec, "5A": pq}, context=_ctx())


@pytest.mark.parametrize("mutate", ["x25519_half", "two_pq_keys", "only_old_label_qualifies", "short_key"])
def test_mail_refuses_a_pq_recipient_without_a_single_qualifying_pq_seed_key(mutate):
    pq, *_ = _pq()
    other = derive_pq_identity(os.urandom(32)).public_bundle
    if mutate == "x25519_half":
        pq["enc_keys"] = [_entry(other)]
    elif mutate == "two_pq_keys":
        pq["enc_keys"].append(_entry(bytes.fromhex(pq["enc_key"]) + other[32:]))
    elif mutate == "only_old_label_qualifies":
        good = pq["enc_keys"][0]["key"]
        pq["enc_keys"] = [_entry(other), _entry(bytes.fromhex(good), ENC_DERIVATION_MLKEM)]
    else:
        pq["enc_keys"][0]["key"] = pq["enc_keys"][0]["key"][:-2]
    with pytest.raises(KeyDeliveryError, match="never sealed v1"):
        mail.seal_mail(b"x", {"5A": pq}, context=_ctx())


def test_mail_pq_seed_key_wins_over_an_old_label_key():
    seed = os.urandom(32)
    ident = derive_pq_identity(seed)
    old_seed = os.urandom(32)
    old_priv, old_pub = derive_recipient_keypair_v2(old_seed)
    old_key = ident.x25519_public + old_pub[32:]        # an old-label entry beside it, same X25519 half
    rec = {"enc_key": ident.x25519_public.hex(),
           "enc_keys": [_entry(old_key, ENC_DERIVATION_MLKEM), _entry(ident.public_bundle)]}
    ctx = _ctx()
    sealed = mail.seal_mail(b"pq wins", {"5A": rec}, context=ctx)
    wrapped = sealed["wrapped_keys"]["5A"]
    assert mail.open_mail(sealed["sealed_body"], wrapped, bundle_from_pq_seed(seed), context=ctx,
                          scheme=WRAP_SCHEME_V2) == b"pq wins"
    with pytest.raises(KeyUnwrapError):
        mail.open_mail(sealed["sealed_body"], wrapped, ident.x25519_private + old_priv[32:], context=ctx,
                       scheme=WRAP_SCHEME_V2)


def test_mail_old_label_recipient_gets_v2_and_falls_back_to_v1_without_mlkem(monkeypatch):
    rec, priv = _old_label()
    ctx = _ctx()
    sealed = mail.seal_mail(b"t", {"5A": rec}, context=ctx)
    assert sealed["schemes"] == {"5A": WRAP_SCHEME_V2}
    assert mail.open_mail(sealed["sealed_body"], sealed["wrapped_keys"]["5A"], priv, context=ctx,
                          scheme=WRAP_SCHEME_V2) == b"t"
    assert "schemes" not in mail.seal_mail(b"t", {"5A": rec}, context=ctx, hybrid=False)
    _no_mlkem(monkeypatch)
    assert "schemes" not in mail.seal_mail(b"t", {"5A": rec}, context=ctx)


def test_mail_refuses_malformed_recipients():
    with pytest.raises(KeyDeliveryError, match="no 32-byte"):
        mail.seal_mail(b"x", {"5A": {"enc_keys": []}}, context=_ctx())
    with pytest.raises(KeyDeliveryError, match="no 32-byte"):
        mail.seal_mail(b"x", {"5A": {"enc_key": "zz"}}, context=_ctx())
    with pytest.raises(ValueError, match="raw"):
        mail.seal_mail(b"x", {"5A": derive_pq_identity(os.urandom(32)).public_bundle}, context=_ctx())
    with pytest.raises(ValueError, match="raw"):
        mail.seal_mail(b"x", {"5A": "not-a-key"}, context=_ctx())


def test_open_mail_record_opens_by_the_recorded_scheme_only():
    rec, _, bundle, _ = _pq()
    uuid = mail.mail_uuid("5S", ["5A"], AT)
    sealed = mail.seal_mail(b"rec", {"5A": rec}, context=mail.mail_context(uuid))
    y = mail.build_mail("5S", ["5A"], created_at=AT, **sealed)
    assert y["uuid"] == uuid and y["schemes"] == {"5A": WRAP_SCHEME_V2}
    assert mail.open_mail_record(y, "5A", bundle) == b"rec"
    for bad in ({k: v for k, v in y.items() if k != "schemes"}, dict(y, schemes={"5A": WRAP_SCHEME_V1})):
        with pytest.raises(KeyUnwrapError):
            mail.open_mail_record(bad, "5A", bundle)
    with pytest.raises(KeyError):
        mail.open_mail_record(y, "5Nobody", bundle)


def test_build_mail_checks_the_schemes_map():
    kw = dict(created_at=AT, sealed_body="c2Vh", wrapped_keys={"5A": "d3I="})
    assert "schemes" not in mail.build_mail("5S", ["5A"], schemes={}, **kw)
    assert mail.build_mail("5S", ["5A"], schemes={"5A": WRAP_SCHEME_V2}, **kw)["schemes"] == {"5A": WRAP_SCHEME_V2}
    with pytest.raises(ValueError, match="not recipients"):
        mail.build_mail("5S", ["5A"], schemes={"5Z": WRAP_SCHEME_V2}, **kw)
    with pytest.raises(ValueError, match="unknown wrap scheme"):
        mail.build_mail("5S", ["5A"], schemes={"5A": "x25519/v9"}, **kw)
    with pytest.raises(ValueError, match="object"):
        mail.build_mail("5S", ["5A"], schemes=["5A"], **kw)


def test_mail_type_is_1_2_0_and_a_v2_record_needs_it():
    assert mail.MAIL_LOCAL_TYPE["$version"] == "1.2.0"
    rec, *_ = _pq()
    uuid = mail.mail_uuid("5S", ["5A"], AT)
    y = mail.build_mail("5S", ["5A"], created_at=AT, **mail.seal_mail(b"v", {"5A": rec},
                                                                     context=mail.mail_context(uuid)))
    validate_yobj(copy.deepcopy(y), strict=True, require_schema=True, load=_resolver(mail.MAIL_LOCAL_TYPE))
    old = _doc_at(mail.MAIL_LOCAL_TYPE, "1.1.0", drop="schemes")
    with pytest.raises(YObjValidationError):
        validate_yobj(copy.deepcopy(y), strict=True, require_schema=True, load=_resolver(old))


def _mail_book(type_doc):
    leaves = {} if type_doc is None else {local_type_path("mail"): json.dumps(type_doc).encode()}
    return _Book(leaves)


def _deposit(sealed, recipients=("5A",)):
    fields = {"sender": "5S", "recipients": list(recipients), "created_at": AT, **sealed}
    return [{"mime_type": "application/json", "data": json.dumps(fields)}]


def test_mail_filer_files_a_v2_mail_and_upgrades_a_stale_mailbox_type():
    rec, _, bundle, _ = _pq()
    uuid = mail.mail_uuid("5S", ["5A"], AT)
    sealed = mail.seal_mail(b"filed", {"5A": rec}, context=mail.mail_context(uuid))
    book = _mail_book(_doc_at(mail.MAIL_LOCAL_TYPE, "1.1.0", drop="schemes"))
    out = mail.mail_filer(book, _deposit(sealed), {}, key=b"k" * 32, signer=None)
    assert book.filed == [local_type_path("mail"), out["path"]]
    assert json.loads(book.leaves[local_type_path("mail")])["$version"] == "1.2.0"
    # the upgraded type leaf is reported for the anchor, with the kuri it was filed under
    assert out["typedef"] == {"path": local_type_path("mail"), "kuri": "kuri-1", "change": "modified"}
    assert out["kuri"] == "kuri-2" and set(out) == {"path", "kuri", "uuid", "root_kuri", "typedef"}
    assert book.arikuri == {local_type_path("mail"): True, out["path"]: True}
    filed = json.loads(book.leaves[out["path"]])
    assert filed["schemes"] == {"5A": WRAP_SCHEME_V2}
    assert mail.open_mail_record(filed, "5A", bundle) == b"filed"


@pytest.mark.parametrize("file_arikuri", [True, False])
def test_mail_filer_files_the_type_upgrade_with_the_mail_leafs_file_arikuri(file_arikuri):
    rec, *_ = _pq()
    uuid = mail.mail_uuid("5S", ["5A"], AT)
    sealed = mail.seal_mail(b"a", {"5A": rec}, context=mail.mail_context(uuid))
    book = _mail_book(_doc_at(mail.MAIL_LOCAL_TYPE, "1.1.0", drop="schemes"))
    out = mail.mail_filer(book, _deposit(sealed), {}, key=b"k" * 32, signer=None, file_arikuri=file_arikuri)
    assert book.arikuri == {local_type_path("mail"): file_arikuri, out["path"]: file_arikuri}
    assert out["typedef"]["kuri"] == "kuri-1"


def test_mail_filer_output_has_no_typedef_when_nothing_was_upgraded():
    rec, *_ = _pq()
    uuid = mail.mail_uuid("5S", ["5A"], AT)
    sealed = mail.seal_mail(b"a", {"5A": rec}, context=mail.mail_context(uuid))
    book = _mail_book(mail.MAIL_LOCAL_TYPE)                 # already current
    out = mail.mail_filer(book, _deposit(sealed), {}, key=b"k" * 32, signer=None, file_arikuri=False)
    assert set(out) == {"path", "kuri", "uuid", "root_kuri"} and book.filed == [out["path"]]
    assert book.arikuri == {out["path"]: False}


def test_mail_filer_leaves_the_type_alone_for_v1_mail_and_never_defines_an_absent_one():
    _, _, pub = _v1()
    uuid = mail.mail_uuid("5S", ["5A"], AT)
    sealed = mail.seal_mail(b"v1", {"5A": pub}, context=mail.mail_context(uuid))
    old = _doc_at(mail.MAIL_LOCAL_TYPE, "1.1.0", drop="schemes")
    book = _mail_book(old)
    out = mail.mail_filer(book, _deposit(sealed), {}, key=b"k" * 32, signer=None)
    assert book.filed == [out["path"]] and json.loads(book.leaves[local_type_path("mail")])["$version"] == "1.1.0"
    assert "typedef" not in out

    rec, *_ = _pq()
    bare = _mail_book(None)
    with pytest.raises(Exception):
        mail.mail_filer(bare, _deposit(mail.seal_mail(b"x", {"5A": rec}, context=mail.mail_context(uuid))), {},
                        key=b"k" * 32, signer=None)
    assert local_type_path("mail") not in bare.leaves


def test_mail_filer_refuses_a_stray_scheme_on_the_wire():
    rec, *_ = _pq()
    uuid = mail.mail_uuid("5S", ["5A"], AT)
    sealed = mail.seal_mail(b"x", {"5A": rec}, context=mail.mail_context(uuid))
    sealed["schemes"] = {"5Z": WRAP_SCHEME_V2}
    book = _mail_book(mail.MAIL_LOCAL_TYPE)
    with pytest.raises(ValueError, match="not recipients"):
        mail.mail_filer(book, _deposit(sealed), {}, key=b"k" * 32, signer=None)
    assert book.filed == []


# ---- envelope (inbound email) ------------------------------------------------------------------------------------

DOC = {"subject": "s", "text": "t", "html": None, "to": "a@x.test", "from": "b@x.test", "envelope_from": "b@x.test",
       "headers_subset": {}}
EUUID = "e0e0e0e0-0000-5000-8000-000000000003"


def _email(recipient, **kw):
    body = envelope.seal_email_body(DOC, recipient, context=envelope.email_context(EUUID), **kw)
    return envelope.build_email_record(uuid=EUUID, received_at=AT, verdicts={}, quarantined=False,
                                       message_id_hash="00", **body)


def test_email_v2_round_trip_and_v1_for_a_recipient_without_an_entry():
    rec, _, bundle, _ = _pq()
    r2 = _email(rec)
    assert r2["scheme"] == WRAP_SCHEME_V2
    assert envelope.open_email_body(r2, bundle) == DOC
    v1rec, v1priv, v1pub = _v1()
    for recipient in (v1rec, v1pub):
        r1 = _email(recipient)
        assert "scheme" not in r1
        assert envelope.open_email_body(r1, v1priv) == DOC
    validate_yobj(copy.deepcopy(r2), strict=True, require_schema=True, load=_resolver(envelope.EMAIL_LOCAL_TYPE))
    with pytest.raises(YObjValidationError):
        validate_yobj(copy.deepcopy(r2), strict=True, require_schema=True,
                      load=_resolver(_doc_at(envelope.EMAIL_LOCAL_TYPE, "1.0.0", drop="scheme")))


def test_email_never_v1_for_a_pq_seed_recipient():
    rec, *_ = _pq()
    with pytest.raises(KeyDeliveryError, match="never sealed v1"):
        _email(rec, hybrid=False)


def test_email_record_relabelled_does_not_open():
    rec, _, bundle, _ = _pq()
    r2 = _email(rec)
    with pytest.raises(KeyUnwrapError):
        envelope.open_email_body({k: v for k, v in r2.items() if k != "scheme"}, bundle)
    with pytest.raises(ValueError, match="unknown wrap scheme"):
        envelope.build_email_record(uuid=EUUID, received_at=AT, verdicts={}, quarantined=False, message_id_hash="",
                                    sealed_body="a", wrapped_key="b", scheme="x25519/v9")


class _EmailBook:
    def __init__(self):
        self.types, self.records = [], []

    def define_type(self, doc, *, signer):
        self.types.append(doc["$version"])

    def file_record(self, record, path, *, signer, ytype, public):
        self.records.append(path)


def test_deliver_email_refuses_a_v1_record_for_a_pq_seed_principal():
    rec, *_ = _pq()
    principal = _principal(rec)
    for record in (_email({"enc_key": rec["enc_key"]}), dict(_email(rec), scheme=WRAP_SCHEME_V1)):
        book = _EmailBook()
        with pytest.raises(envelope.EmailDeliveryError, match="never sealed v1"):
            envelope.deliver_email(book, principal, record, principal_address=ADDR, verify=_verify, signer=None,
                                   committed_at=AT)
        assert book.types == [] and book.records == []
    book = _EmailBook()
    envelope.deliver_email(book, principal, _email(rec), principal_address=ADDR, verify=_verify, signer=None,
                           committed_at=AT)
    assert book.types == ["1.1.0"] and len(book.records) == 1


def test_deliver_email_refuses_a_v1_wrap_labelled_v2_for_a_pq_seed_principal():
    rec, _, bundle, _ = _pq()
    principal = _principal(rec)
    v1_body = envelope.seal_email_body(DOC, {"enc_key": rec["enc_key"]}, context=envelope.email_context(EUUID))
    assert "scheme" not in v1_body
    lying = envelope.build_email_record(uuid=EUUID, received_at=AT, verdicts={}, quarantined=False,
                                        message_id_hash="00", scheme=WRAP_SCHEME_V2, **v1_body)
    genuine = _email(rec)
    v1_magic = base64.b64decode(genuine["wrapped_key"])
    truncated = dict(genuine, wrapped_key=base64.b64encode(v1_magic[:-1]).decode())   # v2 magic, wrong length
    for record in (lying, truncated, dict(genuine, wrapped_key="not base64!"),
                   {k: v for k, v in genuine.items() if k != "wrapped_key"}):
        book = _EmailBook()
        with pytest.raises(envelope.EmailDeliveryError, match="never sealed v1"):
            envelope.deliver_email(book, principal, record, principal_address=ADDR, verify=_verify, signer=None,
                                   committed_at=AT)
        assert book.types == [] and book.records == []
    book = _EmailBook()
    envelope.deliver_email(book, principal, genuine, principal_address=ADDR, verify=_verify, signer=None,
                           committed_at=AT)
    assert len(book.records) == 1 and envelope.open_email_body(genuine, bundle) == DOC


def test_deliver_email_still_files_v1_for_a_principal_without_an_entry():
    v1rec, _, _ = _v1()
    book = _EmailBook()
    envelope.deliver_email(book, _principal(v1rec), _email(v1rec), principal_address=ADDR, verify=_verify,
                           signer=None, committed_at=AT)
    assert len(book.records) == 1


# ---- the four correspondence lanes -------------------------------------------------------------------------------

REQUEST = {"uuid": UUID, "kind": "message", "created_at": AT, "requester": "5Req",
           "params": {"subject": "s", "body": "b"}}
SHARE = {"request_uuid": UUID, "requester": ADDR, "created_at": AT, "scope": "projects", "shared_at": AT,
         "shared": [{"project_id": "p", "project_uuid": "c0ffee00-0000-5000-8000-000000000001"}]}
SERVICE = {"service_kind": "cloudrun", "provider_ref": "svc", "endpoint": "https://svc.example.test",
           "status": "running", "project_uuid": "c0ffee00-0000-5000-8000-000000000001", "code_book": "cb-1"}


def _deliver(lane, principal, **kw):
    if lane == "response":
        return corr.deliver_response(UUID, "answer", AT, "closed", principal, ADDR, verify=_verify, **kw)
    if lane == "relay":
        return corr.deliver_relay(REQUEST, origin_book="ob", relayed_at=AT, principal_yobj=principal,
                                  target_address=ADDR, verify=_verify, **kw)
    if lane == "discovery":
        return corr.deliver_discovery(dict(SHARE), principal, ADDR, verify=_verify, **kw)
    return corr.deliver_deployment(SERVICE, principal, ADDR, delivered_at=AT, verify=_verify, **kw)


_OPEN = {"response": corr.open_response_leaf, "relay": corr.open_relay_leaf,
         "discovery": corr.open_discovery_leaf, "deployment": corr.open_deployment_leaf}
_EXPECT = {"response": lambda o: o["response"] == "answer" and o["status"] == "closed",
           "relay": lambda o: o["origin_book"] == "ob" and o["body"] == "b",
           "discovery": lambda o: o["shared"] == SHARE["shared"],
           "deployment": lambda o: o["endpoint"] == SERVICE["endpoint"]}
_DOCS = {"response": corr.CORRESPONDENCE_RESPONSE_TYPE_DOC, "relay": corr.CORRESPONDENCE_RELAY_TYPE_DOC,
         "discovery": corr.DISCOVERY_RESPONSE_TYPE_DOC, "deployment": corr.DEPLOYMENT_RECORD_TYPE_DOC}
LANES = list(_OPEN)


@pytest.mark.parametrize("lane", LANES)
def test_lane_v2_round_trip_for_a_pq_seed_principal(lane):
    rec, _, bundle, x_priv = _pq()
    leaf = json.loads(json.dumps(_deliver(lane, _principal(rec))))
    assert leaf["scheme"] == WRAP_SCHEME_V2
    assert wrap_scheme_of(bytes.fromhex(leaf["sealed"])) == WRAP_SCHEME_V2
    assert _EXPECT[lane](_OPEN[lane](leaf, bundle))
    with pytest.raises(KeyUnwrapError):
        _OPEN[lane](leaf, x_priv)                   # v2 needs the bundle
    validate_yobj(copy.deepcopy(leaf), strict=True, require_schema=True, load=_resolver(_DOCS[lane]))
    with pytest.raises(YObjValidationError):        # why the type doc moved to 1.1.0
        validate_yobj(copy.deepcopy(leaf), strict=True, require_schema=True,
                      load=_resolver(_doc_at(_DOCS[lane], "1.0.0", drop="scheme")))


@pytest.mark.parametrize("lane", LANES)
def test_lane_v1_for_a_principal_without_a_pq_seed_entry(lane):
    rec, priv, _ = _v1()
    leaf = _deliver(lane, _principal(rec))
    assert "scheme" not in leaf
    assert wrap_scheme_of(bytes.fromhex(leaf["sealed"])) == WRAP_SCHEME_V1
    assert _EXPECT[lane](_OPEN[lane](leaf, priv))
    # the same identity's PQ-seed bundle opens a v1 leaf sealed to its PQ-seed enc_key
    pq, _, bundle, _ = _pq()
    leaf = _deliver(lane, _principal({"enc_key": pq["enc_key"]}))
    assert "scheme" not in leaf and _EXPECT[lane](_OPEN[lane](leaf, bundle))


@pytest.mark.parametrize("lane", LANES)
def test_lane_never_v1_for_a_pq_seed_principal(lane, monkeypatch):
    rec, *_ = _pq()
    with pytest.raises(corr.CorrespondenceDeliveryError, match="never sealed v1"):
        _deliver(lane, _principal(rec), hybrid=False)
    broken = copy.deepcopy(rec)
    broken["enc_keys"] = [_entry(derive_pq_identity(os.urandom(32)).public_bundle)]
    with pytest.raises(corr.CorrespondenceDeliveryError, match="never sealed v1"):
        _deliver(lane, _principal(broken))
    _no_mlkem(monkeypatch)
    with pytest.raises(corr.CorrespondenceDeliveryError, match="v2 seal failed"):
        _deliver(lane, _principal(rec))


@pytest.mark.parametrize("lane", LANES)
def test_lane_old_label_principal_gets_v2_then_v1_without_mlkem(lane, monkeypatch):
    rec, priv = _old_label()
    leaf = _deliver(lane, _principal(rec))
    assert leaf["scheme"] == WRAP_SCHEME_V2 and _EXPECT[lane](_OPEN[lane](leaf, priv))
    assert "scheme" not in _deliver(lane, _principal(rec), hybrid=False)
    _no_mlkem(monkeypatch)
    assert "scheme" not in _deliver(lane, _principal(rec))


@pytest.mark.parametrize("lane", LANES)
def test_lane_leaf_relabelled_does_not_open(lane):
    rec, _, bundle, _ = _pq()
    leaf = _deliver(lane, _principal(rec))
    with pytest.raises(KeyUnwrapError):
        _OPEN[lane]({k: v for k, v in leaf.items() if k != "scheme"}, bundle)
    v1rec, v1priv, _ = _v1()
    v1leaf = _deliver(lane, _principal(v1rec))
    with pytest.raises(KeyUnwrapError):
        _OPEN[lane](dict(v1leaf, scheme=WRAP_SCHEME_V2), bundle)


@pytest.mark.parametrize("lane", LANES)
def test_lane_still_defers_an_unverified_principal(lane):
    rec, *_ = _pq()
    p = _principal(rec)
    p["proof"][0]["signature"] = "forged"
    with pytest.raises(corr.CorrespondenceDeliveryError):
        _deliver(lane, p)


def test_build_leaf_refuses_a_hybrid_key_for_another_x25519_key():
    _, _, pub = _v1()
    other = derive_pq_identity(os.urandom(32)).public_bundle
    with pytest.raises(ValueError, match="X25519 half"):
        corr.build_response_leaf(request_uuid=UUID, response="a", responded_at=AT, status="closed",
                                 recipient_enc_pub=pub, recipient_hybrid_pub=other)


def test_discovery_bad_share_is_a_value_error_not_a_seal_refusal():
    rec, *_ = _pq()
    bad = dict(SHARE, shared=[{"project_id": "p"}])       # missing project_uuid
    with pytest.raises(ValueError) as exc:
        corr.deliver_discovery(bad, _principal(rec), ADDR, verify=_verify)
    assert not isinstance(exc.value, corr.CorrespondenceDeliveryError)


def test_discovery_v2_keeps_the_length_bucket():
    rec, *_ = _pq()
    one = _deliver("discovery", _principal(rec))
    many = corr.deliver_discovery(dict(SHARE, shared=[{"project_id": f"p{i}", "project_uuid": f"u-{i}"}
                                                      for i in range(5)]), _principal(rec), ADDR, verify=_verify)
    assert len(one["sealed"]) == len(many["sealed"])


@pytest.mark.parametrize("lane", LANES)
def test_lane_type_docs_are_1_1_0_with_an_optional_scheme(lane):
    doc = _DOCS[lane]
    assert doc["$version"] == "1.1.0"
    assert "scheme" in doc["schema"]["properties"] and "scheme" not in doc["schema"]["required"]


@pytest.mark.parametrize("theirs, change", [(None, "added"), ("1.0.0", "modified"), ("1.1.0", None),
                                            ("1.2.0", None), ("2.0.0", None)])
def test_ensure_type_leaf_registers_or_upgrades_by_version(theirs, change):
    doc = corr.CORRESPONDENCE_RESPONSE_TYPE_DOC
    path = local_type_path("correspondence_response")
    book = _Book({} if theirs is None else {path: json.dumps(_doc_at(doc, theirs)).encode()})
    out = corr._ensure_response_type(book, key=b"k" * 32, signer=None)
    if change is None:
        assert out is None and book.filed == []
    else:
        assert out["change"] == change and book.filed == [path]
        assert json.loads(book.leaves[path])["$version"] == "1.1.0"


# ---- no old-seed label on new seals ------------------------------------------------------------------------------

@pytest.mark.parametrize("module", [mail, corr, envelope])
def test_sealer_modules_never_derive_or_publish_from_the_old_seed(module):
    src = Path(module.__file__).read_text()
    for name in ("ENC_DERIVATION_MLKEM", "derive_recipient_keypair_v2", "hybrid_enc_key_entry", "_MLKEM_INFO",
                 "bundle_from_seed", "bundle_from_mnemonic"):
        assert name not in src, f"{module.__name__} references {name}"


def test_new_seals_to_a_pq_recipient_with_both_labels_never_use_the_old_label_key():
    seed = os.urandom(32)
    ident = derive_pq_identity(seed)
    old_pub = derive_recipient_keypair_v2(os.urandom(32))[1]
    rec = {"enc_key": ident.x25519_public.hex(),
           "enc_keys": [_entry(ident.x25519_public + old_pub[32:], ENC_DERIVATION_MLKEM), _entry(ident.public_bundle)]}
    used = []
    seal_to_recipient(rec["enc_key"], rec, seal_v1=lambda: used.append("v1"), seal_v2=used.append, what="t")
    assert used == [ident.public_bundle]


# ---- the frozen vector -------------------------------------------------------------------------------------------

def _vector():
    return json.loads(VECTOR.read_text())


def _generator():
    spec = importlib.util.spec_from_file_location("make_mcsv2", ROOT / "contracts" / "make_mail_correspondence_seal_v2.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _open_vector_record(kind, rec, bundle, address):
    if kind == "mail":
        return mail.open_mail_record(rec, address, bundle).decode()
    if kind == "email":
        return envelope.open_email_body(rec, bundle)
    lane = {"correspondence_response": "response", "correspondence_relay": "relay",
            "discovery_response": "discovery", "deployment_record": "deployment"}[kind]
    return _OPEN[lane](rec, bundle)


def test_vector_type_versions_are_the_current_docs():
    v = _vector()
    assert v["format"] == "mnem-core/mail-correspondence-seal" and v["version"] == 2
    assert v["type_versions"] == {
        "mail": mail.MAIL_LOCAL_TYPE["$version"], "email": envelope.EMAIL_LOCAL_TYPE["$version"],
        **{d["name"]: d["$version"] for d in _DOCS.values()}}


@pytest.mark.parametrize("tier", ["v2", "v1"])
def test_vector_records_open_with_the_pq_seed_bundle(tier):
    v = _vector()
    bundle = bundle_from_pq_seed(bytes.fromhex(v["pq_seed_mini_secret_hex"]))
    alice = v["addresses"]["pq_native"]
    for kind, rec in v[tier].items():
        assert _open_vector_record(kind, rec, bundle, alice) == v["plaintexts"][kind], kind
        blob = (base64.b64decode(rec["wrapped_keys"][alice]) if kind == "mail"
                else base64.b64decode(rec["wrapped_key"]) if kind == "email" else bytes.fromhex(rec["sealed"]))
        assert wrap_scheme_of(blob) == (WRAP_SCHEME_V2 if tier == "v2" else WRAP_SCHEME_V1), kind


def test_vector_records_name_their_scheme_and_validate_strictly():
    v = _vector()
    alice, bob = v["addresses"]["pq_native"], v["addresses"]["v1_only"]
    docs = {"mail": mail.MAIL_LOCAL_TYPE, "email": envelope.EMAIL_LOCAL_TYPE, **{d["name"]: d for d in _DOCS.values()}}
    for kind, rec in v["v2"].items():
        if kind == "mail":
            assert rec["schemes"] == {alice: WRAP_SCHEME_V2}
        else:
            assert rec["scheme"] == WRAP_SCHEME_V2
    for kind, rec in v["v1"].items():
        assert "scheme" not in rec and "schemes" not in rec, kind
    for tier in ("v2", "v1"):
        for kind, rec in v[tier].items():
            validate_yobj(copy.deepcopy(rec), strict=True, require_schema=True, load=_resolver(docs[kind]))
    bob_priv = derive_recipient_keypair(bytes.fromhex(v["other_seed_hex"]))[0]
    for tier in ("v2", "v1"):
        assert mail.open_mail_record(v[tier]["mail"], bob, bob_priv).decode() == v["plaintexts"]["mail"]


def test_vector_recipient_matches_the_pq_seed_vector():
    v = _vector()
    ident = derive_pq_identity(bytes.fromhex(v["pq_seed_mini_secret_hex"]))
    assert v["recipient_enc_key"] == ident.x25519_public.hex()
    import hashlib
    assert v["recipient_hybrid_key_sha256"] == hashlib.sha256(ident.public_bundle).hexdigest()
    pq_vec = json.loads((ROOT / "contracts" / "pq-seed-identity-v1.json").read_text())
    assert v["recipient_enc_key"] in json.dumps(pq_vec)


def _shape(obj):
    """Every field except the randomised ciphertext, so a fresh build is compared field for field."""
    if isinstance(obj, dict):
        return {k: ("<sealed>" if k in ("sealed", "sealed_body", "wrapped_key") else
                    {a: "<sealed>" for a in obj[k]} if k == "wrapped_keys" else _shape(obj[k])) for k in obj}
    if isinstance(obj, list):
        return [_shape(x) for x in obj]
    return obj


def test_vector_shape_is_what_the_generator_builds_today():
    fresh = json.loads(json.dumps(_generator().build()))
    assert _shape(fresh) == _shape(_vector())
    for tier in ("v2", "v1"):
        for kind, rec in fresh[tier].items():
            old = _vector()[tier][kind]
            field = "sealed" if "sealed" in rec else "sealed_body"
            assert abs(len(rec[field]) - len(old[field])) == 0, kind     # same length: same payload, same scheme


def test_vector_generator_refuses_to_overwrite(monkeypatch, capsys):
    import runpy
    import sys
    monkeypatch.setattr(sys, "argv", ["make"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(str(ROOT / "contracts" / "make_mail_correspondence_seal_v2.py"), run_name="__main__")
    assert "frozen" in str(exc.value.code)
