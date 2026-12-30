"""`ops.read_correspondence` opens an answer sealed to a born-native identity. Seen live: every one was reported as an answer it
"could not open", because the join keys hold only the classical half of the key."""
import json
import os

import pytest

from mnem_core import operator_vault as ov
from mnem_core.correspondence import build_response_leaf
from mnem_core.ops import join_request as jr
from mnem_core.ops import read_correspondence as rc
from mnem_core.pq_seed import derive_pq_identity
from mnem_core.seed_words import new_mnemonic

UUID = "22222222-2222-4222-8222-222222222222"
PATH = f"/correspondence/2026-12/27/{UUID}.yobj"


class Person:
    def __init__(self, tmp_path):
        self.words = new_mnemonic()
        ident = derive_pq_identity(self.words)
        self.keys = {"sr25519_address": "5Person", "sr25519_mnemonic": "never used here", "enc_derivation": jr.ENC_DERIVATION_PQ,
                     "enc_public_hex": ident.x25519_public.hex(), "enc_private_hex": ident.x25519_private.hex()}
        self.leaf = build_response_leaf(request_uuid=UUID, response="yes", responded_at="2026-12-27T00:00:00Z", status="answered",
                                        recipient_enc_pub=ident.x25519_public, recipient_hybrid_pub=ident.public_bundle)
        self.keyfile = tmp_path / "join-keys.json"
        self.keyfile.write_text(json.dumps(self.keys))
        self.beside = tmp_path / "pq-words.json"

    def tell(self, words):
        self.beside.write_text(json.dumps({"pq_mnemonic": words}))


@pytest.fixture
def me(tmp_path, monkeypatch):
    p = Person(tmp_path)
    assert "v2" in p.leaf["scheme"]
    monkeypatch.setattr(rc, "walk_all_leaves", lambda *a, **k: [{"path": PATH, "kuri": "blake3://x"}])
    monkeypatch.setattr(rc, "_authorized_bytes", lambda *a: json.dumps(p.leaf).encode())
    return p


def _by_file(p, *more):
    return rc.main(["--index", "http://i", "--media", "http://m", "--principal-book", "b", "--keyfile", str(p.keyfile),
                    "--cursor-file", str(p.keyfile) + ".cursor", *more])


def test_the_words_beside_the_keyfile_open_it_and_are_never_printed(me, capsys):
    me.tell("  " + me.words.replace(" ", "\n") + " ")
    assert _by_file(me) == 0
    out = capsys.readouterr()
    assert "yes" in out.out and "could not open" not in out.err
    assert me.words.split()[0] + " " + me.words.split()[1] not in out.out + out.err


@pytest.mark.parametrize("beside, says", [(None, "PQ words are not in the vault"), ("other", "do not give its enc key"),
                                          ("torn", "PQ words are not in the vault"), ("list", "PQ words are not in the vault")])
def test_without_the_right_words_it_says_so_and_marks_nothing_read(me, capsys, beside, says):
    if beside == "other":
        me.tell(new_mnemonic())
    elif beside:
        me.beside.write_text({"torn": '{"pq_', "list": "[]"}[beside])
    with pytest.raises(SystemExit) as stop:
        _by_file(me)
    out = capsys.readouterr()
    assert says in str(stop.value) + out.err and "yes" not in out.out
    assert not os.path.exists(str(me.keyfile) + ".cursor")


def test_an_identity_that_was_not_born_native_reads_as_before(me, monkeypatch, capsys):
    from mnem_core.keywrap import generate_recipient_keypair
    priv, pub = generate_recipient_keypair()
    me.keyfile.write_text(json.dumps({"sr25519_mnemonic": "never used here", "enc_private_hex": priv.hex(), "enc_public_hex": pub.hex()}))
    me.leaf = build_response_leaf(request_uuid=UUID, response="old yes", responded_at="2026-12-27T00:00:00Z", status="answered",
                                  recipient_enc_pub=pub)
    me.tell("not even looked at")
    assert _by_file(me) == 0 and "old yes" in capsys.readouterr().out


def _bind(monkeypatch, tmp_path, me):
    class Ctx:
        root, deployment, identity, identity_json = str(tmp_path / "vault"), "d", "me", {}

        @staticmethod
        def join_keys():
            return dict(me.keys)
    monkeypatch.setattr(rc.vcli, "bind", lambda *a, **k: Ctx())
    monkeypatch.setattr(rc.vcli, "describe", lambda ctx: "bound")
    monkeypatch.setattr(rc, "vault_defaults", lambda ctx: {
        "index": "http://i", "media": "http://m", "principal_book": "b", "cursor_file": str(tmp_path / "c"),
        "sr25519_mnemonic": me.keys["sr25519_mnemonic"], "enc_private_hex": me.keys["enc_private_hex"]})
    keys = ov.keys_dir(Ctx.root, "d", "me")
    os.makedirs(keys)
    return lambda name, words: open(os.path.join(keys, name), "w").write(json.dumps({"pq_mnemonic": words}))


@pytest.mark.parametrize("name", ["pq-words.json", "pq-words.next.json", "pq-words.retired-20261220.json"])
def test_a_bound_vault_seat_opens_it_with_its_own_words_before_and_after_a_rotation(me, monkeypatch, capsys, tmp_path, name):
    keep = _bind(monkeypatch, tmp_path, me)
    keep("pq-words.json", new_mnemonic())
    keep(name, me.words)
    assert rc.main(["--deployment", "d", "--identity", "me"]) == 0
    assert "yes" in capsys.readouterr().out


def test_the_words_beside_the_keyfile_count_when_the_seat_holds_other_ones(me, monkeypatch, capsys, tmp_path):
    keep = _bind(monkeypatch, tmp_path, me)
    keep("pq-words.json", "not a phrase")
    keep("pq-words.next.json", new_mnemonic())
    me.tell(me.words)
    assert rc.main(["--deployment", "d", "--identity", "me", "--keyfile", str(me.keyfile)]) == 0
    assert "yes" in capsys.readouterr().out


@pytest.mark.parametrize("torn", ['{"pq_', "[]", "null"])
def test_a_damaged_words_file_in_the_vault_is_a_plain_refusal(me, monkeypatch, capsys, tmp_path, torn):
    _bind(monkeypatch, tmp_path, me)
    with open(os.path.join(ov.keys_dir(str(tmp_path / "vault"), "d", "me"), "pq-words.json"), "w") as f:
        f.write(torn)
    with pytest.raises(SystemExit) as stop:
        rc.main(["--deployment", "d", "--identity", "me"])
    assert "PQ words are not in the vault" in str(stop.value) + capsys.readouterr().err
