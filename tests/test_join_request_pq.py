"""The core join tools mint a PQ-native identity (post-quantum build plan N1b, design PD1/PD2/PD6).

`ops/join_request.py` mints a SEPARATE 24-word PQ seed beside the account words, derives `enc_key` and the hybrid
`enc_keys[]` entry from it (never from the account seed), keeps the words where it keeps the account words (the
key-custody copy and the operator vault, 0600) and never prints them; the identity record gets the born-native marker,
and only the minting path writes it. Packet 1 carries the entry and is signed as join_request 1.2.0, and a born-native
identity never sends a packet without it. `ops/register_join.py` opens Packet 2 with the PQ-seed bundle and refuses a
v1 keyring for a born-native identity.

Every seed and phrase here is generated at run time (throwaway). No real key, word list or secret.
"""
import base64
import hashlib
import json
import logging
import os
import stat

import pytest

substrateinterface = pytest.importorskip("substrateinterface")
Keypair = substrateinterface.Keypair

from mnem_core import keygrants, operator_vault as ov  # noqa: E402
from mnem_core.joinpackets import check_join_request, verify_join_request  # noqa: E402
from mnem_core.keywrap import (WRAP_SCHEME_V1, WRAP_SCHEME_V2, derive_recipient_keypair,  # noqa: E402
                               seal_key_to, seal_key_to_v2)
from mnem_core.ops import join_request as jr, register_join as rj  # noqa: E402
from mnem_core.pq_seed import ENC_DERIVATION_PQ_SEED, bundle_from_pq_seed, derive_pq_identity  # noqa: E402

ARCHIVE = "pq-test-archive"
BOOK = "e4104f18-dc82-51af-98ff-f7f4293eb5bf"


def _sr_verify(addr, msg, sig):
    try:
        return Keypair(ss58_address=addr).verify(msg, bytes.fromhex(sig))
    except Exception:  # noqa: BLE001
        return False


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A throwaway key-custody vault, operator vault and DEP workspace."""
    custody, vroot, dep = tmp_path / "custody", tmp_path / "opvault", tmp_path / "ws"
    monkeypatch.setenv("MNEM_VAULT", str(custody))
    monkeypatch.setenv(ov.VAULT_ENV, str(vroot))
    return {"custody": str(custody), "vault": str(vroot), "dep": str(dep)}


def _mint(env, capsys, caplog, *extra):
    caplog.set_level(logging.DEBUG)
    rc = jr.main(["--name", ARCHIVE, "--dep", env["dep"], "--vault", env["vault"], "--identity", "joiner", *extra])
    out = capsys.readouterr()
    return rc, out.out + out.err + caplog.text


def _seat(env):
    seat = jr.vcli.read_workspace_seat(env["dep"])
    assert seat is not None
    return seat


def _words_leaked(text: str, words: str) -> bool:
    """True if the phrase, or any run of three of its words, appears in `text`."""
    w = words.split()
    return words in text or any(" ".join(w[i:i + 3]) in text for i in range(len(w) - 2))


def _custody_files(env):
    out = []
    for root, _dirs, files in os.walk(env["custody"]):
        out += [os.path.join(root, f) for f in files]
    return out


# ---- the mint ------------------------------------------------------------------------------------------------------

def test_mint_derives_enc_key_from_the_pq_seed_and_never_prints_the_words(env, capsys, caplog):
    """RED on 0.23 code: the enc key came from the account seed (`derive_recipient_keypair(kp.seed_hex)`), and no PQ
    seed was minted."""
    rc, printed = _mint(env, capsys, caplog)
    assert rc == 0
    seat = _seat(env)
    keys = ov.read_join_keys(env["vault"], ARCHIVE, seat["identity"])
    pq = ov.read_pq_words(env["vault"], ARCHIVE, seat["identity"])
    assert keys and pq and pq["for_address"] == keys["sr25519_address"]
    words = pq["pq_mnemonic"]
    assert len(words.split()) == 24 and words != keys["sr25519_mnemonic"]
    ident = derive_pq_identity(words)
    assert keys["enc_public_hex"] == ident.x25519_public.hex()
    assert keys["enc_private_hex"] == ident.x25519_private.hex()
    assert keys["enc_derivation"] == ENC_DERIVATION_PQ_SEED == jr.ENC_DERIVATION_PQ
    # NOT the account-seed key
    account_seed = bytes(Keypair.create_from_mnemonic(keys["sr25519_mnemonic"]).seed_hex)
    assert derive_recipient_keypair(account_seed)[1].hex() != keys["enc_public_hex"]
    # the PQ words are their own file, never a field of join-keys.json, and 0600
    assert "pq_mnemonic" not in keys and words not in json.dumps(keys)
    pq_file = os.path.join(ov.keys_dir(env["vault"], ARCHIVE, seat["identity"]), ov.PQ_WORDS_NAME)
    assert stat.S_IMODE(os.stat(pq_file).st_mode) == 0o600
    # the key-custody copy holds them too (where the account words' copy is), 0600
    copies = [p for p in _custody_files(env) if p.endswith("pq-words.json")]
    assert len(copies) == 1 and stat.S_IMODE(os.stat(copies[0]).st_mode) == 0o600
    with open(copies[0], encoding="utf-8") as f:
        assert json.load(f)["pq_mnemonic"] == words
    # never printed or logged (stdout, stderr, logging)
    assert not _words_leaked(printed, words)
    assert not _words_leaked(printed, keys["sr25519_mnemonic"])
    assert keys["enc_public_hex"] in printed            # the public key is shown; the words are not


def test_mint_writes_the_born_native_marker(env, capsys, caplog):
    """RED on 0.23 code: no marker, no reader."""
    _mint(env, capsys, caplog)
    seat = _seat(env)
    marker = ov.read_pq_native(env["vault"], ARCHIVE, seat["identity"])
    assert marker is not None and ov._looks_like_a_timestamp(marker["since"])
    rec = ov.read_identity(env["vault"], ARCHIVE, seat["identity"])
    assert ov.is_pq_native(rec) and rec[ov.PQ_NATIVE_FIELD] == marker
    assert ov.required_backup_kinds(rec) == ("sr25519_seed", "x25519_enc_key", "pq_seed")


def test_legacy_workspace_mint_keeps_the_pq_words_beside_the_keys(env, capsys):
    """Without a vault sink (module callers): `<dep>/pq-words.json` (0600), never inside join-keys.json."""
    out = jr.generate_join_request(env["dep"], ARCHIVE, {"full_name": "Legacy"})
    printed = capsys.readouterr()
    with open(os.path.join(env["dep"], "join-keys.json"), encoding="utf-8") as f:
        keys = json.load(f)
    pq_path = os.path.join(env["dep"], jr.PQ_WORDS_WORKSPACE_NAME)
    assert stat.S_IMODE(os.stat(pq_path).st_mode) == 0o600
    words = jr.read_pq_words(env["dep"])
    assert words and "pq_mnemonic" not in keys
    assert keys["enc_public_hex"] == derive_pq_identity(words).x25519_public.hex() == out["enc_public_hex"]
    assert out["enc_keys"][0]["key"][:64] == out["enc_public_hex"]
    assert keys["pq_native"]["since"] == out["pq_native"]["since"]
    assert words not in json.dumps(out)                  # the words are not returned to the caller
    assert not _words_leaked(printed.out + printed.err, words)


# ---- the marker ----------------------------------------------------------------------------------------------------

def test_marker_absent_for_an_identity_created_the_old_way(env):
    ident = ov.init_identity(env["vault"], ARCHIVE, label="old", ss58=Keypair.create_from_mnemonic(
        Keypair.generate_mnemonic(24)).ss58_address)
    assert ov.read_pq_native(env["vault"], ARCHIVE, ident) is None
    assert not ov.is_pq_native(ov.read_identity(env["vault"], ARCHIVE, ident))


def test_marker_absent_for_an_identity_that_merely_holds_pq_words(env):
    """A bound operator identity has `keys/pq-words.json` and an account-seed enc key: it must NOT read as
    born-native. The marker is never inferred from the file."""
    kp = Keypair.create_from_mnemonic(Keypair.generate_mnemonic(24))
    ident = ov.init_identity(env["vault"], ARCHIVE, label="bound", ss58=kp.ss58_address)
    ov.write_pq_words(env["vault"], ARCHIVE, ident, Keypair.generate_mnemonic(24), for_address=kp.ss58_address)
    assert ov.read_pq_words(env["vault"], ARCHIVE, ident) is not None
    assert ov.read_pq_native(env["vault"], ARCHIVE, ident) is None
    assert not ov.is_pq_native(ov.read_identity(env["vault"], ARCHIVE, ident))
    assert ov.required_backup_kinds(ov.read_identity(env["vault"], ARCHIVE, ident)) == ov.REQUIRED_BACKUP_KINDS


def test_marker_is_written_only_at_creation(env):
    ss58 = Keypair.create_from_mnemonic(Keypair.generate_mnemonic(24)).ss58_address
    ident = ov.init_identity(env["vault"], ARCHIVE, label="later", ss58=ss58)
    # never added to an existing identity, by init_identity or write_identity
    with pytest.raises(ov.VaultError, match="born PQ-native"):
        ov.init_identity(env["vault"], ARCHIVE, label="later", ss58=ss58, pq_native_since="2026-12-17T00:00:00Z")
    rec = ov.read_identity(env["vault"], ARCHIVE, ident)
    with pytest.raises(ov.VaultError, match="born-native marker"):
        ov.write_identity(env["vault"], ARCHIVE, ident, {**rec, ov.PQ_NATIVE_FIELD: {"since": "2026-12-17T00:00:00Z"}})
    assert ov.read_pq_native(env["vault"], ARCHIVE, ident) is None
    # a born-native one keeps its first `since` on a re-run, and the marker cannot be dropped
    ss2 = Keypair.create_from_mnemonic(Keypair.generate_mnemonic(24)).ss58_address
    native = ov.init_identity(env["vault"], ARCHIVE, label="native", ss58=ss2, pq_native_since="2026-12-17T01:00:00Z")
    ov.init_identity(env["vault"], ARCHIVE, label="native", ss58=ss2, pq_native_since="2026-12-18T01:00:00Z")
    assert ov.read_pq_native(env["vault"], ARCHIVE, native) == {"since": "2026-12-17T01:00:00Z"}
    rec = ov.read_identity(env["vault"], ARCHIVE, native)
    with pytest.raises(ov.VaultError, match="born-native marker"):
        ov.write_identity(env["vault"], ARCHIVE, native, {k: v for k, v in rec.items() if k != ov.PQ_NATIVE_FIELD})
    with pytest.raises(ov.VaultError):
        ov.init_identity(env["vault"], ARCHIVE, label="x", ss58=ss58[:-1] + "Z", pq_native_since="yesterday")


@pytest.mark.parametrize("marker", [True, "2026-12-17T00:00:00Z", {}, {"since": ""}, {"since": "not a time"}])
def test_malformed_marker_reads_as_not_born_native(marker):
    assert not ov.is_pq_native({ov.PQ_NATIVE_FIELD: marker})


# ---- the backup gate covers the PQ seed ----------------------------------------------------------------------------

def test_backup_gate_needs_the_pq_seed_for_a_born_native_identity(env, capsys, caplog):
    _mint(env, capsys, caplog)
    seat = _seat(env)
    ctx = ov.OperatorContext(root=env["vault"], deployment=ARCHIVE, identity=seat["identity"],
                             deployment_json={}, identity_json=None, bound_by="test")
    ov.record_backup(env["vault"], ARCHIVE, seat["identity"], where="usb", kinds=ov.REQUIRED_BACKUP_KINDS)
    with pytest.raises(ov.NotBackedUp, match="pq_seed"):
        ov.require_backed_up(ctx)
    # the release flow records the marker's kinds (pq_seed included) and opens the gate; the words stay unprinted
    rc, printed = _mint(env, capsys, caplog, "--confirm-backup", "offline USB")
    assert rc == 0
    assert ov.require_backed_up(ctx)["kinds"] == ["sr25519_seed", "x25519_enc_key", "pq_seed"]
    words = ov.read_pq_words(env["vault"], ARCHIVE, seat["identity"])["pq_mnemonic"]
    assert not _words_leaked(printed, words)
    entry_key = jr.packet_enc_keys(env["dep"], ov.read_join_keys(env["vault"], ARCHIVE, seat["identity"]))[0]["key"]
    assert entry_key in printed                           # the markdown packet names the hybrid key


# ---- Packet 1 ------------------------------------------------------------------------------------------------------

def _released(env, capsys, caplog):
    _mint(env, capsys, caplog)
    _mint(env, capsys, caplog, "--confirm-backup", "offline USB")
    return _seat(env)


def _post(monkeypatch, env):
    sent = []

    def fake(method, url, body=None):
        sent.append(body)
        return {"uuid": "u-1", "poll_token": "t-1"}
    monkeypatch.setattr(jr, "_http_json", fake)
    jr.post_packet(env["dep"], "http://intake.test", {"deployment": ARCHIVE, "genesis": "0x00", "ss58_format": 42})
    return sent


def test_posted_packet_is_1_2_0_with_the_pq_entry(env, capsys, caplog, monkeypatch):
    seat = _released(env, capsys, caplog)
    (packet,) = _post(monkeypatch, env)
    keys = ov.read_join_keys(env["vault"], ARCHIVE, seat["identity"])
    assert packet["enc_key"] == keys["enc_public_hex"]
    (entry,) = packet["enc_keys"]
    assert entry["derivation"] == ENC_DERIVATION_PQ_SEED and entry["key"][:64] == packet["enc_key"]
    words = ov.read_pq_words(env["vault"], ARCHIVE, seat["identity"])["pq_mnemonic"]
    assert entry["key"] == derive_pq_identity(words).public_bundle.hex()
    assert check_join_request(packet, verify=_sr_verify)["key"] == entry["key"]
    swapped = json.loads(json.dumps(packet))
    swapped["enc_keys"][0]["key"] = entry["key"][:64] + derive_pq_identity(os.urandom(32)).mlkem_public.hex()
    assert not verify_join_request(swapped, verify=_sr_verify)
    assert words not in json.dumps(packet)


def test_born_native_packet_never_goes_without_its_entry(env, capsys, caplog, monkeypatch):
    """Fail closed: the PQ words gone, the tool refuses rather than send a 1.1.0 packet with an enc key whose
    ML-KEM half nobody could then seal to."""
    seat = _released(env, capsys, caplog)
    os.remove(os.path.join(ov.keys_dir(env["vault"], ARCHIVE, seat["identity"]), ov.PQ_WORDS_NAME))
    with pytest.raises(SystemExit, match="PQ words"):
        _post(monkeypatch, env)


def test_a_pre_n1b_identity_still_sends_1_1_0(env, monkeypatch):
    """[transition] an identity whose keys record the account-seed derivation sends what it sent before."""
    secrets = {"enc_derivation": "hkdf-sha256(sr25519-mini-secret)/mnem-enc-x25519/v1"}
    assert jr.packet_enc_keys(env["dep"], secrets) is None


# ---- register_join -------------------------------------------------------------------------------------------------

def _v2_entry(content_key: bytes, hybrid_public: bytes) -> dict:
    sealed = seal_key_to_v2(content_key, hybrid_public, context=keygrants._context(BOOK))
    return {"bookUUID": BOOK, "channel": 7, "scheme": WRAP_SCHEME_V2,
            "sealed_key_b64": base64.b64encode(sealed).decode(), "sha256": hashlib.sha256(sealed).hexdigest()}


def test_register_join_opens_a_v2_keyring_with_the_pq_seed(env, capsys, caplog):
    _mint(env, capsys, caplog)
    seat = _seat(env)
    keys = ov.read_join_keys(env["vault"], ARCHIVE, seat["identity"])
    words = ov.read_pq_words(env["vault"], ARCHIVE, seat["identity"])["pq_mnemonic"]
    assert rj.is_born_native(None, keys)
    priv = rj.reader_private(keys, born_native=True, pq_words=rj.pq_words_for(None, env["dep"]))
    assert priv == bundle_from_pq_seed(words)
    content_key = os.urandom(32)
    resp = {"keyring": [_v2_entry(content_key, derive_pq_identity(words).public_bundle)]}
    rj.refuse_v1_keyring(resp)                              # all v2: passes
    assert keygrants.unwrap_join_keyring(resp, priv) == {BOOK: content_key}


def test_register_join_refuses_a_v1_keyring_for_a_born_native_identity(env, capsys, caplog):
    _mint(env, capsys, caplog)
    keys = ov.read_join_keys(env["vault"], ARCHIVE, _seat(env)["identity"])
    sealed = seal_key_to(os.urandom(32), bytes.fromhex(keys["enc_public_hex"]), context=keygrants._context(BOOK))
    resp = {"keyring": [{"bookUUID": BOOK, "channel": 7, "scheme": WRAP_SCHEME_V1,
                         "sealed_key_b64": base64.b64encode(sealed).decode()}]}
    with pytest.raises(SystemExit, match="v2"):
        rj.refuse_v1_keyring(resp)
    with pytest.raises(SystemExit, match="PQ words"):
        rj.reader_private(keys, born_native=True, pq_words=None)
    with pytest.raises(SystemExit, match="do not give"):
        rj.reader_private(keys, born_native=True, pq_words=Keypair.generate_mnemonic(24))


def test_register_join_is_unchanged_for_an_identity_minted_before(env):
    mnemonic = Keypair.generate_mnemonic(24)
    seed = bytes(Keypair.create_from_mnemonic(mnemonic).seed_hex)
    priv, pub = derive_recipient_keypair(seed)
    kf = {"sr25519_mnemonic": mnemonic, "enc_private_hex": priv.hex(), "enc_public_hex": pub.hex(),
          "enc_derivation": "hkdf-sha256(sr25519-mini-secret)/mnem-enc-x25519/v1"}
    assert not rj.is_born_native(None, kf)
    from mnem_core.recipient_keys import recipient_private
    assert rj.reader_private(kf, born_native=False, pq_words=None) == recipient_private(kf)
