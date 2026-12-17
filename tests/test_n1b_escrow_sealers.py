"""Post-quantum build plan N1b, escrow / keygrants half: the escrow home grant written v2 to the custodian's PQ seed
(design PD1, PD7 point 2, inventory row E2), the refusal of a v1 home grant beside a v2 one, the Packet-2 keyring entry
chosen by the joiner's `enc_keys[]` entry (row E6), and the FAIL-CLOSED rule (a recipient carrying a PQ-seed entry is
never sealed v1). Also two N1c review gaps on `deliverable_hybrid_key` (the 1600-byte length check, the
case-insensitive enc_key match).

Every seed here is generated at run time (throwaway) or is an invented constant. No real key, word list or secret."""
import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from mnem_core import escrow, keygrants
from mnem_core.crypto import generate_key
from mnem_core.escrow import (EscrowConfig, EscrowError, escrow_key_yobj, escrow_leaf_path, home_grant_path,
                              home_grant_yobj, open_home_key, open_keyring, recovery_keypair_from_pq_seed,
                              recovery_keypair_from_seed)
from mnem_core.keydelivery import KeyDeliveryError, deliver_key, deliverable_hybrid_key, join_keyring_entry
from mnem_core.keywrap import (ENC_DERIVATION_MLKEM, ENC_KEY_SCHEME_HYBRID, WRAP_SCHEME_V1, WRAP_SCHEME_V2,
                               KeyUnwrapError, derive_recipient_keypair, derive_recipient_keypair_v2,
                               hybrid_enc_key_entry, wrap_scheme_of)
from mnem_core.pq_seed import ENC_DERIVATION_PQ_SEED, derive_pq_identity
from mnem_core.principal import _claim_msg, build_principal

HOME = "11111111-1111-5111-8111-111111111111"
BOOK = "22222222-2222-5222-8222-222222222222"
OTHER = "33333333-3333-5333-8333-333333333333"


# ---- helpers -----------------------------------------------------------------------------------------------------

class _Signer:
    """A stand-in custodian keypair built from (throwaway) account words: an address and a 32-byte mini secret."""
    def __init__(self, seed: bytes, addr: str = "5CustodianTest"):
        self.seed_hex = seed
        self.ss58_address = addr


def _pq_cfg(pq_seed=None, account_seed=None):
    pq_seed = pq_seed or os.urandom(32)
    signer = _Signer(account_seed or os.urandom(32))
    return EscrowConfig.from_pq_seed(signer, pq_seed), pq_seed, signer


class _Book:
    """A loaded home book: `walk()` paths and `read_public(path)` bytes, as `escrow.read_escrow` reads them."""
    def __init__(self, leaves: dict):
        self._leaves = {p: json.dumps(y).encode() for p, y in leaves.items()}

    def walk(self):
        return [(p, None) for p in self._leaves]

    def read_public(self, p):
        return self._leaves[p]


def _verify(addr, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr)).verify(bytes.fromhex(sig), msg)
        return True
    except Exception:
        return False


def _principal(enc_key_hex, enc_keys=None):
    sk = Ed25519PrivateKey.generate()
    addr = sk.public_key().public_bytes_raw().hex()
    pid = f"principal-{addr[:8]}"
    return build_principal(pid, "person", {addr: sk.sign(_claim_msg(pid)).hex()}, algo="ed25519",
                           enc_key=enc_key_hex, enc_keys=enc_keys), addr


def _pq_entry_raw(key: bytes, derivation=ENC_DERIVATION_PQ_SEED) -> dict:
    return {"scheme": ENC_KEY_SCHEME_HYBRID, "key": key.hex(), "derivation": derivation}


def _pq_joiner():
    """A throwaway joiner's Packet-1 view: (record {enc_key, enc_keys}, private bundle, x25519 public)."""
    ident = derive_pq_identity(os.urandom(32))
    rec = {"enc_key": ident.x25519_public.hex(), "enc_keys": [_pq_entry_raw(ident.public_bundle)]}
    return rec, ident.private_bundle, ident.x25519_public


def _old_label_joiner():
    """[transition] A joiner that published only the retired own-seed entry."""
    seed = os.urandom(32)
    priv, pub = derive_recipient_keypair_v2(seed)
    rec = {"enc_key": pub[:32].hex(), "enc_keys": [hybrid_enc_key_entry(seed, enc_key_hex=pub[:32].hex())]}
    return rec, priv, pub[:32]


def _v1_joiner():
    x_priv, x_pub = derive_recipient_keypair(os.urandom(32))
    return {"enc_key": x_pub.hex()}, x_priv, x_pub


def _no_mlkem(monkeypatch):
    def boom(*a, **k):
        raise ImportError("no ML-KEM in this build")
    monkeypatch.setattr(keygrants, "seal_key_to_v2", boom)


# ---- escrow: the home grant goes v2 to the PQ seed ---------------------------------------------------------------

def test_from_pq_seed_holds_only_the_pq_seed_public_halves():
    cfg, pq_seed, signer = _pq_cfg()
    ident = derive_pq_identity(pq_seed)
    assert cfg.recovery_public == ident.x25519_public
    assert cfg.recovery_hybrid_public == ident.public_bundle and len(cfg.recovery_hybrid_public) == 1600
    assert cfg.custodian == signer.ss58_address
    blob = repr(cfg).encode() + repr(vars(cfg)).encode()
    for secret in (pq_seed, ident.private_bundle, signer.seed_hex):
        assert secret not in blob and secret.hex().encode() not in blob
    assert "hybrid=True" in repr(cfg)


def test_from_pq_seed_refuses_the_custodians_own_account_seed():
    seed = os.urandom(32)
    with pytest.raises(ValueError, match="own account seed"):
        EscrowConfig.from_pq_seed(_Signer(seed), seed)


def test_escrow_config_refuses_a_hybrid_key_whose_x25519_half_is_not_recovery_public():
    ident = derive_pq_identity(os.urandom(32))
    with pytest.raises(ValueError, match="X25519"):
        EscrowConfig(custodian="5C", signer=None, recovery_public=os.urandom(32),
                     recovery_hybrid_public=ident.public_bundle)


def test_the_home_grant_is_written_v2_and_opens_with_the_pq_seed_bundle_only():
    cfg, pq_seed, signer = _pq_cfg()
    home_key = generate_key()
    g = cfg.home_grant_yobj(HOME, home_key)
    pub = cfg.recovery_public
    assert g["schemes"] == {pub.hex(): WRAP_SCHEME_V2}
    assert wrap_scheme_of(keygrants.grant_for(g, pub)) == WRAP_SCHEME_V2
    bundle, bundle_pub = recovery_keypair_from_pq_seed(pq_seed)
    assert bundle_pub == pub and len(bundle) == 96
    assert open_home_key(g, bundle, pub) == home_key
    # NOT with any key from the custodian's account seed
    acct_priv, acct_pub = recovery_keypair_from_seed(signer.seed_hex)
    with pytest.raises(EscrowError):
        open_home_key(g, acct_priv, acct_pub)                                    # no grant for the account key
    acct_bundle, _ = derive_recipient_keypair_v2(signer.seed_hex)
    with pytest.raises(EscrowError):
        open_home_key(g, acct_bundle, pub)                                       # the account-seed v2 bundle
    with pytest.raises(EscrowError):
        open_home_key(g, bundle[:32], pub)                                       # the X25519 half alone
    assert home_key not in json.dumps(g).encode() and home_key.hex() not in json.dumps(g)


def test_the_pq_words_alone_open_the_home_grant():
    sub = pytest.importorskip("substrateinterface")
    words = sub.Keypair.generate_mnemonic(24)
    cfg = EscrowConfig.from_pq_seed(_Signer(os.urandom(32)), words)
    home_key = generate_key()
    g = cfg.home_grant_yobj(HOME, home_key)
    bundle, pub = recovery_keypair_from_pq_seed(words)
    assert open_home_key(g, bundle, pub) == home_key


def test_open_keyring_opens_a_v2_home_grant_and_every_escrowed_key():
    cfg, pq_seed, signer = _pq_cfg()
    home_key, k1, k2 = generate_key(), generate_key(), generate_key()
    book = _Book({home_grant_path(HOME): cfg.home_grant_yobj(HOME, home_key),
                  escrow_leaf_path(BOOK): escrow_key_yobj(BOOK, k1, home_book_uuid=HOME, home_key=home_key),
                  escrow_leaf_path(OTHER): escrow_key_yobj(OTHER, k2, home_book_uuid=HOME, home_key=home_key)})
    bundle, pub = recovery_keypair_from_pq_seed(pq_seed)
    out = open_keyring(book, home_book_uuid=HOME, recovery_private=bundle, recovery_public=pub)
    assert out["home_key"] == home_key and out["keys"] == {HOME: home_key, BOOK: k1, OTHER: k2}
    assert out["failed"] == {}
    acct_priv, acct_pub = recovery_keypair_from_seed(signer.seed_hex)
    with pytest.raises(EscrowError):
        open_keyring(book, home_book_uuid=HOME, recovery_private=acct_priv, recovery_public=acct_pub)


def test_v1_home_grants_still_open_alone_and_beside_a_v2_one():
    seed = os.urandom(32)
    old = EscrowConfig.from_signer(_Signer(seed))
    home_key = generate_key()
    g1 = old.home_grant_yobj(HOME, home_key)                                     # an old chain's v1 home grant
    assert not g1.get("schemes")
    v1_priv, v1_pub = recovery_keypair_from_seed(seed)
    assert open_home_key(g1, v1_priv, v1_pub) == home_key
    book = _Book({home_grant_path(HOME): g1})
    assert open_keyring(book, home_book_uuid=HOME, recovery_private=v1_priv,
                        recovery_public=v1_pub)["home_key"] == home_key
    cfg, pq_seed, _ = _pq_cfg()
    g2 = cfg.home_grant_yobj(HOME, home_key, existing=g1)                       # v2 added to a v1 leaf: allowed
    assert set(g2["grants"]) == {v1_pub.hex(), cfg.recovery_public.hex()}
    assert open_home_key(g2, v1_priv, v1_pub) == home_key
    bundle, pub = recovery_keypair_from_pq_seed(pq_seed)
    assert open_home_key(g2, bundle, pub) == home_key
    book = _Book({home_grant_path(HOME): g2})
    for priv, pub_ in ((v1_priv, v1_pub), (bundle, pub)):
        assert open_keyring(book, home_book_uuid=HOME, recovery_private=priv,
                            recovery_public=pub_)["home_key"] == home_key


# ---- escrow: the refusal of a v1 grant beside a v2 one -----------------------------------------------------------

def test_a_v1_add_to_a_leaf_holding_a_v2_grant_is_refused():
    cfg, _, _ = _pq_cfg()
    home_key = generate_key()
    g = cfg.home_grant_yobj(HOME, home_key)
    _, v1_pub = recovery_keypair_from_seed(os.urandom(32))
    with pytest.raises(EscrowError, match="post-quantum") as exc:
        home_grant_yobj(HOME, home_key, v1_pub, g)
    msg = str(exc.value)
    for secret in (home_key.hex(), v1_pub.hex(), cfg.recovery_public.hex()):
        assert secret not in msg
    # still refused when a careless writer dropped the leaf's `schemes` (the v2 magic of the blob counts)
    with pytest.raises(EscrowError):
        home_grant_yobj(HOME, home_key, v1_pub, {k: v for k, v in g.items() if k != "schemes"})
    # a v1 add to a v1-only leaf is still allowed (an old chain's custodian change)
    g1 = home_grant_yobj(HOME, home_key, recovery_keypair_from_seed(os.urandom(32))[1])
    assert set(home_grant_yobj(HOME, home_key, v1_pub, g1)["grants"]) == set(g1["grants"]) | {v1_pub.hex()}


def test_a_missed_from_signer_call_site_errors_instead_of_adding_a_v1_home_grant():
    cfg, _, signer = _pq_cfg()
    home_key = generate_key()
    g = cfg.home_grant_yobj(HOME, home_key)
    missed = EscrowConfig.from_signer(signer)                                    # the same custodian, the old path
    assert missed.recovery_public != cfg.recovery_public                          # another map key
    with pytest.raises(EscrowError, match="from_pq_seed"):
        missed.home_grant_yobj(HOME, home_key, existing=g)
    with pytest.raises(EscrowError):                                             # the module function, positional
        home_grant_yobj(HOME, home_key, missed.recovery_public, g)


def test_the_schemes_map_is_preserved_when_the_leaf_is_rewritten():
    a, a_seed, _ = _pq_cfg()
    b, b_seed, _ = _pq_cfg()
    home_key = generate_key()
    v1_priv, v1_pub = recovery_keypair_from_seed(os.urandom(32))
    g0 = home_grant_yobj(HOME, home_key, v1_pub)                                 # an old v1 grant
    g1 = a.home_grant_yobj(HOME, home_key, existing=g0)
    g2 = b.home_grant_yobj(HOME, home_key, existing=g1)                          # the custodian changes
    assert g2["schemes"] == {a.recovery_public.hex(): WRAP_SCHEME_V2, b.recovery_public.hex(): WRAP_SCHEME_V2}
    for seed, cfg in ((a_seed, a), (b_seed, b)):                                 # both v2 grants still open as v2
        bundle, pub = recovery_keypair_from_pq_seed(seed)
        assert open_home_key(g2, bundle, pub) == home_key
    assert open_home_key(g2, v1_priv, v1_pub) == home_key                         # and the v1 one as v1
    merged = keygrants.merge_grants([g2], HOME)
    assert merged["schemes"] == g2["schemes"]


# ---- the Packet-2 keyring entry, chosen by the joiner's entry ----------------------------------------------------

def test_a_keyring_entry_to_a_pq_seed_joiner_is_v2():
    rec, bundle, x_pub = _pq_joiner()
    key = generate_key()
    e = join_keyring_entry(BOOK, 12, key, rec)
    assert e["scheme"] == WRAP_SCHEME_V2 and e["bookUUID"] == BOOK and e["channel"] == "12"
    assert keygrants.unwrap_keyring_entry(e, bundle) == key
    assert keygrants.unwrap_join_keyring({"keyring": [e]}, bundle) == {BOOK: key}
    with pytest.raises(KeyUnwrapError):
        keygrants.unwrap_keyring_entry(e, bundle[:32])                            # the X25519 half alone
    assert key.hex() not in json.dumps(e)


def test_a_keyring_entry_to_a_joiner_without_a_pq_seed_entry_keeps_todays_tiers():
    rec, x_priv, x_pub = _v1_joiner()
    key = generate_key()
    e = join_keyring_entry(BOOK, 12, key, rec)
    assert "scheme" not in e and keygrants.unwrap_keyring_entry(e, x_priv) == key
    rec, old_priv, old_x = _old_label_joiner()                                    # [transition] old label: v2
    e = join_keyring_entry(BOOK, 12, key, rec)
    assert e["scheme"] == WRAP_SCHEME_V2 and keygrants.unwrap_keyring_entry(e, old_priv) == key
    e = join_keyring_entry(BOOK, 12, key, rec, hybrid=False)                     # the opt-out still applies to it
    assert "scheme" not in e and keygrants.unwrap_keyring_entry(e, old_priv) == key


def test_a_keyring_entry_fails_closed_for_a_pq_seed_joiner(monkeypatch):
    rec, bundle, x_pub = _pq_joiner()
    with pytest.raises(KeyDeliveryError, match="never sealed v1"):
        join_keyring_entry(BOOK, 12, generate_key(), rec, hybrid=False)
    stray = derive_pq_identity(os.urandom(32)).public_bundle                     # a PQ entry for another X25519 key
    with pytest.raises(KeyDeliveryError, match="no single"):
        join_keyring_entry(BOOK, 12, generate_key(), {"enc_key": x_pub.hex(), "enc_keys": [_pq_entry_raw(stray)]})
    _no_mlkem(monkeypatch)
    with pytest.raises(KeyDeliveryError, match="not sealed v1"):
        join_keyring_entry(BOOK, 12, generate_key(), rec)
    rec_old, old_priv, _ = _old_label_joiner()                                    # without a PQ entry: v1, as before
    key = generate_key()
    e = join_keyring_entry(BOOK, 12, key, rec_old)
    assert "scheme" not in e and keygrants.unwrap_keyring_entry(e, old_priv) == key


def test_a_keyring_entry_needs_an_enc_key():
    with pytest.raises(KeyDeliveryError, match="no enc_key"):
        join_keyring_entry(BOOK, 12, generate_key(), {"enc_keys": []})


def test_seal_keyring_entry_refuses_a_hybrid_key_for_another_x25519_key():
    rec, _, _ = _pq_joiner()
    other = derive_pq_identity(os.urandom(32)).public_bundle
    with pytest.raises(ValueError, match="X25519 half"):
        keygrants.seal_keyring_entry(BOOK, 1, generate_key(), rec["enc_key"], hybrid_public=other)


# ---- deliver_key fails closed: never a silent v1 to a PQ-seed recipient ------------------------------------------

def test_deliver_key_refuses_and_writes_nothing_when_the_mlkem_seal_fails_for_a_pq_seed_recipient(monkeypatch):
    ident = derive_pq_identity(os.urandom(32))
    p, addr = _principal(ident.x25519_public.hex(), [_pq_entry_raw(ident.public_bundle)])
    _no_mlkem(monkeypatch)
    v1_priv, v1_pub = derive_recipient_keypair(os.urandom(32))
    existing = keygrants.add_grant(keygrants.empty_grants(BOOK), generate_key(), v1_pub)
    before = json.dumps(existing, sort_keys=True)
    with pytest.raises(KeyDeliveryError, match="v2 seal failed"):
        deliver_key(BOOK, generate_key(), p, addr, verify=_verify, grants_yobj=existing)
    assert json.dumps(existing, sort_keys=True) == before
    assert ident.x25519_public.hex() not in existing["grants"]


def test_deliver_key_refuses_a_pq_seed_recipient_whose_only_qualifying_key_is_old_label():
    """A PQ-seed entry that does not qualify beside a qualifying old-label one: the tier rule picks the old key, but a
    PQ-seed recipient gets v2 to its PQ-seed key or nothing (the plan's 'no PQ-seed key qualifies')."""
    seed = os.urandom(32)
    _, old_pub = derive_recipient_keypair_v2(seed)
    stray = derive_pq_identity(os.urandom(32)).public_bundle
    p, addr = _principal(old_pub[:32].hex(), [_pq_entry_raw(stray), hybrid_enc_key_entry(seed, enc_key_hex=old_pub[:32].hex())])
    assert deliverable_hybrid_key(p, addr, verify=_verify) == old_pub
    with pytest.raises(KeyDeliveryError, match="no single"):
        deliver_key(BOOK, generate_key(), p, addr, verify=_verify)


# ---- N1c review gaps (tests only) --------------------------------------------------------------------------------

def test_a_1599_byte_pq_labelled_key_does_not_qualify_and_leaves_the_old_tier_in_play():
    seed = os.urandom(32)
    _, old_pub = derive_recipient_keypair_v2(seed)
    x_pub = old_pub[:32]
    short = x_pub + derive_pq_identity(os.urandom(32)).mlkem_public[:-1]         # right X25519 half, 1599 bytes
    assert len(short) == 1599
    old = hybrid_enc_key_entry(seed, enc_key_hex=x_pub.hex())
    p, addr = _principal(x_pub.hex(), [_pq_entry_raw(short), old])
    assert deliverable_hybrid_key(p, addr, verify=_verify) == old_pub
    p, addr = _principal(x_pub.hex(), [_pq_entry_raw(short)])                    # alone it is no key at all
    assert deliverable_hybrid_key(p, addr, verify=_verify) is None


def test_an_uppercase_enc_key_still_finds_the_hybrid_key():
    ident = derive_pq_identity(os.urandom(32))
    p, addr = _principal(ident.x25519_public.hex().upper(), [_pq_entry_raw(ident.public_bundle)])
    assert p["enc_key"] == ident.x25519_public.hex().upper()
    assert deliverable_hybrid_key(p, addr, verify=_verify) == ident.public_bundle
    key = generate_key()
    g = deliver_key(BOOK, key, p, addr, verify=_verify)
    assert g["schemes"] == {ident.x25519_public.hex(): WRAP_SCHEME_V2}
    assert keygrants.unwrap_content_key(g, ident.private_bundle, ident.x25519_public) == key
    old_entry_upper = _pq_entry_raw(ident.public_bundle, derivation=ENC_DERIVATION_MLKEM)
    p, addr = _principal(ident.x25519_public.hex().upper(), [old_entry_upper])   # and in the old tier
    assert deliverable_hybrid_key(p, addr, verify=_verify) == ident.public_bundle


# ---- from_pq_seed refuses the account's own seed by PUBLIC KEY, in every spelling (review of #3) -----------------

class _Stub:
    """A signer exposing only the attributes given (a stand-in for keypairs built in other ways)."""
    def __init__(self, **attrs):
        self.ss58_address = "5CustodianStub"
        for k, v in attrs.items():
            setattr(self, k, v)


def _accounts():
    sub = pytest.importorskip("substrateinterface")
    words24 = sub.Keypair.generate_mnemonic(24)
    words12 = sub.Keypair.generate_mnemonic(12)
    acct24 = sub.Keypair.create_from_mnemonic(words24, ss58_format=42)
    acct12 = sub.Keypair.create_from_mnemonic(words12, ss58_format=42)
    return sub, words24, acct24, words12, acct12


def _pub_spellings(pub: bytes):
    return [pub, bytearray(pub), pub.hex(), "0x" + pub.hex(), "0X" + pub.hex().upper(), pub.hex().upper(),
            f"  {pub.hex()} "]


def test_from_pq_seed_refuses_the_own_seed_in_every_signer_and_seed_spelling():
    sub, words24, acct24, words12, acct12 = _accounts()
    seed24, seed12 = bytes(acct24.seed_hex), bytes(acct12.seed_hex)
    no_seed24 = sub.Keypair.create_from_private_key(acct24.private_key, ss58_address=acct24.ss58_address)
    no_seed12 = sub.Keypair.create_from_private_key(acct12.private_key, ss58_address=acct12.ss58_address)
    assert no_seed24.seed_hex is None and no_seed12.seed_hex is None
    cases = [
        (no_seed24, words24),                                                # (1) no seed on the signer, own words
        (no_seed24, seed24),                                                 # (2) the same signer, own mini secret
        (_Stub(seed_hex="0X" + seed24.hex().upper()), seed24),               # (3) upper-case 0X seed_hex
        (_Stub(seed_hex="0X" + seed24.hex().upper()), words24),
        (no_seed12, seed12),                                                 # (5) 12-word account, no seed, own mini
    ]
    cases += [(_Stub(public_key=s), words24) for s in _pub_spellings(bytes(acct24.public_key))]   # (4) public key only
    cases += [(_Stub(public_key=s), seed24) for s in _pub_spellings(bytes(acct24.public_key))]
    for signer, own in cases:
        with pytest.raises(ValueError, match="own account seed"):
            EscrowConfig.from_pq_seed(signer, own)


def test_from_pq_seed_accepts_a_separate_pq_seed_with_every_signer_spelling():
    sub, words24, acct24, words12, acct12 = _accounts()
    pq_words = sub.Keypair.generate_mnemonic(24)
    no_seed = sub.Keypair.create_from_private_key(acct24.private_key, ss58_address=acct24.ss58_address)
    signers = [acct24, acct12, no_seed, _Stub(seed_hex="0X" + bytes(acct24.seed_hex).hex().upper()),
               _Stub(seed_hex=bytes(acct24.seed_hex))]
    signers += [_Stub(public_key=s) for s in _pub_spellings(bytes(acct24.public_key))]
    expected = derive_pq_identity(pq_words).public_bundle
    for signer in signers:
        for pq in (pq_words, os.urandom(32)):
            cfg = EscrowConfig.from_pq_seed(signer, pq)
            assert len(cfg.recovery_hybrid_public) == 1600
        assert EscrowConfig.from_pq_seed(signer, pq_words).recovery_hybrid_public == expected


@pytest.mark.parametrize("signer", [_Stub(), _Stub(seed_hex=None, public_key=None), _Stub(seed_hex="zz", public_key="x"),
                                    _Stub(public_key=b"\x01" * 31), _Stub(seed_hex=12345)],
                         ids=["nothing", "nones", "junk", "short-pub", "int-seed"])
def test_from_pq_seed_refuses_a_signer_it_cannot_check(signer):
    with pytest.raises(ValueError, match="cannot read the signer"):
        EscrowConfig.from_pq_seed(signer, os.urandom(32))


# ---- review of #3, non-blocking items ---------------------------------------------------------------------------

def test_holds_v2_grant_reads_the_schemes_map_on_its_own():
    """A leaf whose `schemes` says v2 for a recipient but whose blobs carry no v2 magic still counts as holding v2."""
    home_key = generate_key()
    _, pub = recovery_keypair_from_seed(os.urandom(32))
    leaf = home_grant_yobj(HOME, home_key, pub)                                   # a v1 blob
    assert not escrow.holds_v2_grant(leaf)
    labelled = {**leaf, "schemes": {pub.hex(): WRAP_SCHEME_V2}}
    assert escrow.holds_v2_grant(labelled)
    with pytest.raises(EscrowError, match="post-quantum"):
        home_grant_yobj(HOME, home_key, recovery_keypair_from_seed(os.urandom(32))[1], labelled)


@pytest.mark.parametrize("n", [1599, 1601])
def test_escrow_config_refuses_a_hybrid_key_of_the_wrong_length(n):
    ident = derive_pq_identity(os.urandom(32))
    bundle = (ident.public_bundle + b"\x00")[:n]
    assert bundle[:32] == ident.x25519_public
    with pytest.raises(ValueError, match="1600-byte"):
        EscrowConfig(custodian="5C", signer=None, recovery_public=ident.x25519_public, recovery_hybrid_public=bundle)
