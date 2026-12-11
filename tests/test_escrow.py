"""K2 keyring escrow — the pure half (mnem_core.escrow): seal/open, context binding, paths, the home grant."""
import pytest

from mnem_core import escrow
from mnem_core.crypto import generate_key
from mnem_core.escrow import (EscrowConfig, EscrowError, escrow_key_yobj, escrow_leaf_path, escrow_secret_yobj,
                            home_grant_path, home_grant_yobj, open_escrowed_key, open_escrowed_secret,
                            open_home_key, recovery_keypair_from_seed, recovery_public_from_seed)
from mnem_core.keygrants import keyring_book_of, select_grants_paths

HOME = "11111111-1111-5111-8111-111111111111"
BOOK = "22222222-2222-5222-8222-222222222222"
OTHER = "33333333-3333-5333-8333-333333333333"
SEED = bytes(range(32))


def test_escrowed_key_opens_only_with_the_home_key_and_its_own_book():
    home_key, book_key = generate_key(), generate_key()
    y = escrow_key_yobj(BOOK, book_key, home_book_uuid=HOME, home_key=home_key)
    assert open_escrowed_key(y, home_book_uuid=HOME, home_key=home_key) == book_key
    with pytest.raises(EscrowError):                                   # wrong home key
        open_escrowed_key(y, home_book_uuid=HOME, home_key=generate_key())
    with pytest.raises(EscrowError):                                   # filed under another home
        open_escrowed_key(y, home_book_uuid=OTHER, home_key=home_key)
    replay = dict(y, book_uuid=OTHER)                                  # replayed as another book's key
    with pytest.raises(EscrowError):
        open_escrowed_key(replay, home_book_uuid=HOME, home_key=home_key)
    tampered = dict(y, sealed=y["sealed"][:-2] + ("00" if y["sealed"][-2:] != "00" else "01"))
    with pytest.raises(EscrowError):
        open_escrowed_key(tampered, home_book_uuid=HOME, home_key=home_key)


def test_the_escrow_leaf_carries_ciphertext_only():
    home_key, book_key = generate_key(), generate_key()
    y = escrow_key_yobj(BOOK, book_key, home_book_uuid=HOME, home_key=home_key)
    blob = repr(y).encode()
    for k in (book_key, home_key):
        assert k not in blob and k.hex().encode() not in blob


def test_the_home_key_is_never_escrowed_under_itself():
    with pytest.raises(ValueError, match="never escrowed under itself"):
        escrow_key_yobj(HOME, generate_key(), home_book_uuid=HOME, home_key=generate_key())


def test_escrowed_secret_is_bound_to_its_chain_and_name():
    home_key, secret = generate_key(), b"validator session seed bytes"
    y = escrow_secret_yobj("portkey-chain-validator-1-session", secret, purpose="validator-session-seed",
                           genesis="0xABC", home_book_uuid=HOME, home_key=home_key)
    assert open_escrowed_secret(y, genesis="0xabc", home_key=home_key) == secret     # genesis case-folded
    with pytest.raises(EscrowError):
        open_escrowed_secret(y, genesis="0xdef", home_key=home_key)                  # another chain
    with pytest.raises(EscrowError):
        open_escrowed_secret(dict(y, secret_name="other"), genesis="0xabc", home_key=home_key)
    assert secret not in repr(y).encode() and secret.hex().encode() not in repr(y).encode()


def test_home_grant_opens_with_the_words_derived_key_and_a_second_custodian_is_one_more_entry():
    home_key = generate_key()
    priv, pub = recovery_keypair_from_seed(SEED)
    assert recovery_public_from_seed(SEED) == pub
    g = home_grant_yobj(HOME, home_key, pub)
    assert open_home_key(g, priv, pub) == home_key
    priv2, pub2 = recovery_keypair_from_seed(bytes(32 * [9]))
    g2 = home_grant_yobj(HOME, home_key, pub2, existing=g)            # the custodian changes: ONE new grant
    assert set(g2["grants"]) == {pub.hex(), pub2.hex()}
    assert open_home_key(g2, priv2, pub2) == home_key and open_home_key(g2, priv, pub) == home_key
    with pytest.raises(EscrowError):
        open_home_key(g, priv2, pub2)


def test_paths_are_sharded_safe_and_read_by_the_existing_keyring_readers():
    p = escrow_leaf_path(BOOK)
    assert p == f"/keyring/escrow/22/22/{BOOK}.yobj"
    assert escrow.book_of_escrow_path(p) == BOOK
    g = home_grant_path(HOME)
    # the home grant's stem is the book it grants, so collect-keys / KeyDeliverer readers already merge it
    assert keyring_book_of(g) == HOME and select_grants_paths([g, p], HOME) == [g]
    for bad in ("../x", "a/b", ".hidden", "", " x"):
        with pytest.raises(ValueError):
            escrow_leaf_path(bad)
        with pytest.raises(ValueError):
            escrow.secret_leaf_path(bad)


def test_escrow_config_holds_only_a_public_key_and_never_prints_the_signer():
    class _Kp:
        ss58_address = "5Cust"
        seed_hex = SEED
    cfg = EscrowConfig.from_signer(_Kp())
    assert cfg.recovery_public == recovery_public_from_seed(SEED) and cfg.custodian == "5Cust"
    assert "seed" not in repr(cfg) and SEED.hex() not in repr(cfg)
    priv, _pub = recovery_keypair_from_seed(SEED)
    assert priv not in repr(vars(cfg)).encode()


def test_escrow_config_refuses_a_signer_not_built_from_words():
    class _UriKp:
        ss58_address = "5Dev"
        seed_hex = None
    with pytest.raises(ValueError, match="recovery words"):
        EscrowConfig.from_signer(_UriKp())


def test_escrow_config_from_a_real_mnemonic_keypair_matches_K1():
    sub = pytest.importorskip("substrateinterface")
    m = sub.Keypair.generate_mnemonic()
    kp = sub.Keypair.create_from_mnemonic(m, ss58_format=42)
    cfg = EscrowConfig.from_signer(kp)
    from mnem_core.keywrap import derive_recipient_keypair
    assert cfg.recovery_public == derive_recipient_keypair(bytes(kp.seed_hex))[1]
    with pytest.raises(ValueError):
        EscrowConfig.from_signer(sub.Keypair.create_from_uri("//Alice"))


def test_opening_by_path_refuses_an_entry_that_names_another_book():
    home_key, k1 = generate_key(), generate_key()
    y = escrow_key_yobj(BOOK, k1, home_book_uuid=HOME, home_key=home_key)
    assert open_escrowed_key(y, home_book_uuid=HOME, home_key=home_key, book_uuid=BOOK) == k1
    with pytest.raises(EscrowError, match="replayed"):
        open_escrowed_key(y, home_book_uuid=HOME, home_key=home_key, book_uuid=OTHER)
