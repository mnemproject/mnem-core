"""mnem_core.seed_words — every NEW phrase is 24 words; a read-back still takes any standard BIP-39 length."""
import pytest

from mnem_core import seed_words as sw

sub = pytest.importorskip("substrateinterface")


def test_new_mnemonic_is_24_words_a_keypair_accepts():
    phrase = sw.new_mnemonic()
    assert sw.MNEMONIC_WORDS == 24 and len(phrase.split()) == 24
    assert sub.Keypair.validate_mnemonic(phrase)
    kp = sub.Keypair.create_from_mnemonic(phrase, ss58_format=42)
    assert len(bytes(kp.seed_hex)) == 32 and kp.ss58_address.startswith("5")


def test_new_mnemonic_is_fresh_each_time():
    assert sw.new_mnemonic() != sw.new_mnemonic()


def test_a_12_word_phrase_still_restores_its_identity_and_enc_key():
    """An existing 12-word identity keeps its address and its words-derived enc key (frozen vector)."""
    from mnem_core.keywrap import derive_recipient_keypair
    phrase = "bottom drive obey lake curtain smoke basket hold race lonely fit walk"   # public dev vector
    assert sw.is_accepted_length(phrase) and sw.word_count(phrase) == 12
    kp = sub.Keypair.create_from_mnemonic(phrase, ss58_format=42)
    assert kp.ss58_address == "5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV"
    _, pub = derive_recipient_keypair(bytes(kp.seed_hex))
    assert pub.hex() == "df964036caa8ebc41be012f4f110f29ba56a5e39b0bc5d4bbd1d748331e79a1b"


@pytest.mark.parametrize("n", [12, 15, 18, 21, 24])
def test_every_standard_length_is_accepted(n):
    phrase = sub.Keypair.generate_mnemonic(words=n)
    assert sw.is_accepted_length(phrase)
    sub.Keypair.create_from_mnemonic(phrase)          # restores without error


@pytest.mark.parametrize("n", [0, 11, 13, 23, 25])
def test_other_lengths_are_not(n):
    assert not sw.is_accepted_length(" ".join(["abandon"] * n))
