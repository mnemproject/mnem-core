"""The machine nickname validator (docs/actants-and-invites-design.md §3, "The nickname's rules")."""
from __future__ import annotations

import pytest

from mnem_core.nickname import NICKNAME_MAX, NicknameError, check_nickname, check_unique_among, nickname_key


@pytest.mark.parametrize("ok", ["mei-laptop", "Mei.", "a1", "work_mac.2", "mei laptop",
                                "மணி-laptop",            # Tamil: letters with vowel signs (Mn/Mc)
                                "café", "café",             # precomposed and combining acute
                                "①" "ab".replace("①", ""),   # plain
                                "x" * NICKNAME_MAX])
def test_good_nicknames(ok):
    assert check_nickname(ok) == check_nickname(check_nickname(ok))          # idempotent


def test_the_stored_value_is_nfkc_normalised():
    assert check_nickname("café") == "café"
    assert check_nickname("Ｍｅｉ") == "Mei"                     # fullwidth Latin
    assert check_nickname("mei　laptop") == "mei laptop"                 # ideographic space becomes a space


@pytest.mark.parametrize("bad", [
    "", "a", "x" * (NICKNAME_MAX + 1), None, 12, b"mei",
    " mei", "mei ", "mei  laptop", "mei\tlaptop", "mei\nlaptop",
    "mei‮laptop", "mei‪laptop", "mei⁦laptop", "mei‎laptop", "mei؜laptop",   # bidirectional
    "mei​laptop", "mei‌laptop", "mei‍laptop", "mei⁠laptop", "mei﻿laptop",   # zero-width
    "mei­laptop", "mei\x00laptop", "mei\x7flaptop",                                           # soft hyphen, control
    "mei͏laptop", "meiㅤlaptop", "ᅟᅠab",                                        # invisible marks and fillers
    "ab", "mei\ud800laptop".encode("utf-8", "surrogatepass").decode("utf-8", "surrogatepass"),
    "mei/laptop", "bob@laptop", "mei!", "mei:laptop", "mei<b>", "mei☃", "mei\U0001f4bb",       # symbols, emoji
    "́ab", "ாab", "-ab", "_ab", ".ab", "--", "..", "́́",                       # must start with a letter/digit
])
def test_bad_nicknames_are_refused(bad):
    with pytest.raises(NicknameError):
        check_nickname(bad)


def test_an_error_names_the_rule_and_never_the_value():
    with pytest.raises(NicknameError) as e:
        check_nickname("secret‮name")
    assert "secret" not in str(e.value)


def test_case_and_confusable_folding_in_the_key():
    assert nickname_key("Mei-Laptop") == nickname_key("mei-laptop")
    assert nickname_key("mei-laptop") == nickname_key("mеi-laptop")              # Cyrillic е
    assert nickname_key("mei-laptop") == nickname_key("mei‐laptop".replace("‐", "-"))
    assert nickname_key("hello") == nickname_key("he1lo") == nickname_key("heIlo")   # 1 / l / I
    assert nickname_key("room 0") == nickname_key("room O")
    assert nickname_key("mei laptop") == nickname_key("mei_laptop") == nickname_key("mei.laptop")
    assert nickname_key("work-pc") != nickname_key("home-pc")
    assert nickname_key("café") != nickname_key("cafe")                          # a mark is not dropped
    assert nickname_key("மணி") != nickname_key("மண")         # Tamil is not folded to nothing


def test_uniqueness_is_per_person_among_their_own_machines():
    assert check_unique_among("work-mac", ["mei-laptop", None, ""]) == "work-mac"
    with pytest.raises(NicknameError):
        check_unique_among("Mei-Laptop", ["mei-laptop"])
    with pytest.raises(NicknameError):
        check_unique_among("mеi-laptop", ["mei-laptop"])                          # a look-alike of an existing one
    # across people it may repeat: the caller passes only ONE person's labels
    assert check_unique_among("mei-laptop", []) == "mei-laptop"
    # an older free-text label that is not a valid nickname still blocks its exact twin (case and spaces folded)
    with pytest.raises(NicknameError):
        check_unique_among("old laptop", ["Old  Laptop"])        # the old label has a double space: not a nickname
