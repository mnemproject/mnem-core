"""The machine nickname: the one validator for `profile.device` (docs/actants-and-invites-design.md §3, "The
nickname's rules"; Q11).

A nickname names ONE MACHINE ("mei-laptop"). The joiner chooses it, it is shown on approval cards, and it is
**a label, never an identity**: no decision reads it. It is stored as the address row's `device` label. So the
rules keep it plain text that cannot pass for something else on a card:

  * Unicode letters and digits, with their combining marks (so Tamil and other scripts work), single spaces,
    `-`, `_` and `.`;
  * NFKC-normalised (the stored value is the normalised one), 2 to 32 characters after that;
  * no leading or trailing space, no two spaces in a row;
  * no control, bidirectional, zero-width or other format character (Unicode category Cc or Cf), no surrogate,
    private-use or unassigned code point, and a short list of invisible letters and marks (`_INVISIBLE`);
  * it starts with a letter or a digit (a lone combining mark would draw over whatever precedes it on a card)
    and holds at least one letter or digit.

UNIQUENESS is per person, case- and confusable-folded (`nickname_key`): two of ONE person's machines may not
fold to the same key, so "Mei-Laptop" and "mei-laptop" are one name, and so are "mei-laptop" and the Cyrillic-`е`
look-alike. Across people a nickname may repeat; the person's slug is the unique id. The fold is a deliberate,
small skeleton (a Latin/Cyrillic/Greek look-alike table, the 0/O and 1/l/I pairs, and one separator class). It is
not the full Unicode confusables table: a name that folds to another is refused, and a name that does not fold
equal may still look alike to a careful eye, which is why every card also shows the address.

Pure and dependency-free: `check_nickname` returns the normalised nickname or raises `NicknameError`, whose
message names the rule and never echoes the value.
"""
from __future__ import annotations

import unicodedata
from typing import Iterable, Optional

NICKNAME_MIN = 2
NICKNAME_MAX = 32
_ALLOWED_PUNCT = "-_. "

#: Invisible or blank-looking code points that are NOT in category Cc/Cf: the combining grapheme joiner, the
#: Hangul fillers (letters that draw nothing), the Khmer inherent vowels and the Mongolian variation selectors.
_INVISIBLE = frozenset({0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F})

#: Look-alikes folded to the Latin letter they imitate (lowercase side; the input is casefolded first).
_LOOKALIKE = {
    # Cyrillic
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0435": "e", "\u043d": "h", "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u04cf": "l",
    # Greek
    "\u03b1": "a", "\u03b2": "b", "\u03b3": "y", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03c9": "w",
    # Latin variants
    "\u0131": "i", "\u0269": "i", "\u0261": "g",
}
_ONE_L = {"1": "l", "|": "l", "0": "o"}
_SEPARATORS = "-_. "


class NicknameError(ValueError):
    """A nickname broke a rule. The message names the rule, never the value."""


def check_nickname(value: object) -> str:
    """The NFKC-normalised nickname when `value` obeys every rule, else `NicknameError`."""
    if not isinstance(value, str):
        raise NicknameError("a nickname is text")
    nick = unicodedata.normalize("NFKC", value)
    if not (NICKNAME_MIN <= len(nick) <= NICKNAME_MAX):
        raise NicknameError(f"a nickname is {NICKNAME_MIN} to {NICKNAME_MAX} characters")
    if nick != nick.strip(" ") or "  " in nick:
        raise NicknameError("a nickname has no leading or trailing space and no double space")
    has_base = False
    for i, ch in enumerate(nick):
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            raise NicknameError("a nickname has no control, bidirectional, zero-width or other format character")
        if cat in ("Cs", "Co", "Cn") or ord(ch) in _INVISIBLE:
            raise NicknameError("a nickname has no private-use, unassigned or invisible character")
        if cat[0] == "L" or cat == "Nd":
            has_base = True
        elif cat[0] == "M":
            if i == 0:
                raise NicknameError("a nickname starts with a letter or a digit, not a combining mark")
        elif ch not in _ALLOWED_PUNCT:
            raise NicknameError("a nickname is letters, digits, spaces, '-', '_' and '.' only")
    if not has_base or not (nick[0].isalnum()):
        raise NicknameError("a nickname starts with a letter or a digit and holds at least one")
    return nick


def nickname_key(nick: str) -> str:
    """The folded key two nicknames of ONE person must not share: NFKC, case folded, the look-alikes and the
    0/o and 1/l/I pairs folded, every run of separators one `-`. The input is checked first."""
    nick = check_nickname(nick)
    # the 1/l/I pair is folded BEFORE the case fold, because casefold turns I into i and l stays l
    nick = "".join("l" if ch == "I" else ch for ch in nick)
    folded = unicodedata.normalize("NFKC", nick.casefold())
    folded = "".join(_LOOKALIKE.get(ch, ch) for ch in folded)
    folded = "".join(_ONE_L.get(ch, ch) for ch in folded)
    out, sep = [], False
    for ch in folded:
        if ch in _SEPARATORS:
            sep = True
            continue
        if sep and out:
            out.append("-")
        sep = False
        out.append(ch)
    return "".join(out)


def check_unique_among(nick: str, others: Iterable[Optional[str]]) -> str:
    """`nick` (normalised) when no label in `others` (ONE person's other machines' nicknames) folds to the
    same key, else `NicknameError`. A label in `others` that is not itself a valid nickname (an older free-text
    `device`) is compared on a plain case-and-space fold, so an old label still blocks its exact twin."""
    nick = check_nickname(nick)
    key = nickname_key(nick)
    for other in others:
        if not isinstance(other, str) or not other.strip():
            continue
        try:
            other_key = nickname_key(other)
        except NicknameError:
            other_key = " ".join(other.split()).casefold()
        if other_key == key or other_key == nick.casefold():
            raise NicknameError("this person already has a machine with that nickname")
    return nick


__all__ = ["NICKNAME_MIN", "NICKNAME_MAX", "NicknameError", "check_nickname", "nickname_key",
           "check_unique_among"]
