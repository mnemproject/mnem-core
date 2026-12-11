"""Book paths — ONE strict check for a folder path inside a book, shared by every builder that records one.

A book folder is CANONICAL and ABSOLUTE: it starts with `/`, has no trailing `/`, no empty, `.` or `..`
segment, no backslash and no control character. No segment may start with `.` (so `.memory`, `.ytypes`
and every dot-folder are out), and none may be a disguised one — a segment must equal its own NFKC form
(so the fullwidth `．．` or the one-dot leader `․․` cannot stand in for `..`), must not start with `.` once
folded (NFKD, combining marks dropped, case-folded, leading `-`/`_` stripped), must hold no format or
separator character (Unicode categories Cf, Zs, Zl, Zp — zero-width joiners, spaces, line separators), must
not START with a combining mark (Mn), must hold no Default_Ignorable_Code_Point (the invisible ones that
are Mn rather than Cf: the combining grapheme joiner, variation selectors, Mongolian free variation selectors,
Khmer inherent vowels, Hangul fillers — `/projects/p` + U+FE0F would otherwise sit beside `/projects/p` and
fold to the same url name), and must not be only whitespace. A combining mark INSIDE a name is
allowed: it is how Tamil and Devanagari write their vowel signs and viramas (`/projects/தமிழ்`,
`/projects/हिन्दी`); a decomposed Latin name (`e` + U+0301) is still refused, by the NFKC rule.

The whole string is checked, never a prefix: there is no `$` here to forgive a trailing newline.
`BOOK_FOLDER_PATTERN` is a coarser net for a JSON schema `pattern` (it ends in `(?![\\s\\S])`, so `"/p\\n"`
never matches); the builders call `check_book_folder`, which is the rule.
"""
from __future__ import annotations

import unicodedata

__all__ = ["BOOK_FOLDER_PATTERN", "check_book_folder", "is_book_folder"]

_REFUSED_CATEGORIES = frozenset({"Cf", "Zs", "Zl", "Zp"})
# Unicode's Default_Ignorable_Code_Point (DerivedCoreProperties.txt), inclusive ranges — Python's unicodedata
# does not carry the property. Most are Cf (already refused); the rest are why this table exists.
_DEFAULT_IGNORABLE = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
                      (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
                      (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
                      (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))


def _ignorable(c: str) -> bool:
    o = ord(c)
    return any(lo <= o <= hi for lo, hi in _DEFAULT_IGNORABLE)


_FORMAT = r"­؜᠎​-‏‪-‮⁠-⁤﻿"
# no whitespace, backslash, control or common format character anywhere; no segment starting with `.`;
# anchored at both ends without `$`
BOOK_FOLDER_PATTERN = (rf"^(?:/[^/.\s\\\x00-\x1f\x7f{_FORMAT}][^/\s\\\x00-\x1f\x7f{_FORMAT}]*)+(?![\s\S])")


def _folded(segment: str) -> str:
    """NFKD, every MARK dropped (any `M*` category — not only a nonzero combining class, so a class-0 mark such
    as U+0941 or U+034F cannot stand between `-` and a dot), case-folded, leading `-`/`_` stripped: what a
    folding filer (e.g. the drive service's) would see at the front of the name."""
    s = unicodedata.normalize("NFKD", segment)
    s = "".join(c for c in s if not unicodedata.combining(c) and not unicodedata.category(c).startswith("M"))
    return s.casefold().lstrip("-_")


def check_book_folder(path: str) -> str:
    """Return `path` when it is a canonical absolute book folder; raise ValueError naming the reason."""
    if not isinstance(path, str):
        raise ValueError(f"a book folder is a string, got {type(path).__name__}")
    if not path.startswith("/"):
        raise ValueError(f"a book folder is absolute (starts with /), got {path!r}")
    if "\\" in path:
        raise ValueError(f"a book folder holds no backslash, got {path!r}")
    if any(unicodedata.category(c) == "Cc" for c in path):
        raise ValueError(f"a book folder holds no control character, got {path!r}")
    if path == "/" or path.endswith("/"):
        raise ValueError(f"a book folder names a folder below the root, with no trailing /, got {path!r}")
    for seg in path[1:].split("/"):
        if not seg:
            raise ValueError(f"a book folder has no empty segment, got {path!r}")
        if seg in (".", ".."):
            raise ValueError(f"a book folder has no . or .. segment, got {path!r}")
        if seg.startswith("."):
            raise ValueError(f"a book folder has no dot segment ({seg!r}), got {path!r}")
        if not seg.strip():
            raise ValueError(f"a book folder has no whitespace-only segment, got {path!r}")
        if unicodedata.normalize("NFKC", seg) != seg:
            raise ValueError(f"segment {seg!r} is not in NFKC form, in {path!r}")
        bad = sorted({unicodedata.category(c) for c in seg} & _REFUSED_CATEGORIES)
        if bad:
            raise ValueError(f"segment {seg!r} holds a format or separator character "
                             f"({', '.join(bad)}), in {path!r}")
        hidden = sorted({f"U+{ord(c):04X}" for c in seg if _ignorable(c)})
        if hidden:
            raise ValueError(f"segment {seg!r} holds an invisible (default-ignorable) character "
                             f"({', '.join(hidden)}), in {path!r}")
        if unicodedata.category(seg[0]) == "Mn":
            raise ValueError(f"segment {seg!r} starts with a combining mark, in {path!r}")
        if _folded(seg).startswith("."):
            raise ValueError(f"segment {seg!r} is a disguised dot segment, in {path!r}")
    return path


def is_book_folder(path: str) -> bool:
    try:
        check_book_folder(path)
    except ValueError:
        return False
    return True
