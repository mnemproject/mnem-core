"""The drive link: a door into one path of one book, for one mode, until one time — the token proves
possession, the record is the authority."""
from __future__ import annotations

import pytest

from mnem_core import drive_link as dl
from mnem_core.schema import YObjValidationError, validate_yobj_strict

SECRET = b"s" * 32
OTHER = b"o" * 32
NOW = 1_790_000_000
BOOK = "79433042-9ff2-5465-adbf-00dd2713b9d4"


def _mint(**kw):
    args = dict(book_uuid=BOOK, channel=58, path="/uploads/ryan", mode=dl.UPLOAD, exp=NOW + 86400,
                jti="A" * 22)
    args.update(kw)
    return dl.mint_token(SECRET if "secret" not in kw else kw.pop("secret"), **args)


def _record(mode=dl.UPLOAD, **kw):
    args = dict(jti="A" * 22, mode=mode, book_uuid=BOOK, channel=58, path="/uploads/ryan", now=NOW,
                ttl_days=1, issued_for="ryan@example.org")
    args.update(kw)
    return dl.build_drive_link(**args)


# ---- the token ----

def test_A_TOKEN_ROUND_TRIPS_ITS_CLAIM():
    c = dl.verify_token(SECRET, _mint(), now=NOW)
    assert (c.book_uuid, c.channel, c.path, c.mode, c.exp, c.jti) == (BOOK, 58, "/uploads/ryan", "upload",
                                                                       NOW + 86400, "A" * 22)


@pytest.mark.parametrize("mutate", [
    lambda t: t[:-2] + ("AA" if not t.endswith("AA") else "BB"),             # signature
    lambda t: "v2" + t[2:],                                                    # version
    lambda t: t.split(".")[0] + "." + t.split(".")[2],                         # missing part
    lambda t: "",
    lambda t: "garbage",
])
def test_A_FORGED_OR_MALFORMED_TOKEN_IS_ONE_REFUSAL(mutate):
    with pytest.raises(dl.LinkInvalid):
        dl.verify_token(SECRET, mutate(_mint()), now=NOW)


def test_A_TOKEN_UNDER_ANOTHER_SECRET_IS_REFUSED():
    with pytest.raises(dl.LinkInvalid):
        dl.verify_token(OTHER, _mint(), now=NOW)


def test_A_PAYLOAD_SWAPPED_UNDER_A_REAL_SIGNATURE_IS_REFUSED():
    """Moving one token's signature onto another's payload — the obvious forgery — fails the HMAC."""
    a, b = _mint(path="/uploads/ryan"), _mint(path="/private")
    swapped = ".".join([b.split(".")[0], b.split(".")[1], a.split(".")[2]])
    with pytest.raises(dl.LinkInvalid):
        dl.verify_token(SECRET, swapped, now=NOW)


def test_AN_EXPIRED_TOKEN_IS_REFUSED_AT_ITS_INSTANT():
    t = _mint(exp=NOW + 10)
    dl.verify_token(SECRET, t, now=NOW + 9)
    with pytest.raises(dl.LinkInvalid):
        dl.verify_token(SECRET, t, now=NOW + 10)


def test_A_SHORT_SECRET_IS_REFUSED_BOTH_WAYS():
    with pytest.raises(ValueError):
        dl.mint_token(b"short", book_uuid=BOOK, channel=1, path="/a", mode="read", exp=NOW, jti="A" * 22)
    with pytest.raises(ValueError):
        dl.verify_token(b"short", _mint(), now=NOW)


def test_A_TOKEN_CANNOT_BE_MINTED_INTO_A_DOT_FOLDER_OR_THE_ROOT():
    for bad in ("/", "", "/.links", "/a/.ytypes/x", "/a/../b", "/a//b"):
        with pytest.raises(ValueError):
            _mint(path=bad)


# ---- scope ----

def test_SCOPE_IS_THE_PATH_OR_BELOW_IT_NEVER_A_SIBLING():
    assert dl.within_scope("/uploads/ryan", "/uploads/ryan")
    assert dl.within_scope("/uploads/ryan/a.jpg.yobj", "/uploads/ryan")
    assert dl.within_scope("uploads/ryan/x/", "/uploads/ryan")
    assert not dl.within_scope("/uploads/ryanx/a", "/uploads/ryan")
    assert not dl.within_scope("/uploads", "/uploads/ryan")
    assert not dl.within_scope("/uploads/ryan/../other", "/uploads/ryan")
    assert not dl.within_scope("/uploads/ryan/.links/x", "/uploads/ryan")
    assert not dl.within_scope("/uploads/ryan\\..\\x", "/uploads/ryan")


# ---- the record ----

def test_A_RECORD_IS_A_VALID_BOOK_LOCAL_YOBJ_WITH_THE_DEFAULT_CEILINGS():
    r = _record()
    validate_yobj_strict(r, load=dl.resolver())
    assert r["max_file_bytes"] == 200 * dl.GB and r["max_total_bytes"] == 1 * dl.TB
    assert r["expires_at"] == "2026-09-22T14:13:20Z" and dl.expires_unix(r) == NOW + 86400
    assert dl.link_path(r["jti"]) == "/.links/AA/" + "A" * 22 + ".yobj"


def test_A_READ_RECORD_CARRIES_NO_UPLOAD_CEILINGS():
    r = _record(mode=dl.READ)
    assert "max_file_bytes" not in r and "max_total_bytes" not in r


def test_CEILINGS_MAY_BE_LOWERED_NEVER_RAISED():
    assert _record(max_file_bytes=5)["max_file_bytes"] == 5
    with pytest.raises(ValueError):
        _record(max_file_bytes=201 * dl.GB)
    with pytest.raises(ValueError):
        _record(max_total_bytes=dl.TB + 1)
    with pytest.raises(ValueError):
        _record(max_total_bytes=0)
    assert _record(max_file_bytes=10, max_total_bytes=4)["max_file_bytes"] == 4


@pytest.mark.parametrize("ttl", [0, 2, 7, 365, -1])
def test_A_LINK_LIVES_1_30_OR_90_DAYS(ttl):
    with pytest.raises(ValueError):
        _record(ttl_days=ttl)


def test_THE_LOCAL_TYPE_ENFORCES_ITS_MODE_ENUM():
    r = dict(_record())
    r["mode"] = "write"
    with pytest.raises(YObjValidationError):
        validate_yobj_strict(r, load=dl.resolver())


def _claim(**kw):
    c = dict(book_uuid=BOOK, channel=58, path="/uploads/ryan", mode="upload", exp=NOW + 86400, jti="A" * 22)
    c.update(kw)
    return dl.LinkClaim(**c)


def test_THE_RECORD_MUST_AGREE_WITH_THE_TOKEN_ON_EVERY_FIELD():
    r = _record()
    assert dl.check_record(r, _claim(), now=NOW) is r
    for field, value in (("book_uuid", "other"), ("channel", 59), ("path", "/uploads/other"),
                         ("mode", "read"), ("exp", NOW + 1), ("jti", "B" * 22)):
        with pytest.raises(dl.LinkInvalid):
            dl.check_record(r, _claim(**{field: value}), now=NOW)


def test_A_MISSING_REVOKED_OR_EXPIRED_RECORD_OPENS_NOTHING():
    with pytest.raises(dl.LinkInvalid):
        dl.check_record(None, _claim(), now=NOW)
    with pytest.raises(dl.LinkInvalid):
        dl.check_record(dl.revoke(_record(), now=NOW, reason="done"), _claim(), now=NOW)
    with pytest.raises(dl.LinkInvalid):
        dl.check_record(_record(), _claim(), now=NOW + 86400)


def test_REVOKE_IS_IDEMPOTENT_AND_KEEPS_THE_FIRST_INSTANT():
    once = dl.revoke(_record(), now=NOW, reason="first")
    twice = dl.revoke(once, now=NOW + 100, reason="second")
    assert twice["revoked_at"] == once["revoked_at"] and twice["revoked_reason"] == "first"


# ---- ceilings ----

def test_AN_UPLOAD_OVER_THE_FILE_CEILING_IS_REFUSED_WITH_A_REASON():
    r = _record(max_file_bytes=100, max_total_bytes=1000)
    dl.check_upload(r, 100)
    with pytest.raises(dl.LinkRefused) as e:
        dl.check_upload(r, 101)
    assert "at most" in e.value.public


def test_THE_LINK_CEILING_COUNTS_WHAT_CAME_AND_WHAT_IS_PROMISED():
    r = dl.record_use(_record(max_file_bytes=100, max_total_bytes=250), now=NOW, bytes_added=150,
                      files_added=2)
    assert r["bytes_uploaded"] == 150 and r["files_uploaded"] == 2 and r["last_used_at"]
    dl.check_upload(r, 100)
    with pytest.raises(dl.LinkRefused):
        dl.check_upload(r, 100, reserved=1)


def test_A_READ_LINK_TAKES_NO_UPLOAD():
    with pytest.raises(dl.LinkRefused):
        dl.check_upload(_record(mode=dl.READ), 1)


def test_THE_PUBLIC_VIEW_HAS_NO_ENVELOPE():
    v = dl.public_view(_record())
    assert "uuid" not in v and "ytype" not in v and v["jti"] == "A" * 22


# ---- site links (W2b): a draft website on its own host ----------------------------------------------------

def test_A_SITE_LINK_CARRIES_A_RANDOM_HOST_LABEL_NOT_DERIVED_FROM_ITS_JTI():
    a, b = _record(mode=dl.SITE), _record(mode=dl.SITE)              # the same jti both times
    assert a["jti"] == b["jti"] and a["site_label"] != b["site_label"]     # so the label cannot come from it
    assert dl.is_site_label(a["site_label"]) and len(a["site_label"]) == 22
    assert "max_file_bytes" not in a
    for bad in ("www", "d-short", "D-" + "a" * 20, "d-" + "1" * 20, None, 7):
        assert not dl.is_site_label(bad)


def test_CHECK_SITE_OPENS_ONLY_A_LIVE_SITE_LINK():
    r = _record(mode=dl.SITE)
    assert dl.check_site(r, now=NOW) is r
    for bad in (None, _record(mode=dl.READ), dl.revoke(r, now=NOW), {**r, "ytype": "/ytypes/other/"}):
        with pytest.raises(dl.LinkInvalid):
            dl.check_site(bad, now=NOW)
    with pytest.raises(dl.LinkInvalid):
        dl.check_site(r, now=NOW + 31 * 86400)                        # expired


def test_EXTEND_KEEPS_THE_LINK_AND_MOVES_ITS_EXPIRY():
    r = _record(mode=dl.SITE)
    later = NOW + 10 * 86400
    out = dl.extend(r, now=later, ttl_days=90)
    assert out["jti"] == r["jti"] and out["site_label"] == r["site_label"] and out["ttl_days"] == 90
    assert dl.expires_unix(out) == later + 90 * 86400 and r["expires_at"] != out["expires_at"]
    for bad in (7, True, "30"):
        with pytest.raises(ValueError):
            dl.extend(r, now=later, ttl_days=bad)
    with pytest.raises(ValueError):
        dl.extend(dl.revoke(r, now=NOW), now=later, ttl_days=30)


def test_AN_EXTENDED_UPLOAD_LINK_NO_LONGER_AGREES_WITH_ITS_OLD_TOKEN():
    r = _record()
    old = dl.verify_token(SECRET, dl.mint_token(SECRET, book_uuid=BOOK, channel=58, path="/uploads/ryan",
                                                mode=dl.UPLOAD, exp=dl.expires_unix(r), jti=r["jti"]), now=NOW)
    out = dl.extend(r, now=NOW + 86400, ttl_days=30)
    with pytest.raises(dl.LinkInvalid):
        dl.check_record(out, old, now=NOW + 86400)


def test_ONLY_AN_UPLOAD_LINK_KEEPS_FOLDERS():
    assert _record(preserve_folders=True)["preserve_folders"] is True
    assert "preserve_folders" not in _record()
    for bad in (dict(mode=dl.READ, preserve_folders=True), dict(preserve_folders="yes"), dict(preserve_folders=1)):
        with pytest.raises(ValueError):
            _record(**bad)


# ---- the file-type filter (2026-11-26) ----

def test_A_LINK_WITHOUT_ALLOW_TYPES_TAKES_ANY_FILE_AS_BEFORE():
    r = _record()
    assert "allow_types" not in r
    assert dl.check_upload_name(r, "anything.exe") is None
    dl.check_upload_bytes(r, "anything.exe", b"MZ\x90", size=3)


def test_ALLOW_TYPES_IS_CANONICAL_ON_THE_RECORD_AND_SHOWN():
    r = _record(allow_types=["documents", "Images", "images"])
    assert r["allow_types"] == ["images", "documents"]
    assert dl.public_view(r)["allow_types"] == ["images", "documents"]
    for bad in (dict(allow_types=[]), dict(allow_types=["exe"]), dict(allow_types="images"),
                dict(mode=dl.READ, allow_types=["images"])):
        with pytest.raises(ValueError):
            _record(**bad)


def test_A_FILTERED_LINK_REFUSES_BY_NAME_AND_BY_BYTES_WITH_A_REASON():
    r = _record(allow_types=["video"])
    assert dl.check_upload_name(r, "A001.MOV").mime == "video/quicktime"
    with pytest.raises(dl.LinkRefused) as e:
        dl.check_upload_name(r, "setup.mov.exe")
    assert ".exe" in e.value.public and "video" in e.value.public
    with pytest.raises(dl.LinkRefused, match="contents are not"):
        dl.check_upload_bytes(r, "A001.mov", b"MZ\x90\x00" + b"\x00" * 64, size=68)


def test_SIZES_READ_IN_TERABYTES_AT_A_TERABYTE():
    """docs/flat-commit-fee-plan.md phase 6: a link holds 1 TB, and the page says so — not "1000.0 GB"."""
    assert dl.human_bytes(dl.TB) == "1.0 TB"
    assert dl.human_bytes(200 * dl.GB) == "200.0 GB"
    assert dl.LEGACY_MAX_FILE_BYTES == 20 * dl.GB < dl.DEFAULT_MAX_FILE_BYTES
