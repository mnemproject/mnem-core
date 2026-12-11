"""content.code_release — the pure half of a code release (docs/code-distribution-build-plan.md D2–D4)."""
import io
import json
import stat
import zipfile
from datetime import date

import pytest

from mnem_core import code_release as cr

SHA = "a" * 40
LICENSE = b"x - proprietary licence\n\nCopyright (c) 2026 Holder. All rights reserved.\n"


def _version(**kw):
    base = dict(product="mnem-archivist", version="2026.11.03-1", git_sha=SHA, released_at="2026-11-03T10:00:00Z",
                data_schema=1, notes=["one", "two"])
    base.update(kw)
    return cr.build_version(**base)


def _tree(**extra):
    vj = _version()
    files = [("LICENSE", 0o644, LICENSE), ("ops/run.sh", 0o755, b"#!/bin/sh\n"), ("a.py", 0o644, b"print(1)\n"),
             ("VERSION.json", 0o644, cr.version_bytes(vj))]
    files += [(p, m, d) for p, (m, d) in extra.items()]
    manifest = cr.build_manifest(product="mnem-archivist", version="2026.11.03-1", files=files)
    files.append(("MANIFEST.json", 0o644, cr.manifest_bytes(manifest)))
    return files, manifest


# ---- versions --------------------------------------------------------------------------------------------------

def test_versions_compare_as_date_then_integer_never_as_strings():
    assert "2026.11.03-10" < "2026.11.03-9"                         # the string order is wrong …
    assert cr.is_newer("2026.11.03-10", "2026.11.03-9")              # … and the release order is right
    assert not cr.is_newer("2026.11.03-9", "2026.11.03-10")
    assert cr.is_newer("2026.11.04-1", "2026.11.03-99")
    assert not cr.is_newer("2026.11.03-2", "2026.11.03-2")
    assert cr.is_newer("2026.11.03-1", None)


@pytest.mark.parametrize("bad", ["2026.11.03", "2026.11.03-0", "2026.13.01-1", "2026.02.30-1", "v2026.11.03-1",
                                 "2026.11.03-1 ", "", None, 3])
def test_a_malformed_version_is_refused(bad):
    with pytest.raises(cr.ReleaseError):
        cr.parse_version(bad)


# ---- M.N.P (0.19.0, auto-update plan P5): one scheme, ordered above every dated version -----------------------

def test_semver_parses_and_orders_as_integers_above_every_dated_version():
    assert cr.parse_version("0.10.0") > cr.parse_version("0.9.0") > cr.parse_version("0.1.12")
    assert cr.parse_version("0.0.1") > cr.parse_version("2099.12.31-999")
    assert cr.parse_version("2026.11.03-10") > cr.parse_version("2026.11.03-9")     # dated still parses
    assert cr.is_newer("0.19.0", "2026.12.05-1") and not cr.is_newer("2026.12.05-1", "0.1.0")
    assert cr.is_semver("1.2.3") and not cr.is_semver("2026.11.03-1")


@pytest.mark.parametrize("bad", ["01.2.3", "1.02.3", "1.2", "1.2.3.4", "v1.2.3", "1.2.3\n", "1.2.3 ", "-1.2.3"])
def test_a_malformed_semver_is_refused(bad):
    with pytest.raises(cr.ReleaseError):
        cr.parse_version(bad)


@pytest.mark.parametrize("vs", [["0.1.0", "0.10.0", "0.9.9", "2026.11.03-1", "2026.11.03-10", "1.0.0", "0.0.1"]])
def test_the_order_is_release_book_version_key_exactly(vs):
    from mnem_core import release_book as rb
    assert sorted(vs, key=cr.parse_version) == sorted(vs, key=rb.version_key)
    for v in vs:
        assert cr.parse_version(v) == rb.version_key(v)


def test_version_date_is_the_dated_versions_day_and_none_for_semver():
    assert cr.version_date("2026.11.03-2") == date(2026, 11, 3)
    assert cr.version_date("0.19.0") is None
    with pytest.raises(cr.ReleaseError):
        cr.version_date("nope")


def test_next_semver_is_minor_plus_one_over_the_highest():
    assert cr.next_version(None, [], scheme="semver") == "0.1.0"
    assert cr.next_version(None, ["0.9.0", "0.10.0", "2099.01.01-5", "latest"], scheme="semver") == "0.11.0"
    assert cr.next_version(None, ["1.4.2"], scheme="semver") == "1.5.0"
    with pytest.raises(cr.ReleaseError, match="scheme"):
        cr.next_version(None, [], scheme="calver")


def test_a_dated_version_is_refused_once_a_semver_exists():
    with pytest.raises(cr.ReleaseError, match="never be the latest"):
        cr.next_version(date(2026, 12, 11), ["0.1.0", "2026.12.11-1"])


def test_next_version_is_one_more_than_the_days_highest():
    day = date(2026, 11, 3)
    assert cr.next_version(day, []) == "2026.11.03-1"
    assert cr.next_version(day, ["2026.11.03-1", "2026.11.03-10", "2026.11.03-9", "2026.11.02-40",
                                 "latest", "links/abc"]) == "2026.11.03-11"


# ---- VERSION + MANIFEST ----------------------------------------------------------------------------------------

def test_version_json_caps_notes_and_validates_requires():
    vj = _version(notes=[f"pr {i}" for i in range(40)], product="mnem-reading-room",
                  requires={"mnem-archivist": ">=2026.11.01-2"})
    assert len(vj["notes"]) == cr.MAX_NOTES
    assert vj["requires"] == {"mnem-archivist": ">=2026.11.01-2"}
    with pytest.raises(cr.ReleaseError):
        _version(requires={"mnem-archivist": "2026.11.01-2"})
    with pytest.raises(cr.ReleaseError):
        _version(requires={"mnem-archivist": ">=2026.11.01-2"})        # a product cannot require itself
    with pytest.raises(cr.ReleaseError):
        _version(git_sha="abc")
    with pytest.raises(cr.ReleaseError):
        _version(data_schema=True)


def test_requirement_met_compares_versions():
    assert cr.requirement_met(">=2026.11.03-2", "2026.11.03-10")
    assert not cr.requirement_met(">=2026.11.03-10", "2026.11.03-9")
    assert not cr.requirement_met(">=2026.11.03-1", None)


def test_the_manifest_lists_every_file_but_itself_with_mode_and_blake3():
    files, manifest = _tree()
    listed = {e["path"]: e for e in manifest["files"]}
    assert set(listed) == {p for p, _, _ in files} - {"MANIFEST.json"}
    for path, mode, data in files:
        if path == "MANIFEST.json":
            continue
        assert listed[path]["blake3"] == cr.blake3_hex(data)
        assert int(listed[path]["mode"], 8) == mode
    assert "roots" not in manifest and "root" not in json.dumps(manifest)


@pytest.mark.parametrize("path", ["third_party/anthropic-skills/skills/docx/SKILL.md",
                                  "third_party/anthropic-skills/skills/pdf/x.py",
                                  "third_party/anthropic-skills/skills/pptx/a",
                                  "third_party/anthropic-skills/skills/xlsx/b"])
def test_the_four_undistributable_skills_never_enter_a_manifest(path):
    with pytest.raises(cr.ReleaseError, match="never carry"):
        _tree(**{path: (0o644, b"x")})


def test_other_third_party_skills_do_ship():
    _, manifest = _tree(**{"third_party/anthropic-skills/skills/canvas-design/SKILL.md": (0o644, b"x")})
    assert any(e["path"].endswith("canvas-design/SKILL.md") for e in manifest["files"])


def test_a_manifest_needs_version_and_licence():
    with pytest.raises(cr.ReleaseError, match="VERSION"):
        cr.build_manifest(product="mnem-archivist", version="2026.11.03-1", files=[("LICENSE", 0o644, b"x")])
    with pytest.raises(cr.ReleaseError, match="LICENSE"):
        cr.build_manifest(product="mnem-archivist", version="2026.11.03-1",
                          files=[("VERSION.json", 0o644, b"{}")])


@pytest.mark.parametrize("path", ["/etc/passwd", "../x", "a/../../x", "a//b", "./a", "a\\b", "a\x00b", ""])
def test_unsafe_paths_are_refused(path):
    with pytest.raises(cr.ReleaseError):
        cr.check_rel_path(path)


def test_the_licence_placeholder_blocks_a_release():
    with pytest.raises(cr.ReleaseError, match="placeholder"):
        cr.check_license("Copyright (c) 2026 <HOLDER>. All rights reserved.")
    with pytest.raises(cr.ReleaseError, match="reserve"):
        cr.check_license("MIT License")
    cr.check_license(LICENSE.decode())


# ---- the zip ---------------------------------------------------------------------------------------------------

def test_the_zip_is_deterministic_and_carries_modes():
    files, _ = _tree()
    a, b = cr.build_zip(files), cr.build_zip(list(reversed(files)))
    assert a == b
    with zipfile.ZipFile(io.BytesIO(a)) as zf:
        modes = {i.filename: (i.external_attr >> 16) & 0o777 for i in zf.infolist()}
    assert modes["ops/run.sh"] == 0o755 and modes["a.py"] == 0o644


def test_an_unpacked_release_verifies_against_its_manifest():
    files, _ = _tree()
    unpacked = cr.read_zip(cr.build_zip(files))
    modes = cr.check_tree_against_manifest(unpacked, product="mnem-archivist", version="2026.11.03-1")
    assert modes["ops/run.sh"] == 0o755


def test_a_changed_byte_an_extra_file_or_a_missing_file_refuses():
    files, _ = _tree()
    unpacked = cr.read_zip(cr.build_zip(files))
    tampered = dict(unpacked, **{"a.py": b"print(2)\n"})
    with pytest.raises(cr.ReleaseError, match="blake3"):
        cr.check_tree_against_manifest(tampered, product="mnem-archivist", version="2026.11.03-1")
    with pytest.raises(cr.ReleaseError, match="not in the manifest"):
        cr.check_tree_against_manifest(dict(unpacked, **{"evil.py": b"x"}), product="mnem-archivist",
                                       version="2026.11.03-1")
    gone = {k: v for k, v in unpacked.items() if k != "a.py"}
    with pytest.raises(cr.ReleaseError, match="missing"):
        cr.check_tree_against_manifest(gone, product="mnem-archivist", version="2026.11.03-1")
    with pytest.raises(cr.ReleaseError, match="expected"):
        cr.check_tree_against_manifest(unpacked, product="mnem-archivist", version="2026.11.03-2")


def _zip_with(name, data=b"x", *, mode=stat.S_IFREG | 0o644):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo(name)
        info.create_system = 3
        info.external_attr = mode << 16
        zf.writestr(info, data)
    return buf.getvalue()


@pytest.mark.parametrize("name", ["../escape", "/abs", "a/../../b"])
def test_read_zip_refuses_traversal(name):
    with pytest.raises(cr.ReleaseError):
        cr.read_zip(_zip_with(name))


def test_read_zip_refuses_a_symlink_entry():
    with pytest.raises(cr.ReleaseError, match="symlink"):
        cr.read_zip(_zip_with("link", b"/etc/passwd", mode=stat.S_IFLNK | 0o777))


def test_read_zip_refuses_garbage_and_oversize():
    with pytest.raises(cr.ReleaseError):
        cr.read_zip(b"not a zip")
    with pytest.raises(cr.ReleaseError, match="ceiling"):
        cr.read_zip(_zip_with("big", b"x" * 100), max_bytes=10)


# ---- latest.json -----------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def keys():
    from substrateinterface import Keypair, KeypairType
    a = Keypair.create_from_uri("//ReleaseTestA", crypto_type=KeypairType.SR25519, ss58_format=42)
    b = Keypair.create_from_uri("//ReleaseTestB", crypto_type=KeypairType.SR25519, ss58_format=42)
    return a, b


def _latest(kp, **kw):
    body = dict(product="mnem-archivist", version="2026.11.03-1", sha256="b" * 64, kuri="blake3://" + "e" * 64, size=10,
                roots={"mummai": "kuri-root"}, released_at="2026-11-03T10:00:00Z", notes=["one"],
                publisher=kp.ss58_address)
    body.update(kw)
    return cr.sign_latest(cr.build_latest(**body), kp.sign)


def test_a_signed_latest_verifies_against_the_pinned_publisher(keys):
    a, _ = keys
    assert cr.verify_latest(_latest(a), publisher=a.ss58_address, product="mnem-archivist")["version"] == "2026.11.03-1"


def test_the_pin_is_by_public_key_across_ss58_prefixes(keys):
    from substrateinterface import Keypair
    a, _ = keys
    other_prefix = Keypair(public_key=a.public_key, ss58_format=0).ss58_address
    assert other_prefix != a.ss58_address
    cr.verify_latest(_latest(a), publisher=other_prefix, product="mnem-archivist")


@pytest.mark.parametrize("field,value", [("notes", ["changed after signing"]), ("sha256", "c" * 64),
                                         ("kuri", "blake3://" + "d" * 64),
                                         ("version", "2026.11.03-2"), ("roots", {"mummai": "other"}),
                                         ("size", 11)])
def test_any_field_changed_after_signing_refuses(keys, field, value):
    a, _ = keys
    latest = dict(_latest(a), **{field: value})
    with pytest.raises(cr.ReleaseError, match="signature"):
        cr.verify_latest(latest, publisher=a.ss58_address, product="mnem-archivist")


def test_unsigned_wrongly_signed_or_wrong_publisher_refuses(keys):
    a, b = keys
    unsigned = {k: v for k, v in _latest(a).items() if k != "signature"}
    with pytest.raises(cr.ReleaseError, match="unsigned"):
        cr.verify_latest(unsigned, publisher=a.ss58_address, product="mnem-archivist")
    with pytest.raises(cr.ReleaseError, match="different publisher"):
        cr.verify_latest(_latest(b), publisher=a.ss58_address, product="mnem-archivist")      # b signed itself, a is pinned
    forged = dict(_latest(b), publisher=a.ss58_address)             # b's signature claiming to be a
    with pytest.raises(cr.ReleaseError, match="signature"):
        cr.verify_latest(forged, publisher=a.ss58_address, product="mnem-archivist")


def test_an_unsigned_extra_field_refuses(keys):
    a, _ = keys
    with pytest.raises(cr.ReleaseError, match="unsigned field"):
        cr.verify_latest(dict(_latest(a), url="https://evil"), publisher=a.ss58_address, product="mnem-archivist")


def test_the_signature_is_domain_separated(keys):
    a, _ = keys
    latest = _latest(a)
    bare = cr.canonical_bytes({f: latest[f] for f in cr.LATEST_FIELDS})
    assert not a.verify(bare, bytes.fromhex(latest["signature"][2:]))
    assert cr.signing_payload(latest).startswith(cr.SIGNING_DOMAIN)


def test_diff_trees_is_diff_rq():
    assert cr.diff_trees({"a": b"1"}, {"a": b"1"}) == []
    assert cr.diff_trees({"a": b"1", "b": b"2"}, {"a": b"x", "c": b"3"}) == [
        "only in release: b", "only in book: c", "differ: a"]


def test_the_release_kuri_is_the_blake3_of_the_zip_bytes():
    files, _ = _tree()
    blob = cr.build_zip(files)
    assert cr.release_kuri(blob) == "blake3://" + cr.blake3_hex(blob)
    with pytest.raises(cr.ReleaseError):
        cr.check_kuri("blake3://" + "A" * 64)
    with pytest.raises(cr.ReleaseError):
        cr.check_kuri("sha256://" + "a" * 64)



def test_verify_latest_names_the_product_it_expects(keys):
    a, _ = keys
    room = cr.sign_latest(cr.build_latest(**{**{f: _latest(a)[f] for f in cr.LATEST_FIELDS},
                                             "product": "mnem-reading-room"}), a.sign)
    with pytest.raises(cr.ReleaseError, match="not mnem-archivist"):
        cr.verify_latest(room, publisher=a.ss58_address, product="mnem-archivist")


@pytest.mark.parametrize("bad", ["2026.11.03-1\n", "2026.11.03-1 "])
def test_a_trailing_newline_is_never_a_version(bad):
    with pytest.raises(cr.ReleaseError):
        cr.parse_version(bad)


def test_a_signature_with_a_trailing_newline_refuses(keys):
    a, _ = keys
    latest = _latest(a)
    with pytest.raises(cr.ReleaseError, match="unsigned or its signature is malformed"):
        cr.verify_latest({**latest, "signature": latest["signature"] + "\n"}, publisher=a.ss58_address,
                         product="mnem-archivist")


def test_a_verifier_that_throws_has_not_verified(keys):
    a, _ = keys

    def boom(*_):
        raise RuntimeError("x")
    with pytest.raises(cr.ReleaseError, match="does not verify"):
        cr.verify_latest(_latest(a), publisher=a.ss58_address, product="mnem-archivist", verify=boom)


def test_a_damaged_zip_is_a_release_error_never_a_traceback():
    files, _ = _tree()
    blob = bytearray(cr.build_zip(files))
    i = blob.index(b"print(1)") if b"print(1)" in blob else len(blob) // 3
    blob[i] ^= 0xFF                                                   # flip a byte inside a stored member
    data = bytes(blob)
    with pytest.raises(cr.ReleaseError):
        cr.read_zip(data)


def test_names_that_collide_by_case_refuse():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("A.py", b"1")
        zf.writestr("a.py", b"2")
    with pytest.raises(cr.ReleaseError, match="case-insensitive"):
        cr.read_zip(buf.getvalue())


def test_a_duplicate_entry_refuses():
    import warnings
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.py", b"1")
            zf.writestr("a.py", b"2")
    with pytest.raises(cr.ReleaseError, match="twice"):
        cr.read_zip(buf.getvalue())


def test_every_zip_entry_carries_the_fixed_timestamp():
    files, _ = _tree()
    with zipfile.ZipFile(io.BytesIO(cr.build_zip(files))) as zf:
        assert {i.date_time for i in zf.infolist()} == {(1980, 1, 1, 0, 0, 0)}



def test_build_latest_refuses_a_malformed_kuri():
    base = dict(product="mnem-archivist", version="2026.11.03-1", sha256="b" * 64, size=1, roots={"m": "r"},
                released_at="2026-11-03T10:00:00Z", notes=[], publisher="x")
    for bad in ("", "blake3://" + "0" * 63, "sha256://" + "0" * 64, "blake3://" + "0" * 64 + "\n"):
        with pytest.raises(cr.ReleaseError):
            cr.build_latest(**base, kuri=bad)


def test_the_zip_is_stored_so_its_bytes_do_not_depend_on_zlib():
    files, _ = _tree()
    with zipfile.ZipFile(io.BytesIO(cr.build_zip(files))) as zf:
        assert {i.compress_type for i in zf.infolist()} == {zipfile.ZIP_STORED}
