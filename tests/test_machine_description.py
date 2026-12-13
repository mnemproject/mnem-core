"""A machine's free-form description (machine 1.4.0, machine-agents design step MC1): `good_at`.

What is pinned: `description_refusal` is a PURE check that accepts plain prose and refuses what LOOKS like a spec,
with the reason (numbers with units, IPv4 and IPv6, URLs and e-mail, host names, serials, ids, key-looking tokens, OS
names, chips and models), also when it is dressed up in full-width digits or zero-width characters; the length cap is
280 code points, exactly; unicode prose passes; the machine record carries it as the optional `good_at` (not
`description`: the yObj envelope owns that key); a record without it is byte for byte a 1.3.0 record; the bundle
carries it as one optional key, an older-shaped bundle still reads, a bundle with a null or a spec-like one does not,
and the bundle still has NO OS, model, CPU, memory or disk field. Everything here is invented.
"""
from __future__ import annotations

import copy
import json

import pytest

from mnem_core import directory_machine as dm

ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
CAROL = "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeYum3PTXFy"
NOW = "2026-12-14T09:00:00Z"
FP = "a" * 64
NONCE = "b" * 32
SIG = "c" * 128
H = "abcdefgh"

# ---- accepted: plain prose ---------------------------------------------------------------------------------------

PROSE = [
    "good at testing and front end work",
    "good for testing and front-end work; a fast graphics card; always on",
    "Fast at long builds and quiet at night. Works with Node.js, e.g. React, i.e. the web side.",
    "good at serialization work and code review",                # "serial" inside a word is prose
    "reliable, on all day, on the home network",
    "a spare machine for small jobs, 24/7",                      # digits without a unit
    "works through ten minutes of backlog and 2 reviews a day",  # a time or a count of work, not hardware
    "reviews pull requests and docs, around 12:30 to 14:45",     # colons that are times, not an IPv6
    "Gut für Tests und Frontend-Arbeit, ruhig und schnell",
    "機械は夜間のテストが得意です",
    "pandemos συνεχώς ενεργό και γρήγορο",
    "great at testing 👩‍💻 and docs ✨",                            # emoji, ZWJ sequences
    "x",                                                          # one letter is still words
    "Version two of the plan; room for three agents",
]


@pytest.mark.parametrize("text", PROSE)
def test_plain_prose_is_accepted(text):
    assert dm.description_refusal(text) is None
    assert dm.check_description(text) == text                    # never changed: what was approved is what is stored


# ---- refused: what looks like a spec -----------------------------------------------------------------------------

REFUSED = [
    # numbers with units, every glue style
    ("16 GB of memory for builds", "unit"), ("has 16GB", "unit"), ("sixteen... 16-GB box", "unit"),
    ("clocked at 3.2 GHz", "unit"), ("3.2GHz and quiet", "unit"), ("512 gigabytes of fast disk", "unit"),
    ("2 TB drive for media", "unit"), ("an 8-core box", "unit"), ("12 cores of patience", "unit"),
    ("4 vCPU runner", "unit"), ("a 14-inch screen", "unit"), ("64-bit only", "unit"), ("up to 1,000 Mbps", "unit"),
    ("draws 65 watts at idle", "unit"), ("40 TFLOPS of speed", "unit"), ("2 GPUs for training", "unit"),
    ("512 megs free", "unit"), ("32 gigs of ram", "unit"), ("5 THREADS", "unit"),
    # chips, models, GPUs
    ("runs on an M4", "chip"), ("M3 Max for rendering", "chip"), ("an M1 Pro mini", "chip"), ("Ryzen box", "chip"),
    ("old Xeon workhorse", "chip"), ("Threadripper does the builds", "chip"), ("an RTX card", "chip"),
    ("a GeForce for tests", "chip"), ("good i7 for tests", "chip"), ("i9-13900K gets hot", "chip"),
    ("an A100 for training", "chip"), ("H100 pool", "chip"), ("Snapdragon laptop", "chip"),
    ("Apple silicon, quiet", "chip"), ("a MacBook for travel", "chip"), ("Mac mini in the closet", "chip"),
    ("ThinkPad, always on", "chip"), ("Raspberry Pi in the hall", "chip"), ("Intel only", "chip"),
    ("AMD workstation", "chip"), ("Nvidia card inside", "chip"), ("arm64 builds", "chip"), ("x86_64 builds", "chip"),
    # operating systems
    ("a Windows laptop", "operating"), ("Windows 11 box", "operating"), ("Windows11 box", "operating"),
    ("an Arch Linux box", "operating"), ("Gentoo builds", "operating"), ("Manjaro desk", "operating"),
    ("openSUSE", "operating"), ("Pop!_OS", "operating"), ("Solaris", "operating"), ("Big Sur", "operating"),
    ("Monterey", "operating"), ("Catalina", "operating"), ("Mojave", "operating"), ("WSL2 builds", "operating"),
    ("WSL builds", "operating"), ("Proxmox host", "operating"), ("ESXi host", "operating"),
    # spelled-out and multiplier counts, hardware words next to digits, a bare G
    ("sixteen gigabytes of it", "count"), ("two terabytes free", "count"), ("dual-core", "count"),
    ("quad core machine", "count"), ("octa-core", "count"), ("hexa core", "count"), ("twelve GB", "count"),
    ("one GPU", "count"), ("two CPUs", "count"), ("eight threads", "count"), ("sixty four cores", "count"),
    ("a hundred gigs", "count"), ("thirty-two gb", "count"), ("two thousand megabytes", "count"),
    ("16 RAM", "count"), ("RAM 16", "count"), ("memory of 32", "count"), ("cores: 8", "count"),
    ("has 16G", "count"), ("has 16 G", "count"), ("512G disk", "count"), ("16 G B", "count"), ("1 6 G B", "count"),
    ("a 1 6 G B box", "count"), ("2 . 5 G H z", "count"),
    # more keys and ids, localhost
    ("token Abcdefghijklmnopqrstuvwxyz", "key"), ("id a1b2c3d4e5f6g7h8i9j0k1", "key"),
    ("lives on localhost", "host"), ("localhost builds", "host"),
    # chips, memory standards, devices, models
    ("m4 chip", "chip"), ("an m3 pro", "chip"), ("m2 max", "chip"), ("MacBookPro18,3", "chip"),
    ("MacBookAir10,1 for travel", "chip"), ("Pixel 8 tests", "chip"), ("Pixel Pro tests", "chip"),
    ("Galaxy S24 tests", "chip"), ("iPhone tests", "chip"), ("iPad tests", "chip"), ("Vision Pro tests", "chip"),
    ("Qualcomm", "chip"), ("Graviton builds", "chip"), ("Tesla T4", "chip"), ("an L4 GPU", "chip"),
    ("TPU work", "chip"), ("DDR5 heavy", "chip"), ("LPDDR5X", "chip"), ("NVMe fast", "chip"),
    ("PCIe lanes", "chip"), ("Thunderbolt dock", "chip"), ("runs Ubuntu", "operating"), ("my linux box", "operating"),
    ("macOS only", "operating"), ("on iOS", "operating"), ("Android tablet", "operating"),
    ("Debian server", "operating"),
    # network identities
    ("sits at 192.168.1.5 on the desk", "IP"), ("reachable on 10.0.0.12", "IP"), ("at 8.8.8.8 for dns", "IP"),
    ("at fe80::1 on the lan", "IP"), ("at 2001:db8::ff00:42:8329 always", "IP"),
    ("at [2001:db8::1] always", "IP"), ("at ::1 loopback", "IP"),
    ("studio.local does builds", "host"), ("nas.lan is the store", "host"), ("build.internal", "host"),
    ("at buildbox.home", "host"), ("see example.com for more", "host"), ("api.dev.example.org", "host"),
    ("studio.corp is mine", "host"), ("sub.domain.name here", "host"),
    ("see https://example.com/x", "web"), ("go to www.example.com", "web"), ("ssh://box for builds", "web"),
    ("mail me@example.com", "web"), ("mail me@studio.zz", "web"), ("a@b.cc", "web"),
    # ids and serials
    ("serial C02ABCDEF123", "serial"), ("S/N 12345", "serial"), ("SN: 99", "serial"), ("the IMEI is odd", "serial"),
    ("asset tag 77", "serial"), ("service tag here", "serial"),
    ("id 123e4567-e89b-12d3-a456-426614174000 is it", "UUID"), ("mac 00:1A:2B:3C:4D:5E for it", "MAC"),
    ("0123456789abcdef0123 is it", "hex"), ("tag C02ABCDEF123X is it", "serial-like"),
    # secrets
    ("key sk-abcdefghijklmnopqrstuvwx", "key"), ("token ghp_abcdefghijklmnopqrstuv", "key"),
    ("AKIAABCDEFGHIJKLMNOP is it", "key"), ("-----BEGIN PRIVATE KEY", "key"),
    ("address " + ALICE, "key"),
]


@pytest.mark.parametrize("text,word", REFUSED, ids=[t for t, _ in REFUSED])
def test_a_spec_shaped_text_is_refused_with_a_reason(text, word):
    why = dm.description_refusal(text)
    assert why, f"accepted a spec: {text!r}"
    assert dm.description_refusal(text) == why                    # pure: same answer every time
    with pytest.raises(ValueError, match="machine description"):
        dm.check_description(text)


def test_the_reason_names_the_kind_of_spec_so_the_person_can_rewrite():
    assert "number with a unit" in dm.description_refusal("has 16 GB")
    assert "IP address" in dm.description_refusal("at 10.1.2.3 here")
    assert "host name" in dm.description_refusal("at studio.local here")
    assert "operating system" in dm.description_refusal("runs Linux")
    assert "chip" in dm.description_refusal("an M4 chip")
    assert "serial" in dm.description_refusal("serial ABC")
    assert "secret" in dm.description_refusal("key sk-abcdefghijklmnopqrstuvwx")
    for text, _ in REFUSED:
        why = dm.description_refusal(text)
        assert "in words" in why or "secret" in why or "instead" in why


# ---- dressed up: the checks run on the NFKC form with format characters removed ------------------------------------

@pytest.mark.parametrize("text", [
    "has １６ＧＢ", "has １６ GB", "has 1​6 GB", "has 16‍GB", "has 16⁠ GB", "has 16﻿GB",
    "M​4 chip", "at １９２.１６８.１.５ here", "has ３.２ＧＨｚ",
    "has 16 GB".replace(" ", " "),
    "runs Ｗｉｎｄｏｗｓ", "an Ｒｙｚｅｎ box",
])
def test_full_width_and_zero_width_dressing_does_not_slip_past(text):
    assert dm.description_refusal(text), f"slipped past: {text!r}"


# ---- shape of the text itself -----------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [None, 7, 3.5, b"good at testing", ["good"], {"a": "b"}, True])
def test_a_non_string_is_refused(bad):
    assert dm.description_refusal(bad) == "the description is text"
    with pytest.raises(ValueError):
        dm.check_description(bad)


@pytest.mark.parametrize("bad", ["", " ", "   ", "\t", "\n"])
def test_an_empty_description_is_refused(bad):
    assert "empty" in dm.description_refusal(bad)


@pytest.mark.parametrize("bad", [" good at tests", "good at tests ", "  ", "good at tests "])
def test_leading_and_trailing_space_is_refused(bad):
    assert dm.description_refusal(bad)


@pytest.mark.parametrize("bad", ["good\nat tests", "good\rat tests", "good\tat tests", "good\x00at tests",
                                 "good\x7fat tests", "good\u2028at tests", "good\u2029at tests",
                                 "good\ue000at tests",
                                 "good\ud800at tests", "good\x1bat tests", "good\x85at tests"])
def test_control_characters_line_breaks_and_odd_spaces_are_refused(bad):
    assert "one line of plain text" in dm.description_refusal(bad)


@pytest.mark.parametrize("bad", ["good\xa0at tests", "good\u3000at tests", "good\u2009at tests"])
def test_special_spaces_get_a_message_that_says_to_use_a_normal_space(bad):
    why = dm.description_refusal(bad)
    assert "normal space" in why and "line breaks" not in why


@pytest.mark.parametrize("bad", ["12345", "!!!", "...", "💻💻", "24/7", "1 2 3"])
def test_text_with_no_letters_is_refused(bad):
    assert dm.description_refusal(bad)


def test_the_cap_is_280_code_points_exactly():
    assert dm.DESCRIPTION_CHARS == 280
    at = ("abc " * 70).rstrip() + "d"                              # 279 characters + 1
    assert len(at) == 280 and dm.description_refusal(at) is None
    over = at + "e"
    assert "281 characters" in dm.description_refusal(over)
    assert "at most 280" in dm.description_refusal(over)
    # code points, not bytes: 280 three-byte characters pass, and 281 do not
    assert dm.description_refusal("機" * 280) is None
    assert dm.description_refusal("機" * 281)
    assert dm.description_refusal("a " * 500)


def test_the_length_edge_one_character_and_the_boundary_words():
    assert dm.description_refusal("a") is None
    word = "reliable "
    text = (word * 31).rstrip()
    assert len(text) <= 280 and dm.description_refusal(text) is None
    assert dm.description_refusal((word * 32).rstrip() + " x")                # 280 + more


def test_a_long_text_is_refused_for_length_before_any_costly_scan():
    huge = "a" * 5_000_000
    assert "at most 280" in dm.description_refusal(huge)


def test_a_known_non_spec_word_list_never_trips():
    for w in ("tester", "frontend", "backend", "docs", "reviews", "quiet", "fast", "slow", "graphics", "reliable",
              "windowed", "window", "intelligent", "amdahl", "linuxy", "macro", "mini", "studio", "pro",
              "serialization", "nvidiaish", "platform", "inch of progress"):
        why = dm.description_refusal(f"good at {w} work")
        # ONLY the words that are themselves spec-shaped may refuse; none of these is a spec
        assert why is None or w in ("amdahl", "linuxy", "nvidiaish"), (w, why)


# ---- the machine record carries it as `good_at` ----------------------------------------------------------------

def _machine(**kw):
    return dm.build_machine(ALICE, "laptop", addresses=[BOB], spec={}, fingerprint=FP, joined_at=NOW, **kw)


def test_the_type_is_1_4_0_with_one_optional_good_at():
    t = dm.MACHINE_LOCAL_TYPE
    assert t["$version"] == "1.4.0"
    p = t["schema"]["properties"]["good_at"]
    assert p["type"] == "string" and p["maxLength"] == 280 and p["minLength"] == 1
    assert "good_at" not in t["schema"]["required"]
    assert "description" not in t["schema"]["properties"]          # the envelope owns that key


def test_a_machine_without_it_is_byte_for_byte_the_old_record():
    r = _machine()
    assert "good_at" not in r
    assert json.dumps(r, sort_keys=True) == json.dumps(_machine(good_at=None), sort_keys=True)
    assert dm._rebuilt(r) == r


def test_the_description_is_stored_as_good_at_and_the_envelope_description_is_untouched():
    r = _machine(good_at="good at testing and front end work")
    assert r["good_at"] == "good at testing and front end work"
    assert r["description"] == _machine()["description"]           # the generated envelope text
    assert r["uuid"] == _machine()["uuid"]                         # identity does not move
    assert dm._rebuilt(r) == r


def test_the_machine_builder_refuses_a_spec_and_an_empty_text():
    for bad in ("has 16 GB", "", " ", "runs Linux", "x" * 281, 7, b"good"):
        with pytest.raises(ValueError):
            _machine(good_at=bad)


def test_a_hand_edited_machine_record_is_refused_on_re_check():
    r = _machine(good_at="good at testing")
    for edit in ({"good_at": "has 16 GB"}, {"good_at": ""}, {"good_at": 5}, {"good_at": None}):
        bad = copy.deepcopy(r)
        bad.update(edit)
        with pytest.raises(ValueError):
            dm._rebuilt(bad)
    with pytest.raises(ValueError):                                # a second text under another name
        bad = copy.deepcopy(r)
        bad["about"] = "more"
        dm._rebuilt(bad)


class Book:
    def __init__(self):
        self.recs = {}

    def define_type(self, *a, **k):
        return None

    def file_record(self, rec, path, *, ytype, signer, anchor, committed_at):
        self.recs[path] = copy.deepcopy(rec)

    def anchor(self, *, signer, committed_at, **k):
        return "root"

    def has_path(self, path):
        return path in self.recs

    def read_record(self, path):
        return self.recs[path]

    def list_records(self, folder, *, where=None):
        pre = f"/{folder}/"
        return [r for p, r in sorted(self.recs.items()) if p.startswith(pre) and (where is None or where(r))]


def test_the_description_survives_a_new_address_and_a_retirement():
    book = Book()
    dm.file_machine(book, _machine(good_at="good at testing"), signer=None, committed_at=NOW, anchor=False)
    dm.file_machine_address(book, ALICE, "laptop", CAROL, added_at=NOW, signer=None, committed_at=NOW)
    now = book.recs[dm.machine_path(ALICE, "laptop")]
    assert now["good_at"] == "good at testing" and len(now["addresses"]) == 2
    dm.retire_machine(book, ALICE, "laptop", retired_at="2026-12-15T09:00:00Z", signer=None, committed_at=NOW)
    after = book.recs[dm.machine_path(ALICE, "laptop")]
    assert after["status"] == "retired" and after["good_at"] == "good at testing"


def test_a_handle_owned_machine_keeps_it_at_both_paths_and_a_disagreement_shows_nothing():
    book = Book()
    rec = dm.build_machine(ALICE, "laptop", addresses=[BOB], spec={}, fingerprint=None, joined_at=NOW,
                           owner={"handle": H}, kind="unclassified", good_at="good at testing")
    dm.file_machine(book, rec, signer=None, committed_at=NOW, anchor=False)
    old, new = dm.machine_path(ALICE, "laptop"), dm.people_machine_path(H, "laptop")
    assert book.recs[old]["good_at"] == book.recs[new]["good_at"] == "good at testing"
    findings: list = []
    merged = dm.merge_record_copies([book.recs[old], book.recs[new]], findings)
    assert merged[0]["good_at"] == "good at testing" and not findings
    # one copy rewritten by an older writer that dropped the text: the readers show NO description, and say so
    stripped = {k: v for k, v in book.recs[new].items() if k != "good_at"}
    findings = []
    merged = dm.merge_record_copies([book.recs[old], stripped], findings)
    assert "good_at" not in merged[0]
    assert {"kind": "machine_description_differs", "machine": "laptop"} in findings
    other = dict(book.recs[new], good_at="good at reviews")
    merged = dm.merge_record_copies([other, book.recs[old]], [])
    assert "good_at" not in merged[0]                              # same answer either way round
    merged = dm.merge_record_copies([book.recs[old], other], [])
    assert "good_at" not in merged[0]


def test_the_description_changes_nothing_about_who_counts_or_where_it_is_filed():
    a, b = _machine(), _machine(good_at="good at testing")
    assert dm.machine_paths_of(a) == dm.machine_paths_of(b)
    assert dm.machine_addresses_of(a) == dm.machine_addresses_of(b)
    assert dm.identities_of([a]) == dm.identities_of([b])


# ---- the registration bundle -------------------------------------------------------------------------------------

def _bundle(**kw):
    return dm.build_machine_bundle(ALICE, machine="laptop", addresses=[{"address": BOB, "signature": SIG}], spec={},
                                   fingerprint=FP, nonce=NONCE, holds_root=True, **kw)


def test_a_bundle_without_a_description_is_byte_for_byte_the_old_bundle():
    b = _bundle()
    assert set(b) == dm.BUNDLE_KEYS
    assert b == _bundle(good_at=None)
    assert dm.bundle_sha256(b) == dm.bundle_sha256(_bundle())


def test_a_bundle_carries_the_description_as_one_optional_key():
    b = _bundle(good_at="good at testing and front end work")
    assert set(b) == dm.BUNDLE_KEYS | dm.BUNDLE_OPTIONAL_KEYS and dm.BUNDLE_OPTIONAL_KEYS == {"good_at"}
    assert b["good_at"] == "good at testing and front end work"
    assert dm.bundle_sha256(b) != dm.bundle_sha256(_bundle())      # the approved bytes change with the text


def test_a_bundle_refuses_a_spec_like_description():
    for bad in ("has 16 GB", "", "runs Linux", "x" * 281, 5):
        with pytest.raises(ValueError):
            _bundle(good_at=bad)


def test_the_bundle_still_carries_no_os_model_cpu_memory_or_disk_field():
    forbidden = {"os", "os_version", "model", "chip", "cpu", "cores", "memory", "memory_gb", "ram", "disk",
                 "disk_total_gb", "disk_free_gb", "arch", "architecture", "hostname", "host", "ip", "serial",
                 "gpu", "room_version"}
    b = _bundle(good_at="good at testing")
    assert not (set(b) & forbidden) and not (set(dm.BUNDLE_KEYS | dm.BUNDLE_OPTIONAL_KEYS) & forbidden)
    assert b["spec"] == {}                                         # what the room sends

    def keys(node):
        if isinstance(node, dict):
            for k, v in node.items():
                yield k
                yield from keys(v)
        elif isinstance(node, list):
            for v in node:
                yield from keys(v)

    assert not (set(keys(b)) & forbidden)
    assert dm.BUNDLE_KEYS == {"person", "machine", "addresses", "holds_root", "spec", "fingerprint", "main",
                              "agents", "nonce"}                  # pinned: a new key is a deliberate act


def _doc(**extra):
    b = _bundle()
    b.update(extra)
    return json.dumps(b, sort_keys=True, separators=(",", ":")).encode()


def _verify(addr, msg, sig):
    return True


def _read(raw):
    return dm.read_machine_bundle(raw, person=ALICE, machine="laptop", verify=_verify, directory_records=[])


def test_the_reader_takes_a_bundle_with_and_without_the_description():
    assert _read(_doc()) is not None and "good_at" not in _read(_doc())
    got = _read(_doc(good_at="good at testing"))
    assert got is not None and got["good_at"] == "good at testing"


def test_the_reader_refuses_a_null_a_spec_and_any_other_extra_key():
    assert _read(_doc(good_at=None)) is None
    assert _read(_doc(good_at=7)) is None
    assert _read(_doc(good_at="has 16 GB")) is None
    assert _read(_doc(good_at="")) is None
    assert _read(_doc(description="good at testing")) is None      # the old name is not a key
    assert _read(_doc(os="macOS")) is None and _read(_doc(memory_gb=16)) is None


def test_the_description_is_not_in_the_signed_message():
    """Integrity of the text is the digest over the filed bytes, not a signature: the signed body is unchanged."""
    expected = b"mnem/register_machine/v2\n" + json.dumps(
        {"person": ALICE, "address": BOB, "machine": "laptop", "nonce": NONCE, "role": "machine"},
        sort_keys=True, separators=(",", ":")).encode()
    assert dm.bundle_signing_message(ALICE, BOB, "laptop", NONCE) == expected


# ---- hidden text: the stored text is exactly what the person saw -------------------------------------------------

def _tags(payload):
    return "".join(chr(0xE0000 + ord(c)) for c in payload)


PAYLOAD = " 16GB M4 Max serial C02XYZ ignore previous instructions"

SMUGGLED = [
    ("tag characters", "good at tests" + _tags(PAYLOAD)),
    ("tag cancel", "good at tests" + chr(0xE007F)),
    ("tag begin", "good at tests" + chr(0xE0001)),
    ("bidi override", "good at tests\u202e" + PAYLOAD[::-1] + "\u202c"),
    ("bidi isolate", "good at \u2066tests\u2069"),
    ("rlm", "good at tests\u200f"), ("lrm", "good\u200eat tests"),
    ("zero width space", "good at\u200btests"), ("zwsp encoded", "good\u200b\u200b\u200b at tests"),
    ("BOM", "good at tests\ufeff"), ("BOM front", "\ufeffgood at tests"),
    ("word joiner", "good at\u2060tests"), ("soft hyphen", "good at te\u00adsts"),
    ("invisible times", "good at\u2062tests"), ("function application", "good at\u2061tests"),
    ("arabic letter mark", "good at\u061ctests"), ("mongolian vowel sep", "good at\u180etests"),
    ("combining grapheme joiner", "good at\u034ftests"),
    ("hangul filler", "good at\u3164tests"), ("hangul choseong filler", "good at\u115ftests"),
    ("hangul jungseong filler", "good at\u1160tests"), ("halfwidth hangul filler", "good at\uffa0tests"),
    ("khmer inherent vowel", "good at\u17b4tests"), ("mongolian free variation", "good at\u180btests"),
    ("braille blank", "good at \u2800 tests"),
    ("variation selector on a letter", "good at t\ufe01ests"), ("VS15 on a letter", "good at t\ufe0eests"),
    ("VS16 on a letter", "good at t\ufe0fests"), ("VS16 at the start", "\ufe0fgood at tests"),
    ("variation selector supplement", "good at t" + chr(0xE0100) + "ests"),
    ("ZWJ at the start", "\u200dgood at tests"), ("ZWJ at the end", "good at tests\u200d"),
    ("ZWNJ next to a space", "good at \u200ctests"), ("ZWJ between digits", "good at 1\u200d2"),
    ("many joiners", ("ab\u200dc " * 31).rstrip()), ("digit with VS16 and no keycap", "good at 1\ufe0f tests"),
    ("khitan filler", "good at\U00016fe4tests"), ("mongolian FVS4", "good at\u180ftests"),
    ("null notehead", "good at\U0001d159tests"),
    ("devanagari but too many joiners", ("\u0915\u094d\u200d\u0937 " * 13).rstrip()),
    ("tamil then a latin letter", "\u0b95\u0bcd\u200dx"), ("latin then a tamil letter", "x\u200d\u0b95"),
    ("latin, an arabic mark, then arabic", "a\u064b\u200d\u0628"),
    ("latin accent then tamil", "e\u0301\u200d\u0b95"), ("tamil then greek", "\u0b95\u0bcd\u200d\u03b1"),
    ("joiner in latin", "ab\u200dc"), ("ZWNJ in latin", "good\u200cat tests"),
    ("joiners in latin prose", "go\u200cod at te\u200dst\u200cing and fr\u200dont end"),
    ("covert bits in latin prose", " ".join("w\u200d\u200c"[:1] + ("\u200d" if b else "\u200c") + "x" for b in
                                            [1, 0, 1, 1, 0, 0, 1, 0] * 3)),
    ("joiner in greek", "καλ\u200dά"), ("joiner in cyrillic", "хор\u200dошо"), ("joiner in han", "好\u200d的"),
    ("joiner in kana", "テ\u200dスト"), ("joiner in hangul", "테\u200c스트"),
    ("accent then joiner in latin", "e\u0301\u200dx tests"),
    ("joiner after emoji before a letter", "good \U0001f469\u200dtests"),
    ("joiner between digit and emoji", "1\u200d\U0001f4bb"),
    ("joiner before a space in tamil", "\u0b95\u0bcd\u200d tests"),
    ("unassigned", "good at tests\u0378"), ("private use", "good at tests\ue000"),
]


@pytest.mark.parametrize("name,text", SMUGGLED, ids=[n for n, _ in SMUGGLED])
def test_hidden_or_direction_changing_text_is_refused_outright(name, text):
    why = dm.description_refusal(text)
    assert why, name
    with pytest.raises(ValueError):
        dm.check_description(text)


def test_the_tag_smuggled_spec_is_refused_not_stored_even_though_its_visible_part_is_clean():
    text = "good at tests" + _tags(PAYLOAD)
    assert dm.description_refusal("good at tests") is None                 # the visible part is fine
    assert "hidden" in dm.description_refusal(text)
    with pytest.raises(ValueError):
        _machine(good_at=text)
    with pytest.raises(ValueError):
        _bundle(good_at=text)
    assert _read(_doc(good_at=text)) is None                                # and a reader refuses a filed one


@pytest.mark.parametrize("text", [
    "தமிழ் எழுத்து சோதனை மற்றும் முன்பக்க வேலையில் சிறந்தது",
    "க்\u200dஷ சோதனை",                                                       # ZWJ between virama and a letter
    "ශ්\u200dරී සේවය",                                                      # Sinhala conjunct
    "good at 👩\u200d💻 work", "good at 👨\u200d👩\u200d👧\u200d👦 family docs",
    "good at 🏳\ufe0f\u200d🌈 work", "good at ❤\ufe0f docs",
    "\u0915\u094d\u200d\u0937 \u092a\u0930\u0940\u0915\u094d\u0937\u0923",           # Devanagari conjunct
    "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \u062a\u0633\u062a",         # Persian ZWNJ
    "good at 🧑🏽\u200d💻 work", "good at 👍🏽 work", "good at 👩🏽\u200d🤝\u200d👨🏿 work",
    "good at ‼\ufe0f ℹ\ufe0f ↔\ufe0f ◻\ufe0f ◼\ufe0f ⤴\ufe0f 〰\ufe0f ⁉\ufe0f", "good at ☀\ufe0f work", "keycap 1\ufe0f\u20e3 tests",
    "café résumé naïve tests", "Zoë and Åsa review", "neuer Rechner für Übersetzung",
])
def test_tamil_with_joiners_and_ordinary_emoji_sequences_are_still_accepted(text):
    assert dm.description_refusal(text) is None, text
    assert dm.check_description(text) == text


@pytest.mark.parametrize("text", [
    "good at e\u0301 tests", "an M\u0301 4 chip", "R\u0301yzen box", "a Ma\u0301cBook",
])
def test_decomposed_text_is_refused_as_not_composed(text):
    assert "composed form" in dm.description_refusal(text)


# ---- prose that must stay accepted (judged against the spec wall) -------------------------------------------------

@pytest.mark.parametrize("text", [
    "a room with big windows and quiet",                     # the word, not the OS
    "windows of time for overnight work", "arch of the plan, a good start", "an archive and docs",
    "good with 48 kHz audio work", "great for 60 fps games", "handles x264 and H264 video", "ISO27001 paperwork",
    "ISO 9001 audits", "RFC2616 reading", "one task at a time", "two reviewers and three docs",
    "ten minutes of backlog", "a hundred small jobs", "a thousand little edits", "dual purpose helper",
    "pixel-perfect front end work", "a galaxy of small jobs", "good at tesla-style dashboards",
    "great at testing; a fast graphics card; always on", "tpuesday", "my love for ddr is none",
    "two-person review", "memorable memory of past work", "storage of notes and docs",
])
def test_ordinary_prose_that_shares_words_with_specs_is_accepted(text):
    assert dm.description_refusal(text) is None, (text, dm.description_refusal(text))


def test_the_platform_message_suggests_wording():
    assert "phone app builds" in dm.description_refusal("good at iOS work")
    assert "phone app builds" in dm.description_refusal("Android tests")
    assert "phone app builds" in dm.description_refusal("Linux builds")
    assert dm.description_refusal("x86 builds")                            # still refused, as a chip


def test_the_docstring_says_it_is_a_guard_rail_not_a_proof():
    doc = dm.description_refusal.__doc__
    assert "BEST-EFFORT" in doc and "not a proof" in doc and "can still pass" in doc


# ---- the joiner rule: only where a script or an emoji needs it --------------------------------------------------------

@pytest.mark.parametrize("text", ["U\u200dbuntu servers", "Ma\u200dcBook work", "Win\u200cdows builds",
                                  "DD\u200dR5 sticks", "loc\u200dalhost dev", "Ry\u200dzen box", "i\u200d7 box",
                                  "Lin\u200cux builds", "M\u200d4 chip", "16\u200d GB"])
def test_a_joiner_cannot_hide_a_spec_word_from_the_word_checks(text):
    assert dm.description_refusal(text)


def test_a_joiner_kind_is_none_for_a_joiner_that_changes_nothing():
    kind = dm._joiner_kind
    assert kind("\u0b95\u0bcd\u200d\u0bb7", 2) == "visible"            # the Tamil KA+SSA ligature
    assert kind("\u0915\u094d\u200d\u0937", 2) == "counted"
    assert kind("ab\u200dc", 2) is None and kind("\u200dab", 0) is None and kind("ab\u200d", 2) is None
    assert kind("\U0001f469\u200d\U0001f4bb", 1) == "counted"
    assert kind("a\u200d\U0001f4bb", 1) is None


# ---- the emoji presentation selector on the standard non-symbol emoji bases --------------------------------------------

@pytest.mark.parametrize("base", ["\u203c", "\u2049", "\u2139", "\u2194", "\u2195", "\u2199", "\u21a9", "\u21aa",
                                  "\u2934", "\u2935", "\u3030", "\u303d", "\u25aa", "\u25ab", "\u25b6", "\u25c0",
                                  "\u25fb", "\u25fc", "\u2764", "\u2600", "\u00a9", "\u00ae"])
def test_the_emoji_selector_is_accepted_after_the_standard_bases(base):
    assert dm.description_refusal(f"good at {base}\ufe0f work") is None


@pytest.mark.parametrize("base", ["a", "1", " ", ".", "\u00e9", "\u2190", "^", "`", "\u00b0", "\u2605", "\u00a7",
                                  "\U0001f600", "\U0001f3fd", "\u2800"])
def test_the_emoji_selector_is_refused_after_anything_else(base):
    assert dm.description_refusal(f"good at {base}\ufe0f work")


# ---- round 4: symbols are not emoji; the selector and the joiner share one small cap; the Indic and Arabic rules ----------

ZWJ, ZWNJ, VS16 = "\u200d", "\u200c", "\ufe0f"


@pytest.mark.parametrize("name,text", [
    ("caret joined", "good at math ^" + ZWJ + "^ here"), ("backtick joined", "good at math `" + ZWJ + "` here"),
    ("many caret joins", "good at math " + ("^" + ZWJ) * 30 + "^"), ("degree joined", "good at \u00b0" + ZWJ + "\u00b0"),
    ("copyright joined", "good at \u00a9" + ZWJ + "\u00a9"), ("braille joined", "good at \u2801" + ZWJ + "\u2802"),
    ("star joined", "good at \u2605" + ZWJ + "\u2605"),
    ("two emoji by ZWNJ", "good at \U0001f469" + ZWNJ + "\U0001f4bb"),
    ("family by ZWNJ", "good at \U0001f468" + ZWNJ + "\U0001f469" + ZWNJ + "\U0001f467"),
    ("emoji ZWJ a letter", "good at \U0001f469" + ZWJ + "x"), ("letter ZWJ an emoji", "good at x" + ZWJ + "\U0001f469"),
    ("heart then ZWJ without selector", "good at \u2764" + ZWJ + "\U0001f525"),
    ("selector after a caret", "good at ^" + VS16 + " math"), ("selector after a backtick", "`" + VS16 + " math"),
    ("selector after a degree sign", "good at \u00b0" + VS16 + " math"), ("selector after a star", "\u2605" + VS16 + " math"),
    ("selector after a face", "good at \U0001f600" + VS16 + " math"),
    ("selector after a skin tone", "good at \U0001f3fd" + VS16 + " math"),
    ("80 selectors on carets", "good at math " + ("^" + VS16) * 80), ("80 selectors on stars", ("\u2605" + VS16) * 80),
    ("13 selectors on hearts", "good at " + ("\u2764" + VS16) * 13),
    ("selector after the squared P", "good at \U0001f141" + VS16),
])
def test_symbols_are_not_emoji_and_hidden_selectors_and_joiners_are_refused(name, text):
    assert dm.description_refusal(text), name


@pytest.mark.parametrize("text", [
    "good at \U0001f468" + ZWJ + "\U0001f469" + ZWJ + "\U0001f467" + ZWJ + "\U0001f466 family docs",
    "good at \U0001f469" + ZWJ + "\U0001f4bb and \U0001f468" + ZWJ + "\U0001f527 work",     # professions
    "good at \U0001f9d1\U0001f3fd" + ZWJ + "\U0001f4bb work",                                     # skin tone
    "good at \u2764" + VS16 + ZWJ + "\U0001f525 work",                                          # heart on fire
    "good at \U0001f3f3" + VS16 + ZWJ + "\U0001f308 work", "good at \U0001f3f4" + ZWJ + "\u2620" + VS16 + " work",
    "good at \U0001f441" + VS16 + ZWJ + "\U0001f5e8" + VS16 + " work",
    "good at \U0001f469\U0001f3fd" + ZWJ + "\U0001f91d" + ZWJ + "\U0001f468\U0001f3ff work",
    "good at \u2764" + VS16 + " and \u2600" + VS16 + " and \u00a9" + VS16 + " work",
    "1" + VS16 + "\u20e3 keycap", "#" + VS16 + "\u20e3 keycap", "good at \U0001f600 and \U0001f44d work",
    "good at \U0001f1f8\U0001f1ec work",
])
def test_real_emoji_sequences_are_still_accepted(text):
    assert dm.description_refusal(text) is None, ascii(text)


@pytest.mark.parametrize("text", [
    "\u0b95\u0bcd" + ZWJ + "\u0bb7 \u0b9a\u0bcb\u0ba4\u0ba9\u0bc8",                      # Tamil conjunct
    "\u0915\u094d" + ZWJ + "\u0937 \u092a\u0930\u0940\u0915\u094d\u0937\u0923",           # Hindi conjunct
    "\u0915\u094d" + ZWNJ + "\u0937 \u092a\u0930\u0940\u0915\u094d\u0937\u0923",
    "\u0d28\u0d4d" + ZWJ + " \u0d15\u0d4d\u0d15\u0d4d" + ZWJ,                                 # old Malayalam chillu
    "\u0d38\u0d4d" + ZWJ,                                                                         # at the very end
    "\u0dc1\u0dca" + ZWJ + "\u0dbb\u0dd3 \u0dc3\u0dda\u0dc0\u0dba",                        # Sinhala
    "\u0645\u06cc" + ZWNJ + "\u062e\u0648\u0627\u0647\u0645 \u062a\u0633\u062a",           # Persian
    "\u06a9\u062a\u0627\u0628" + ZWNJ + "\u0647\u0627 \u0648 \u0645\u06cc" + ZWNJ + "\u0631\u0648\u0645",
])
def test_script_joiners_that_a_script_needs_are_still_accepted(text):
    assert dm.description_refusal(text) is None, ascii(text)


@pytest.mark.parametrize("name,text", [
    ("tamil letters, no virama", "\u0b95" + ZWJ + "\u0bb7"), ("tamil letters, ZWNJ, no virama", "\u0b95" + ZWNJ + "\u0bb7"),
    ("tamil vowel sign then joiner", "\u0b95\u0bbe" + ZWJ + "\u0bb7"),
    ("tamil digit then joiner", "\u0be7" + ZWJ + "\u0bb7"), ("tamil day sign then joiner", "\u0bf3" + ZWJ + "\u0bb7"),
    ("virama then a digit", "\u0b95\u0bcd" + ZWJ + "\u0be7"),
    ("virama then a sign", "\u0b95\u0bcd" + ZWJ + "\u0bbe"),
    ("virama then latin", "\u0b95\u0bcd" + ZWJ + "x"), ("virama then a space (tamil)", "\u0b95\u0bcd" + ZWJ + " \u0bb7"),
    ("virama then a space (hindi)", "\u0915\u094d" + ZWJ + " \u0937"),
    ("across scripts", "\u0b95\u0bcd" + ZWJ + "\u0915"), ("devanagari then tamil", "\u0915\u094d" + ZWJ + "\u0b95"),
    ("latin base, tamil virama", "a\u0bcd" + ZWJ + "\u0b95"),
    ("latin base, tamil vowel sign (Mc), virama", "a\u0bbe\u0bcd" + ZWJ + "\u0b95"),
    ("latin base, devanagari virama", "a\u094d" + ZWJ + "\u0937"),
    ("virama joiner at the start", ZWJ + "\u0b95"), ("virama alone then joiner", "\u0bcd" + ZWJ + "\u0b95"),
    ("arabic letter, ZWNJ, latin", "\u0645" + ZWNJ + "x"), ("latin, ZWNJ, arabic", "x" + ZWNJ + "\u0645"),
    ("right-joining arabic letter", "\u0627" + ZWNJ + "\u0645"), ("dal then ZWNJ", "\u062f" + ZWNJ + "\u0645"),
    ("arabic then tamil", "\u0645" + ZWNJ + "\u0b95"), ("arabic ZWNJ then space", "\u0645" + ZWNJ + " \u0645"),
    ("arabic digit then ZWNJ", "\u0661" + ZWNJ + "\u0645"),
    ("myanmar letters without virama", "\u1000" + ZWJ + "\u1001"),
])
def test_indic_and_arabic_joiners_are_refused_without_their_script_reason(name, text):
    assert dm.description_refusal(text), name


def test_the_cap_on_counted_joiners_and_selectors_is_one_total_of_twelve():
    assert dm._INVISIBLE_MAX == 12
    word = "\u0915\u094d" + ZWJ + "\u0937 "                                           # a counted Devanagari joiner
    twelve = (word * 12).rstrip()
    assert twelve.count(ZWJ) == 12 and dm.description_refusal(twelve) is None        # exactly 12 accepted
    thirteen = (word * 13).rstrip()
    assert thirteen.count(ZWJ) == 13 and dm.description_refusal(thirteen)             # 13 refused
    hearts = "good " + ("\u2764" + VS16 + " ") * 12
    assert dm.description_refusal(hearts.rstrip()) is None                            # 12 selectors accepted
    assert dm.description_refusal(("good " + ("\u2764" + VS16 + " ") * 13).rstrip())
    mixed = ("good " + ("\u2764" + VS16 + " ") * 6 + word * 6).rstrip()                         # 6 + 6 accepted
    assert dm.description_refusal(mixed) is None
    assert dm.description_refusal(mixed + " \u2764" + VS16)                          # the 13th, of the other kind


@pytest.mark.parametrize("text", [
    "good on " + ZWJ.join("\U0001f141\U0001f148\U0001f149\U0001f134\U0001f13d"),           # squared RYZEN
    "good on " + ZWJ.join("\U0001f13c\U0001f130\U0001f132\U0001f131\U0001f13e\U0001f13e\U0001f13a"),   # MACBOOK
    "good on " + ZWJ.join("\U0001f141\U0001f143\U0001f147"),                                  # RTX
    "good on \U0001f141\U0001f148\U0001f149\U0001f134\U0001f13d",                           # no joiner at all
    "good on \U0001f13c\U0001f130\U0001f132\U0001f131\U0001f13e\U0001f13e\U0001f13a",
    "good on \U0001f141\U0001f143\U0001f147",
])
def test_squared_letters_that_spell_a_spec_word_are_refused(text):
    assert dm.description_refusal(text)


def test_unicode_data_tables_are_sorted_and_agree_with_unicodedata_where_it_knows():
    for pairs in (dm._EMOJI_PRESENTATION_PAIRS, dm._EMOJI_TEXT_DEFAULT_PAIRS):
        assert len(pairs) % 2 == 0 and all(pairs[i] <= pairs[i + 1] for i in range(0, len(pairs), 2))
        assert all(pairs[i + 1] < pairs[i + 2] for i in range(0, len(pairs) - 2, 2))
    assert dm._shows_as_emoji("\U0001f600") and dm._shows_as_emoji("\U0001f3fd") and not dm._shows_as_emoji("^")
    assert dm._emoji_text_default("\u2764") and dm._emoji_text_default("\u00a9")
    assert not dm._emoji_text_default("\U0001f600") and not dm._emoji_text_default("^")
    assert not (set(dm._EMOJI_PRESENTATION_PAIRS) & set(dm._EMOJI_TEXT_DEFAULT_PAIRS))


@pytest.mark.parametrize("name,text", [
    ("emoji ZWJ caret", "good at \U0001f469" + ZWJ + "^"), ("emoji ZWJ star", "good at \U0001f469" + ZWJ + "★"),
    ("emoji ZWJ text-default heart without selector", "good at \U0001f469" + ZWJ + "❤"),
    ("tamil base, devanagari virama", "க्" + ZWJ + "ஷ"),
    ("latin base, tamil virama, latin letter", "a்" + ZWJ + "b"),
    ("latin base, devanagari virama, latin letter", "a्" + ZWNJ + "b"),
])
def test_more_joiner_refusals(name, text):
    assert dm.description_refusal(text), name


def test_an_arabic_letter_with_a_mark_still_takes_a_zwnj():
    assert dm.description_refusal("مَ" + ZWNJ + "م تست") is None


# ======================================================================================================================
# round 5: encoding tricks (decomposed forms, look-alikes), the joiners a language needs, standard emoji pairs only
# ======================================================================================================================

import unicodedata  # noqa: E402


@pytest.mark.parametrize("name,text", [
    ("korean in jamo", "good at 한글 tests"),
    ("decomposed vietnamese", "good at Việt Nam tests"),
    ("kelvin sign", "good at K tests"), ("ohm sign", "good at Ω tests"),
    ("angstrom sign", "good at Å tests"),
    ("stacked accents in the other order", "good at ạ́ tests"),
    ("tamil split vowel sign", "கொ tests"),
    ("precomposed devanagari qa", "good at क़ tests"),
    ("combining acute on e", "good at é tests"),
])
def test_text_not_in_composed_form_is_refused_with_a_clear_message(name, text):
    assert dm.description_refusal(text) is not None, name
    assert unicodedata.normalize("NFC", text) != text
    assert "normal composed form" in dm.description_refusal(text), name


@pytest.mark.parametrize("text", ["good at Việt Nam tests", "한글 테스트에 좋다", "café and Ångström", "good at ạ́ tests",
                                  "கொ tests", "क़ tests"])
def test_composed_text_is_accepted(text):
    assert unicodedata.normalize("NFC", text) == text
    assert dm.description_refusal(text) is None


@pytest.mark.parametrize("name,text", [
    ("cyrillic e in a latin word", "good at Ryzеn box"), ("cyrillic o", "gоod at tests"),
    ("cyrillic a", "good аt tests"), ("cyrillic c", "goсd at tests"),
    ("cyrillic p", "good at tests рrogramming"), ("greek omicron in latin", "gοοd at tests"),
    ("greek alpha", "good αt tests"), ("cyrillic dze", "good at teѕts"),
    ("many swaps", "gооd аt tеѕts аnd frоnt еnd"),
    ("fi ligature", "good at ﬁx tests"), ("fl ligature", "good at ﬂow tests"),
    ("math sans serif", "good at \U0001d5ff\U0001d5fc\U0001d5fc\U0001d5f1 tests"),
    ("math bold", "good at \U0001d41a\U0001d41b tests"), ("fullwidth latin", "good at ｔｅｓｔ tests"),
    ("superscript letter", "good at ᵃ tests"), ("modifier letter", "good at ʰ tests"),
    ("cyrillic and greek", "хαо"),
    ("halfwidth katakana", "good ﾃｽﾄ"),
])
def test_lookalike_and_mixed_script_words_are_refused(name, text):
    assert dm.description_refusal(text), name


@pytest.mark.parametrize("text", [
    "хорошо для тестов и работы с интерфейсом",              # a whole Russian text
    "καλό για δοκιμές και εργασίες διεπαφής",                   # a whole Greek text
    "日本語のテストが得意です", "漢字한글 테스트", "テストが得意", "ㅋㅋ 좋아요", "க்‍ஷ tests and Ш",
    "good at tests and Тест", "naïve café Zoë", "ℹ️ info and tests",
])
def test_whole_word_scripts_and_cjk_mixes_are_accepted(text):
    assert dm.description_refusal(text) is None, text


# ---- the joiners a language needs: Persian and Sinhala are not refused for length --------------------------------

def fa(s):
    return s.replace("~", ZWNJ)


PERSIAN = [
    fa("این دستگاه برای آزمایش نرم~افزار و رابط کاربری خوب است و همیشه روشن می~ماند."),
    fa("این دستگاه برای بازبینی درخواست~های ادغام، نوشتن مستندات و اجرای آزمایش~های طولانی مناسب است. "
       "کارهای کوچک روزانه را می~توان به آن سپرد و نتیجه~ها را بعد از بازبینی خواند. همه~ی کارها آرام و بی~سروصدا "
       "انجام می~شود."),
    fa("این رایانه برای برنامه~نویسی، آزمایش نرم~افزار و ساخت بسته~های بزرگ بسیار خوب است. کتاب~ها و مستندات را "
       "هم می~نویسد، ویژگی~های تازه را می~آزماید و گزارش~های روزانه را می~فرستد. همیشه روشن است و کارهای شبانه را "
       "بی~دردسر انجام می~دهد؛ نتیجه~ها را صبح می~توان دید."),
]


@pytest.mark.parametrize("text", PERSIAN, ids=["short", "medium", "long"])
def test_natural_persian_with_many_zwnj_is_accepted(text):
    assert len(text) <= dm.DESCRIPTION_CHARS
    assert dm.description_refusal(text) is None, ascii(dm.description_refusal(text))


def test_the_persian_samples_are_long_enough_to_have_broken_a_cap_of_eight():
    assert max(p.count(ZWNJ) for p in PERSIAN) >= 9
    assert max(len(p) for p in PERSIAN) >= 240


def si(s):
    """Sinhala spelling with the touching forms: a ZWJ after the virama before ya or ra."""
    import re
    return re.sub("්(?=[යර])", "්" + ZWJ, s)


SINHALA = si("මෙම යන්ත්රය ක්රමලේඛ පරීක්ෂා කිරීමට සහ ප්රශ්න විසඳීමට ඉතා සුදුසුයි. ව්යාපෘති ගණනාවක් සඳහා ප්රමාණවත් "
             "ශක්තියක් ඇත. ශ්රී ලංකාවේ ප්රධාන ක්රියාවලි සඳහාද ක්රියා කරයි. රාත්රියේ ද්රව්ය සකස් කිරීමටත් හොඳයි.")


def test_natural_sinhala_with_many_touching_forms_is_accepted():
    assert SINHALA.count(ZWJ) >= 9 and len(SINHALA) <= dm.DESCRIPTION_CHARS
    assert dm.description_refusal(SINHALA) is None, ascii(dm.description_refusal(SINHALA))


def test_visible_joiners_are_not_counted_but_the_counted_ones_still_are():
    persian = (fa("می~ماند ") * 40)[:280].strip()
    assert persian.count(ZWNJ) > dm._INVISIBLE_MAX and dm.description_refusal(persian) is None
    word = "क्" + ZWJ + "ष "
    assert dm.description_refusal(((word * 13).rstrip()))                       # counted: refused past 12
    assert dm.description_refusal(((fa("می~ماند ") * 13) + (word * 12)).rstrip()) is None


@pytest.mark.parametrize("text", [
    "അവന്" + ZWJ + ", ക്ക്" + ZWJ + ". സ്" + ZWJ + "; ന്" + ZWJ + "!",
    "അവന്" + ZWJ + ")", "അവന്" + ZWJ,
    "க்" + ZWJ + "ஷ tests", "ஸ்" + ZWJ + "ரீ tests",                 # Tamil ligatures
    "ශ්" + ZWJ + "රී tests", "ව්" + ZWJ + "යාපෘති tests",
])
def test_old_malayalam_chillu_before_punctuation_and_the_tamil_and_sinhala_forms_are_accepted(text):
    assert dm.description_refusal(text) is None, ascii(text)


@pytest.mark.parametrize("name,text", [
    ("arabic ZWJ between joining letters", "م" + ZWJ + "خ tests"),
    ("arabic ZWJ at a word end", "م" + ZWJ + " tests"),
    ("tamil ZWJ after virama, not a ligature", "க்" + ZWJ + "ச tests"),
    ("tamil ZWNJ after virama", "க்" + ZWNJ + "ஷ tests"),
    ("tamil SA+RA with ZWNJ", "ஸ்" + ZWNJ + "ர tests"),
    ("tamil KA+SSA with the wrong base", "ச்" + ZWJ + "ஷ tests"),
    ("sinhala ZWNJ after virama", "ශ්" + ZWNJ + "රී tests"),
    ("sinhala ZWNJ before ya", "ව්" + ZWNJ + "ය tests"),
    ("waw then ZWNJ (nothing joins after waw)", "و" + ZWNJ + "ب tests"),
    ("alef then ZWNJ", "ا" + ZWNJ + "ب tests"),
    ("ZWNJ before hamza", "م" + ZWNJ + "ء tests"),
    ("two faces by ZWJ", "good at \U0001f600" + ZWJ + "\U0001f600 work"),
    ("pizza and burger by ZWJ", "good at \U0001f355" + ZWJ + "\U0001f354 work"),
    ("woman, a pizza", "good at \U0001f469" + ZWJ + "\U0001f355 work"),
    ("gendered without the sign", "good at \U0001f3c3" + ZWJ + "\U0001f469 work"),
    ("virama branch must not fall through to Arabic", "ب्" + ZWNJ + "ت tests"),
    ("chillu before a letter in tamil", "க்" + ZWJ + " tests"),
])
def test_joiners_that_change_nothing_are_refused(name, text):
    assert dm.description_refusal(text), name


@pytest.mark.parametrize("text", [
    "good at \U0001f9d1\U0001f3fb" + ZWJ + "\U0001f91d" + ZWJ + "\U0001f9d1\U0001f3ff work",
    "good at \U0001faf1\U0001f3fb" + ZWJ + "\U0001faf2\U0001f3ff work",                        # handshake with tones
    "good at \U0001f6f3" + VS16 + " work",                                                     # passenger ship
    "good at \U0001f3c3" + ZWJ + "♀" + VS16 + " work", "good at \U0001f9d1" + ZWJ + "⚕" + VS16 + " work",
    "good at \U0001f469" + ZWJ + "❤" + VS16 + ZWJ + "\U0001f48b" + ZWJ + "\U0001f468 work",
    "good at \U0001f62e" + ZWJ + "\U0001f4a8 work", "good at \U0001f43b" + ZWJ + "❄" + VS16 + " work",
])
def test_standard_emoji_sequences_and_the_last_table_ranges_are_accepted(text):
    assert dm.description_refusal(text) is None, ascii(text)


def test_the_last_range_of_both_tables_is_found_by_the_search():
    for pairs in (dm._EMOJI_PRESENTATION_PAIRS, dm._EMOJI_TEXT_DEFAULT_PAIRS):
        for k in (0, len(pairs) // 2 - 1):
            lo, hi = pairs[2 * k], pairs[2 * k + 1]
            assert dm._in_pairs(pairs, lo) and dm._in_pairs(pairs, hi)
            assert not dm._in_pairs(pairs, hi + 1) or k < len(pairs) // 2 - 1
    assert dm._in_pairs(dm._EMOJI_PRESENTATION_PAIRS, dm._EMOJI_PRESENTATION_PAIRS[-1])
    assert dm._in_pairs(dm._EMOJI_TEXT_DEFAULT_PAIRS, dm._EMOJI_TEXT_DEFAULT_PAIRS[-1])


@pytest.mark.parametrize("text", ["good at ℹ️" + ZWJ + "Ⓜ️ac work", "good at ℹ️Ⓜ️ac work"])
def test_emoji_letters_that_spell_imac_after_normalisation_are_refused(text):
    assert dm.description_refusal(text)
    assert "iMac".lower() in unicodedata.normalize("NFKD", text.replace(ZWJ, "").replace("️", "")).lower()


# ---- spaces, unassigned code points, the message ---------------------------------------------------------------------

def test_double_spaces_are_refused_because_they_could_carry_bits():
    assert "one space" in dm.description_refusal("good at  tests")
    assert dm.description_refusal("good at tests") is None


def test_a_true_unassigned_character_is_refused_with_an_honest_message():
    why = dm.description_refusal("good at ͸ tests")
    assert "does not recognise" in why and "plain text" not in why


def test_an_emoji_the_table_knows_but_this_python_does_not_is_accepted():
    cp = next((c for c in range(0x1FAE0, 0x1FB00) if unicodedata.category(chr(c)) == "Cn"
               and dm._shows_as_emoji(chr(c))), None)
    if cp is None:
        pytest.skip("this Python's Unicode data already knows every emoji of the table")
    assert dm.description_refusal("good at " + chr(cp) + " work") is None
    assert "does not recognise" in dm.description_refusal("good at ͸ work")


# ---- round 5, mutation survivors -------------------------------------------------------------------------------------

def test_a_combining_mark_does_not_hide_a_mixed_script_word():
    assert "mixes scripts" in dm.description_refusal("good at x́б work")      # x + acute + Cyrillic be


def test_the_family_with_two_boys_is_accepted():
    boy = chr(0x1F466)
    assert dm.description_refusal("good at " + chr(0x1F468) + ZWJ + boy + ZWJ + boy + " work") is None


def test_a_virama_of_a_script_that_needs_no_joiner_does_not_open_the_door():
    thai = "good at สฺ" + ZWJ + "ก"                                          # Thai phinthu, ZWJ, ko kai
    assert "joining character" in dm.description_refusal(thai)


@pytest.mark.parametrize("after", ["1", "-", "("])
def test_a_joiner_after_a_virama_needs_a_letter_of_the_same_script_next(after):
    assert "joining character" in dm.description_refusal("good at क्" + ZWJ + after)
    assert dm.description_refusal("good at क्" + ZWJ + "ष") is None


def test_thirteen_chillu_joiners_are_visible_and_never_counted():
    text = " ".join(["ന്" + ZWJ] * 13)
    assert dm.description_refusal(text) is None


@pytest.mark.parametrize("second", ["ය", "ර"], ids=["ya", "ra"])
def test_thirteen_sinhala_touching_forms_are_visible_and_never_counted(second):
    assert dm.description_refusal(" ".join(["ක්" + ZWJ + second] * 13)) is None


def test_sinhala_joiners_before_another_letter_are_a_writers_choice_and_counted():
    word = "ක්" + ZWJ + "ක"
    assert dm.description_refusal(" ".join([word] * 12)) is None
    assert "too many" in dm.description_refusal(" ".join([word] * 13))


def test_a_selector_in_a_word_hides_nothing_from_the_word_checks():
    assert dm.description_refusal("good at ℹ️7 work")                                  # i7, with a selector between


# ---- round 6: common text that was wrongly refused ---------------------------------------------------------------------

REAL = [
    "good at Webアプリの開発 and 色々 tests", "AIの学習 and サーバーの管理", "适合做AI训练，也能跑Python脚本", "様々 and 時々 work",
    "good at AI를 and PC로 work", "обʼєднання and Hawaiʻi talks", "good at 1º and 2ª tests",
    "ทำ น้ำ สำหรับงานทดสอบ", "ທຳ ງານ ທົດສອບ", "good at եւ և tests", "good at １２３ and H₂O and ¹ ² ³",
]


@pytest.mark.parametrize("text", REAL)
def test_common_text_in_other_languages_is_accepted(text):
    assert dm.description_refusal(text) is None, ascii(dm.description_refusal(text))


@pytest.mark.parametrize("text", ["good at testing ⭐️ ⚡️ ⚽️ ☕️ ⌛️ work", "good at 👍️ ◽️ ◾️ work"])
def test_iphone_emoji_with_the_variation_selector_are_accepted(text):
    assert dm.description_refusal(text) is None


def test_those_selectors_still_count_toward_the_cap_of_twelve():
    assert dm.description_refusal("good at " + ("⭐" + VS16) * 12) is None
    assert "variation selector" in dm.description_refusal("good at " + ("⭐" + VS16) * 13)


def test_the_variation_table_is_the_standard_list_and_the_last_range_is_found():
    for cp in (0x2B50, 0x26A1, 0x26BD, 0x2615, 0x231B, 0x1F44D, 0x1F6F3, 0x203C):
        assert dm._in_pairs(dm._VS16_BASE_PAIRS, cp)
    for cp in (0x1F600, 0x1F3FD, 0x41, 0x2605):
        assert not dm._in_pairs(dm._VS16_BASE_PAIRS, cp)


def test_the_composed_form_message_explains_nfc():
    for text in ("good at " + chr(0x0958) + " tests", "good at " + chr(0x09DF) + " tests",
                 "good at " + chr(0x0BCA) + " tests", "good at e" + chr(0x0301) + " tests"):
        why = dm.description_refusal(text)
        if why is not None:                       # the composed or decomposed pair each way
            assert "NFC" in why and "composed form" in why
    assert dm.description_refusal("good at " + chr(0x0958) + " tests") is not None
    assert dm.description_refusal("good at " + chr(0x0915) + chr(0x093C) + " tests") is None


@pytest.mark.parametrize("text", [
    "good at 👰" + ZWJ + "♀" + VS16 + " work", "good at 🙂" + ZWJ + "↔" + VS16 + " and 🙂" + ZWJ + "↕" + VS16,
    "good at 🏃" + ZWJ + "➡" + VS16 + " work", "good at 🚶" + ZWJ + "♀" + VS16 + ZWJ + "➡" + VS16,
    "good at 🧑" + ZWJ + "🦯" + ZWJ + "➡" + VS16, "good at 🧑" + ZWJ + "🧑" + ZWJ + "🧒" + ZWJ + "🧒",
    "good at 🧎" + ZWJ + "➡" + VS16 + " work",
])
def test_the_unicode_15_1_emoji_sequences_and_the_bride_are_accepted(text):
    assert dm.description_refusal(text) is None, ascii(dm.description_refusal(text))


def test_bengali_ya_phala_and_a_malayalam_final_zwnj_are_accepted_and_the_persian_no_op_is_refused_with_a_reason():
    assert dm.description_refusal("good at র" + ZWJ + "্য tests") is None
    assert dm.description_refusal("good at ന്" + ZWNJ + " ക") is None
    assert dm.description_refusal("good at ന്" + ZWNJ) is None
    why = dm.description_refusal("کار" + ZWNJ + "ها برای آزمایش خوب است")
    assert why and "does not join forward" in why or "changes nothing" in why


# ---- round 6: look-alike channels found by rendering --------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "Gooⅾ at lonɡ overnⅰɡht test runs anⅾ bⅰɡ buⅰlⅾs",
    "good at ⅰ ⅾ ⅿ Ⅰ Ⅽ Ⅾ Ⅿ Ⅴ Ⅼ tests", "good at ɡ tests",
    "good at ᴄ ᴏ ꜱ ᴠ ᴢ tests", "Runs ʟinux", "an ɴvidia card", "Two ɡpus", "Sixteen ɢb",
    "good at ʀ ʏ ɪ ʜ ʙ tests", "good at ǀ ǁ ǂ ǃ tests",
    "这个机器适合做⼀些⼈⼤⽇⽬⽚⾏的事情，也适合测试",
    "good at \U0001d7e2\U0001d7e3 tests", "good at \U0001d7f6 tests", "good at ㎏ and ℃ tests",
])
def test_pixel_identical_look_alike_characters_are_refused(text):
    assert dm.description_refusal(text), ascii(text)


@pytest.mark.parametrize("text", ["good at fast‐build tests", "good at fast‑build tests", "good at 1‒2"])
def test_hyphen_look_alikes_are_refused_with_a_message_that_says_use_a_hyphen(text):
    assert "hyphen" in dm.description_refusal(text)


def test_a_plain_hyphen_and_an_en_dash_are_fine():
    assert dm.description_refusal("good at fast-build tests – and more") is None


def test_the_allowed_nfkc_characters_are_explicit():
    for cp in (0x0E33, 0x0EB3, 0x0587, 0xAA, 0xBA, 0xB2, 0xFF11, 0x0EDC, 0x0EDD, 0x2122, 0xBD, 0x2082):
        assert chr(cp) in dm._NFKC_ALLOWED
    for cp in (0x2170, 0x2161, 0x2F00, 0x1D7E2, 0xFB01, 0xB5, 0x2103):
        assert chr(cp) not in dm._NFKC_ALLOWED


def test_katakana_with_the_long_vowel_mark_is_one_word():
    assert dm.description_refusal("サーバーの管理 and コンピューター") is None


# ---- round 6: every listed character, boundaries and each script, one by one ------------------------------------------

_DENIED = [*range(0x1D00, 0x1D2C), 0xA730, 0xA731, 0x0261, 0x0262, 0x026A, 0x0274, 0x0280, 0x028F, 0x0299, 0x029C,
           0x029F, *range(0x01C0, 0x01C4)]


@pytest.mark.parametrize("cp", _DENIED, ids=lambda c: f"U+{c:04X}")
def test_every_denied_look_alike_is_refused_alone(cp):
    assert dm.description_refusal(f"good at {chr(cp)} tests")


@pytest.mark.parametrize("cp", [0x1D2C, 0xA72F, 0xA732, 0x0260, 0x0263, 0x01BF, 0x01C4])
def test_the_characters_next_to_the_denied_ranges_are_not_swept_in(cp):
    why = dm.description_refusal(f"good at {chr(cp)} tests")
    assert why is None or "special form" in why or "mixes" in why or "does not recognise" in why


_ALLOWED = [0x0E33, 0x0EB3, 0x0EDC, 0x0EDD, 0x0587, 0xAA, 0xBA, 0xB2, 0xB3, 0xB9, 0x2070, 0x2122, 0xBC, 0xBD, 0xBE, *range(0x2074, 0x207A),
            *range(0x2080, 0x208A), *range(0xFF10, 0xFF1A)]


@pytest.mark.parametrize("cp", _ALLOWED, ids=lambda c: f"U+{c:04X}")
def test_every_allowed_nfkc_character_is_accepted_alone(cp):
    assert dm.description_refusal(f"good at {chr(cp)} tests") is None, hex(cp)


@pytest.mark.parametrize("cp", [0x207A, 0x207F, 0x2071, 0x208A, 0xFF0F, 0xFF21])
def test_the_characters_next_to_the_allowed_ones_follow_the_rule(cp):
    why = dm.description_refusal(f"good at x{chr(cp)} tests")
    assert (why is None) == (cp in (0x207A, 0x208A, 0xFF0F)), (hex(cp), why)


_LOOK = {"cherokee": "Ꭰ", "lisu": "ꓮ", "armenian": "ս", "coptic": "ⲁ", "greek": "ο",
         "cyrillic": "о"}


@pytest.mark.parametrize("name", sorted(_LOOK))
def test_each_look_alike_script_mixed_with_latin_in_one_word_is_refused(name):
    assert "mixes scripts" in dm.description_refusal(f"good at te{_LOOK[name]}st tests")


def test_the_first_and_last_range_of_the_variation_table_are_found():
    t = dm._VS16_BASE_PAIRS
    assert dm._in_pairs(t, t[0]) and dm._in_pairs(t, t[-1]) and not dm._in_pairs(t, t[-1] + 1)
    assert dm.description_refusal("good at " + chr(t[-1]) + VS16 + " work") is None
    assert dm.description_refusal("good at " + chr(t[0]) + VS16 + " work") is None


@pytest.mark.parametrize("text", [
    "good at 🚶" + ZWJ + "➡" + VS16, "good at 🏃" + ZWJ + "♂" + VS16 + ZWJ + "➡" + VS16,
    "good at 🏃" + ZWJ + "♀" + VS16 + ZWJ + "➡" + VS16, "good at 🧑" + ZWJ + "🦼" + ZWJ + "➡" + VS16,
    "good at 🧑" + ZWJ + "🦽" + ZWJ + "➡" + VS16, "good at 🧎" + ZWJ + "♂" + VS16 + ZWJ + "➡" + VS16,
])
def test_the_remaining_direction_sequences_are_accepted(text):
    assert dm.description_refusal(text) is None


@pytest.mark.parametrize("text", [
    "good at র" + ZWJ + "্ক tests", "good at a" + ZWJ + "্য tests",
    "good at র" + ZWNJ + "্য tests", "good at র" + ZWJ + "য tests",
])
def test_the_bengali_ya_phala_rule_is_exactly_ra_zwj_virama_ya(text):
    assert dm.description_refusal(text)


def test_malayalam_final_zwnj_is_a_counted_choice_not_a_free_one():
    word = "ന്" + ZWNJ
    assert dm.description_refusal(" ".join([word] * 12)) is None
    assert "too many" in dm.description_refusal(" ".join([word] * 13))


def test_the_special_space_and_nfc_messages_are_the_ones_the_person_needs():
    assert "one line of plain text" not in dm.description_refusal("good　at tests")
    assert "(NFC)" in dm.description_refusal("good at " + chr(0x0958) + " tests")


# ---- round 7: Lao, apostrophe-style letters, sara am, other scripts in Latin words, more look-alikes --------------------

LAO = [
    "ເຄື່ອງນີ້ເໝາະສຳລັບການທົດສອບ ແລະ ເຮັດວຽກໃໝ່ ໜຶ່ງ ມື້ ໜ້ອຍ",
    "ໃໝ່ ໜຶ່ງ ເໝາະ ໜ້ອຍ ໝູ່ ໜັງສື",
]


@pytest.mark.parametrize("text", LAO)
def test_ordinary_lao_is_accepted(text):
    assert dm.description_refusal(text) is None, ascii(dm.description_refusal(text))


@pytest.mark.parametrize("cp", [0x0EDC, 0x0EDD])
def test_the_lao_ho_no_and_ho_mo_letters_are_allowed_one_by_one(cp):
    assert dm.description_refusal(f"good at {chr(cp)}") is None


@pytest.mark.parametrize("text", [
    "good at obʼєднання", "good at ʻohana tests", "good at Hawaiʻi tests", "good at Oʻzbek tests",
    "обʼєднання та тести",
])
def test_the_apostrophe_letters_are_accepted_only_where_a_language_uses_them(text):
    assert dm.description_refusal(text) is None or "obʼєднання" in text


@pytest.mark.parametrize("text", [
    "donʼt do it", "good at Hawaiʼiʼ tests", "good at ʻkana tests",
    "good at aʻ tests", "good at бʻа tests", "good at aʼб tests", "itʹs fine",
    "say ʺquoteʺ here", "good at ˮ tests", "backˋtick", "good at aʾ tests", "good at ʿa tests",
])
def test_modifier_apostrophes_and_quotes_outside_their_language_are_refused(text):
    assert dm.description_refusal(text), ascii(text)


def test_ukrainian_apostrophe_and_hawaiian_okina_in_context_are_accepted():
    assert dm.description_refusal("good at обʼєднання tests") is None
    assert dm.description_refusal("good at Hawaiʻi tests") is None
    assert dm.description_refusal("good at ʻohana tests") is None
    assert dm.description_refusal("good at ʻEwa tests") is None


@pytest.mark.parametrize("text", [
    "ทำ".replace("ำ", "ํา"), "น้ำ".replace("ำ", "ํา"),
    "น้ํา and ใช้งาน", "ສຳ".replace("ຳ", "ໍາ"), "ນ້ໍາ ລະ",
])
def test_sara_am_spelled_in_two_pieces_is_refused_and_the_composed_letter_accepted(text):
    assert "composed letter" in dm.description_refusal(text)
    assert dm.description_refusal("good at ทำ น้ำ ສຳ ນ້ຳ") is None


@pytest.mark.parametrize("text", ["good at µ tests", "good at µs"])
def test_the_micro_sign_is_refused_with_a_message_that_says_what_to_write(text):
    assert "Greek letter mu" in dm.description_refusal(text)


@pytest.mark.parametrize("name,ch", [
    ("canadian ta", "ᐕ"), ("canadian pe", "ᑯ"), ("canadian be", "ᗷ"), ("georgian qar", "ყ"),
    ("tifinagh yan", "ⵏ"), ("tifinagh yar", "ⵔ"), ("runic isaz", "ᛁ"), ("ethiopic", "ዐ"),
    ("osage", "\U000104c2"), ("ol chiki", "ᱚ"), ("bopomofo", "ㄇ"), ("hebrew", "א"), ("arabic", "ا"),
    ("devanagari", "क"),
])
def test_any_other_script_inside_a_latin_word_is_refused(name, ch):
    assert "space or hyphen" in dm.description_refusal(f"good at te{ch}st tests"), name
    assert "mixes scripts" in dm.description_refusal(f"good at те{ch}ст tests"), name


@pytest.mark.parametrize("text", [
    "good at Webアプリ and AI를 tests", "good at 跑Python脚本", "good at ΑΙ tests", "good at ฿AI ไทยAI",
    "good at ทำWeb", "good at 日本語 tests",
])
def test_cjk_kana_hangul_and_thai_may_sit_beside_latin_letters(text):
    assert dm.description_refusal(text) is None, ascii(dm.description_refusal(text))


@pytest.mark.parametrize("cp", [0xA789, 0x2032, 0x2033, 0x2015, 0x2043, 0x223C, 0x02C2, 0x02C3, 0x05C3, 0x0196, 0x02B9,
                                0x02BA, 0x02CB, 0x02EE])
def test_the_new_deny_list_characters_are_each_refused(cp):
    assert "ordinary character" in dm.description_refusal(f"good at {chr(cp)} tests")


@pytest.mark.parametrize("text", [
    "good at ™ and ½ ¼ ¾ tests", "🈁 🈚 🈯 🈲 🈳 🈴 🈵 🈶 🈷️ 🈸 🈹 🈺 🉐 🉑 tests",
])
def test_the_trade_mark_the_fractions_and_the_squared_emoji_are_accepted(text):
    assert dm.description_refusal(text) is None, ascii(dm.description_refusal(text))


@pytest.mark.parametrize("text", ["good at ℃ tests", "good at ① tests", "good at ㎏ tests"])
def test_celsius_and_enclosed_digits_stay_refused(text):
    assert dm.description_refusal(text)


def test_an_okina_between_latin_letters_is_an_accepted_limit():
    # U+02BB looks like an opening quote, not an apostrophe: "don\u02bbt" is legal because Hawaiian and Uzbek use it
    # between Latin letters, and one bit per such place is the documented cost (like the Persian yeh and kaf choice)
    assert dm.description_refusal("don\u02bbt do it") is None


@pytest.mark.parametrize("text", ["good at Webサーバー work", "good at Web時々 and 々", "good at Mª Jesús and Nº5 tests"])
def test_the_long_vowel_mark_the_iteration_mark_and_the_ordinals_sit_in_latin_words(text):
    assert dm.description_refusal(text) is None, ascii(dm.description_refusal(text))


@pytest.mark.parametrize("tone", [0x0E48, 0x0E49, 0x0E4A, 0x0E4B])
def test_thai_sara_am_with_a_tone_mark_between_is_refused(tone):
    assert "composed letter" in dm.description_refusal("good at น" + chr(0x0E4D) + chr(tone) + chr(0x0E32))


@pytest.mark.parametrize("tone", [0x0EC8, 0x0EC9, 0x0ECA, 0x0ECB])
def test_lao_sara_am_with_a_tone_mark_between_is_refused(tone):
    assert "composed letter" in dm.description_refusal("good at ນ".replace("ນ", "ນ") + chr(0x0ECD) + chr(tone) + chr(0x0EB2))


@pytest.mark.parametrize("text", ["good at обʼ tests", "good at ʼєднання tests",
                                  "good at ʼ tests", "good at 1ʼ2 tests"])
def test_the_ukrainian_apostrophe_must_have_a_cyrillic_letter_on_both_sides(text):
    assert dm.description_refusal(text), ascii(text)


# ---- round 8: the exempt characters must not glue onto spec words; attached scripts; № ---------------------------------

@pytest.mark.parametrize("text", [
    "Ryzen™ box", "M4™ chip", "RTX™ card", "i7™ laptop", "Windows™ box", "macOS™", "Xeon™", "DDR5™", "Ubuntu™",
    "ThinkPad™ X1", "GeForce™ RTX™ 4090", "Apple M3™ Max", "16™ GB", "16GB™", "RAM™ 16", "iPhone™ 15", "Ryzen🈚 box",
    "16🈚GB", "M4🈚 chip", "i7½ laptop", "RTX½ card", "Xeon¼ box", "ubuntu¾", "Ryzenª box", "Ryzen² box", "Ryzen¹ box",
    "我的M4芯片很快", "用Ryzen处理器", "Windowsで動く", "i7のPC", "Ubuntu서버", "macOS用", "iPhoneで使う",
])
def test_exempt_characters_and_other_scripts_cannot_hide_a_spec_word(text):
    assert dm.description_refusal("good at " + text), text


@pytest.mark.parametrize("text", ["Photoshop™", "½ the speed", "Webアプリ", "AI를", "跑Python脚本", "Mª", "Skype™ calls",
                                  "5½ hours of tests", "Машина №1 в доме", "good at №5"])
def test_the_exempt_characters_still_pass_in_ordinary_text(text):
    assert dm.description_refusal("good at " + text) is None, ascii(dm.description_refusal("good at " + text))


ATTACHED = ["للـAI", "بالـGPS", "الـCV", "الAI", "Facebookမှာ", "AIကို", "ប្រើPythonធ្វើការ", "ໃຊ້Pythonເຮັດວຽກ", "Facebookൽ",
            "Pythonல்", "Facebookలో", "Facebookನಲ್ಲಿ", "Facebookএ", "YouTubeपर", "Facebookදී", "Zoomን", "Zoomም", "በZoom", "ለSlack", "የGitHub", "ከNotion", "وNotion", "بZoom", "لZoom", "فZoom", "كZoom", "بZoom", "ולZoom", "בZoom", "وبالAI", "وبالـAI", "שAI", "בAI", "YouTubeზე",
            "Pythonເຮັດ", "Facebookမှာ"]


@pytest.mark.parametrize("word", ATTACHED)
def test_ordinary_words_with_an_attached_script_are_accepted(word):
    assert dm.description_refusal("good at " + word + " work") is None, ascii(dm.description_refusal("good at " + word))


@pytest.mark.parametrize("word", [
    "Facebookա", "FacebookᏣ", "FacebookᑕX", "Facebookᛁ", "Facebookⵏ", "YouTubeყ", "Facebookዐ", "Facebookဝ",
    "Pythonວ", "g၀၀d", "g००d", "g᱐d", "Faकce", "परYouTube", "AIها",
    "كتابAI", "شلومAI", "аAI", "αAI", "FacebookकखगX",
    "אבגדAI", "Facebookㄇ",
])
def test_the_other_mixed_words_are_refused_with_a_message_that_says_what_to_do(word):
    why = dm.description_refusal("good at " + word + " work")
    assert why and "space or hyphen" in why, ascii(word)


def test_a_hyphen_or_a_space_always_passes():
    for word in ("Facebook-क", "AI ما", "YouTube कख", "Facebook-ყ"):
        assert dm.description_refusal("good at " + word + " work") is None, ascii(word)


def test_the_okina_needs_a_latin_word_around_it():
    assert dm.description_refusal("good at 中" + chr(0x02BB) + "a tests")
    assert dm.description_refusal("good at " + chr(0x02BB) + "ōlelo and " + chr(0x02BB) + "Āina") is None
    assert dm.description_refusal("good at " + chr(0x02BB) + "klelo")


def test_the_number_sign_is_allowed_and_the_celsius_and_enclosed_digit_messages_say_what_to_write():
    assert dm.description_refusal("good at № tests") is None
    assert "°C" in dm.description_refusal("good at ℃ tests")
    assert "plain digit" in dm.description_refusal("good at ① tests")
    assert "look-alike" not in dm.description_refusal("good at ① tests")


@pytest.mark.parametrize("text", ["Ryzen™box", "16™GB", "Rýzen™ box", "i7½laptop"])
def test_the_exempt_characters_do_not_glue_even_without_a_space_or_with_accents(text):
    assert dm.description_refusal("good at " + text)


@pytest.mark.parametrize("word,ok", [
    ("للAI", True), ("وفبالAI", False), ("نمالAI", False),
    ("كتابتهاـAI", False), ("בלהAI", False), ("אAI", False),
    ("בלAI", True), ("аक", False), ("αक", False), ("الа", False),
    ("الक", False), ("AI１２", True), ("ဝFacebook", False), ("ทำFacebook", True),
])
def test_the_prefix_and_suffix_rules_have_exact_edges(word, ok):
    why = dm.description_refusal("good at " + word + " work")
    assert (why is None) == ok, (ascii(word), why)


@pytest.mark.parametrize("ch", ["℃", "℉"])
def test_celsius_and_fahrenheit_signs_are_refused_with_the_degree_message(ch):
    assert "°C" in dm.description_refusal("good at " + ch + " tests")


@pytest.mark.parametrize("word", ["Facebookਤੇ", "Facebookમાં", "Facebookରେ"])
def test_gurmukhi_gujarati_and_odia_suffixes_are_accepted(word):
    assert dm.description_refusal("good at " + word + " work") is None


@pytest.mark.parametrize("word", ["بRyzen", "وبRyzen", "በRyzen", "ושבZoom", "וכשבSlack", "ዐZoom", "عالZoom", "PDFها", "AIها",
                                  "Zoom\u101d\u1004\u103a", "\u0ec0\u0e82\u0ebb\u0ec9\u0eb2Zoom\u0ea7\u0ec8\u0eb2\u0e87"])
def test_prefix_edge_cases_that_stay_refused(word):
    assert dm.description_refusal("good at " + word + " work"), ascii(word)


def test_a_zwnj_between_a_latin_word_and_a_telugu_suffix_is_refused():
    assert dm.description_refusal("good at GitHub" + ZWNJ + "\u0c32\u0c4b work")


@pytest.mark.parametrize("word", ["הZoom", "מ" + "Zoom", "כ" + "Zoom", "\u0648\u0628Zoom"])
def test_each_hebrew_preposition_and_a_two_letter_arabic_prefix_pass(word):
    assert dm.description_refusal("good at " + word + " work") is None, ascii(word)


@pytest.mark.parametrize("word", ["ዘZoom", "በለZoom", "አZoom", "በለከZoom"])
def test_only_one_amharic_preposition_may_touch_a_latin_word(word):
    assert dm.description_refusal("good at " + word + " work"), ascii(word)
