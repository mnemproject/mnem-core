"""file_build_many: a build's download zip AND its updater payload in one release record, one push.

The kilai worktree is faked at its two seams (`staged_writes` → a book with an archiver, `stage_record`), so these
tests pin what release_book itself decides; the real worktree round trip is the archivist's
services/bootstrap/tests/test_release_book.py."""
import contextlib
import hashlib
import json

import pytest

from mnem_core import release_book as RB

T = "2026-12-11T03:30:00Z"


class FakeWT:
    key = b"k" * 32

    def __init__(self):
        self.held, self.staged = {}, []

    @contextlib.contextmanager
    def staged_writes(self):
        wt = self

        class Archiver:
            def archive(self, data, channel_id, *, key, public):
                assert public is True and key == wt.key
                kuri = "blake3://" + hashlib.sha256(data).hexdigest()     # a stand-in address, stable per bytes
                wt.held[kuri] = bytes(data)
                return kuri

        class Book:
            archiver, channel_id = Archiver(), 7

        yield Book()

    def stage_record(self, path, data, *, recorded_at, derivative_kuris, derivative_bytes):
        self.staged.append({"path": path, "record": json.loads(data), "recorded_at": recorded_at,
                            "derivative_kuris": list(derivative_kuris), "derivative_bytes": derivative_bytes})
        return "blake3://" + "e" * 64


ZIP, PAYLOAD = b"zip-bytes" * 10, b"payload-bytes" * 7
FILES_SHA = "a" * 64


def _many(wt, files=None, **kw):
    files = files if files is not None else [
        {"name": "reading-room-0.4.0.zip", "data": ZIP},
        {"name": "reading-room-payload-0.4.0.zip", "data": PAYLOAD, "files_sha256": FILES_SHA}]
    return RB.file_build_many(wt, files, product="reading-room", channel="nightly", version="0.4.0",
                              released_at=T, **kw)


def test_two_files_one_record_pinned_by_its_snapshot_and_one_push_attests_all_three():
    wt = FakeWT()
    out = _many(wt, min_host_version="4", expires_at="2027-01-10T03:30:00Z")
    rec = out["record"]
    assert [a["name"] for a in rec["artifacts"]] == ["reading-room-0.4.0.zip", "reading-room-payload-0.4.0.zip"]
    assert rec["artifacts"][1]["files_sha256"] == FILES_SHA and rec["min_host_version"] == "4"
    snap = out["snapshot_kuri"]
    assert rec["kuri"] == snap and snap not in [a["kuri"] for a in rec["artifacts"]]
    assert wt.held[snap] == RB.snapshot_manifest(rec["artifacts"])
    manifest = json.loads(wt.held[snap])
    assert manifest["schema"] == RB.SNAPSHOT_SCHEMA and [m["kuri"] for m in manifest["artifacts"]] == \
        [a["kuri"] for a in rec["artifacts"]]
    (staged,) = wt.staged
    assert staged["derivative_kuris"] == [a["kuri"] for a in rec["artifacts"]] + [snap]
    assert staged["derivative_bytes"] == len(ZIP) + len(PAYLOAD) + len(wt.held[snap])


GOLDEN = json.loads((__import__("pathlib").Path(__file__).parent / "golden"
                     / "release_book_file_build_0.17.1.json").read_text())


@pytest.mark.parametrize("case", sorted(GOLDEN))
def test_one_file_is_byte_for_byte_what_0_17_1_filed(case):
    """Frozen from mnem-core 0.17.1's `file_build` (tests/golden/release_book_file_build_0.17.1.json): the record,
    the returned artifact and the staged leaf must not change, including for an explicit None media_type."""
    g = GOLDEN[case]
    kw = dict(g["kwargs"])
    sign = (lambda p: "ab" * 32) if "publisher" in kw else None
    wt = FakeWT()
    got = RB.file_build(wt, ZIP, name="reading-room-0.4.0.zip", product="reading-room", channel="nightly",
                        version="0.4.0", released_at=T, sign=sign, **kw)
    assert json.loads(json.dumps(got)) == g["result"] and json.loads(json.dumps(wt.staged)) == g["staged"]


def test_one_file_through_many_has_no_snapshot():
    out = RB.file_build_many(FakeWT(), [{"name": "reading-room-0.4.0.zip", "data": ZIP}], product="reading-room",
                             channel="nightly", version="0.4.0", released_at=T)
    assert out["snapshot_kuri"] is None and out["record"]["kuri"] == out["artifacts"][0]["kuri"]


def test_a_signed_many_record_signs_the_artifacts_and_the_snapshot():
    seen = []
    out = _many(FakeWT(), sign=lambda p: seen.append(p) or "ab" * 32, publisher="cd" * 32,
                signature_scheme="ed25519")
    (payload,) = seen
    assert payload == RB.signing_payload(out["record"]) and out["record"]["signature"] == "ab" * 32
    signed = json.loads(payload)
    assert signed["kuri"] == out["snapshot_kuri"] and len(signed["artifacts"]) == 2


@pytest.mark.parametrize("files, match", [
    ([], "at least one artifact"),
    ([{"name": "a.zip", "data": ZIP}, {"name": "a.zip", "data": PAYLOAD}], "each artifact once"),
    ([{"name": "../a.zip", "data": ZIP}], "plain file name"),
    ([{"name": "a.zip", "data": ZIP, "files_sha256": "nothex"}], "files_sha256"),
    ([{"name": "a.zip"}], "no bytes"),
])
def test_a_bad_file_list_is_refused_before_a_byte_is_written(files, match):
    wt = FakeWT()
    with pytest.raises(RB.ReleaseBookError, match=match):
        _many(wt, files)
    assert wt.held == {} and wt.staged == []


def test_a_bad_field_is_refused_before_a_byte_is_written():
    wt = FakeWT()
    with pytest.raises(RB.ReleaseBookError, match="min_host_version"):
        _many(wt, min_host_version="")
    with pytest.raises(RB.ReleaseBookError, match="publisher"):
        _many(wt, sign=lambda p: "00")
    assert wt.held == {} and wt.staged == []


def test_the_snapshot_manifest_is_deterministic():
    arts = [RB.artifact(name="x.zip", kuri="blake3://" + "1" * 64, data=b"x"),
            RB.artifact(name="y.zip", kuri="blake3://" + "2" * 64, data=b"y")]
    assert RB.snapshot_manifest(arts) == RB.snapshot_manifest([dict(a) for a in arts])
    assert RB.snapshot_manifest(arts) != RB.snapshot_manifest(list(reversed(arts)))
