"""`content.residents_copy` — the signed envelope an actant's room sends, and the subject walls (residents R4)."""
from __future__ import annotations

import secrets

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mnem_core import reqauth
from mnem_core import residents_copy as rc
from mnem_core import residents_jobs as rj
from mnem_core.ipfs_cid import cid_of_bytes

ADDR = "5Eo8G2vnBTEhLvfruxZm8qondRJ5tEy2k9Jcu615VbQynR1D"
AUD = "8a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
VTT = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nhello\n"


def _f(name, role, data, **over):
    return {"name": name, "role": role, "cid": cid_of_bytes(data), "size": len(data), **over}


def _subject(files):
    return {"source_book": "2f1e7a7c-0f3d-4d8e-9c61-5b2a3e4f6a7b", "source_path": "/v/talk/bookmark.yobj",
            "title": "A talk", "files": files}


def test_THE_ENVELOPE_VERIFIES_AND_BINDS_THE_BODY():
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def chain_verify(addr, msg, sig):
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(bytes.fromhex(sig), msg)
            return addr == ADDR
        except Exception:  # noqa: BLE001
            return False
    body = {"request_id": "x", "n": [1, 2]}
    env = rc.signed_envelope(ADDR, lambda m: key.sign(m).hex(), AUD, rc.ASSIGN_SCOPE, body, now=1000,
                             nonce=secrets.token_urlsafe(16))
    tok, deleg = rc.credential(env)
    assert reqauth.verify_request(tok, deleg, chain_verify=chain_verify, now=1000) == ADDR
    assert tok.book == AUD and tok.kuri == rc.scoped(rc.ASSIGN_SCOPE, body) and env["body"] is body
    assert tok.kuri != rc.scoped(rc.ASSIGN_SCOPE, {**body, "n": [2, 1]})
    assert rc.scoped(rc.ACCEPT_SCOPE, body) != tok.kuri
    with pytest.raises(ValueError):
        rc.signed_envelope(ADDR, lambda m: key.sign(m).hex(), AUD, rc.ASSIGN_SCOPE, body, now=1000, nonce="short")
    for broken in ({**env, "token": {**env["token"], "ts": "1000"}}, {**env, "delegation": {}},
                   {**env, "token": {**env["token"], "extra": 1}}, "not a dict"):
        with pytest.raises(ValueError):
            rc.credential(broken)


def test_THE_SUBJECT_IS_ONLY_A_REVIEWS_FILES_DECLARED_WITH_CID_AND_SIZE():
    subject, files = rc.check_subject(_subject([_f("talk.mp4", "video", b"v" * 10),
                                                _f("talk.en.vtt", "subtitles", VTT, lang="en")]))
    assert [(f["name"], f["role"]) for f in subject["files"]] == [("talk.mp4", "media"), ("talk.en.vtt", "subtitle")]
    assert files[1] == {"name": "talk.en.vtt", "role": "subtitles", "cid": cid_of_bytes(VTT), "size": len(VTT),
                        "lang": "en"}
    for role in ("thumbnail", "source_metadata", "document", "image", "audio", "nft_metadata", "other", "primary"):
        with pytest.raises(ValueError, match="stays in the room"):
            rc.check_subject(_subject([_f("talk.mp4", "video", b"v"), _f("x.bin", role, b"x")]))
    with pytest.raises(ValueError, match="its video"):
        rc.check_subject(_subject([_f("talk.en.vtt", "subtitles", VTT)]))
    with pytest.raises(ValueError):
        rc.check_subject(_subject([dict(_f("talk.mp4", "video", b"v"), cid="blake3://abc")]))
    with pytest.raises(ValueError):
        rc.check_subject(_subject([dict(_f("talk.mp4", "video", b"v"), size=rc.MAX_FILE_BYTES + 1)]))
    with pytest.raises(ValueError):
        rc.check_subject(_subject([dict(_f("talk.mp4", "video", b"v"), bytes_b64="AAAA")]))   # no bytes here


def test_A_CHUNK_BODY_BINDS_JOB_FILE_OFFSET_AND_BYTES():
    jid = "8d9f2a3b-4c5d-4e6f-8a7b-9c0d1e2f3a4b"
    b = rc.chunk_body(jid, "talk.mp4", 8, b"abc")
    assert rc.check_chunk_body(b, job_id=jid, name="talk.mp4", data=b"abc") == 8
    for bad, kw in ((b, {"data": b"abd"}), (b, {"name": "x.vtt"}), (dict(b, offset=-1), {}),
                    (dict(b, extra=1), {}), (dict(b, sha256="z" * 64), {})):
        with pytest.raises(ValueError):
            rc.check_chunk_body(bad, **{"job_id": jid, "name": "talk.mp4", "data": b"abc", **kw})


def test_THE_PATHS_IN_THE_WORK_BOOK():
    job = {"created_at": "2026-11-10T02:00:00Z", "job_id": "8d9f2a3b-4c5d-4e6f-8a7b-9c0d1e2f3a4b"}
    assert rc.subject_path(job, "talk.en.vtt") == f"/jobs/2026-11/{job['job_id']}/subject/talk.en.vtt"
    assert rc.submission_file_path(job, 2, "talk.en.vtt") == f"/jobs/2026-11/{job['job_id']}/2/files/talk.en.vtt"
    assert rj.job_folder(job) == f"/jobs/2026-11/{job['job_id']}"
    with pytest.raises(ValueError):
        rc.subject_path(job, "../x")
