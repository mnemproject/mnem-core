"""`media_meta.extract_path` / `make_thumbnail_path` — the large-file ingest's extractors, on media ALREADY ON
DISK (a multi-GB video is never read into memory). They must say exactly what the bytes functions say about
the same file, because the record an evolved placeholder becomes is the record a small upload would be."""
from __future__ import annotations

import shutil
import subprocess

import pytest

from mnem_core import media_meta as mm

needs_ffmpeg = pytest.mark.skipif(not (shutil.which("ffmpeg") and shutil.which("ffprobe")),
                                  reason="ffmpeg/ffprobe are not on this machine")


def _video(tmp_path, seconds=2):
    out = tmp_path / "clip.mp4"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i",
                    f"testsrc=size=320x240:rate=10:duration={seconds}", "-pix_fmt", "yuv420p", str(out)],
                   check=True, timeout=60)
    return out


@needs_ffmpeg
def test_A_VIDEO_ON_DISK_IS_DESCRIBED_EXACTLY_AS_ITS_BYTES_ARE(tmp_path):
    clip = _video(tmp_path)
    by_path = mm.extract_path(str(clip), "video/mp4")
    by_bytes = mm.extract(clip.read_bytes(), "video/mp4")
    assert by_path["dimensions"] == by_bytes["dimensions"] == {"width": 320, "height": 240}
    assert by_path["duration"] == pytest.approx(by_bytes["duration"]) and by_path["duration"] > 1
    flat = {k: v for k, v in by_bytes.items() if k not in ("extracted_metadata",)}
    assert {k: by_path[k] for k in flat} == flat
    assert str(clip) not in repr(by_path), "the local path leaked into the record"


@needs_ffmpeg
def test_A_VIDEOS_THUMBNAIL_COMES_FROM_THE_FILE_IN_PLACE(tmp_path):
    clip = _video(tmp_path)
    thumb = mm.make_thumbnail_path(str(clip), "video/mp4", width=160)
    assert thumb[:3] == b"\xff\xd8\xff", "not a JPEG"
    assert clip.exists(), "the caller's file was removed"


@needs_ffmpeg
def test_A_STILL_ON_DISK_GOES_THROUGH_THE_SMALL_PATH_AND_A_HUGE_ONE_IS_REFUSED(tmp_path, monkeypatch):
    png = tmp_path / "s.png"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", "color=red:size=64x48",
                    "-frames:v", "1", str(png)], check=True, timeout=60)
    assert mm.extract_path(str(png), "image/png")["dimensions"] == {"width": 64, "height": 48}
    assert mm.make_thumbnail_path(str(png), "image/png", width=32)[:3] == b"\xff\xd8\xff"
    monkeypatch.setattr(mm, "LARGE_STILL_MAX_BYTES", 10)
    with pytest.raises(mm.MetadataExtractionError):
        mm.extract_path(str(png), "image/png")


def test_A_DOCUMENT_HAS_NOTHING_TO_EXTRACT(tmp_path):
    doc = tmp_path / "a.pdf"
    doc.write_bytes(b"%PDF-1.4\n")
    assert mm.extract_path(str(doc), "application/pdf") == {}


def test_THE_PATH_VARIANTS_REFUSE_A_RELATIVE_PATH_AND_A_MISSING_FILE_AS_THEIR_OWN_ERROR(tmp_path):
    for fn in (mm.extract_path, mm.make_thumbnail_path):
        with pytest.raises(mm.MetadataExtractionError):
            fn("-i.mp4", "video/mp4")
        with pytest.raises(mm.MetadataExtractionError):
            fn(str(tmp_path / "missing.mp4"), "video/mp4")
        with pytest.raises(mm.MetadataExtractionError):
            fn(str(tmp_path / "missing.png"), "image/png")


def test_A_STILL_BOMB_LABELLED_AS_VIDEO_IS_CAUGHT_BY_ITS_HEADER(tmp_path, monkeypatch):
    """Keyed on the bytes, as the small path is (#780 gate): a PNG whose header declares more pixels
    than the ceiling is refused before ffprobe runs, whatever mime it arrived under."""
    import struct
    import zlib

    w = h = 20000
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr
           + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr)))
    bomb = tmp_path / "bomb.mp4"
    bomb.write_bytes(png)
    with pytest.raises(mm.MetadataExtractionError):
        mm.extract_path(str(bomb), "video/mp4")


@needs_ffmpeg
def test_AN_EMPTY_THUMBNAIL_IS_NO_THUMBNAIL(tmp_path, monkeypatch):
    """`mkstemp` makes the out file before ffmpeg runs, so an ffmpeg that exits 0 having written nothing
    must still be a failure — never an empty JPEG filed as an image's thumbnail (#780 gate)."""
    class Done:
        returncode, stderr = 0, ""

    monkeypatch.setattr(mm, "_run", lambda *a, **k: Done())
    clip = tmp_path / "c.mp4"
    clip.write_bytes(b"\x00" * 64)
    with pytest.raises(mm.MetadataExtractionError):
        mm.make_thumbnail_path(str(clip), "video/mp4")
