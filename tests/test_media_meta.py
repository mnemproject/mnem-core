"""P1a: media metadata extraction (require-an-extractor). classify by mime; ffprobe pulls dimensions/
duration + the full probe; a type that REQUIRES metadata (video/image) raises when the extractor is absent
rather than filing a thin yObj."""
import pytest

from mnem_core import media_meta
from mnem_core.media_meta import MetadataExtractionError, classify, extract, ffprobe_available

from _pngfix import tiny_png

PNG_2x2 = tiny_png(2, 2)   # a guaranteed-valid PNG (ffprobe reads its dimensions)


def test_classify_by_mime():
    assert classify("video/mp4") == "/ytypes/video/"
    assert classify("image/png") == "/ytypes/image/"
    assert classify("audio/mpeg") == "/ytypes/audio/"   # concrete; /ytypes/media/ is abstract
    assert classify("application/pdf") == "/ytypes/document/"


def test_document_needs_no_extractor():
    assert extract(b"%PDF-1.4 stuff", "application/pdf") == {}     # no ffprobe required


def test_require_extractor_raises_when_absent(monkeypatch):
    """NO extractor at all: ffprobe absent, and the optional Pillow (`media` extra) absent too — a still
    can otherwise ride Pillow alone (test_media_meta_rich.py), which is the widening, not a loophole."""
    monkeypatch.setattr(media_meta, "ffprobe_available", lambda: False)
    monkeypatch.setattr(media_meta, "pillow_available", lambda: False)
    with pytest.raises(MetadataExtractionError):
        extract(b"\x00\x00", "video/mp4")                          # video MUST extract → raises
    with pytest.raises(MetadataExtractionError):
        extract(PNG_2x2, "image/png")                             # image MUST extract → raises


@pytest.mark.skipif(not ffprobe_available(), reason="ffprobe not installed")
def test_extract_image_dimensions_and_full_probe():
    m = extract(PNG_2x2, "image/png")
    assert m["dimensions"] == {"width": 2, "height": 2}
    assert m["extracted_metadata"]["format"] and isinstance(m["extracted_metadata"]["streams"], list)



@pytest.mark.skipif(not ffprobe_available(), reason="ffprobe not installed")
def test_extracted_metadata_never_names_the_filing_machine():
    """ffprobe reports `format.filename` = the temp file's absolute path. A record filed through the Reading
    Room carried `/var/folders/…/tmpq79h_5da.jpeg` into `extracted_metadata` — anchored, for every reader of
    the book. Nothing about the local machine may reach a record: no filename key, no temp path, anywhere."""
    import json
    import tempfile

    from mnem_core.media_meta import _scrub_local_paths

    m = extract(PNG_2x2, "image/png")
    blob = json.dumps(m)
    assert "filename" not in m["extracted_metadata"]["format"]
    assert tempfile.gettempdir().rstrip("/") not in blob and "/var/folders" not in blob and "/tmp/" not in blob
    # the scrubber on a synthetic probe: keys AND values, nested and in lists
    probe = {"format": {"filename": "/var/folders/ry/x/T/tmpabc.jpeg", "size": "10", "tags": {"comment": "kept"}},
             "streams": [{"codec_name": "mjpeg", "file": "/tmp/x.bin", "note": "/Users/someone/Pictures/a.jpg"}],
             "chapters": ["/private/tmp/z", "fine"]}
    out = _scrub_local_paths(probe, tmp_path="/var/folders/ry/x/T/tmpabc.jpeg")
    assert out == {"format": {"size": "10", "tags": {"comment": "kept"}}, "streams": [{"codec_name": "mjpeg"}], "chapters": ["fine"]}
