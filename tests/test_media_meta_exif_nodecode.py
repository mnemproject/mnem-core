"""`extract_exif` reads metadata WITHOUT decoding pixels (#exif-without-decode).

It used to go through `_pil_image`, which `load()`s the whole frame in the app process, outside the decoder
semaphore, just to read EXIF: ~166 MB for a 40 MP RGBA still, 540 MB for 8 concurrent uploads. Size, EXIF
and orientation are all header data, so the result must be identical with no decode at all."""
import io
import json
import os
import struct
import subprocess
import sys
import textwrap
import zlib

import pytest

from mnem_core import media_meta
from mnem_core.media_meta import extract_exif

PIL = pytest.importorskip("PIL")
from PIL import Image, ImageFile  # noqa: E402
from PIL.TiffImagePlugin import IFDRational as R  # noqa: E402

CONTENT_ROOT = os.path.dirname(os.path.dirname(media_meta.__file__))


def _exif(orientation: int = 6, gps: bool = True) -> Image.Exif:
    exif = Image.Exif()
    exif[0x010F] = "Apple"
    exif[0x0110] = "iPhone 15 Pro"
    exif[0x0112] = orientation
    exif[0x0132] = "2026:09:09 08:15:30"
    ifd = exif.get_ifd(0x8769)
    ifd[0x9003] = "2026:09:09 08:15:30"
    ifd[0x829A] = R(1, 125)
    ifd[0x829D] = R(178, 100)
    ifd[0x8827] = 64
    ifd[0x920A] = R(690, 100)
    ifd[0xA434] = "back triple camera 6.86mm f/1.78"
    if gps:
        g = exif.get_ifd(0x8825)
        g[1], g[2] = "N", (R(1, 1), R(16, 1), R(2093, 100))
        g[3], g[4] = "E", (R(103, 1), R(49, 1), R(2395, 100))
        g[5], g[6] = 0, R(1520, 100)
    return exif


def _encode(fmt: str, *, exif: Image.Exif | None, mode: str = "RGB", size=(64, 48)) -> bytes:
    buf = io.BytesIO()
    img = Image.new(mode, size, (18, 122, 107) if mode == "RGB" else (18, 122, 107, 200))
    kw = {"exif": exif} if exif is not None else {}
    img.save(buf, fmt, **kw)
    return buf.getvalue()


def _samples():
    out = [
        ("jpeg+gps", _encode("JPEG", exif=_exif()), "image/jpeg"),
        ("jpeg-no-gps", _encode("JPEG", exif=_exif(orientation=3, gps=False)), "image/jpeg"),
        ("jpeg-no-exif", _encode("JPEG", exif=None), "image/jpeg"),
        ("png+exif", _encode("PNG", exif=_exif(orientation=8)), "image/png"),
        ("png-no-exif", _encode("PNG", exif=None, mode="RGBA"), "image/png"),
        ("tiff+exif", _encode("TIFF", exif=_exif(orientation=6)), "image/tiff"),
    ]
    try:
        out.append(("webp+exif", _encode("WEBP", exif=_exif(orientation=6)), "image/webp"))
    except (KeyError, OSError):
        pass
    return out


SAMPLES = _samples()


def _the_old_way(data: bytes) -> dict:
    """The pre-fix reference: a full `_pil_image` decode, then the same field reads."""
    try:
        img = media_meta._pil_image(data)
    except Exception:  # noqa: BLE001
        return {}
    out = {"dimensions": {"width": int(img.width), "height": int(img.height)}}
    exif = img.getexif()
    return media_meta._exif_facts(out, exif) if exif else out


@pytest.mark.parametrize("name,data,mime", SAMPLES, ids=[s[0] for s in SAMPLES])
def test_result_is_identical_to_the_decoding_reference(name, data, mime):
    new, old = extract_exif(data, mime), _the_old_way(data)
    if name == "tiff+exif":
        # the ONE intended difference: Pillow's TIFF `load()` applies exif_transpose in place, which strips
        # the Orientation tag — so the decoding path reported NO orientation for a TIFF. The header read
        # reports the file's tag, the same as it always did for JPEG.
        assert new["orientation"] == 6 and new["extracted_metadata"]["exif"]["Orientation"] == 6
        assert "orientation" not in old
        new = {k: v for k, v in new.items() if k != "orientation"}
        new["extracted_metadata"] = {"exif": {k: v for k, v in new["extracted_metadata"]["exif"].items()
                                              if k != "Orientation"}}
    assert new == old


def test_exif_and_orientation_from_a_real_jpeg():
    m = extract_exif(_encode("JPEG", exif=_exif(orientation=6)), "image/jpeg")
    assert m["dimensions"] == {"width": 64, "height": 48}
    assert m["orientation"] == 6
    assert (m["camera_make"], m["camera_model"]) == ("Apple", "iPhone 15 Pro")
    assert m["captured_at"] == "2026-09-09T08:15:30"
    assert (m["iso"], m["focal_length"], m["aperture"], m["exposure"]) == (64, 6.9, 1.78, "1/125")
    assert m["lens"] == "back triple camera 6.86mm f/1.78"
    assert m["latitude"] == pytest.approx(1.2724806, abs=1e-6)
    assert m["longitude"] == pytest.approx(103.8233194, abs=1e-6)
    assert m["altitude"] == 15.2
    assert m["extracted_metadata"]["exif"]["Model"] == "iPhone 15 Pro"


@pytest.fixture
def load_spy(monkeypatch):
    """Every pixel decode path in Pillow funnels through one of these `load`s."""
    calls: list = []
    for cls in (Image.Image, ImageFile.ImageFile):
        real = cls.__dict__["load"]

        def spy(self, *a, _real=real, **kw):
            calls.append((type(self).__name__, self.size))
            return _real(self, *a, **kw)
        monkeypatch.setattr(cls, "load", spy)
    monkeypatch.setattr(media_meta, "_pil_image",
                        lambda *a, **k: pytest.fail("extract_exif went through the decoding _pil_image"))
    return calls


@pytest.mark.parametrize("name,data,mime", SAMPLES, ids=[s[0] for s in SAMPLES])
def test_extract_exif_never_decodes(load_spy, name, data, mime):
    m = extract_exif(data, mime)
    assert "dimensions" in m
    assert load_spy == [], f"{name}: Pillow decoded pixels to read metadata: {load_spy}"


def test_the_spy_does_see_a_decode(load_spy):
    """Control: the spy is not vacuous — a real decode trips it."""
    Image.open(io.BytesIO(SAMPLES[0][1])).load()
    assert load_spy


_CHILD = textwrap.dedent("""
    import json, resource, struct, sys, zlib
    from mnem_core import media_meta
    from PIL import Image  # noqa: F401 — import cost is not the measurement

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    w = h = 6324                                     # 39.99 MP, just under the Pillow-only 40 MP ceiling
    c = zlib.compressobj(9)
    line = b"\\x00" + b"\\x12\\x7a\\x6b\\xc8" * w     # RGBA: ~160 MB decoded
    idat = b"".join([c.compress(line) for _ in range(h)] + [c.flush()])
    data = (b"\\x89PNG\\r\\n\\x1a\\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", idat) + chunk(b"IEND", b""))
    scale = 1 if sys.platform == "darwin" else 1024
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale
    m = media_meta.extract_exif(data, "image/png")
    after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale
    print(json.dumps({"dims": m.get("dimensions"), "grew": after - before, "size": len(data)}))
""")


def test_memory_stays_small_for_a_40mp_rgba_png():
    """Fresh interpreter, so the peak-RSS high-water mark measures only this extract_exif."""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([CONTENT_ROOT, *sys.path]))
    r = subprocess.run([sys.executable, "-c", _CHILD], capture_output=True, text=True, timeout=120, env=env)
    assert r.returncode == 0, r.stderr[-2000:]
    res = json.loads(r.stdout.strip().splitlines()[-1])
    assert res["dims"] == {"width": 6324, "height": 6324}
    assert res["grew"] < 30_000_000, res                  # the old full decode: ~160 MB
