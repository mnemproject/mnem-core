"""Media metadata extraction for ingest — classify by mime + pull RICH metadata so the leaf yObj alone
describes the file (the operator's "maximum metadata" requirement).

REQUIRE-AN-EXTRACTOR policy: for a type whose schema demands metadata (video needs dimensions+duration,
image needs dimensions) ingest MUST extract it — if no extractor can, raise `MetadataExtractionError` rather
than silently filing a thin/wrong yObj. ffprobe (from ffmpeg) reads BOTH video and image (dimensions from
the stream, duration from the container) and is the baseline dependency; the full probe (format + streams)
is stored verbatim under `extracted_metadata`.

OPTIONAL RICHER EXTRACTORS — the `mnem-content[media]` extra (Pillow + pillow-heif). Pure enrichment, always
best-effort: with it installed a still yields the fields an archivist actually wants FLAT on the record —
`captured_at`, `camera_make`, `camera_model`, `lens`, `iso`, `focal_length`, `aperture`, `exposure`,
`orientation`, `latitude` / `longitude` / `altitude` — plus the whole EXIF dump under
`extracted_metadata.exif`; HEIC/HEIF (every iPhone photo) gets dimensions + a thumbnail even where ffprobe
cannot read it; video/audio probes are flattened to the same keys (QuickTime's ISO 6709 location, device,
codec, frame rate, sample rate, channels, bitrate). Without the extra, behaviour is exactly the ffprobe-only
baseline. The require-an-extractor GATE is unchanged — Pillow only widens what can satisfy it.
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime

VIDEO_YTYPE = "/ytypes/video/"
IMAGE_YTYPE = "/ytypes/image/"
AUDIO_YTYPE = "/ytypes/audio/"   # concrete (inherits media); /ytypes/media/ itself is ABSTRACT, not instantiable
DOCUMENT_YTYPE = "/ytypes/document/"

# types whose schema REQUIRES extracted metadata (so a missing extractor must fail the ingest)
_REQUIRES_EXTRACTION = {VIDEO_YTYPE, IMAGE_YTYPE}

# The stdlib map does not know the iPhone's native still format (nor a few modern web ones); a file named
# `IMG_0123.HEIC` would guess to octet-stream → classify to document → the archive files a photo as a
# document. Register them once, at import, so every caller's `mimetypes.guess_type` agrees.
for _ext, _mt in ((".heic", "image/heic"), (".heif", "image/heif"), (".avif", "image/avif"),
                  (".webp", "image/webp"), (".m4a", "audio/mp4"), (".opus", "audio/ogg")):
    if not mimetypes.guess_type("x" + _ext)[0]:
        mimetypes.add_type(_mt, _ext)


class MetadataExtractionError(RuntimeError):
    """Required media metadata could not be extracted (extractor absent, or extraction failed)."""


def classify(mime_type: str) -> str:
    """mime -> the yObj ytype (always a CONCRETE type). video/* -> video (dims+duration),
    image/* -> image (dims+thumbnail), audio/* -> audio (duration), everything else -> document."""
    m = (mime_type or "").lower()
    if m.startswith("video/"):
        return VIDEO_YTYPE
    if m.startswith("image/"):
        return IMAGE_YTYPE
    if m.startswith("audio/"):
        return AUDIO_YTYPE
    return DOCUMENT_YTYPE


def ffprobe_available() -> bool:
    return shutil.which("ffprobe") is not None


def ffmpeg_available() -> bool:
    return shutil.which("ffmpeg") is not None


def pillow_available() -> bool:
    """The optional `media` extra — Pillow (and, for HEIC, pillow-heif) importable."""
    try:
        import PIL  # noqa: F401
        return True
    except ImportError:
        return False


def thumbnail_available() -> bool:
    """A thumbnail can come from ffmpeg OR Pillow (the HEIC path)."""
    return ffmpeg_available() or pillow_available()


def extraction_available(mime_type: str) -> bool:
    """Is there ANY extractor for this type? Stills can ride Pillow alone; video/audio need ffprobe."""
    if classify(mime_type) == IMAGE_YTYPE:
        return ffprobe_available() or pillow_available()
    return ffprobe_available()


# ---- resource bounds on every external decoder -------------------------------------------------------
#
# These bytes arrive from uploads, and the host may be a Cloud Run instance whose /tmp is memory too. Two
# failure modes took the whole instance down rather than failing one request:
#   * a hang — ffmpeg/ffprobe on a pathological file with no `timeout=` held the request forever;
#   * a decompression bomb — a ~800 KB single-colour 16000x16000 PNG makes ffprobe's stream probe AND
#     ffmpeg's thumbnail each decode the full ~768 MB rgb24 frame (measured: ffprobe -show_streams peaks at
#     ~790 MB RSS; no -probesize/-analyzeduration/-skip_frame flag avoids the decode). Remuxed into MKV/MOV
#     with `-c copy`, the same bomb is no longer a still any header reader recognises — and EXR, DPX, HDR,
#     JPEG-XL, cover art never were.
# So the PRIMARY memory bound is ffmpeg's own `-max_alloc`, on EVERY ffmpeg/ffprobe argv (injected by
# `_run`, the only place this package spawns a process): it caps any single allocation, so a bomb's
# full-frame buffer fails cleanly in any container or codec. Measured with 200 MB: ffprobe on the PNG and
# the MKV bomb still reports 16000x16000 at ~21 MB RSS; the ffmpeg thumbnail fails with "Cannot allocate
# memory" -> `MetadataExtractionError`; a 48 MP phone JPEG (8064x6048) probes and thumbnails normally.
# Every call also carries a timeout. The header check is only a cheap pre-filter at an instance-sized
# ceiling (`_MAX_HEADER_PIXELS`), so an ordinary high-resolution photo is never refused.

PROBE_TIMEOUT_S = 30        # ffprobe (stream probe, first-frame tags)
THUMBNAIL_TIMEOUT_S = 60    # ffmpeg first-frame thumbnail
REMUX_TIMEOUT_S = 120       # ffmpeg `-c copy` metadata strip (metadata_policy)
MAX_ALLOC_BYTES = 200_000_000   # ffmpeg `-max_alloc`: the largest single allocation any decoder may make

# The header pre-filter: a still declaring more than this is refused before any process is spawned.
# Sized to the instance, well above any phone/camera sensor (48/50/108/200 MP modes, 45-61 MP bodies land
# below it or are bounded by `-max_alloc` anyway) — it only saves spawning a decoder for an obvious bomb.
_MAX_HEADER_PIXELS = 150_000_000

# The Pillow-ONLY pixel ceiling (as before this bound existed for ffmpeg): Pillow decodes to full RGB in
# this process, with no `-max_alloc`. Pillow only WARNS between 1x and 2x its own `MAX_IMAGE_PIXELS`
# (~89 MP) and raises `DecompressionBombError` above that, so the bound is explicit, checked on the lazily
# read size before `load()`, and never set through Pillow's process-global `MAX_IMAGE_PIXELS`.
_MAX_PIXELS = 40_000_000

# `_frame_tags` (ffprobe -show_frames, a full first-frame decode for OPTIONAL tags) runs only on stills whose
# header is readable and declares at most this many pixels.
_FRAME_TAGS_MAX_PIXELS = 50_000_000

_FFMPEG_BINARIES = ("ffmpeg", "ffprobe")


def _env_int(name: str, default: int, *, minimum: int) -> int:
    """An integer knob from the environment; unset, empty or malformed -> the default (never a crash at
    import), and never below `minimum`."""
    raw = os.environ.get(name, "").strip()
    try:
        return max(minimum, int(raw)) if raw else default
    except ValueError:
        return default


# ---- the TOTAL bound: how many decoders at once, and how big each may grow ------------------------------
#
# `-max_alloc` caps each allocation, and each image PLANE is its own allocation: a crafted 12000x12000
# 4:4:4 JPEG peaks at ~458 MB per thumbnail child, a 7000x7000 float EXR with alpha at ~650 MB — and an app
# running uploads in a threadpool (e.g. Cloud Run concurrency 8) would start one decoder per request.
# So: at most MNEM_MEDIA_DECODERS decoders run at once in this process (default 1, sized for a 2 GiB
# instance: the heaviest measured child, `ffprobe -show_frames` on a 1.5 MB float EXR, peaked at ~800 MB),
# and a caller that cannot get a permit within MNEM_MEDIA_DECODER_QUEUE_S seconds gets
# `MetadataExtractionError` rather than waiting forever. Every child also runs with MALLOC_ARENA_MAX=2
# (glibc otherwise reserves a 64 MB arena per malloc-ing thread).
#
# The per-child ADDRESS-SPACE cap (`prlimit --as=MNEM_MEDIA_DECODER_MAX_BYTES`, Linux) is OFF BY DEFAULT
# (0). RLIMIT_AS counts virtual space — shared libraries, thread stacks, arena reservations — and Debian's
# ffmpeg 7.1 maps a large library set, so an unmeasured default risks refusing a normal 48 MP thumbnail,
# which an app then silently files as a document. Turn it on only with a value measured (VmPeak of a 48 MP
# JPEG thumbnail and a 4K video frame) in the real deployment image. The semaphore + `-max_alloc` are the
# bound verified today.
#
# prlimit, not `preexec_fn=resource.setrlimit`: preexec_fn runs Python between fork and exec, which the
# subprocess docs warn can deadlock in a threaded program (and uploads are threaded). prlimit (util-linux,
# Essential in Debian/Ubuntu images) sets the limit in the child and execs the decoder, with no Python in
# between. Where it is absent (macOS dev) the per-child cap is skipped; the semaphore and -max_alloc remain.
DECODER_PERMITS = _env_int("MNEM_MEDIA_DECODERS", 1, minimum=1)
DECODER_QUEUE_TIMEOUT_S = _env_int("MNEM_MEDIA_DECODER_QUEUE_S", 120, minimum=1)
DECODER_MAX_BYTES = _env_int("MNEM_MEDIA_DECODER_MAX_BYTES", 0, minimum=0)   # 0 = off until measured
_DECODER_SLOTS = threading.BoundedSemaphore(DECODER_PERMITS)


def _address_space_prefix() -> list[str]:
    """`prlimit --as=<bytes> --` on Linux when prlimit is installed and the cap is enabled; else []."""
    if DECODER_MAX_BYTES <= 0 or not sys.platform.startswith("linux"):
        return []
    prlimit = shutil.which("prlimit")
    return [prlimit, f"--as={DECODER_MAX_BYTES}", "--"] if prlimit else []


def _child_env() -> dict:
    """The decoder child's environment: this process's, plus MALLOC_ARENA_MAX=2 (bounded glibc arenas)."""
    return {**os.environ, "MALLOC_ARENA_MAX": "2"}


def _run(cmd: list[str], *, timeout: float, what: str) -> subprocess.CompletedProcess:
    """THE one process spawn for ffmpeg/ffprobe (a guard test pins that no other exists in the package):
    injects `-max_alloc MAX_ALLOC_BYTES` as the first (global) option, prefixes the Linux address-space cap,
    holds one of the `DECODER_PERMITS` decoder slots for the child's lifetime, and runs with a hard timeout.
    No slot within `DECODER_QUEUE_TIMEOUT_S`, a timeout (subprocess.run kills the child) or an OSError (the
    binary vanished after `shutil.which`, fork failed) all become the module's `MetadataExtractionError`,
    never an uncaught exception."""
    argv = list(cmd)
    if argv and os.path.basename(argv[0]) in _FFMPEG_BINARIES:
        argv[1:1] = ["-max_alloc", str(MAX_ALLOC_BYTES)]
    argv = _address_space_prefix() + argv
    if not _DECODER_SLOTS.acquire(timeout=DECODER_QUEUE_TIMEOUT_S):
        raise MetadataExtractionError(
            f"{what}: the archive is busy converting other files; try again "
            f"(no decoder slot free within {DECODER_QUEUE_TIMEOUT_S}s)")
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=_child_env())
    except subprocess.TimeoutExpired as e:
        raise MetadataExtractionError(f"{what} timed out after {timeout:g}s") from e
    except OSError as e:
        raise MetadataExtractionError(f"{what} could not run: {type(e).__name__}: {e}") from e
    finally:
        _DECODER_SLOTS.release()


class _TooLargeForPillow(Exception):
    """Pillow's own open-time bomb check fired (> 2x the process's MAX_IMAGE_PIXELS)."""


def _header_dimensions(data: bytes) -> tuple[int, int] | None:
    """(width, height) of a still read from its HEADER only — never a pixel decode. Pillow's lazy
    `Image.open` (HEIC too with pillow-heif) when present, else a stdlib read of the PNG / GIF / JPEG header.
    None when the bytes are not a still either can identify (video, audio, an unknown codec) — `-max_alloc`
    is then the bound. Touches NO process-global state (Pillow's `MAX_IMAGE_PIXELS`, the warnings filters):
    those race under a threadpool. Raises `_TooLargeForPillow` when Pillow's own open-time bomb check fires
    and the stdlib reader cannot give the size either."""
    if pillow_available():
        import io

        from PIL import Image
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except ImportError:
            pass
        try:
            with Image.open(io.BytesIO(data)) as img:   # lazy: reads the header, decodes nothing
                w, h = img.size
            return int(w), int(h)
        except Image.DecompressionBombError as e:
            dims = _stdlib_header_dimensions(data)
            if dims:
                return dims
            raise _TooLargeForPillow(str(e)) from e
        except Exception:  # noqa: BLE001 — not a still Pillow knows; try the stdlib headers
            pass
    return _stdlib_header_dimensions(data)


def _stdlib_header_dimensions(data: bytes) -> tuple[int, int] | None:
    import struct
    try:
        if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            return w, h
        if data[:6] in (b"GIF87a", b"GIF89a"):
            w, h = struct.unpack("<HH", data[6:10])
            return w, h
        if data[:2] == b"\xff\xd8":                  # JPEG: walk the markers to the first SOFn
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF:
                    return None
                if data[i + 1] == 0xFF:              # a legal 0xFF fill byte before the marker
                    i += 1
                    continue
                marker = data[i + 1]
                if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                    i += 2
                    continue
                seg = struct.unpack(">H", data[i + 2:i + 4])[0]
                if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                    h, w = struct.unpack(">HH", data[i + 5:i + 9])
                    return w, h
                i += 2 + seg
    except struct.error:
        return None
    return None


def _refuse_oversize_still(data: bytes, mime_type: str) -> None:
    """The cheap pre-filter: raise `MetadataExtractionError` when the bytes are a still whose header
    declares more than `_MAX_HEADER_PIXELS`, before any decoder is spawned. Keyed on the bytes, not the
    declared mime, so a still uploaded as `video/mp4` is caught too. Everything it does not recognise is
    bounded by `-max_alloc` instead."""
    try:
        dims = _header_dimensions(data)
    except _TooLargeForPillow as e:
        raise MetadataExtractionError(f"image too large to decode ({mime_type}): {e}") from e
    if dims and dims[0] * dims[1] > _MAX_HEADER_PIXELS:
        raise MetadataExtractionError(
            f"image too large to decode ({mime_type}): {dims[0]}x{dims[1]} = {dims[0] * dims[1]} px "
            f"exceeds the {_MAX_HEADER_PIXELS} px ceiling")


def make_thumbnail(data: bytes, mime_type: str, *, width: int = 320) -> bytes:
    """A small JPEG thumbnail (first frame, scaled to `width`) — via ffmpeg, or via Pillow when ffmpeg is
    absent or cannot read the format (HEIC on an older ffmpeg). The `image` schema REQUIRES a thumbnail, so
    this raises `MetadataExtractionError` only when NEITHER can produce one (require-an-extractor: never file an
    image yObj without its thumbnail). The Pillow path honours EXIF orientation, so an iPhone shot stored
    rotated comes out upright. A still whose header declares more than `_MAX_HEADER_PIXELS` is refused
    (`MetadataExtractionError`) before either decoder runs; ffmpeg itself is bounded by `-max_alloc`."""
    _refuse_oversize_still(data, mime_type)
    err: Exception | None = None
    if ffmpeg_available():
        try:
            return _ffmpeg_thumbnail(data, mime_type, width)
        except (MetadataExtractionError, OSError) as e:
            # OSError too: tempfile creation can fail, and ffmpeg can vanish between `shutil.which` and
            # `subprocess.run`. Catching only the former skipped the Pillow fallback and failed an image
            # ingest outright even though a thumbnail was still obtainable.
            err = e if isinstance(e, MetadataExtractionError) else MetadataExtractionError(
                f"ffmpeg thumbnail failed ({mime_type}): {type(e).__name__}: {e}")
    if pillow_available():
        try:
            return _pil_thumbnail(data, width)
        except Exception as e:  # noqa: BLE001 — a decode failure here is just "Pillow couldn't either"
            err = err or MetadataExtractionError(f"Pillow thumbnail failed ({mime_type}): {e}")
    raise err or MetadataExtractionError(
        "no thumbnail extractor — install ffmpeg, or the `mnem-content[media]` extra (Pillow); "
        "an image yObj is never filed without its thumbnail.")


def _ffmpeg_thumbnail(data: bytes, mime_type: str, width: int) -> bytes:
    with tempfile.NamedTemporaryFile(suffix=_suffix(mime_type), delete=False) as f:
        f.write(data)
        inp = f.name
    try:
        return _ffmpeg_thumbnail_path(inp, mime_type, width)
    finally:
        _unlink_quietly(inp)


def _ffmpeg_thumbnail_path(inp: str, mime_type: str, width: int) -> bytes:
    """`_ffmpeg_thumbnail` on a file ALREADY ON DISK — the large-file path's, where the media is too big
    to hold in memory (`make_thumbnail_path`). The input is the caller's and is never removed here."""
    fd, out = tempfile.mkstemp(suffix=".thumb.jpg")
    os.close(fd)
    try:
        r = _run(["ffmpeg", "-y", "-loglevel", "error", "-filter_threads", "1", "-threads", "1", "-i", inp,
                  "-frames:v", "1", "-vf", f"scale={width}:-2", "-threads", "1", out],
                 timeout=THUMBNAIL_TIMEOUT_S, what=f"ffmpeg thumbnail ({mime_type})")
        # `mkstemp` made `out` before ffmpeg ran, so its EXISTENCE says nothing: an older ffmpeg exits 0
        # on "Output file is empty, nothing was encoded". An empty thumbnail is no thumbnail.
        if r.returncode != 0 or not os.path.exists(out) or os.path.getsize(out) == 0:
            raise MetadataExtractionError(f"ffmpeg thumbnail failed ({mime_type}): {r.stderr[:200] or 'no output'}")
        with open(out, "rb") as fh:
            return fh.read()
    finally:
        _unlink_quietly(out)


def _pil_image(data: bytes):
    """Open image bytes with Pillow — HEIC/HEIF included when pillow-heif is present. Raises on failure,
    including `Image.DecompressionBombError` for anything past `_MAX_PIXELS` (checked on the lazily-read
    size BEFORE `load()`, so Pillow's own 1x-2x warn-only band cannot let a bomb through; Pillow's global
    `MAX_IMAGE_PIXELS` is never mutated — that raced under a threadpool). Both call sites already catch
    the error."""
    import io

    from PIL import Image
    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except ImportError:
        pass
    img = Image.open(io.BytesIO(data))       # Pillow's own open-time check still raises past 2x its limit
    if img.width * img.height > _MAX_PIXELS:  # ours, before load(): no process-global state is touched
        raise Image.DecompressionBombError(
            f"{img.width}x{img.height} exceeds the {_MAX_PIXELS} px ceiling")
    img.load()
    return img


def _pil_thumbnail(data: bytes, width: int) -> bytes:
    import io

    from PIL import ImageOps
    img = _pil_image(data)
    img = ImageOps.exif_transpose(img) or img          # upright, as the camera saw it
    img = img.convert("RGB")
    img.thumbnail((width, width * 4))
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=85)
    return buf.getvalue()


def _suffix(mime_type: str) -> str:
    sub = (mime_type or "").split("/")[-1].split(";")[0].strip()
    return f".{sub}" if sub else ""


_LOCAL_PATH_KEYS = frozenset({"filename", "file", "path", "url"})


def _scrub_local_paths(obj, *, tmp_path: str = ""):
    """Remove everything that names THIS MACHINE from a probe result before it becomes record metadata.
    ffprobe's `format.filename` is the absolute path of the temp file we wrote (`/var/folders/…/tmpq79h.jpeg`,
    `/tmp/…`) — a record filed through the Reading Room carried it into `extracted_metadata`, anchored
    forever, for every reader of the book. Nothing about the filing machine belongs in an
    archive record: drop keys that name a file/path, drop any string equal to the temp path or under the
    temp dir, and any absolute filesystem path. Recursive; lists and nested dicts alike."""
    import tempfile
    roots = tuple(r for r in {tempfile.gettempdir().rstrip("/"), "/var/folders", "/tmp", "/private/var", "/private/tmp"} if r)

    def bad_str(v: str) -> bool:
        if tmp_path and v == tmp_path:
            return True
        return v.startswith(roots) or (v.startswith("/") and "/" in v[1:] and " " not in v[:2] and len(v) > 3 and os.path.isabs(v) and any(v.startswith(pfx) for pfx in ("/Users/", "/home/", "/root/", "/opt/", "/srv/", "/mnt/", "/Volumes/")))

    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k).lower() in _LOCAL_PATH_KEYS:
                continue
            if isinstance(v, str) and bad_str(v):
                continue
            out[k] = _scrub_local_paths(v, tmp_path=tmp_path)
        return out
    if isinstance(obj, list):
        return [_scrub_local_paths(v, tmp_path=tmp_path) for v in obj if not (isinstance(v, str) and bad_str(v))]
    return obj


def _write_temp(data: bytes, mime_type: str) -> str:
    """The bytes to a temp file for the decoder; an OSError (full or read-only /tmp) is the module's error."""
    try:
        with tempfile.NamedTemporaryFile(suffix=_suffix(mime_type), delete=False) as f:
            f.write(data)
            return f.name
    except OSError as e:
        raise MetadataExtractionError(f"could not stage media for probing ({mime_type}): {e}") from e


def _unlink_quietly(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _ffprobe(data: bytes, mime_type: str) -> dict:
    if not ffprobe_available():
        raise MetadataExtractionError(
            "ffprobe not found — required to extract media metadata (install ffmpeg). "
            "Per the require-an-extractor policy, ingest will not file a media yObj without it.")
    _refuse_oversize_still(data, mime_type)   # the stream probe decodes a still's frame: pre-filter a bomb
    path = _write_temp(data, mime_type)
    try:
        return _ffprobe_path(path, mime_type)
    finally:
        _unlink_quietly(path)


def _ffprobe_path(path: str, mime_type: str) -> dict:
    """The stream probe on a file ALREADY ON DISK (`_ffprobe`'s second half, and `extract_path`'s)."""
    r = _run(["ffprobe", "-v", "quiet", "-threads", "1", "-print_format", "json",
              "-show_format", "-show_streams", path],
             timeout=PROBE_TIMEOUT_S, what=f"ffprobe ({mime_type})")
    if r.returncode != 0:
        raise MetadataExtractionError(f"ffprobe failed ({mime_type}): {r.stderr[:200] or 'non-zero exit'}")
    try:
        probe = json.loads(r.stdout)
    except json.JSONDecodeError as e:
        raise MetadataExtractionError(f"ffprobe output not JSON ({mime_type}): {e}") from e
    return _scrub_local_paths(probe, tmp_path=path)   # never let the local path into a record


def _frame_tags(data: bytes, mime_type: str) -> dict:
    """First-frame tags — where ffprobe surfaces a STILL image's embedded metadata (PNG tEXt, JPEG
    EXIF land on the frame, not the format/stream). Returns {} on any failure: frame tags enrich the
    leaf but are never required (the require-an-extractor gate is dimensions/duration, not tags). Skipped
    ({}) for a still whose header cannot be read or declares more than `_FRAME_TAGS_MAX_PIXELS`."""
    if not ffprobe_available():
        return {}
    # `-show_frames` is the heaviest decoder child (~800 MB peak on a 1.5 MB float EXR) and its tags are
    # optional: run it only on a still whose HEADER is readable and declares at most _FRAME_TAGS_MAX_PIXELS.
    try:
        dims = _header_dimensions(data)
    except _TooLargeForPillow:
        return {}
    if not dims or dims[0] * dims[1] > _FRAME_TAGS_MAX_PIXELS:
        return {}
    try:
        path = _write_temp(data, mime_type)
    except MetadataExtractionError:
        return {}
    try:
        r = _run(["ffprobe", "-v", "quiet", "-threads", "1", "-print_format", "json",
                  "-show_frames", "-read_intervals", "%+#1", path],
                 timeout=PROBE_TIMEOUT_S, what=f"ffprobe frame tags ({mime_type})")
        if r.returncode != 0:
            return {}
        frames = json.loads(r.stdout).get("frames") or []
        return dict((frames[0].get("tags") or {})) if frames else {}
    except (json.JSONDecodeError, OSError, AttributeError, TypeError, MetadataExtractionError):
        return {}
    finally:
        _unlink_quietly(path)


# ---- the rich still-image fields (Pillow) --------------------------------------------------------------

_EXIF_IFD, _GPS_IFD = 0x8769, 0x8825
_TAG_MAKE, _TAG_MODEL, _TAG_ORIENT, _TAG_DATETIME = 0x010F, 0x0110, 0x0112, 0x0132
_TAG_DTO, _TAG_EXPO, _TAG_FNUM, _TAG_ISO, _TAG_FOCAL, _TAG_LENS = 0x9003, 0x829A, 0x829D, 0x8827, 0x920A, 0xA434


def _rat(v):
    """An EXIF rational (IFDRational, (num, den) tuple, or a plain number) -> float, or None.

    NON-FINITE IS None, and that is the whole reason this returns through one place. A camera (or a
    corrupted file) can write a zero-denominator rational, which used to put a bare `nan` into the
    record. `content.tree.canonical_json` calls `json.dumps` with `allow_nan` defaulted, which emits the
    non-standard `NaN` token, and the leaf it seals is IMMUTABLE: every stricter reader afterwards (a
    browser's `JSON.parse`, Go, any `allow_nan=False` parser) rejects the record permanently. `nan` is
    also truthy, so the callers' `if focal:` guards would not have caught it either.

    PILLOW ANSWERS THIS TWO DIFFERENT WAYS AND BOTH MUST BECOME None. Older versions float
    `IFDRational(1, 0)` to `nan` WITHOUT raising — which is what this function was written against, and
    the docstring said so as though it were a property of the world. Pillow 12 raises
    `ZeroDivisionError` instead, and `ZeroDivisionError` is not a `ValueError`, so the guard written for
    the quiet answer let the loud one straight through as an unhandled exception. A dependency changed
    its mind underneath a defensive function; catching only the behaviour observed on the day is how a
    guard becomes a bug."""
    import math

    if v is None:
        return None
    try:
        r = float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        try:
            num, den = v
            r = float(num) / float(den) if den else None
        except (TypeError, ValueError, ZeroDivisionError):
            return None
    if r is None:
        return None
    return r if math.isfinite(r) else None


def _dms(vals, ref) -> float | None:
    """GPS (degrees, minutes, seconds) rationals + hemisphere -> signed decimal degrees."""
    try:
        d, m, s = (_rat(x) for x in vals)
    except (TypeError, ValueError):
        return None
    if d is None or m is None or s is None:
        return None
    dec = d + m / 60.0 + s / 3600.0
    return -dec if str(ref or "").upper() in ("S", "W") else dec


def _exif_datetime(s) -> str | None:
    """EXIF 'YYYY:MM:DD HH:MM:SS' -> ISO-8601 (naive — EXIF carries no zone; it is the camera's clock).

    Pillow hands some files their `DateTimeOriginal` as BYTES; `str(b"2026:09:09 …")` is
    `"b'2026:09:09 …'"`, which parses as nothing, so `captured_at` was silently lost for those."""
    if isinstance(s, bytes):
        s = s.decode("ascii", "ignore")
    s = str(s or "").strip()
    try:
        return datetime.strptime(s[:19], "%Y:%m:%d %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _jsonable(v):
    """An EXIF value as JSON-safe data: rationals -> float, bytes -> a short hex, tuples -> lists."""
    if isinstance(v, bool | int | float | str) or v is None:
        return v
    if isinstance(v, bytes):
        return v[:64].hex()
    if isinstance(v, tuple | list):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    r = _rat(v)
    return r if r is not None else str(v)


def extract_exif(data: bytes, mime_type: str) -> dict:
    """The rich still-image facts via Pillow (HEIC too with pillow-heif): dimensions (always, when Pillow can
    open the header), and from EXIF — `captured_at`, `camera_make`, `camera_model`, `lens`, `iso`,
    `focal_length` (mm), `aperture` (f-number), `exposure` ("1/125" or "2.5s"), `orientation`,
    `latitude`/`longitude` (decimal degrees) and `altitude` (m) — plus the full tag dump under
    `extracted_metadata.exif`. BEST-EFFORT: `{}` without Pillow or when the bytes do not open; a still with
    no EXIF yields dimensions alone. Nothing here is required by the gate.

    NO PIXEL DECODE. This used to go through `_pil_image`, which `load()`s the whole frame IN THIS PROCESS
    (outside the decoder semaphore) just to read metadata: ~166 MB for a 40 MP RGBA still, 540 MB measured
    for 8 concurrent uploads. Everything read here lives in the header: the size, and EXIF — which Pillow
    parses at open into `info["exif"]` (JPEG APP1, WebP/HEIF/PNG-before-IDAT eXIf) or reads from TIFF tags,
    and orientation is an EXIF tag (or XMP `tiff:Orientation`, also header). `_exif_on_open` pins the base
    `Image.getexif` because PNG's override calls `load()` to look for an eXIf chunk AFTER the pixel data —
    that rare placement is traded away rather than decode the image to find it."""
    if not pillow_available():
        return {}
    import io

    from PIL import Image
    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except ImportError:
        pass
    try:
        img = Image.open(io.BytesIO(data))   # lazy: header only (Pillow's own open-time bomb check applies)
    except Exception:  # noqa: BLE001 — not an image Pillow can open (or a codec it lacks): no facts
        return {}
    with img:
        out: dict = {"dimensions": {"width": int(img.width), "height": int(img.height)}}
        try:
            exif = _exif_on_open(img)
        except Exception:  # noqa: BLE001
            return out
        if not exif:
            return out
        return _exif_facts(out, exif)


def _exif_on_open(img):
    """EXIF from what Pillow read at open — never `load()`. The base-class `getexif` reads `info` (and TIFF
    tags from the file's IFD), which is header data for every format; PNG's override alone would decode."""
    from PIL import Image
    return Image.Image.getexif(img)


def _exif_facts(out: dict, exif) -> dict:
    from PIL.ExifTags import GPSTAGS, TAGS
    ifd: dict = {}
    gps: dict = {}
    try:
        ifd = dict(exif.get_ifd(_EXIF_IFD))
    except Exception:  # noqa: BLE001
        pass
    try:
        gps = dict(exif.get_ifd(_GPS_IFD))
    except Exception:  # noqa: BLE001
        pass

    def text(v):
        return str(v).strip().strip("\x00") if v is not None else None

    try:
        return _exif_fields(out, exif, ifd, gps, GPSTAGS, TAGS, text)
    except Exception:  # noqa: BLE001 — the promise above is "{} … BEST-EFFORT", unconditionally
        # Every individual read below is defensive, but the promise has to hold for the WHOLE block: a
        # Pillow exception escaping here would escape `extract()` too and turn a best-effort enrichment
        # into a hard ingest failure. Whatever was gathered before the fault is kept.
        return out


def _exif_fields(out: dict, exif, ifd: dict, gps: dict, GPSTAGS, TAGS, text) -> dict:  # noqa: N803
    """The tag reads themselves — split out only so `extract_exif` can wrap them in one guarantee."""
    if exif.get(_TAG_MAKE):
        out["camera_make"] = text(exif.get(_TAG_MAKE))
    if exif.get(_TAG_MODEL):
        out["camera_model"] = text(exif.get(_TAG_MODEL))
    if exif.get(_TAG_ORIENT) is not None:
        try:
            out["orientation"] = int(exif.get(_TAG_ORIENT))
        except (TypeError, ValueError):
            pass
    dto = _exif_datetime(ifd.get(_TAG_DTO) or exif.get(_TAG_DATETIME))
    if dto:
        out["captured_at"] = dto
    if ifd.get(_TAG_LENS):
        out["lens"] = text(ifd.get(_TAG_LENS))
    iso = ifd.get(_TAG_ISO)
    if iso is not None:
        try:
            out["iso"] = int(iso[0] if isinstance(iso, tuple | list) else iso)
        except (TypeError, ValueError, IndexError):
            pass
    fl = _rat(ifd.get(_TAG_FOCAL))
    if fl:
        out["focal_length"] = round(fl, 2)
    fn = _rat(ifd.get(_TAG_FNUM))
    if fn:
        out["aperture"] = round(fn, 2)
    ex = _rat(ifd.get(_TAG_EXPO))
    if ex:
        out["exposure"] = f"1/{round(1 / ex)}" if 0 < ex < 1 else f"{ex:g}s"
    lat = _dms(gps.get(2), gps.get(1)) if gps.get(2) is not None else None
    lon = _dms(gps.get(4), gps.get(3)) if gps.get(4) is not None else None
    if lat is not None and lon is not None:
        out["latitude"], out["longitude"] = round(lat, 7), round(lon, 7)
    alt = _rat(gps.get(6))
    if alt is not None:
        below = gps.get(5) in (1, b"\x01")
        out["altitude"] = round(-alt if below else alt, 2)
    dump: dict = {}
    for k, v in exif.items():
        if k in (_EXIF_IFD, _GPS_IFD):
            continue
        dump[TAGS.get(k, str(k))] = _jsonable(v)
    for k, v in ifd.items():
        dump[TAGS.get(k, str(k))] = _jsonable(v)
    if gps:
        dump["GPSInfo"] = {GPSTAGS.get(k, str(k)): _jsonable(v) for k, v in gps.items()}
    out["extracted_metadata"] = {"exif": dump}
    return out


# ---- the common video / audio facts, flattened from the probe --------------------------------------------

_ISO6709 = re.compile(r"^([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)(?:([+-]\d+(?:\.\d+)?))?")


def _flatten_probe(fmt: dict, streams: list) -> dict:
    """The facts a video/audio container carries, flattened to the SAME keys the still path uses — so an
    index or a panel reads one vocabulary: `captured_at` (creation time), `camera_make`/`camera_model`
    (QuickTime device tags), `latitude`/`longitude`/`altitude` (QuickTime's ISO 6709 `+DD.DD+DDD.DD/`, as
    an iPhone writes it), `codec`, `frame_rate`, `sample_rate`, `channels`, `bitrate`."""
    out: dict = {}
    tags = {str(k).lower(): v for k, v in (fmt.get("tags") or {}).items()}

    def tag(*names):
        for n in names:
            v = tags.get(n.lower())
            if v not in (None, ""):
                return str(v).strip()
        return None

    ct = tag("creation_time", "com.apple.quicktime.creationdate", "date")
    if ct:
        out["captured_at"] = ct
    mk, md = tag("com.apple.quicktime.make", "make"), tag("com.apple.quicktime.model", "model")
    if mk:
        out["camera_make"] = mk
    if md:
        out["camera_model"] = md
    loc = tag("com.apple.quicktime.location.iso6709", "location", "location-eng")
    if loc:
        m = _ISO6709.match(loc)
        if m:
            out["latitude"], out["longitude"] = float(m.group(1)), float(m.group(2))
            if m.group(3):
                out["altitude"] = float(m.group(3))
    v = next((s for s in streams if s.get("codec_type") == "video"), None)
    a = next((s for s in streams if s.get("codec_type") == "audio"), None)
    if v:
        if v.get("codec_name"):
            out["codec"] = v["codec_name"]
        fr = v.get("avg_frame_rate") or v.get("r_frame_rate")
        if fr and fr != "0/0":
            try:
                n, d = fr.split("/")
                if int(d):
                    out["frame_rate"] = round(int(n) / int(d), 3)
            except ValueError:
                pass
    if a:
        if not v and a.get("codec_name"):
            out["codec"] = a["codec_name"]
        for key, field in (("sample_rate", "sample_rate"), ("channels", "channels")):
            if a.get(key) not in (None, ""):
                try:
                    out[field] = int(a[key])
                except (TypeError, ValueError):
                    pass
    br = fmt.get("bit_rate") or (v or a or {}).get("bit_rate")
    if br not in (None, ""):
        try:
            out["bitrate"] = int(br)
        except (TypeError, ValueError):
            pass
    return out


def extract(data: bytes, mime_type: str) -> dict:
    """Extract `{dimensions?, duration?, …rich flat fields…, extracted_metadata}` from media bytes.

    For video/image the required fields (dimensions; +duration for video) MUST come out, else
    `MetadataExtractionError` (require-an-extractor). A still whose header declares more than
    `_MAX_HEADER_PIXELS` raises `MetadataExtractionError` before any decode; an extractor past its timeout
    raises it too. For audio, duration if present. For a plain document,
    returns `{}` (no extractor needed — size/mime still captured by the leaf builder).

    ffprobe is the baseline; a still that ffprobe cannot read (HEIC on an older ffmpeg) is carried by Pillow
    alone when the `media` extra is present. The rich fields (EXIF for stills, the flattened container facts
    for video/audio) are ADDED, never required."""
    ytype = classify(mime_type)
    if ytype == DOCUMENT_YTYPE:
        return {}
    # the header pre-filter: an obvious bomb still is refused here, before any decoder runs, and never handed
    # to the Pillow fallback below (everything else is bounded by `-max_alloc` inside `_run`).
    _refuse_oversize_still(data, mime_type)

    probe_err: Exception | None = None
    try:
        probe = _ffprobe(data, mime_type)
    except MetadataExtractionError as e:
        if ytype != IMAGE_YTYPE or not pillow_available():
            raise
        probe, probe_err = {}, e            # Pillow carries the still

    streams = probe.get("streams", []) or []
    fmt = probe.get("format", {}) or {}
    out: dict = {"extracted_metadata": ({"format": fmt, "streams": streams} if probe else {})}
    if ytype == IMAGE_YTYPE and probe:
        ft = _frame_tags(data, mime_type)   # a still's embedded metadata surfaces on the frame
        if ft:
            out["extracted_metadata"]["frame_tags"] = ft

    vs = next((s for s in streams if s.get("width") and s.get("height")), None)
    if vs:
        out["dimensions"] = {"width": int(vs["width"]), "height": int(vs["height"])}
    # a still has no duration — ffprobe's image2 demuxer reports one frame's 0.04 s, which is noise
    dur = None if ytype == IMAGE_YTYPE else (fmt.get("duration") or (vs or {}).get("duration"))
    if dur is not None:
        try:
            out["duration"] = float(dur)
        except (TypeError, ValueError):
            pass

    if ytype == IMAGE_YTYPE:
        rich = extract_exif(data, mime_type)
        em = rich.pop("extracted_metadata", None)
        if em:
            out["extracted_metadata"].update(em)
        for k, v in rich.items():
            out.setdefault(k, v)             # the probe's dimensions win when both have them
        if probe_err is not None:
            out["extracted_metadata"]["probe_note"] = str(probe_err)[:160]
    else:
        for k, v in _flatten_probe(fmt, streams).items():
            out.setdefault(k, v)

    if ytype in _REQUIRES_EXTRACTION and "dimensions" not in out:
        raise MetadataExtractionError(f"could not extract dimensions for {mime_type}")
    if ytype == VIDEO_YTYPE and "duration" not in out:
        raise MetadataExtractionError(f"could not extract duration for {mime_type}")
    return out


# ---- the large-file path: media ALREADY ON DISK, too big to hold in memory -------------------------------

#: A still is read into memory to be examined (its header, EXIF, Pillow fallback) — so even on the large-file
#: path one is accepted only up to this size. A still past it is exceptional (a scanned panorama), and is
#: refused with a sentence rather than read whole.
LARGE_STILL_MAX_BYTES = 512 * 1024 * 1024


#: How much of a file the header pre-filter reads on the path variants — enough for any still's header.
_HEADER_PREFIX_BYTES = 1024 * 1024


def _checked_path(path: str, mime_type: str) -> int:
    """The path variants' gate, before any decoder sees the file: an ABSOLUTE path (so nothing in it can
    be read by ffmpeg as an option or a protocol — `-x`, `concat:`, `subfile:`), the file's size, and the
    header pre-filter on its first megabyte — keyed on the BYTES as `_refuse_oversize_still` is on the
    small path, so a still bomb labelled `video/mp4` is caught here too. A file that cannot be
    read is this module's error, not a bare `OSError`."""
    if not os.path.isabs(path):
        raise MetadataExtractionError(f"extract_path needs an absolute path, got {path!r}")
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            prefix = fh.read(_HEADER_PREFIX_BYTES)
    except OSError as e:
        raise MetadataExtractionError(f"could not read the media to examine it ({mime_type}): {e}") from e
    _refuse_oversize_still(prefix, mime_type)
    return size


def _still_bytes(path: str, mime_type: str) -> bytes:
    """A still, read whole for `extract` / `make_thumbnail`. **ITS PEAK IS ~2-3x ITS SIZE** (the bytes
    path stages temp copies for ffprobe and the frame tags) — fine for the offline loop on an operator's
    machine, one file at a time; not something to run at concurrency on a small container."""
    size = _checked_path(path, mime_type)
    if size > LARGE_STILL_MAX_BYTES:
        raise MetadataExtractionError(
            f"a still image of {size} bytes is over the {LARGE_STILL_MAX_BYTES}-byte ceiling for examining "
            f"one ({mime_type})")
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as e:
        raise MetadataExtractionError(f"could not read the still ({mime_type}): {e}") from e


def extract_path(path: str, mime_type: str) -> dict:
    """`extract` for media ALREADY ON DISK — the large-file ingest's (a multi-GB video is never read into
    memory). Video and audio are probed IN PLACE (no temp copy); a still goes through `extract` itself
    (read whole, up to `LARGE_STILL_MAX_BYTES`), so its rich EXIF fields and Pillow fallback are exactly
    the small path's. The same contract: video/image MUST yield dimensions (+duration for video), else
    `MetadataExtractionError`."""
    ytype = classify(mime_type)
    if ytype == DOCUMENT_YTYPE:
        return {}
    if ytype == IMAGE_YTYPE:
        return extract(_still_bytes(path, mime_type), mime_type)
    if not ffprobe_available():
        raise MetadataExtractionError(
            "ffprobe not found — required to extract media metadata (install ffmpeg). "
            "Per the require-an-extractor policy, ingest will not file a media yObj without it.")
    _checked_path(path, mime_type)
    probe = _ffprobe_path(path, mime_type)
    streams = probe.get("streams", []) or []
    fmt = probe.get("format", {}) or {}
    out: dict = {"extracted_metadata": {"format": fmt, "streams": streams}}
    vs = next((s for s in streams if s.get("width") and s.get("height")), None)
    if vs:
        out["dimensions"] = {"width": int(vs["width"]), "height": int(vs["height"])}
    dur = fmt.get("duration") or (vs or {}).get("duration")
    if dur is not None:
        try:
            out["duration"] = float(dur)
        except (TypeError, ValueError):
            pass
    for k, v in _flatten_probe(fmt, streams).items():
        out.setdefault(k, v)
    if ytype in _REQUIRES_EXTRACTION and "dimensions" not in out:
        raise MetadataExtractionError(f"could not extract dimensions for {mime_type}")
    if ytype == VIDEO_YTYPE and "duration" not in out:
        raise MetadataExtractionError(f"could not extract duration for {mime_type}")
    return out


def make_thumbnail_path(path: str, mime_type: str, *, width: int = 320) -> bytes:
    """`make_thumbnail` for media ALREADY ON DISK. A video's first frame comes from ffmpeg reading the
    file in place; a still goes through `make_thumbnail` itself (read whole, up to `LARGE_STILL_MAX_BYTES`),
    with its Pillow fallback and EXIF orientation."""
    if classify(mime_type) == IMAGE_YTYPE:
        return make_thumbnail(_still_bytes(path, mime_type), mime_type, width=width)
    if not ffmpeg_available():
        raise MetadataExtractionError("no thumbnail extractor for a video — install ffmpeg")
    _checked_path(path, mime_type)
    try:
        return _ffmpeg_thumbnail_path(path, mime_type, width)
    except OSError as e:
        raise MetadataExtractionError(f"ffmpeg thumbnail failed ({mime_type}): {type(e).__name__}: {e}") from e
