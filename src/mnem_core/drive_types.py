"""WHAT AN UPLOAD LINK MAY TAKE — the drive's file-type allowlist, in one place.

A `drive_link` record may carry `allow_types: ["images", "video", …]`. A link WITHOUT it takes any file
(every link minted before this existed keeps working exactly as it did). A link WITH it takes only files
whose name AND bytes are one of the formats below, judged twice:

1. AT START, before any byte moves (`check_name`): the file's LAST extension, folded (NFKC, case, trailing
   dots and spaces — `x.MOV`, `x.mov.` and `x.mov ` are all `.mov`), must be in an allowed category.
   `photo.pdf.exe` is judged as `.exe`; a name with no extension is refused (the holder can rename it).
2. AT SEAL, before anything is filed (`check_bytes`): the file's first bytes must be the format its
   extension names (an allowed extension over the wrong bytes is refused, and the draft dropped). Office
   and OpenDocument files are zips: their table of contents is read from the END of the file and the file
   is refused if it carries macros, ActiveX controls or OLE packages (a `.docm` renamed `.docx` is caught).

The filed `mime` is this table's, never the browser's declared one — so nothing the holder sends can make
the drive later serve it as something else (`text/html`, say).

DELIBERATELY NEVER ALLOWED, whatever a link asks for (they are simply not in the table):

- anything executable or installable: exe app dmg pkg msi sh bat cmd ps1 js jar py lnk iso …
- html / htm / svg — SVG is XML that can carry <script>; served from the drive's own origin it would run
  there (stored XSS). A drawing can come as PDF or PNG.
- macro-enabled Office (docm xlsm pptm …) and the legacy binary Office formats (doc xls ppt): OLE files
  that carry macros we cannot reliably inspect. Export as docx/xlsx/pptx or PDF.
- rtf — it embeds OLE objects and has a long exploit history.
- archives (zip rar 7z tar gz …) — an archive would carry anything past this list. The drop page keeps a
  dropped folder's structure, so a folder is sent as itself instead.
- Apple iWork (key pages numbers) — packages we cannot inspect; export to PDF or pptx/docx/xlsx.
- PSD and cinema RAW (RED .r3d, Blackmagic .braw) — not in v1; each is one row here when wanted.

Accepted risk: a PDF can contain JavaScript. The drive never renders a PDF on its own pages; it stores it
and hands it out as a download, where the reader's PDF viewer decides.

PURE: no I/O. The caller hands over the head of the file and, for zips, a `read_range(start, end)`.
"""
from __future__ import annotations

import io
import unicodedata
import zipfile
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

#: How much of the file's start `check_bytes` needs (MXF may carry a run-in of up to 64 KiB before its key).
SNIFF_BYTES = 80 * 1024
#: The most COMPRESSED bytes read out of one zip-based document (its directory and the parts judged). A
#: bigger one is refused, not chased.
ZIP_READ_MAX = 64 * 1024 * 1024
#: Reads come in blocks this large and are kept: the few thousand small reads of a big deck's directory and
#: relationship parts become a few hundred storage requests.
_READ_BLOCK = 64 * 1024
#: The most ALL judged parts of one document may inflate to, together.
_INFLATE_TOTAL_MAX = 96 * 1024 * 1024
ZIP_TAIL_MAX = ZIP_READ_MAX           # the old name
#: The most a part judged may inflate to: content types, relationships, manifests …
_MEMBER_MAX = 4 * 1024 * 1024
#: … and an OpenDocument's content.xml / styles.xml (scanned for event scripts).
_ODF_PART_MAX = 64 * 1024 * 1024
_ZIP_MAX_MEMBERS = 20000


class TypeRefused(ValueError):
    """The file is not one this link takes. The message is the holder's to read."""


@dataclass(frozen=True)
class FileType:
    ext: str            # without the dot, lower case
    category: str
    mime: str
    sniff: str          # the key into _SNIFFERS


# ---- the table ------------------------------------------------------------------------------------------
# (extension, mime, sniffer). Every row is a decision; the README of the reasons is the PR's table.

_TABLE: dict = {
    "images": [
        ("jpg", "image/jpeg", "jpeg"), ("jpeg", "image/jpeg", "jpeg"),
        ("png", "image/png", "png"), ("gif", "image/gif", "gif"), ("webp", "image/webp", "webp"),
        ("tif", "image/tiff", "tiff"), ("tiff", "image/tiff", "tiff"), ("bmp", "image/bmp", "bmp"),
        ("heic", "image/heic", "heif"), ("heif", "image/heif", "heif"), ("avif", "image/avif", "avif"),
        # camera RAW: most are TIFF inside; CR3 is ISO-BMFF; RAF has its own header
        ("dng", "image/x-adobe-dng", "tiff"), ("cr2", "image/x-canon-cr2", "tiff"),
        ("nef", "image/x-nikon-nef", "tiff"), ("arw", "image/x-sony-arw", "tiff"),
        ("pef", "image/x-pentax-pef", "tiff"), ("srw", "image/x-samsung-srw", "tiff"),
        ("orf", "image/x-olympus-orf", "orf"), ("rw2", "image/x-panasonic-rw2", "rw2"),
        ("cr3", "image/x-canon-cr3", "cr3"), ("raf", "image/x-fuji-raf", "raf"),
        ("hif", "image/heif", "heif"),                       # Canon/Sony/Fuji in-camera HEIF
        ("nrw", "image/x-nikon-nrw", "tiff"), ("sr2", "image/x-sony-sr2", "tiff"),
        ("srf", "image/x-sony-srf", "tiff"), ("3fr", "image/x-hasselblad-3fr", "tiff"),
        ("fff", "image/x-hasselblad-fff", "tiff"), ("erf", "image/x-epson-erf", "tiff"),
        ("gpr", "image/x-gopro-gpr", "tiff"), ("rwl", "image/x-leica-rwl", "rw2"),
        ("iiq", "image/x-phaseone-iiq", "iiq"), ("mrw", "image/x-minolta-mrw", "mrw"),
        ("x3f", "image/x-sigma-x3f", "x3f"), ("crw", "image/x-canon-crw", "crw"),
    ],
    "video": [
        ("mov", "video/quicktime", "isobmff_av"), ("mp4", "video/mp4", "isobmff_av"),
        ("m4v", "video/x-m4v", "isobmff_av"), ("3gp", "video/3gpp", "isobmff_av"),
        ("mxf", "application/mxf", "mxf"), ("avi", "video/x-msvideo", "avi"),
        ("mkv", "video/x-matroska", "ebml"), ("webm", "video/webm", "ebml"),
        ("mts", "video/mp2t", "mpegts"), ("m2ts", "video/mp2t", "mpegts"), ("ts", "video/mp2t", "mpegts"),
        ("insv", "video/mp4", "isobmff_av"), ("lrv", "video/mp4", "isobmff_av"),   # Insta360, GoPro proxies
        ("lrf", "video/mp4", "isobmff_av"),                                          # DJI proxies
        ("mpg", "video/mpeg", "mpegps"), ("mpeg", "video/mpeg", "mpegps"),
        ("mod", "video/mpeg", "mpeg_any"), ("tod", "video/mp2t", "mpeg_any"),       # JVC/Panasonic camcorders
    ],
    "audio": [
        ("wav", "audio/wav", "wav"), ("bwf", "audio/wav", "wav"),
        ("aif", "audio/aiff", "aiff"), ("aiff", "audio/aiff", "aiff"), ("aifc", "audio/aiff", "aiff"),
        ("mp3", "audio/mpeg", "mp3"), ("m4a", "audio/mp4", "isobmff_av"), ("aac", "audio/aac", "aac"),
        ("flac", "audio/flac", "flac"), ("ogg", "audio/ogg", "ogg"), ("opus", "audio/ogg", "ogg"),
    ],
    "sidecars": [
        ("srt", "application/x-subrip", "text"), ("vtt", "text/vtt", "vtt"),
        ("xmp", "application/rdf+xml", "xmp"),
        ("cube", "text/plain", "text"),        # a colour LUT for the editors: plain text, judged by its bytes like srt
        # what a camera card carries beside the footage: Sony/P2 clip XML, Apple edits, thumbnails, AVCHD indexes
        ("xml", "application/xml", "xml"), ("aae", "application/xml", "plist"), ("thm", "image/jpeg", "jpeg"),
        ("cpi", "application/octet-stream", "avchd"), ("mpl", "application/octet-stream", "avchd"),
        ("bdm", "application/octet-stream", "avchd"),
    ],
    "documents": [
        ("pdf", "application/pdf", "pdf"),
        ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "ooxml"),
        ("odt", "application/vnd.oasis.opendocument.text", "odf"),
    ],
    "presentations": [
        ("pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "ooxml"),
        ("odp", "application/vnd.oasis.opendocument.presentation", "odf"),
    ],
    "spreadsheets": [
        ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "ooxml"),
        ("ods", "application/vnd.oasis.opendocument.spreadsheet", "odf"),
    ],
    "text": [
        ("txt", "text/plain", "text"), ("md", "text/markdown", "text"),
        ("csv", "text/csv", "text"), ("tsv", "text/tab-separated-values", "text"),
    ],
}

CATEGORIES: tuple = tuple(_TABLE)
#: What a NEW upload link takes unless its maker chooses otherwise.
DEFAULT_TYPES: tuple = ("images", "video", "audio", "sidecars", "documents")
#: Shown to people choosing.
LABELS: dict = {
    "images": "Images (incl. camera RAW, HEIC)", "video": "Video (mov, mp4, mxf, mts …)",
    "audio": "Audio (wav, aiff, mp3, flac …)", "sidecars": "Subtitles & sidecars (srt, vtt, xmp, cube LUTs, card XML)",
    "documents": "Documents (pdf, docx, odt)", "presentations": "Presentations (pptx, odp)",
    "spreadsheets": "Spreadsheets (xlsx, ods)", "text": "Plain text (txt, md, csv)",
}

_BY_EXT: dict = {}
for _cat, _rows in _TABLE.items():
    for _ext, _mime, _sniff in _rows:
        assert _ext not in _BY_EXT, f"{_ext} is in two categories"
        _BY_EXT[_ext] = FileType(ext=_ext, category=_cat, mime=_mime, sniff=_sniff)


def extensions(types: Iterable[str]) -> list:
    """Every extension the categories admit, sorted (for an `accept=` attribute or a listing)."""
    want = set(normalize_types(types))
    return sorted(ft.ext for ft in _BY_EXT.values() if ft.category in want)


def normalize_types(types) -> list:
    """A link's `allow_types` in canonical form: known categories, each once, in table order. Raises
    ValueError on anything else (an empty list, an unknown name, not a list)."""
    if isinstance(types, str) or not isinstance(types, (list, tuple)):
        raise ValueError("allow_types is a list of categories")
    names = [str(t).strip().lower() for t in types]
    unknown = sorted(set(names) - set(CATEGORIES))
    if unknown:
        raise ValueError(f"unknown file-type categories {unknown}; known: {list(CATEGORIES)}")
    if not names:
        raise ValueError("allow_types names at least one category (leave it out to take any file)")
    return [c for c in CATEGORIES if c in names]


def describe(types) -> str:
    """`images, video and documents` — for refusal messages and listings."""
    names = list(normalize_types(types))
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def extension_of(filename: str) -> Optional[str]:
    """The LAST extension, folded; None when there is none. `a.pdf.exe` → `exe`; `.bashrc` → None;
    `clip.MOV ` → `mov`; `x.` → None."""
    name = unicodedata.normalize("NFKC", str(filename or "")).replace("\\", "/").rsplit("/", 1)[-1]
    name = name.rstrip(" .\t").casefold()
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem.strip(" ."):          # no dot, or a dotfile with nothing before the dot
        return None
    ext = ext.strip()
    return ext or None


def check_name(filename: str, types) -> FileType:
    """The file's type if a link taking `types` admits its NAME; else `TypeRefused`, saying why."""
    allowed = normalize_types(types)
    ext = extension_of(filename)
    if ext is None:
        raise TypeRefused(f"“{_short(filename)}” has no file extension; this link takes "
                          f"{describe(allowed)} — rename it with its extension (.jpg, .mov, .pdf …)")
    ft = _BY_EXT.get(ext)
    if ft is None or ft.category not in allowed:
        raise TypeRefused(f".{_short(ext, 16)} files are not accepted through this link; it takes "
                          f"{describe(allowed)}")
    return ft


def check_bytes(ft: FileType, head: bytes, *, size: int,
                read_range: Optional[Callable[[int, int], bytes]] = None) -> None:
    """Refuse (`TypeRefused`) a file whose bytes are not what `ft` says. `head` is at least the first
    `SNIFF_BYTES` (or the whole file, if smaller); `read_range(start, end)` reads `[start, end)` and is
    needed for zip-based formats."""
    head = bytes(head or b"")
    ok, why = _SNIFFERS[ft.sniff](head, size, read_range)
    if not ok:
        raise TypeRefused(f"this file is named .{ft.ext} but its contents are not a {ft.ext.upper()} file"
                          + (f" ({why})" if why else "") + " — it was not saved")


def _short(s: str, n: int = 60) -> str:
    s = "".join(c for c in str(s) if c.isprintable())
    return s if len(s) <= n else s[: n - 1] + "…"


# ---- sniffers: (head, size, read_range) -> (ok, why) -------------------------------------------------------

def _yes(cond: bool, why: str = "") -> tuple:
    return (True, "") if cond else (False, why)


def _riff(head: bytes, form: bytes) -> bool:
    return head[:4] in (b"RIFF", b"RIFX", b"RF64", b"BW64") and head[8:12] == form


def _tiff(head: bytes) -> bool:
    return head[:4] in (b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")


def _ftyp_brands(head: bytes) -> Optional[set]:
    """The major + compatible brands of an ISO-BMFF `ftyp` box at offset 0, or None."""
    if len(head) < 16 or head[4:8] != b"ftyp":
        return None
    size = int.from_bytes(head[:4], "big")
    if size < 16 or size > len(head):
        size = min(len(head), 4096)
    brands = {head[8:12]}
    for i in range(16, size - 3, 4):
        brands.add(head[i:i + 4])
    return brands


_IMAGE_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis",
                 b"crx "}
_HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1"}
#: QuickTime files written without an `ftyp` (older cameras) start with one of these atoms.
_QT_ATOMS = {b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot", b"uuid", b"styp", b"moof", b"sidx"}


def _isobmff_av(head, size, rr):
    if _ftyp_brands(head) is not None:
        # HEIC/AVIF stills and Canon CR3 share the container; their MAJOR brand says they are not video/audio
        return _yes(head[8:12] not in _IMAGE_BRANDS, "it is a still image in a video container")
    return _yes(len(head) >= 8 and head[4:8] in _QT_ATOMS, "no MP4/QuickTime header")


def _heif(head, size, rr):
    brands = _ftyp_brands(head)
    return _yes(brands is not None and bool(brands & _HEIF_BRANDS), "no HEIF header")


def _avif(head, size, rr):
    brands = _ftyp_brands(head)
    return _yes(brands is not None and bool(brands & {b"avif", b"avis"}), "no AVIF header")


def _cr3(head, size, rr):
    brands = _ftyp_brands(head)
    return _yes(brands is not None and b"crx " in brands, "no Canon CR3 header")


def _mpegts(head, size, rr):
    def runs(start: int, step: int) -> bool:
        idx = [start + k * step for k in range(3)]
        return len(head) > idx[-1] and all(head[i] == 0x47 for i in idx)
    if len(head) <= 188:                                  # a sliver: one packet is all there is
        return _yes(head[:1] == b"\x47" or head[4:5] == b"\x47", "no MPEG-TS sync")
    return _yes(runs(0, 188) or runs(4, 192), "no MPEG-TS sync")


def _mp3(head, size, rr):
    h = head.lstrip(b"\x00")[:4]                         # some encoders pad the start with zeros
    return _yes(h[:3] == b"ID3" or (len(h) >= 2 and h[0] == 0xFF and h[1] & 0xE0 == 0xE0), "no MP3 header")


def _aac(head, size, rr):
    return _yes(head[:3] == b"ID3" or head[:4] == b"ADIF"
                or (len(head) >= 2 and head[0] == 0xFF and head[1] & 0xF6 == 0xF0), "no AAC header")


def _flac(head, size, rr):
    if head[:3] == b"ID3" and len(head) >= 10:            # an ID3v2 tag may come first
        skip = 10 + ((head[6] & 0x7F) << 21 | (head[7] & 0x7F) << 14 | (head[8] & 0x7F) << 7 | (head[9] & 0x7F))
        if skip + 4 <= len(head):
            return _yes(head[skip:skip + 4] == b"fLaC", "no FLAC header")
        if rr is None or skip + 4 > size:                 # cover art past the head: read just those 4 bytes
            return False, "no FLAC header"
        try:
            got = bytes(rr(skip, skip + 4))
        except Exception as e:  # noqa: BLE001
            raise DraftReadError(f"reading the file failed ({type(e).__name__})") from e
        return _yes(got == b"fLaC", "no FLAC header")
    return _yes(head[:4] == b"fLaC", "no FLAC header")


_MXF_KEY = b"\x06\x0e\x2b\x34\x02\x05\x01\x01\x0d\x01\x02\x01\x01\x02"


def _mxf(head, size, rr):
    return _yes(_MXF_KEY in head[: 65536 + len(_MXF_KEY)], "no MXF header partition")   # run-in ≤ 64 KiB


def _pdf(head, size, rr):
    return _yes(b"%PDF-" in head, "no %PDF header")      # readers tolerate junk before it


# -- text ---------------------------------------------------------------------------------------------------

def _utf16_without_bom(data: bytes) -> Optional[str]:
    """`utf-16-le`/`-be` when the bytes look like UTF-16 text without a BOM (every other byte NUL)."""
    sample = data[:4096]
    if len(sample) < 4:
        return None
    odd = sample[1::2].count(0) / max(1, len(sample[1::2]))
    even = sample[0::2].count(0) / max(1, len(sample[0::2]))
    if odd > 0.4 and even < 0.05:
        return "utf-16-le"
    if even > 0.4 and odd < 0.05:
        return "utf-16-be"
    return None


def _decode_text(head: bytes, size: int) -> Optional[str]:
    """The head as text, or None if it is not text. UTF-8 (a sequence cut by the head's end is forgiven);
    UTF-16 with or without a BOM; else a legacy 8-bit encoding (Windows-1252 / Latin-1 subtitles are common).
    Never NULs or control characters but tab, newline, return, form feed — and a DOS end-of-file (0x1A) at the
    very end of a whole file."""
    complete = len(head) >= size
    data = head[:-1] if complete and head.endswith(b"\x1a") else head
    enc = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else _utf16_without_bom(data)
    try:
        if enc:
            text = (data if complete else data[: len(data) - (len(data) % 2)]).decode(enc)
        else:
            body = data[3:] if data[:3] == b"\xef\xbb\xbf" else data
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError as e:
                if not complete and e.start >= len(body) - 3:
                    text = body[: e.start].decode("utf-8")
                else:
                    text = body.decode("latin-1")              # legacy 8-bit: judged by its bytes below
    except UnicodeDecodeError:
        return None
    if any((ord(c) < 32 and c not in "\t\n\r\f") or c == "\x7f" for c in text):
        return None
    return text.lstrip("﻿")


def _text(head, size, rr):
    return _yes(_decode_text(head, size) is not None, "it is not plain text")


def _vtt(head, size, rr):
    text = _decode_text(head, size)
    return _yes(text is not None and text.startswith("WEBVTT"), "no WEBVTT header")


def _xml_text(head: bytes, size: int) -> tuple:
    text = _decode_text(head, size)
    if text is None:
        return None, "it is not XML text"
    low = text.lower()
    if "<!doctype" in low or "<!entity" in low:          # no DTDs: entity tricks for whoever parses it later
        return None, "XML with a DOCTYPE is not taken"
    if not text.lstrip().startswith("<"):
        return None, "it is not XML"
    return text, ""


def _xml(head, size, rr):
    text, why = _xml_text(head, size)
    return _yes(text is not None, why)


_APPLE_PLIST_DOCTYPE = '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'


def _plist(head, size, rr):
    """An Apple plist (.aae edits): its one public DOCTYPE, exactly — no internal subset, no entities."""
    text = _decode_text(head, size)
    if text is None or text.count(_APPLE_PLIST_DOCTYPE) != 1:
        return _xml(head, size, rr)
    rest = text.replace(_APPLE_PLIST_DOCTYPE, "", 1)
    if "<!" in rest.replace("<![CDATA[", "") or "<plist" not in rest:
        return False, "it is not an Apple property list"
    return _xml(rest.encode("utf-8"), len(rest.encode("utf-8")), rr)


def _xmp(head, size, rr):
    text, why = _xml_text(head, size)
    if text is None:
        return False, why
    return _yes(any(m in text for m in ("<x:xmpmeta", "<?xpacket", "<rdf:RDF")), "no XMP packet")


# -- zips: Office Open XML and OpenDocument -------------------------------------------------------------------
#
# Office decides what a part IS by its content type and its relationships, not by its path — so that is what
# is judged. Every member is read through a reader that caps the COMPRESSED bytes read (`ZIP_READ_MAX`) and
# every inflate caps its OUTPUT (`_MEMBER_MAX`): a zip bomb is refused, never inflated. Only stored and deflated
# members are read (what Office and LibreOffice write); anything else is refused.

class DraftReadError(Exception):
    """Reading the uploaded file failed (the store, the network) — not a verdict on the file. It propagates, so
    the drive reports a retry and keeps the file, instead of refusing and dropping it."""


_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


class _RangeFile(io.RawIOBase):
    """A seekable file over `read_range`, for `zipfile`: it reads the directory and the few members judged."""

    def __init__(self, read_range: Callable[[int, int], bytes], size: int):
        super().__init__()
        self._rr, self._size, self._pos, self.read_bytes = read_range, int(size), 0, 0
        self._blocks: dict = {}
        self.fetches = 0

    def _block(self, k: int) -> bytes:
        got = self._blocks.get(k)
        if got is None:
            start, end = k * _READ_BLOCK, min(self._size, (k + 1) * _READ_BLOCK)
            if self.read_bytes + (end - start) > ZIP_READ_MAX:
                raise TypeRefused("it is too large to check inside — it was not saved (a PDF export can be sent)")
            try:
                got = bytes(self._rr(start, end))
            except Exception as e:  # noqa: BLE001 — the store failed, not the file
                raise DraftReadError(f"reading the file failed ({type(e).__name__})") from e
            if len(got) != end - start:
                raise DraftReadError("the file read back short")
            self.read_bytes += len(got)
            self.fetches += 1
            self._blocks[k] = got
        return got

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = 0) -> int:
        base = {0: 0, 1: self._pos, 2: self._size}[whence]
        self._pos = max(0, base + int(offset))
        return self._pos

    def read(self, n: int = -1) -> bytes:
        end = self._size if n is None or n < 0 else min(self._size, self._pos + n)
        if end <= self._pos:
            return b""
        out = bytearray()
        pos = self._pos
        while pos < end:
            k = pos // _READ_BLOCK
            blk = self._block(k)
            off = pos - k * _READ_BLOCK
            take = blk[off: off + (end - pos)]
            out += take
            pos += len(take)
        self._pos = pos
        return bytes(out)

    def readinto(self, b) -> int:
        got = self.read(len(b))
        b[: len(got)] = got
        return len(got)


class _Bad(Exception):
    """A broken or unacceptable document — becomes the refusal's reason."""


def _open_zip(head: bytes, size: int, rr):
    if head[:8] == _OLE_MAGIC:
        raise _Bad("it is password-protected or in the old binary format — remove the password, or save it again "
                   "in the current format")
    if head[:4] != b"PK\x03\x04":
        raise _Bad("no zip header")
    if rr is None:
        raise _Bad("the drive could not read its table of contents")
    try:
        z = zipfile.ZipFile(_RangeFile(rr, size))
        infos = z.infolist()
    except (TypeRefused, DraftReadError):
        raise
    except Exception:  # noqa: BLE001 — every broken zip is one refusal
        raise _Bad("its table of contents does not read")
    if len(infos) > _ZIP_MAX_MEMBERS:
        raise _Bad("it holds too many parts to check")
    names = [i.filename.lower().lstrip("/") for i in infos]
    if len(set(names)) != len(names):               # two parts of one name: which one an app reads is its choice
        raise _Bad("it holds two parts with the same name")
    z._inflate_left = _INFLATE_TOTAL_MAX            # every judged part draws on one allowance
    return z, infos


def _member(z, info, cap: int = None) -> bytes:
    """One member's bytes: stored or deflated only, never more than `cap` inflated."""
    cap = _MEMBER_MAX if cap is None else cap
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise _Bad("it uses a compression method documents do not use")
    if info.flag_bits & 0x1:
        raise _Bad("it is encrypted")
    try:
        with z.open(info) as f:
            data = f.read(cap + 1)
    except (TypeRefused, DraftReadError):
        raise
    except Exception:  # noqa: BLE001
        raise _Bad(f"its part {_short(info.filename, 40)} does not read")
    if len(data) > cap:
        raise _Bad("a part inside it is too large to check")
    z._inflate_left = getattr(z, "_inflate_left", _INFLATE_TOTAL_MAX) - len(data)
    if z._inflate_left < 0:
        raise _Bad("it is too large to check inside")
    return data


class _Stop(Exception):
    pass


def _xml_walk(data: bytes, on_start: Callable[[str, dict], None]) -> None:
    """Parse with expat, NO DTDs (a DOCTYPE or ENTITY is refused), character references decoded, any encoding
    the document declares. `on_start(localname, attrs)` sees every element; it may raise `_Bad`. Attribute keys
    are `"<namespace-uri> <local>"` for a namespaced attribute and the bare name otherwise — so `x:Type` can
    never stand in for `Type`."""
    import xml.parsers.expat as expat

    def no_dtd(*_a):
        raise _Bad("it carries a DTD")
    p = expat.ParserCreate(namespace_separator=" ")
    p.StartDoctypeDeclHandler = no_dtd
    p.EntityDeclHandler = no_dtd
    p.StartElementHandler = lambda name, attrs: on_start(name.rsplit(" ", 1)[-1], dict(attrs))
    try:
        p.Parse(data, True)
    except expat.ExpatError:
        raise _Bad("its XML does not read")


#: content types a document may not carry (lower case, substring): macros, ActiveX, OLE objects (the packager
#: carries any file; old equations and Visio drawings are OLE too — a PDF export carries those), Word key
#: bindings, and the legacy binary Office formats embedded as parts.
_BAD_CONTENT_TYPES = ("macroenabled", "vbaproject", "vbadata", "activex", "oleobject", "keymapcustomizations",
                      "wordvbadata", "macrosheet", "dialogsheet")
#: … and parts Office converts on open (altChunk imports RTF/MHT/HTML — the RTF parser is why .rtf is out)
_BAD_EXACT_TYPES = {"application/vnd.ms-excel", "application/msword", "application/vnd.ms-powerpoint",
                    "application/x-msdownload", "application/x-msdos-program", "application/rtf", "text/rtf",
                    "message/rfc822", "text/html", "application/xhtml+xml", "multipart/related"}
#: what an embedded package (a chart's workbook, a pasted document) may be
_PACKAGE_TYPES = {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                  "application/vnd.openxmlformats-officedocument.presentationml.presentation"}
_OOXML_MAIN = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
}
#: relationship types that make a part active, whatever its content type says
_BAD_REL_TYPES = ("/vbaproject", "/control", "/activexcontrol", "/oleobject", "/wordvbadata", "/keymapcustomizations",
                  "/afchunk", "/xlmacrosheet", "/xlintlmacrosheet", "/dialogsheet", "/subdocument", "/frame")
#: external targets that are allowed: links and linked media anywhere on the web (they are fetched, never run);
#: a template or a linked workbook only as a LOCAL file (file:///C:/… — never a share or a web address, which
#: would fetch a remote macro template or leak the reader's credentials over SMB)
_EXTERNAL_WEB_OK = ("/hyperlink", "/image", "/video", "/audio", "/media")
_EXTERNAL_LOCAL_OK = ("/attachedtemplate", "/externallinkpath")


def _external_ok(rtype: str, target: str) -> bool:
    t = target.strip().lower().replace("\\", "/")
    if rtype.endswith(_EXTERNAL_WEB_OK):
        return t.startswith(("http://", "https://", "mailto:", "#")) or _local_file(t)
    if rtype.endswith(_EXTERNAL_LOCAL_OK):
        return _local_file(t)
    return False


def _local_file(t: str) -> bool:
    """`file:///C:/…` or `C:/…` — a path on the reader's own disk, never `file://server/…` or `//server/…`."""
    import re
    return bool(re.match(r"^(file:///)?[a-z]:/", t))


def _ooxml(head, size, rr, ext: str):
    z, infos = _open_zip(head, size, rr)
    by_name = {i.filename.lower().lstrip("/"): i for i in infos}
    if any(n.rsplit("/", 1)[-1] in ("vbaproject.bin", "vbaprojectsignature.bin", "vbadata.xml") for n in by_name):
        raise _Bad("it contains macros")
    ct_info = by_name.get("[content_types].xml")
    if ct_info is None:
        raise _Bad(f"it is not a .{ext} document")
    defaults, overrides = {}, {}

    def ct(local, a):
        if local == "Default" and "Extension" in a:
            defaults[a["Extension"].lower()] = a.get("ContentType", "").lower()
        elif local == "Override" and "PartName" in a:
            overrides[a["PartName"].lower().lstrip("/")] = a.get("ContentType", "").lower()
    _xml_walk(_member(z, ct_info), ct)
    for t in list(defaults.values()) + list(overrides.values()):
        if any(b in t for b in _BAD_CONTENT_TYPES) or t.split(";")[0].strip() in _BAD_EXACT_TYPES:
            raise _Bad("it contains macros, ActiveX controls or embedded OLE objects")

    def type_of(part: str) -> str:
        return overrides.get(part) or defaults.get(part.rsplit(".", 1)[-1] if "." in part else "", "")
    rels = [n for n in by_name if n.endswith(".rels")]
    if len(rels) > _ZIP_MAX_MEMBERS // 2:
        raise _Bad("it holds too many relationship parts to check")
    main, packages = [], []
    for name in rels:
        def rel(local, a, _root=(name == "_rels/.rels")):
            if local != "Relationship":
                return
            rtype = a.get("Type", "").lower()
            if any(rtype.endswith(b) for b in _BAD_REL_TYPES):
                raise _Bad("it contains macros, ActiveX controls or embedded OLE objects")
            target = a.get("Target", "")
            if a.get("TargetMode", "").lower() == "external":
                if not _external_ok(rtype, target):
                    raise _Bad("it pulls in content from outside itself (a remote template or object)")
                return
            if rtype.endswith("/package"):
                packages.append(_resolve(name, target))
            if _root and rtype.endswith("/officedocument"):
                main.append(_resolve(name, target))
        _xml_walk(_member(z, by_name[name]), rel)
    if len(main) != 1 or main[0] not in by_name or type_of(main[0]) != _OOXML_MAIN[ext]:
        raise _Bad(f"it is not a .{ext} document")
    for part in packages:
        if type_of(part) not in _PACKAGE_TYPES:
            raise _Bad("it embeds a package that is not an Office document")
    return True, ""


def _resolve(rels_name: str, target: str) -> str:
    """A relationship's internal target as a part name: relative to the folder the .rels file describes
    (`word/_rels/document.xml.rels` → `word/`), percent-decoded, `./` and `../` folded."""
    import posixpath
    from urllib.parse import unquote
    t = unquote(target).replace("\\", "/")
    if t.startswith("/"):
        return posixpath.normpath(t).lstrip("/").lower()
    base = posixpath.dirname(posixpath.dirname(rels_name))      # strip `_rels/x.rels`
    return posixpath.normpath(posixpath.join(base, t)).lstrip("/").lower()


_MANIFEST_NS = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"
_SCRIPT_PREFIXES = ("vnd.sun.star.script:", "macro:", "basic:", "javascript:")
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))


def _odf(head, size, rr, ext: str):
    import re
    from urllib.parse import unquote
    mime = _BY_EXT[ext].mime.encode("ascii")
    if head[:8] == _OLE_MAGIC:
        _open_zip(head, size, rr)                            # raises the password-protected reason
    # the spec: the FIRST entry is `mimetype`, stored, holding exactly the document's mime type
    if head[30:38] != b"mimetype" or head[38:38 + len(mime)] != mime:
        raise _Bad(f"it is not a .{ext} document")
    z, infos = _open_zip(head, size, rr)
    by_name = {i.filename.lower(): i for i in infos}
    for n in by_name:
        segs = n.split("/")
        if any(seg in ("basic", "scripts") for seg in segs[:-1]):
            raise _Bad("it contains macros or scripts")
        # an embedded sub-document is a FOLDER (`Object 1/content.xml`); an OLE object is a FILE `Object 2`
        if re.fullmatch(r"object \d+", segs[-1]) and not n.startswith("objectreplacements/"):
            raise _Bad("it contains embedded OLE objects")
    manifest = by_name.get("meta-inf/manifest.xml")
    if manifest is None:
        raise _Bad(f"it is not a .{ext} document")

    def entry(local, a):
        if local == "file-entry":
            path = a.get(f"{_MANIFEST_NS} full-path", "").lower()
            mt = a.get(f"{_MANIFEST_NS} media-type", "").lower()
            if any(seg in ("basic", "scripts") for seg in path.split("/")[:-1] + [path.rstrip("/")]) \
                    or any(b in mt for b in ("basic", "script", "oleobject")):
                raise _Bad("it contains macros, scripts or embedded OLE objects")
    _xml_walk(_member(z, manifest), entry)

    def active(local, a):
        if local == "event-listener":
            raise _Bad("it runs scripts on events")
        for k, v in a.items():
            key = k.rsplit(" ", 1)[-1].lower()
            val = unquote(v.translate(_ZERO_WIDTH)).strip().lower()
            if val.startswith("vnd.sun.star.script:") or (key in ("href", "macro-name")
                                                           and val.startswith(_SCRIPT_PREFIXES)):
                raise _Bad("it calls macros or scripts")
    for n, info in by_name.items():                         # the document and every sub-document in it
        if n.rsplit("/", 1)[-1] in ("content.xml", "styles.xml", "meta.xml", "settings.xml"):
            _xml_walk(_member(z, info, _ODF_PART_MAX), active)
    return True, ""


def _zip_sniffer(kind, ext):
    def sniff(head, size, rr):
        try:
            return (_ooxml if kind == "ooxml" else _odf)(head, size, rr, ext)
        except _Bad as e:
            return False, str(e)
    return sniff


def _mpegps(head, size, rr):
    return _yes(head[:4] in (b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3"), "no MPEG program stream header")


def _mpeg_any(head, size, rr):
    return (True, "") if _mpegps(head, size, rr)[0] else _mpegts(head, size, rr)


_SNIFFERS: dict = {
    "jpeg": lambda h, s, r: _yes(h[:3] == b"\xff\xd8\xff", "no JPEG header"),
    "png": lambda h, s, r: _yes(h[:8] == b"\x89PNG\r\n\x1a\n", "no PNG header"),
    "gif": lambda h, s, r: _yes(h[:6] in (b"GIF87a", b"GIF89a"), "no GIF header"),
    "webp": lambda h, s, r: _yes(h[:4] == b"RIFF" and h[8:12] == b"WEBP", "no WebP header"),
    "tiff": lambda h, s, r: _yes(_tiff(h), "no TIFF header"),
    "bmp": lambda h, s, r: _yes(h[:2] == b"BM" and len(h) >= 26, "no BMP header"),
    "heif": _heif, "avif": _avif, "cr3": _cr3,
    "orf": lambda h, s, r: _yes(h[:4] in (b"IIRO", b"IIRS", b"MMOR") or _tiff(h), "no ORF header"),
    "rw2": lambda h, s, r: _yes(h[:4] == b"IIU\x00" or _tiff(h), "no RW2 header"),
    "raf": lambda h, s, r: _yes(h[:15] == b"FUJIFILMCCD-RAW", "no RAF header"),
    "isobmff_av": _isobmff_av, "mxf": _mxf,
    "avi": lambda h, s, r: _yes(_riff(h, b"AVI "), "no AVI header"),
    "ebml": lambda h, s, r: _yes(h[:4] == b"\x1a\x45\xdf\xa3", "no Matroska/WebM header"),
    "mpegts": _mpegts,
    "wav": lambda h, s, r: _yes(_riff(h, b"WAVE"), "no WAVE header"),
    "aiff": lambda h, s, r: _yes(h[:4] == b"FORM" and h[8:12] in (b"AIFF", b"AIFC"), "no AIFF header"),
    "mp3": _mp3, "aac": _aac, "flac": _flac,
    "ogg": lambda h, s, r: _yes(h[:4] == b"OggS", "no Ogg header"),
    "pdf": _pdf, "text": _text, "vtt": _vtt, "xmp": _xmp, "xml": _xml, "plist": _plist,
    "mpegps": _mpegps, "mpeg_any": _mpeg_any,
    "iiq": lambda h, s, r: _yes(h[:4] == b"IIII" or _tiff(h), "no IIQ header"),
    "mrw": lambda h, s, r: _yes(h[:4] == b"\x00MRM", "no MRW header"),
    "x3f": lambda h, s, r: _yes(h[:4] == b"FOVb", "no X3F header"),
    "crw": lambda h, s, r: _yes(h[:2] == b"II" and h[6:14] == b"HEAPCCDR", "no CRW header"),
    "avchd": lambda h, s, r: _yes(h[:4] in (b"HDMV", b"MPLS", b"INDX", b"MOBJ"), "no AVCHD index header"),
}


# zip formats need the extension to know which main part to expect: one sniffer key per extension
for _ext, _ft in list(_BY_EXT.items()):
    if _ft.sniff == "ooxml":
        _SNIFFERS[f"ooxml:{_ext}"] = _zip_sniffer("ooxml", _ext)
        _BY_EXT[_ext] = FileType(ext=_ext, category=_ft.category, mime=_ft.mime, sniff=f"ooxml:{_ext}")
    elif _ft.sniff == "odf":
        _SNIFFERS[f"odf:{_ext}"] = _zip_sniffer("odf", _ext)
        _BY_EXT[_ext] = FileType(ext=_ext, category=_ft.category, mime=_ft.mime, sniff=f"odf:{_ext}")

assert all(ft.sniff in _SNIFFERS for ft in _BY_EXT.values()), "every row has a sniffer"


def needs_range(ft: FileType) -> bool:
    """Whether `check_bytes` for this type reads past the head (zip tables of contents)."""
    return ft.sniff.startswith(("ooxml:", "odf:"))


def table() -> list:
    """The allowlist as rows (category, ext, mime) — for docs and listings."""
    return [(ft.category, ft.ext, ft.mime) for ft in _BY_EXT.values()]
