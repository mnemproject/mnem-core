"""A guaranteed-valid tiny PNG for media-ingest tests — ffprobe reads its dimensions AND ffmpeg can decode
it for a thumbnail (a hand-pasted base64 blob can satisfy the former but not the latter). Pure stdlib."""
import struct
import zlib


def tiny_png(w: int = 2, h: int = 2) -> bytes:
    def chunk(typ: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + typ + data
                + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)         # w×h, 8-bit, truecolor RGB
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))   # filter byte + red pixels per row
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
