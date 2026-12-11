"""The IPFS CIDv1 of a file's bytes under the bookmark profile — in pure Python, no kubo.

The reading room fingerprints every bookmark file with kubo (`ipfs add --only-hash --cid-version=1 --raw-leaves
--chunker=size-262144`, readingroom/bookmark.py `CID_PROFILE`). The concierge service must RECOMPUTE that CID from
the bytes a room sends (residents R4: a copy whose bytes do not hash to the CID it names is refused), and the
concierge service's
image carries no kubo. So the same DAG is built here:

  - the bytes are cut into 262144-byte chunks; each chunk is a RAW block (codec 0x55), CIDv1 sha2-256;
  - one chunk (or none): the file's CID IS that raw block's CID (`bafkrei…`);
  - more: a balanced UnixFS tree of dag-pb nodes (codec 0x70), at most 174 links per node, each node a UnixFS
    `File` with `filesize` and one `blocksizes` entry per child, each link `{Hash, Name: "", Tsize}` (Tsize: the
    child's whole encoded subtree); the root's CID (`bafybei…`).

Checked against kubo byte for byte (tests/test_ipfs_cid.py pins CIDs kubo produced for the edge sizes). Only this
one profile is supported: a CID made any other way does not match, which is the refusal the caller wants.
"""
from __future__ import annotations

import base64
import hashlib

CHUNK = 262144
MAX_LINKS = 174
_RAW, _DAG_PB, _SHA2_256 = 0x55, 0x70, 0x12


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _field(num: int, wire: int) -> bytes:
    return _varint((num << 3) | wire)


def _bytes_field(num: int, data: bytes) -> bytes:
    return _field(num, 2) + _varint(len(data)) + data


def _cid_bytes(codec: int, block: bytes) -> bytes:
    digest = hashlib.sha256(block).digest()
    return _varint(1) + _varint(codec) + _varint(_SHA2_256) + _varint(len(digest)) + digest


def _b32(cid: bytes) -> str:
    return "b" + base64.b32encode(cid).decode("ascii").lower().rstrip("=")


def _node(children: list) -> tuple:
    """children: [(cid_bytes, tsize, filesize)] → (cid_bytes, tsize, filesize) of a dag-pb UnixFS File node."""
    filesize = sum(c[2] for c in children)
    unixfs = _field(1, 0) + _varint(2) + _field(3, 0) + _varint(filesize)
    for c in children:
        unixfs += _field(4, 0) + _varint(c[2])
    links = b""
    for cid, tsize, _ in children:
        link = _bytes_field(1, cid) + _bytes_field(2, b"") + _field(3, 0) + _varint(tsize)
        links += _bytes_field(2, link)
    block = links + _bytes_field(1, unixfs)
    return _cid_bytes(_DAG_PB, block), len(block) + sum(c[1] for c in children), filesize


class CidHasher:
    """The same CID, fed in pieces of any size: only the 256 KiB being filled and one ~40-byte leaf entry per chunk
    are held, so a multi-GB file is fingerprinted while it streams (never whole in memory)."""

    def __init__(self):
        self._buf = bytearray()
        self._leaves: list = []
        self.size = 0

    def update(self, data: bytes) -> None:
        self._buf += data
        self.size += len(data)
        while len(self._buf) >= CHUNK:
            block = bytes(self._buf[:CHUNK])
            del self._buf[:CHUNK]
            self._leaves.append((_cid_bytes(_RAW, block), CHUNK, CHUNK))

    def hexdigest(self) -> str:
        leaves = list(self._leaves)
        if self._buf or not leaves:
            leaves.append((_cid_bytes(_RAW, bytes(self._buf)), len(self._buf), len(self._buf)))
        return _from_leaves(leaves)


def cid_of_bytes(data: bytes) -> str:
    """The CIDv1 (base32) kubo gives `data` under the bookmark profile."""
    h = CidHasher()
    h.update(bytes(data))
    return h.hexdigest()


def _from_leaves(leaves: list) -> str:
    if len(leaves) == 1:
        return _b32(leaves[0][0])
    # balanced: the smallest depth whose capacity holds every leaf, each subtree filled left to right
    depth, cap = 1, MAX_LINKS
    while cap < len(leaves):
        depth, cap = depth + 1, cap * MAX_LINKS

    def build(items: list, d: int) -> tuple:
        if d == 1:
            return _node(items)
        span = MAX_LINKS ** (d - 1)
        return _node([build(items[i:i + span], d - 1) for i in range(0, len(items), span)])
    return _b32(build(leaves, depth)[0])


# ---- leaf entries: a file fingerprinted chunk by chunk, as the chunks arrive --------------------------------------
_ENTRY = 36 + 4                                       # a raw-leaf CID's bytes (36) + the leaf's length (4, big-endian)


def leaf_entries(data: bytes) -> bytes:
    """The leaves of `data` (which must start on a 256 KiB boundary of its file) as packed entries — a chunk's share
    of the file's CID, computed once when the chunk arrives. Every chunk but a file's last must be a whole number of
    leaves (`len(data) % CHUNK == 0`), or the leaves would not line up with kubo's."""
    out = bytearray()
    for i in range(0, len(data), CHUNK):
        block = data[i:i + CHUNK]
        cid = _cid_bytes(_RAW, block)
        assert len(cid) == 36
        out += cid + len(block).to_bytes(4, "big")
    return bytes(out)


def cid_from_entries(entries: bytes) -> str:
    """The file's CID from its chunks' leaf entries, in order — no byte of the file read again."""
    if not entries or len(entries) % _ENTRY:
        raise ValueError("leaf entries are whole 40-byte records")
    leaves = []
    for i in range(0, len(entries), _ENTRY):
        n = int.from_bytes(entries[i + 36:i + 40], "big")
        leaves.append((bytes(entries[i:i + 36]), n, n))
    return _from_leaves(leaves)
