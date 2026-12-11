"""`content.ipfs_cid` — the bookmark profile's CIDv1 in pure Python (residents R4: the hands recompute the CID of
every copied file and have no kubo). Each CID below is what kubo 0.x gave for the same bytes with
`ipfs add --only-hash --cid-version=1 --raw-leaves --chunker=size-262144` (checked 2026-11-10): the empty file, one
byte, a chunk minus/at/plus one byte, several chunks, and the balanced tree's 174-link boundary (one level → two)."""
from __future__ import annotations

import hashlib
import shutil
import subprocess

import pytest

from mnem_core.ipfs_cid import CHUNK, CidHasher, cid_of_bytes


def _data(n: int) -> bytes:
    return (hashlib.sha256(str(n).encode()).digest() * (n // 32 + 1))[:n]


KUBO = {
    0: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
    1: "bafkreiecktbstkjikd3nkoo5g5xuqfxoe5sfc7nf4arvkffpimywisanpi",
    100: "bafkreiaux3dtkuifnil6dhjn7yiorc6oluyjks4jdzu7mz5mr2vrevmegy",
    CHUNK - 1: "bafkreih2r63ulpoke4gr4bdyhk5pkfetrrmjpyydngrsgblg33axm2nooe",
    CHUNK: "bafkreifwnz5hbvaylm32r4ss3b55dgbj5z3dagvhogbgbqu37ll24f2jzy",
    CHUNK + 1: "bafybeier6m4pnfa732477y3cunw3hv2t6aovokshf4mi5eljspqrdereby",
    3 * CHUNK + 7: "bafybeigiwfmolz3on7tog2z7cbdgi3mfckannx7xlpk3tbshjicofaox2y",
    174 * CHUNK: "bafybeid4l47jbt5tltc6dlk33vpzixevwmts7qsiz3hp4cf4tafnibcgpq",
    174 * CHUNK + 1: "bafybeibq3sjdkl2k5iz5foqv4yb2rceywdvuig25i5uab5skig2z6722li",
    175 * CHUNK + 5: "bafybeian74pztywvf2se5jar3sk7zpwofp2j4ri2dvm4hq4xeyxesnkntu",
}


@pytest.mark.parametrize("n", sorted(KUBO))
def test_THE_CID_IS_KUBOS_FOR_THE_SAME_BYTES(n):
    assert cid_of_bytes(_data(n)) == KUBO[n]


def test_ONE_BYTE_CHANGED_IS_ANOTHER_CID():
    d = bytearray(_data(3 * CHUNK + 7))
    d[CHUNK + 5] ^= 1
    assert cid_of_bytes(bytes(d)) != KUBO[3 * CHUNK + 7]


@pytest.mark.skipif(not shutil.which("ipfs"), reason="kubo is not installed here")
def test_AGAINST_A_LIVE_KUBO_WHEN_ONE_IS_INSTALLED(tmp_path):
    env = {"IPFS_PATH": str(tmp_path / "repo"), "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin"}
    subprocess.run(["ipfs", "init", "--profile=test", "-e"], env=env, capture_output=True, check=True)
    for n in (5, CHUNK * 2 + 3):
        p = tmp_path / f"f{n}"
        p.write_bytes(_data(n) + b"x")
        out = subprocess.run(["ipfs", "add", "--only-hash", "-Q", "--cid-version=1", "--raw-leaves",
                              "--chunker=size-262144", "--", str(p)], env=env, capture_output=True, text=True)
        assert out.stdout.strip() == cid_of_bytes(_data(n) + b"x")


@pytest.mark.parametrize("piece", [1, 1000, CHUNK - 1, CHUNK, CHUNK + 7, 3 * CHUNK])
def test_THE_STREAMING_HASHER_GIVES_THE_SAME_CID_WHATEVER_THE_PIECES(piece):
    for n in (0, CHUNK, 3 * CHUNK + 7):
        h, data = CidHasher(), _data(n)
        for i in range(0, len(data), piece):
            h.update(data[i:i + piece])
        assert h.size == n and h.hexdigest() == KUBO[n]


def test_LEAF_ENTRIES_PER_CHUNK_GIVE_THE_SAME_CID():
    from mnem_core.ipfs_cid import cid_from_entries, leaf_entries
    for n, step in ((175 * CHUNK + 5, 32 * CHUNK), (3 * CHUNK + 7, CHUNK), (CHUNK, CHUNK), (1, CHUNK)):
        data = _data(n)
        entries = b"".join(leaf_entries(data[i:i + step]) for i in range(0, n, step))
        assert cid_from_entries(entries) == KUBO[n]
    with pytest.raises(ValueError):
        cid_from_entries(b"\x00" * 39)
