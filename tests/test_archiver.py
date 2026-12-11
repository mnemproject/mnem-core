"""Slice C4: upload flow. Tested with a REAL content store + REAL crypto + a fake mnembook,
so the round-trip (seal → store → file arikuri → decrypt) is exercised without a chain."""
import pytest

from mnem_core.archiver import Archiver, _context
from mnem_core.crypto import DecryptionError, generate_key, unseal
from mnem_core.store import ContentError, ContentStore, LocalDirBackend


class FakeMnembook:
    def __init__(self):
        self.filed: list[tuple[str, int, object]] = []

    def add_arikuri(self, kuri, channel_id, *, signer):
        self.filed.append((kuri, channel_id, signer))

    def list_arikuris(self, channel_id):
        return sorted(k for k, c, _ in self.filed if c == channel_id)


def archiver(tmp_path) -> Archiver:
    return Archiver(ContentStore(LocalDirBackend(tmp_path)), FakeMnembook())  # blake3 default


def test_upload_seals_stores_and_files_arikuri(tmp_path):
    a = archiver(tmp_path)
    key = generate_key()
    kuri = a.upload(b"my document", 7, key=key, signer="actant")
    # the arikuri filed to the channel is exactly the returned kuri, signed by the actant
    assert a.mnembook.filed == [(kuri, 7, "actant")]
    # what's stored is the SEALED blob (not plaintext), content-addressed by its own hash,
    # and it decrypts back to the original with the key + channel context
    stored = a.store.get(kuri)
    assert stored != b"my document"
    assert unseal(stored, key, context=_context(7)) == b"my document"


def test_uploaded_content_unreadable_without_key(tmp_path):
    a = archiver(tmp_path)
    kuri = a.upload(b"secret", 7, key=generate_key(), signer="x")
    with pytest.raises(DecryptionError):
        unseal(a.store.get(kuri), generate_key(), context=_context(7))  # wrong key


def test_content_bound_to_its_channel(tmp_path):
    a = archiver(tmp_path)
    key = generate_key()
    kuri = a.upload(b"payload", 7, key=key, signer="x")
    with pytest.raises(DecryptionError):
        unseal(a.store.get(kuri), key, context=_context(9))  # right key, wrong channel context


def test_distinct_uploads_distinct_arikuris_even_same_plaintext(tmp_path):
    a = archiver(tmp_path)
    key = generate_key()
    k1 = a.upload(b"same", 7, key=key, signer="x")
    k2 = a.upload(b"same", 7, key=key, signer="x")
    assert k1 != k2  # fresh nonce per seal → distinct ciphertext → distinct kuri/arikuri
    assert a.mnembook.list_arikuris(7) == sorted([k1, k2])


def test_kuri_is_blake3_of_the_sealed_blob(tmp_path):
    blake3 = pytest.importorskip("blake3")
    a = archiver(tmp_path)
    kuri = a.upload(b"x", 7, key=generate_key(), signer="s")
    assert kuri == "blake3://" + blake3.blake3(a.store.get(kuri)).hexdigest()


# ---- C5: retrieve flow ----

def test_retrieve_round_trip(tmp_path):
    a = archiver(tmp_path)
    key = generate_key()
    kuri = a.upload(b"round trip", 7, key=key, signer="actant")
    assert a.retrieve(kuri, 7, key=key) == b"round trip"


def test_retrieve_wrong_key_fails(tmp_path):
    a = archiver(tmp_path)
    kuri = a.upload(b"secret", 7, key=generate_key(), signer="x")
    with pytest.raises(DecryptionError):
        a.retrieve(kuri, 7, key=generate_key())


def test_retrieve_wrong_channel_fails(tmp_path):
    a = archiver(tmp_path)
    key = generate_key()
    kuri = a.upload(b"bound", 7, key=key, signer="x")
    with pytest.raises(DecryptionError):
        a.retrieve(kuri, 9, key=key)  # right key, wrong channel context


def test_retrieve_unknown_kuri_fails(tmp_path):
    a = archiver(tmp_path)
    with pytest.raises(ContentError):
        a.retrieve("blake3://" + "ab" * 32, 7, key=generate_key())


def test_retrieve_from_channel_returns_all_held(tmp_path):
    a = archiver(tmp_path)
    key = generate_key()
    k1 = a.upload(b"doc one", 7, key=key, signer="x")
    k2 = a.upload(b"doc two", 7, key=key, signer="x")
    assert a.retrieve_from_channel(7, key=key) == {k1: b"doc one", k2: b"doc two"}


def test_retrieve_from_channel_skips_unsynced(tmp_path):
    a = archiver(tmp_path)
    key = generate_key()
    k1 = a.upload(b"local", 7, key=key, signer="x")
    a.mnembook.filed.append(("blake3://" + "ff" * 32, 7, "other"))  # filed on-channel but not in this store
    assert list(a.retrieve_from_channel(7, key=key)) == [k1]


def test_eval1_round_trip_file_then_retrieve(tmp_path):
    """Eval-1 in miniature: file a content 'file' to a mnembook, then retrieve it intact."""
    a = archiver(tmp_path)
    key = generate_key()
    original = b"the quick brown fox " * 1000
    kuri = a.upload(original, 42, key=key, signer="actant")
    assert kuri in a.mnembook.list_arikuris(42)                     # on the channel
    assert a.retrieve_from_channel(42, key=key)[kuri] == original   # and back intact
