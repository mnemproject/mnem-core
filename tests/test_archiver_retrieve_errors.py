"""Archiver.retrieve's two failure modes are DISTINCT + self-diagnosing — the ambiguity cost the ch9
live incident (a 'DecryptionError context mismatch' that was actually an ORPHANED store: blob absent):
  - blob absent           → ContentError("unknown kuri")  — an orphan / store desync (replication), not crypto;
  - present-but-won't-open → DecryptionError naming the channel context — wrong key OR wrong channel."""
import pytest

from mnem_core.archiver import Archiver, _context
from mnem_core.crypto import DecryptionError, generate_key
from mnem_core.store import ContentError, ContentStore, LocalDirBackend


class _NoChain:
    def add_arikuri(self, *a, **k): pass
    def list_arikuris(self, *a, **k): return []


def _archiver(tmp_path):
    return Archiver(ContentStore(LocalDirBackend(tmp_path / "store")), _NoChain())


def test_round_trip_on_the_same_channel(tmp_path):
    a = _archiver(tmp_path)
    kuri = a.archive(b"ch9 content", 9, key=KEY)
    assert a.retrieve(kuri, 9, key=KEY) == b"ch9 content"


def test_absent_blob_is_a_ContentError_not_a_decryption_problem(tmp_path):
    """The ch9 case: the chain attests a kuri but the blob isn't in THIS store — a replication/orphan
    problem, surfaced as `unknown kuri`, NOT a crypto failure."""
    a = _archiver(tmp_path)
    with pytest.raises(ContentError, match="unknown kuri"):
        a.retrieve("blake3://" + "a" * 64, 9, key=KEY)


def test_wrong_channel_context_names_the_channel(tmp_path):
    """Present-but-won't-open under a DIFFERENT channel context → DecryptionError that SAYS which channel
    (mnembook:7) — so 'context mismatch' is self-diagnosing, not a mystery."""
    a = _archiver(tmp_path)
    kuri = a.archive(b"sealed on channel 9", 9, key=KEY)
    with pytest.raises(DecryptionError, match=r"channel 7|mnembook:7"):
        a.retrieve(kuri, 7, key=KEY)


def test_wrong_key_is_a_decryption_error(tmp_path):
    a = _archiver(tmp_path)
    kuri = a.archive(b"x", 9, key=KEY)
    with pytest.raises(DecryptionError):
        a.retrieve(kuri, 9, key=generate_key())


KEY = generate_key()
