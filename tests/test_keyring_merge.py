"""Two processes minting into one keyring file (an arann archive's processor and its toolbox): a merged save
never drops a key the other saved in between, and refuses one book under two keys."""
import os

import pytest

from mnem_core.keyring import KeyRing

A, B, C = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000002", "cccccccc-0000-4000-8000-000000000003"


def test_a_merged_save_keeps_the_other_process_key(tmp_path):
    path = str(tmp_path / "home-keyring.json")
    KeyRing(keys={A: b"\x01" * 32}).save(path)
    proc = KeyRing.load(path)                     # the processor loaded R0 at boot
    tool = KeyRing.load(path)                     # the toolbox loaded R0 for a run
    tool.add(B, b"\x02" * 32) if hasattr(tool, "add") else tool._keys.__setitem__(B, b"\x02" * 32)
    tool.save(path, merge=True)                   # R0 + B
    proc._keys[C] = b"\x03" * 32
    proc.save(path, merge=True)                   # R0 + C, merged: B survives
    disk = KeyRing.load(path)
    assert disk.has(A) and disk.has(B) and disk.has(C)
    assert proc.has(B)                            # and the processor now holds it too


def test_one_book_under_two_keys_is_refused_and_nothing_written(tmp_path):
    path = str(tmp_path / "home-keyring.json")
    KeyRing(keys={A: b"\x01" * 32}).save(path)
    before = open(path).read()
    other = KeyRing(keys={A: b"\x09" * 32})
    with pytest.raises(ValueError, match="different key"):
        other.save(path, merge=True)
    assert open(path).read() == before


def test_a_plain_save_still_writes_exactly_what_it_holds(tmp_path):
    path = str(tmp_path / "home-keyring.json")
    KeyRing(keys={A: b"\x01" * 32, B: b"\x02" * 32}).save(path)
    KeyRing(keys={A: b"\x01" * 32}).save(path)
    assert not KeyRing.load(path).has(B)
    assert os.stat(path).st_mode & 0o077 == 0
