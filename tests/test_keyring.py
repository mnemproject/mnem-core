"""KeyRing — resolve a book's content key by book_uuid. Single-key (a default covers every book, backward
compat) vs per-book (each book its own key; unknown raises, never a silent wrong key). Persists 0600."""
import json
import os
import stat

import pytest

from mnem_core.keyring import KeyRing, atomic_write_bytes, atomic_write_text

K1 = b"1" * 32
K2 = b"2" * 32
KD = b"d" * 32


def test_single_key_ring_resolves_every_book_to_the_default():
    kr = KeyRing.single(KD)
    assert kr.key_for("any-book") == KD and kr.key_for("other") == KD
    assert kr.has("any-book") is True                       # a default covers every book


def test_per_book_ring_resolves_each_book_and_rejects_unknown():
    kr = KeyRing({"bookA": K1, "bookB": K2})
    assert kr.key_for("bookA") == K1 and kr.key_for("bookB") == K2
    assert kr.has("bookA") and not kr.has("bookC")
    with pytest.raises(KeyError):                            # no silent wrong key for an unmapped book
        kr.key_for("bookC")
    assert kr.book_uuids() == ["bookA", "bookB"]


def test_per_book_ring_does_NOT_fall_back_to_default():
    # DROPPED CATCH-ALL: a ring with ANY explicit per-book key is a per-book deployment — a missing book
    # raises, never silently returns the shared default (the ch5-8 incident). The default is honoured ONLY
    # for a pure single-key ring (no explicit keys).
    kr = KeyRing({"bookA": K1}, default=KD)
    assert kr.key_for("bookA") == K1                         # explicit wins
    with pytest.raises(KeyError):
        kr.key_for("bookZ")                                 # NO catch-all: loud, not the default
    assert kr.has("bookA") and not kr.has("bookZ")
    assert KeyRing(default=KD).key_for("bookZ") == KD       # a PURE single-key ring still uses the default


def test_set_adds_a_freshly_minted_book_key():
    kr = KeyRing()
    kr.set("newbook", K2)
    assert kr.key_for("newbook") == K2


def test_save_load_round_trip_is_0600(tmp_path):
    p = str(tmp_path / "deploy" / "mnem-archives-keyring.json")
    KeyRing({"bookA": K1, "bookB": K2}, default=KD).save(p)
    assert oct(stat.S_IMODE(os.stat(p).st_mode)) == "0o600"  # secret material — owner-only
    back = KeyRing.load(p)
    assert back.key_for("bookA") == K1 and back.key_for("bookB") == K2   # explicit keys round-trip
    with pytest.raises(KeyError):                            # per-book ring: the persisted default is NOT a catch-all
        back.key_for("x")


def test_save_refuses_a_generic_filename(tmp_path):
    # THE WRITE-TIME GATE (P1, session-identity plan G1): `keyring.json` is exactly how keys get orphaned —
    # save refuses it at write time. A deployment-led name passes; the migration escape hatch opens the gate.
    kr = KeyRing({"bookA": K1})
    with pytest.raises(ValueError, match="generic"):
        kr.save(str(tmp_path / "keyring.json"))
    assert not (tmp_path / "keyring.json").exists()          # refused BEFORE touching disk
    kr.save(str(tmp_path / "mnem-archives-keyring.json"))    # properly named → saves


def test_save_generic_escape_hatch_for_migration(tmp_path, monkeypatch):
    monkeypatch.setenv("MNEM_ALLOW_GENERIC_KEYNAME", "1")
    p = str(tmp_path / "keyring.json")
    KeyRing({"bookA": K1}).save(p)                           # migration copy, deliberately allowed
    assert KeyRing.load(p).key_for("bookA") == K1


def test_load_stays_name_agnostic_for_legacy_files(tmp_path):
    # only WRITES are gated — a legacy generic-named file (pre-gate) must remain readable so nothing
    # already deployed breaks before ops/migrate-secrets.py (P2) renames it.
    import json
    p = tmp_path / "keyring.json"
    p.write_text(json.dumps({"keys": {"bookA": K1.hex()}, "default": None}))
    assert KeyRing.load(str(p)).key_for("bookA") == K1


def test_load_tolerates_the_flat_collect_keys_format(tmp_path):
    # ops/collect-keys.py --out appends a FLAT {book_uuid: hex} map (no `keys`/`default` envelope);
    # load must accept it so a collected keyring drops straight into MNEM_KEYRING_PATH (the ch15 papercut).
    import json
    p = tmp_path / "flat.json"
    p.write_text(json.dumps({"bookA": K1.hex(), "bookB": K2.hex()}))
    back = KeyRing.load(str(p))
    assert back.key_for("bookA") == K1 and back.key_for("bookB") == K2
    assert back.has("bookA") and not back.has("x")   # flat form has no default → unknown book is a miss


# ── atomicity ────────────────────────────────────────────────────────────────────────────────────────
# The destination must NEVER be left truncated or half-written. `open(path, "w")` truncates in place and
# only then dumps; a Ctrl-C / SIGTERM / OOM / full disk landing in that window destroys the file the
# content keys live in, and a book whose key is gone is unreadable forever. save() writes a temp file
# beside the destination, fsyncs it, and renames — so an interrupted save leaves the OLD keyring whole.

def _ring_path(tmp_path):
    return str(tmp_path / "mnem-archives-keyring.json")


def test_save_leaves_the_original_intact_when_the_write_dies_midway(tmp_path, monkeypatch):
    p = _ring_path(tmp_path)
    KeyRing({"bookA": K1, "bookB": K2}).save(p)               # a good keyring is on disk
    before = open(p, encoding="utf-8").read()

    # the disk fills up exactly as the new copy is being flushed (ENOSPC surfaces at fsync)
    import mnem_core.keyring as kr_mod
    monkeypatch.setattr(kr_mod.os, "fsync", _boom(OSError, "No space left on device"))
    with pytest.raises(OSError):
        KeyRing({"bookA": K1, "bookB": K2, "bookC": KD}).save(p)

    assert open(p, encoding="utf-8").read() == before          # byte-for-byte the PREVIOUS keyring
    reloaded = KeyRing.load(p)                                 # …and still a complete, loadable ring
    assert reloaded.key_for("bookA") == K1 and reloaded.key_for("bookB") == K2
    assert reloaded.book_uuids() == ["bookA", "bookB"]         # the failed save simply did not happen


def test_save_leaves_the_original_intact_when_the_rename_fails(tmp_path, monkeypatch):
    # the other end of the window: the temp file is complete but publishing it fails.
    p = _ring_path(tmp_path)
    KeyRing({"bookA": K1}).save(p)
    before = open(p, encoding="utf-8").read()

    import mnem_core.keyring as kr_mod
    monkeypatch.setattr(kr_mod.os, "replace", _boom(OSError, "rename failed"))
    with pytest.raises(OSError):
        KeyRing({"bookA": K1, "bookB": K2}).save(p)

    assert open(p, encoding="utf-8").read() == before
    assert KeyRing.load(p).key_for("bookA") == K1


def test_a_failed_save_leaves_no_stray_temp_copy_of_the_secret(tmp_path, monkeypatch):
    # a half-written file full of content keys must not linger in the keyring directory.
    p = _ring_path(tmp_path)
    KeyRing({"bookA": K1}).save(p)
    import mnem_core.keyring as kr_mod
    monkeypatch.setattr(kr_mod.os, "replace", _boom(OSError, "rename failed"))
    with pytest.raises(OSError):
        KeyRing({"bookA": K1, "bookB": K2}).save(p)
    assert sorted(os.listdir(tmp_path)) == ["mnem-archives-keyring.json"]


def test_save_replaces_the_destination_instead_of_truncating_it_in_place(tmp_path):
    # the mechanism, not just the outcome: an overwrite arrives as a RENAME of a different file, so the
    # bytes at `p` jump from the whole old keyring to the whole new one with no empty state in between.
    p = _ring_path(tmp_path)
    KeyRing({"bookA": K1}).save(p)
    first_inode = os.stat(p).st_ino
    KeyRing({"bookA": K1, "bookB": K2}).save(p)
    assert os.stat(p).st_ino != first_inode                    # a fresh inode renamed over the old one
    assert KeyRing.load(p).key_for("bookB") == K2              # and the new keyring did land


def test_save_to_a_fresh_path_produces_a_loadable_0600_keyring(tmp_path):
    p = str(tmp_path / "deploy" / "mnem-archives-keyring.json")   # parent does not exist yet
    KeyRing({"bookA": K1}, default=KD, single=True).save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    back = KeyRing.load(p)
    assert back.key_for("bookA") == K1 and back.key_for("anything-else") == KD   # single flag survives


def test_save_tightens_a_loose_mode_and_keeps_a_tighter_one(tmp_path):
    # the rename must not hand the keyring a fresh, looser mode. `mode` is a ceiling, never a floor.
    loose = _ring_path(tmp_path)
    KeyRing({"bookA": K1}).save(loose)
    os.chmod(loose, 0o644)                                     # somebody loosened it
    KeyRing({"bookA": K1, "bookB": K2}).save(loose)
    assert stat.S_IMODE(os.stat(loose).st_mode) == 0o600       # …tightened back on the next save

    tight = str(tmp_path / "sub" / "mnem-archives-keyring.json")
    KeyRing({"bookA": K1}).save(tight)
    os.chmod(tight, 0o400)                                     # an operator deliberately went tighter
    KeyRing({"bookA": K1, "bookB": K2}).save(tight)
    assert stat.S_IMODE(os.stat(tight).st_mode) == 0o400       # …and that is preserved, not widened
    assert KeyRing.load(tight).key_for("bookB") == K2          # a read-only destination still updates


@pytest.mark.parametrize("unreadable", [0o200, 0o000])
def test_save_always_leaves_the_owner_able_to_READ_the_keyring(tmp_path, unreadable):
    # OWNER-READ IS A FLOOR, not a ceiling. A keyring the owner cannot open is a lost book by another
    # route — and `Stack.save_keyring`'s verify reloads what it just wrote, so an unreadable destination
    # would make every save raise on a key that DID persist, with no retry that could ever succeed.
    p = _ring_path(tmp_path)
    KeyRing({"bookA": K1}).save(p)
    os.chmod(p, unreadable)
    KeyRing({"bookA": K1, "bookB": K2}).save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) & 0o400            # readable again…
    assert stat.S_IMODE(os.stat(p).st_mode) & 0o077 == 0       # …and still nothing for group/world
    assert KeyRing.load(p).key_for("bookB") == K2


def test_save_through_a_DANGLING_symlink_fails_loudly(tmp_path):
    # a symlinked backup whose volume is unmounted must FAIL, not quietly create the target tree on the
    # boot disk — that "backup" would be shadowed the moment the real volume mounts.
    link = tmp_path / "mnem-archives-keyring.json"
    link.symlink_to(tmp_path / "unmounted" / "mnem-archives-keyring.json")
    with pytest.raises(OSError):
        KeyRing({"bookA": K1}).save(str(link))
    assert not (tmp_path / "unmounted").exists()               # nothing fabricated where the target was


def test_save_through_a_dangling_INTERMEDIATE_symlink_fails_loudly(tmp_path):
    # the real unmounted-volume shape: not the leaf but an INTERMEDIATE component is the dangling link
    # (`<base>/mnem-vault -> <base>/Volumes/HDD/mnem-vault`, the external drive absent). realpath resolves
    # straight through it, so a naive makedirs(realpath_parent) would build a whole SHADOW tree on the boot
    # disk and report success — a key-durability lie that vanishes behind the real mount. It must fail
    # exactly as the leaf case does (this was #402's known hole; closed here too).
    vault_link = tmp_path / "mnem-vault"
    vault_link.symlink_to(tmp_path / "Volumes" / "HDD" / "mnem-vault")   # target root absent → dangling
    dest = vault_link / "custodian" / "dep" / "mnem-archives-keyring.json"
    with pytest.raises(FileNotFoundError):
        KeyRing({"bookA": K1}).save(str(dest))
    assert not (tmp_path / "Volumes").exists()                 # NO shadow tree materialised anywhere


def test_atomic_write_bytes_make_parents_false_errors_on_a_missing_parent(tmp_path):
    # ops/collect-keys.py --out passes make_parents=False so an explicit --out under a directory that does
    # not exist FAILS loudly (as the old open(out, "w") did), rather than silently mkdir'ing the tree.
    missing = tmp_path / "does-not-exist" / "loops-keyring.json"
    with pytest.raises(FileNotFoundError):
        atomic_write_bytes(str(missing), b"{}", make_parents=False)
    assert not (tmp_path / "does-not-exist").exists()          # the tree was NOT created
    made = tmp_path / "fresh-dir" / "loops-keyring.json"       # the default still creates the tree
    atomic_write_bytes(str(made), b"{}")
    assert made.exists()


def test_save_sweeps_a_stale_temp_but_spares_a_fresh_one(tmp_path):
    # a SIGKILL between mkstemp and os.replace strands a complete 0600 temp copy of the secret. The next
    # save sweeps the distinctively-prefixed temps older than an hour, but must NOT touch one a concurrent
    # in-flight save just created (seconds old).
    import time
    from mnem_core.keyring import ATOMIC_TMP_PREFIX
    stale = tmp_path / (ATOMIC_TMP_PREFIX + "mnem-archives-keyring.json.dead.tmp")
    fresh = tmp_path / (ATOMIC_TMP_PREFIX + "mnem-archives-keyring.json.live.tmp")
    stale.write_text("stranded-secret"); os.chmod(stale, 0o600)
    fresh.write_text("in-flight"); os.chmod(fresh, 0o600)
    old = time.time() - 7200
    os.utime(str(stale), (old, old))                           # backdate the stranded one two hours

    KeyRing({"bookA": K1}).save(_ring_path(tmp_path))
    assert not stale.exists()                                  # the dead writer's temp is reaped
    assert fresh.exists()                                      # the live writer's temp is left alone


def test_save_writes_through_a_symlink(tmp_path):
    # a vault copy is sometimes a symlink; replacing the LINK instead of its target would silently
    # detach the keyring from where everything else looks for it.
    real = tmp_path / "real" / "mnem-archives-keyring.json"
    real.parent.mkdir()
    link = tmp_path / "mnem-archives-keyring.json"
    KeyRing({"bookA": K1}).save(str(real))
    link.symlink_to(real)
    KeyRing({"bookA": K1, "bookB": K2}).save(str(link))
    assert link.is_symlink()                                   # still a link…
    assert KeyRing.load(str(real)).key_for("bookB") == K2      # …and the target got the new keys


def test_atomic_write_text_keeps_the_flat_collect_keys_format_loadable(tmp_path):
    # ops/collect-keys.py --out writes the FLAT {book_uuid: hex} map through the same helper; atomicity
    # is format-agnostic, so a collected keyring still drops straight into MNEM_KEYRING_PATH.
    p = str(tmp_path / "loops-keyring.json")
    atomic_write_text(p, json.dumps({"bookA": K1.hex()}, indent=1))
    atomic_write_text(p, json.dumps({"bookA": K1.hex(), "bookB": K2.hex()}, indent=1))   # append a key
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    back = KeyRing.load(p)
    assert back.key_for("bookA") == K1 and back.key_for("bookB") == K2


def test_the_tree_is_owner_only_whichever_writer_creates_it_first(tmp_path):
    # The directories are the helper's OWN invariant, not a caller convention. `vault.deposit` holds
    # umask(0o077) itself, but `save_keyring(vault=...)` reaches a vault path through `KeyRing.save`,
    # which does not — so under the usual umask 022 the tree took the mode of whoever got there first
    # (0700 or 0755, depending). A world-listable `<who>/<deployment>/` publishes which principals hold
    # keys for which books. Now both writers produce 0700.
    old = os.umask(0o022)                                      # the ordinary operator umask
    try:
        p = str(tmp_path / "custodian" / "mnem-archives" / "mnem-archives-keyring.json")
        KeyRing({"bookA": K1}).save(p)
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
        for d in (os.path.dirname(p), os.path.dirname(os.path.dirname(p))):
            assert stat.S_IMODE(os.stat(d).st_mode) == 0o700, d
    finally:
        os.umask(old)


def test_atomic_write_bytes_round_trips_material_that_is_not_utf_8(tmp_path):
    # the primitive under `atomic_write_text` is BYTES — the raw key material `vault.deposit` persists is
    # not text and must not be forced through an encoder.
    p = str(tmp_path / "mnem-archives-identity-key.hex")
    raw = bytes(range(256))                                    # every byte, including invalid utf-8
    atomic_write_bytes(p, raw)
    assert open(p, "rb").read() == raw
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    atomic_write_bytes(p, b"")                                 # an empty write is still a WHOLE write
    assert open(p, "rb").read() == b""


def test_atomic_write_text_is_the_utf_8_wrapper(tmp_path):
    p = str(tmp_path / "mnem-archives-keyring.json")
    atomic_write_text(p, "kālī — ✓")
    assert open(p, "rb").read() == "kālī — ✓".encode("utf-8")


def _boom(exc, msg):
    def _raise(*a, **k):
        raise exc(msg)
    return _raise
