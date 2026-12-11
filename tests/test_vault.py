"""vault — one resolved, relocatable, structured home for every persisted key."""
from __future__ import annotations

import os
import stat

import pytest

from mnem_core import vault
from mnem_core.artifact_naming import is_generic_artifact_name


@pytest.fixture
def vault_home(tmp_path, monkeypatch):
    """Point the vault at a throwaway dir via the ONE env var; return its root."""
    root = tmp_path / "mnem"
    monkeypatch.setenv(vault.VAULT_ENV, str(root))
    return root


def test_root_defaults_to_home_mnem(monkeypatch):
    monkeypatch.delenv(vault.VAULT_ENV, raising=False)
    assert vault.vault_root() == os.path.abspath(os.path.expanduser("~/mnem"))


def test_root_follows_env_one_place(vault_home):
    assert vault.vault_root() == str(vault_home)


def test_root_expands_user_and_vars(monkeypatch, tmp_path):
    monkeypatch.setenv("SOME_BASE", str(tmp_path))
    monkeypatch.setenv(vault.VAULT_ENV, "$SOME_BASE/keys")
    assert vault.vault_root() == str(tmp_path / "keys")


def test_path_structure_who_then_deployment_then_named_file(vault_home):
    p = vault.vault_path(who="custodian", deployment="mnem-archives", purpose="content-key",
                         channel=15, book_uuid="d76585ea-208b-5217-94ad-6314b1b47058", ext="hex")
    assert p == str(vault_home / "custodian" / "mnem-archives"
                    / "mnem-archives-ch15-d76585ea-content-key.hex")
    # the FILENAME is self-identifying even lifted out of the tree
    assert not is_generic_artifact_name(os.path.basename(p))


def test_who_nests_slash_segments(vault_home):
    p = vault.vault_path(who="agent/5F1mrdVabc", deployment="loops", purpose="runtime-key", ext="key")
    assert p == str(vault_home / "agent" / "5f1mrdvabc" / "loops" / "loops-runtime-key.key")


def test_who_rejects_path_escape(vault_home):
    # `..` segments are dropped, never allowed to climb out of the vault
    p = vault.vault_path(who="../../etc", deployment="dep", purpose="content-key")
    assert p == str(vault_home / "etc" / "dep" / "dep-content-key.json")


def test_who_required(vault_home):
    with pytest.raises(ValueError):
        vault.vault_path(who="   ", deployment="dep", purpose="content-key")


# ── identity scoping ─────────────────────────────────────────────────────────────────────────────────
# `identity=` is what lets a SECOND seat exist on one archive. The compatibility half matters as much as
# the feature half: keys deposited before `identity` existed must not move, so `identity=None` has to be
# the pre-change path BYTE FOR BYTE — hence the literal expectations below rather than a recomputation
# (a recomputed expectation would move in lockstep with any drift and assert nothing).

@pytest.mark.parametrize("kwargs,expected", [
    (dict(who="custodian", deployment="mnem-archives", purpose="content-key", channel=15,
          book_uuid="d76585ea-208b-5217-94ad-6314b1b47058", ext="hex"),
     ("custodian", "mnem-archives", "mnem-archives-ch15-d76585ea-content-key.hex")),
    (dict(who="joiner", deployment="dep-a", purpose="join-keys", ext="json"),
     ("joiner", "dep-a", "dep-a-join-keys.json")),
    (dict(who="operator", deployment="mnem-archives", purpose="keyring", ext="json"),
     ("operator", "mnem-archives", "mnem-archives-keyring.json")),
    (dict(who="agent/5F1mrdVabc", deployment="loops", purpose="runtime-key", ext="key"),
     ("agent/5f1mrdvabc", "loops", "loops-runtime-key.key")),
])
def test_identity_none_is_the_pre_change_path_exactly(vault_home, kwargs, expected):
    who, dep, fname = expected
    want = str(vault_home.joinpath(*who.split("/"), dep, fname))
    assert vault.vault_path(**kwargs) == want                  # the default
    assert vault.vault_path(identity=None, **kwargs) == want   # and saying so explicitly


def test_identity_inserts_one_component_above_the_same_filename(vault_home):
    flat = vault.vault_path(who="joiner", deployment="dep-a", purpose="join-keys", ext="json")
    scoped = vault.vault_path(who="joiner", deployment="dep-a", purpose="join-keys", ext="json",
                              identity="alice--5grwvaef")
    assert scoped == str(vault_home / "joiner" / "dep-a" / "alice--5grwvaef" / "dep-a-join-keys.json")
    assert os.path.dirname(os.path.dirname(scoped)) == os.path.dirname(flat)
    assert os.path.basename(scoped) == os.path.basename(flat)  # the filename stays self-identifying


def test_two_identities_on_one_archive_do_not_collide(vault_home):
    # the whole point: archive-keyed, these two were ONE path and the second mint hit VaultCollision.
    a = vault.deposit('{"k": "a"}', who="joiner", deployment="dep-a", purpose="join-keys",
                      identity="alice--5grwvaef")
    b = vault.deposit('{"k": "b"}', who="joiner", deployment="dep-a", purpose="join-keys",
                      identity="alice--5fhneaef")
    assert a != b
    assert open(a).read() == '{"k": "a"}' and open(b).read() == '{"k": "b"}'


def test_identity_component_is_identity_dirname_verbatim(vault_home):
    # THE correspondence: the key vault and the operator vault must name one seat identically, or "look in
    # the other tree" stops working. `_slug` collapses the `--` run, so a re-slugged component would be
    # `alice-5grwvaef` here and `alice--5grwvaef` there — the same seat under two names.
    from mnem_core.operator_vault import identity_dirname
    ident = identity_dirname("Alice", "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY")
    assert ident == "alice--5grwvaef"
    p = vault.vault_path(who="joiner", deployment="dep-a", purpose="join-keys", identity=ident)
    assert os.path.basename(os.path.dirname(p)) == ident


@pytest.mark.parametrize("bad", ["", "   ", "///", "..", "../other", ".hidden", "a\x00b"])
def test_identity_refuses_an_unusable_component(vault_home, bad):
    # gated, never sanitized: a traversal must not be quietly rewritten into a neighbouring seat's dir
    with pytest.raises(ValueError):
        vault.vault_path(who="joiner", deployment="dep-a", purpose="join-keys", identity=bad)


def test_deposit_file_honours_identity(vault_home, tmp_path):
    src = tmp_path / "some-keyring.json"
    src.write_text('{"keys": {}}')
    p = vault.deposit_file(str(src), who="operator", deployment="mnem-archives", purpose="keyring",
                           identity="second--5fhneaef")
    assert p == str(vault_home / "operator" / "mnem-archives" / "second--5fhneaef"
                    / "mnem-archives-keyring.json")


def test_vault_dir_identity_is_under_the_flat_dir(vault_home):
    assert vault.vault_dir("joiner", "dep-a") == str(vault_home / "joiner" / "dep-a")
    assert vault.vault_dir("joiner", "dep-a", "x--5grwvaef") == str(
        vault_home / "joiner" / "dep-a" / "x--5grwvaef")


def test_deposit_writes_0600_bytes(vault_home):
    p = vault.deposit(b"\x00\x01secret", who="custodian", deployment="mnem-archives",
                      purpose="content-key", channel=3, book_uuid="abcd1234-x", ext="hex")
    assert os.path.isfile(p)
    with open(p, "rb") as f:
        assert f.read() == b"\x00\x01secret"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_deposit_accepts_str(vault_home):
    p = vault.deposit("hexbytes", who="sudo", deployment="dep", purpose="runtime-key", ext="key")
    with open(p, "rb") as f:
        assert f.read() == b"hexbytes"


def test_deposit_file_copies_preserving_ext(vault_home, tmp_path):
    src = tmp_path / "some-keyring.json"
    src.write_text('{"keys": {}}')
    p = vault.deposit_file(str(src), who="operator", deployment="mnem-archives", purpose="keyring")
    assert p.endswith("mnem-archives-keyring.json")
    with open(p) as f:
        assert f.read() == '{"keys": {}}'
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_deposit_file_missing_raises(vault_home):
    with pytest.raises(FileNotFoundError):
        vault.deposit_file("/no/such/key.json", who="operator", deployment="dep", purpose="keyring")


def test_list_vault_enumerates(vault_home):
    vault.deposit(b"a", who="custodian", deployment="dep", purpose="content-key", book_uuid="b1", ext="hex")
    vault.deposit(b"b", who="sudo", deployment="dep", purpose="runtime-key", ext="key")
    got = vault.list_vault()
    assert len(got) == 2
    assert all(os.path.isabs(p) for p in got)
    assert got == sorted(got)


def test_list_vault_empty_when_absent(tmp_path, monkeypatch):
    monkeypatch.setenv(vault.VAULT_ENV, str(tmp_path / "nope"))
    assert vault.list_vault() == []


def test_migrate_copies_tree_preserving_relative_paths(vault_home, tmp_path):
    vault.deposit(b"k1", who="custodian", deployment="dep", purpose="content-key", book_uuid="b1", ext="hex")
    vault.deposit(b"k2", who="agent/x", deployment="dep", purpose="runtime-key", ext="key")
    new_root = tmp_path / "external-hdd" / "mnem"
    moved = vault.migrate_vault(str(new_root))
    assert len(moved) == 2
    # every file now exists under new_root at the same relative path, and originals are kept (copy)
    for src, dest in moved:
        assert os.path.isfile(src) and os.path.isfile(dest)
        assert os.path.relpath(dest, str(new_root)) == os.path.relpath(src, str(vault_home))
        assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600


def test_migrate_move_removes_originals(vault_home, tmp_path):
    src_path = vault.deposit(b"k", who="custodian", deployment="dep", purpose="content-key",
                             book_uuid="b1", ext="hex")
    new_root = tmp_path / "hdd"
    moved = vault.migrate_vault(str(new_root), move=True)
    assert not os.path.exists(src_path)
    assert os.path.isfile(moved[0][1])


def test_migrate_onto_self_refused(vault_home):
    with pytest.raises(ValueError):
        vault.migrate_vault(str(vault_home))


def test_deposit_identical_bytes_is_a_noop(vault_home):
    p1 = vault.deposit('{"k": 1}', who="joiner", deployment="dep-a", purpose="join-keys")
    p2 = vault.deposit('{"k": 1}', who="joiner", deployment="dep-a", purpose="join-keys")
    assert p1 == p2 and open(p1).read() == '{"k": 1}'


def test_deposit_refuses_to_clobber_a_different_secret(vault_home):
    # the 2026-07-20 near-miss: a SECOND identity minted against the same deployment lands on the SAME
    # deployment-keyed vault path — create-only by default, never a silent replace of a custody home.
    p1 = vault.deposit('{"k": 1}', who="joiner", deployment="dep-a", purpose="join-keys")
    with pytest.raises(vault.VaultCollision):
        vault.deposit('{"k": 2}', who="joiner", deployment="dep-a", purpose="join-keys")
    assert open(p1).read() == '{"k": 1}'                       # the first custody copy survives


def test_deposit_overwrite_true_is_the_deliberate_supersede(vault_home):
    vault.deposit('{"k": 1}', who="joiner", deployment="dep-a", purpose="join-keys")
    p = vault.deposit('{"k": 2}', who="joiner", deployment="dep-a", purpose="join-keys", overwrite=True)
    assert open(p).read() == '{"k": 2}'


# ── atomicity ────────────────────────────────────────────────────────────────────────────────────────
# A deposited secret must NEVER be left truncated or half-written. `open(path, "wb")` truncates in place
# and only then writes; a Ctrl-C / SIGTERM / OOM / full disk landing in that window shortens the file to
# nothing. The vault copy is one of the ≥2 homes a key has, so quietly emptying one retires a custody
# copy with no error anywhere. `_write_0600` writes a temp file beside the destination, fsyncs it, and
# renames — an interrupted deposit leaves whatever was there whole. Same guarantee as `KeyRing.save`.

def _dying(monkeypatch, fn, msg):
    """Make `os.<fn>` raise for the duration of the block — a full disk / a failed rename mid-deposit.

    SCOPED via `monkeypatch.context()`, never `monkeypatch.undo()`: the `vault_home` fixture points
    MNEM_VAULT at tmp_path through the SAME monkeypatch instance, so a bare `undo()` un-points the vault
    too and the rest of the test writes into the operator's REAL `~/mnem`.
    """
    import contextlib
    import mnem_core.keyring as kr_mod

    @contextlib.contextmanager
    def _ctx():
        with monkeypatch.context() as m:
            def _raise(*a, **k):
                raise OSError(msg)
            m.setattr(kr_mod.os, fn, _raise)
            yield
    return _ctx()


def _deposited(vault_home, payload=b"\x00\x01first-secret"):
    """A key already in the vault; returns its path (bytes, so this covers the non-utf-8 case too)."""
    return vault.deposit(payload, who="custodian", deployment="dep-a", purpose="identity-key",
                         book_uuid="b1", ext="hex")


def _redeposit(payload, *, overwrite=True):
    return vault.deposit(payload, who="custodian", deployment="dep-a", purpose="identity-key",
                         book_uuid="b1", ext="hex", overwrite=overwrite)


def test_deposit_leaves_the_original_intact_when_the_write_dies_midway(vault_home, monkeypatch):
    p = _deposited(vault_home)
    before = open(p, "rb").read()

    # the disk fills up exactly as the superseding copy is flushed (ENOSPC surfaces at fsync)
    with _dying(monkeypatch, "fsync", "No space left on device"):
        with pytest.raises(OSError):
            _redeposit(b"\x02\x03second-secret")

    assert open(p, "rb").read() == before          # byte-for-byte the custody copy that was there
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_deposit_leaves_the_original_intact_when_the_rename_fails(vault_home, monkeypatch):
    # the other end of the window: the temp file is complete but publishing it fails.
    p = _deposited(vault_home)
    before = open(p, "rb").read()

    with _dying(monkeypatch, "replace", "rename failed"):
        with pytest.raises(OSError):
            _redeposit(b"\x02\x03second-secret")

    assert open(p, "rb").read() == before


def test_a_failed_deposit_leaves_no_stray_temp_copy_of_the_secret(vault_home, monkeypatch):
    # a half-written file full of key material must not linger in the vault — `list_vault` is the
    # discovery surface, and a `.tmp` beside a key reads as a second, unexplained custody copy.
    p = _deposited(vault_home)
    with _dying(monkeypatch, "replace", "rename failed"):
        with pytest.raises(OSError):
            _redeposit(b"\x02\x03second-secret")

    assert vault.list_vault() == [p]                                       # exactly the one key
    assert [f for f in os.listdir(os.path.dirname(p)) if f.endswith(".tmp")] == []


def test_deposit_replaces_the_destination_instead_of_truncating_it_in_place(vault_home):
    # the mechanism, not just the outcome: a supersede arrives as a RENAME of a different file, so the
    # bytes at `p` jump from the whole old secret to the whole new one with no empty state in between.
    p = _deposited(vault_home)
    first_inode = os.stat(p).st_ino
    assert _redeposit(b"\x02\x03second-secret") == p
    assert os.stat(p).st_ino != first_inode
    assert open(p, "rb").read() == b"\x02\x03second-secret"


def test_an_interrupted_supersede_keeps_the_collision_semantics(vault_home, monkeypatch):
    # the create-only gate reads the bytes AT the path, so it must still see the original after a failed
    # supersede: re-depositing the original is a no-op, and a different payload still raises.
    p = _deposited(vault_home, b"\x00\x01first-secret")
    with _dying(monkeypatch, "fsync", "No space left on device"):
        with pytest.raises(OSError):
            _redeposit(b"\x02\x03second-secret")

    assert _redeposit(b"\x00\x01first-secret", overwrite=False) == p       # identical → benign no-op
    with pytest.raises(vault.VaultCollision):
        _redeposit(b"\x02\x03second-secret", overwrite=False)              # still create-only
    assert open(p, "rb").read() == b"\x00\x01first-secret"


def test_deposit_creates_the_vault_tree_owner_only(vault_home):
    # the umask the atomic helper is wrapped in: publishing by rename must not hand the vault a tree
    # anyone can list. A 0755 `custodian/<deployment>/` leaks which books exist and who holds them.
    p = vault.deposit(b"k", who="agent/5F1mrdVabc", deployment="dep-a", purpose="runtime-key", ext="key")
    d = os.path.dirname(p)
    while os.path.realpath(d) != os.path.realpath(str(vault_home)):        # every level, up to the root
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o700, d
        d = os.path.dirname(d)
    assert stat.S_IMODE(os.stat(str(vault_home)).st_mode) == 0o700


def test_deposit_through_a_symlinked_vault_root_stays_on_the_unresolved_path(tmp_path, monkeypatch):
    # `$MNEM_VAULT` pointing at a symlink is the external-HDD shape. The atomic helper resolves the
    # REALPATH internally (the temp file has to be on the target's filesystem for the rename to be
    # atomic), but every path the vault HANDS BACK must stay in the operator's terms — `vault_path`,
    # `deposit` and `list_vault` all use abspath, so a realpath leaking out would make them disagree.
    real = tmp_path / "real-vault"
    real.mkdir(mode=0o700)
    link = tmp_path / "mnem"
    link.symlink_to(real)
    monkeypatch.setenv(vault.VAULT_ENV, str(link))

    p = vault.deposit(b"\x00k", who="custodian", deployment="dep-a", purpose="identity-key",
                      book_uuid="b1", ext="hex")
    assert p == vault.vault_path(who="custodian", deployment="dep-a", purpose="identity-key",
                                 book_uuid="b1", ext="hex")
    assert p.startswith(str(link)) and os.path.isfile(p)       # the link's terms, and it really is there
    assert vault.list_vault() == [p]                           # discovery agrees with what deposit said
    assert open(p, "rb").read() == b"\x00k"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(p)).st_mode) == 0o700    # tree still owner-only
    assert (real / "custodian" / "dep-a" / "dep-a-b1-identity-key.hex").is_file()   # landed on the target


def test_deposit_tightens_a_loose_mode_and_keeps_a_tighter_one(vault_home):
    # `mode` is a ceiling, never a floor — the rename must not hand a deposited secret a looser mode.
    p = _deposited(vault_home)
    os.chmod(p, 0o644)                                                     # somebody loosened it
    _redeposit(b"\x02\x03second-secret")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600                       # tightened back

    os.chmod(p, 0o400)                                                     # deliberately tighter
    _redeposit(b"\x04\x05third-secret")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o400                       # …preserved, not widened
    assert open(p, "rb").read() == b"\x04\x05third-secret"                 # read-only dest still updates


@pytest.mark.parametrize("unreadable", [0o200, 0o000])
def test_deposit_always_leaves_the_owner_able_to_READ_the_secret(vault_home, unreadable):
    # OWNER-READ IS A FLOOR. A deposited key the owner cannot open is a lost key by another route — and
    # the collision gate reads the destination, so an unreadable copy would make every later deposit
    # raise instead of comparing bytes.
    p = _deposited(vault_home)
    os.chmod(p, unreadable)
    _redeposit(b"\x02\x03second-secret")
    assert stat.S_IMODE(os.stat(p).st_mode) & 0o400                        # readable again…
    assert stat.S_IMODE(os.stat(p).st_mode) & 0o077 == 0                   # …nothing for group/world
    assert open(p, "rb").read() == b"\x02\x03second-secret"


def test_migrate_leaves_an_existing_destination_intact_when_the_write_dies(vault_home, tmp_path,
                                                                           monkeypatch):
    # re-running a migrate overwrites destinations; interrupted, it must not empty the copy on the HDD.
    _deposited(vault_home)
    new_root = tmp_path / "external-hdd" / "mnem"
    dest = vault.migrate_vault(str(new_root))[0][1]
    before = open(dest, "rb").read()

    with _dying(monkeypatch, "fsync", "No space left on device"):
        with pytest.raises(OSError):
            vault.migrate_vault(str(new_root))

    assert open(dest, "rb").read() == before
    assert [f for f in os.listdir(os.path.dirname(dest)) if f.endswith(".tmp")] == []


def test_deposit_through_a_dangling_INTERMEDIATE_symlinked_vault_root_fails_loudly(tmp_path, monkeypatch):
    # `$MNEM_VAULT` points at a symlink whose target volume is UNMOUNTED (the external HDD is absent), so
    # an INTERMEDIATE component of every deposit path dangles. The deposit must FAIL, not resolve through
    # and rebuild the vault as a shadow tree on the boot disk — that "custody copy" would vanish the instant
    # the real drive mounts. Regression vs main; guards both `_write_0600`'s unresolved makedirs and the
    # helper's.
    link = tmp_path / "mnem"
    link.symlink_to(tmp_path / "Volumes" / "HDD" / "mnem")     # target root absent → dangling
    monkeypatch.setenv(vault.VAULT_ENV, str(link))
    with pytest.raises(FileNotFoundError):
        vault.deposit(b"\x00k", who="custodian", deployment="dep-a", purpose="identity-key",
                      book_uuid="b1", ext="hex")
    assert not (tmp_path / "Volumes").exists()                 # NO shadow tree materialised on the boot disk


def test_a_stranded_temp_is_invisible_to_list_vault_and_not_migrated(vault_home, tmp_path):
    # a SIGKILL between mkstemp and os.replace strands a complete 0600 temp copy of a secret beside its
    # destination. It carries ATOMIC_TMP_PREFIX, so list_vault (and migrate_vault, which enumerates through
    # it) skips it: it is neither reported as a deposit nor copied to the external drive.
    from mnem_core.keyring import ATOMIC_TMP_PREFIX
    p = _deposited(vault_home)                                             # one real key in the vault
    stray = os.path.join(os.path.dirname(p),
                         ATOMIC_TMP_PREFIX + "dep-a-b1-identity-key.hex.deadbeef.tmp")
    with open(stray, "wb") as f:
        f.write(b"\x00\x01half-written-secret")
    os.chmod(stray, 0o600)

    assert vault.list_vault() == [p]                                       # the stray is NOT a deposit
    new_root = tmp_path / "external-hdd" / "mnem"
    moved = vault.migrate_vault(str(new_root))
    assert [src for src, _ in moved] == [p]                               # only the real key crossed over
    migrated = [os.path.basename(f) for f in vault.list_vault(str(new_root))]
    assert not any(n.startswith(ATOMIC_TMP_PREFIX) for n in migrated)      # no temp landed on the HDD
    assert os.path.exists(stray)                                           # (untouched at the source)
