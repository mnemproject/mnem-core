"""artifact_naming — self-identifying key/artifact filenames (never a generic name)."""
from __future__ import annotations

import pytest

from mnem_core.artifact_naming import (ALLOW_GENERIC_ENV, artifact_name, is_generic_artifact_name,
                                     require_locatable_name)


def test_full_stack_name():
    assert artifact_name("mnem-archives", "content-key", channel=15,
                         book_uuid="d76585ea-208b-5217-94ad-6314b1b47058", ext="hex") \
        == "mnem-archives-ch15-d76585ea-content-key.hex"


def test_deployment_and_purpose_only():
    assert artifact_name("mnem-archives", "keyring") == "mnem-archives-keyring.json"


def test_channel_without_book():
    assert artifact_name("example", "runtime-key", channel=7, ext="key") == "example-ch7-runtime-key.key"


def test_slugifies_and_leads_with_deployment():
    n = artifact_name("Mnem Archives!", "Content Key", channel=15)
    assert n.startswith("mnem-archives-") and n.endswith("-content-key.json")


def test_empty_deployment_or_purpose_refused():
    with pytest.raises(ValueError):
        artifact_name("", "content-key")
    with pytest.raises(ValueError):
        artifact_name("mnem-archives", "")


def test_no_extension_when_ext_empty():
    assert artifact_name("dep", "content-key", ext="") == "dep-content-key"


def test_is_generic_flags_bare_names():
    for bad in ["keyring.json", "content.key", "content_key.hex", "join-keys.json", "key.json",
                "runtime.key", "secrets.json", "keyfile", "/some/dir/keyring.json"]:
        assert is_generic_artifact_name(bad), bad


def test_is_generic_passes_properly_named():
    for ok in ["mnem-archives-keyring.json", "mnem-archives-ch15-d76585ea-content-key.hex",
               "example-ch7-runtime-key.key", "loops-mnemchain-join-keys.json"]:
        assert not is_generic_artifact_name(ok), ok


def test_require_locatable_name_raises_on_generic_and_names_the_kind():
    # THE WRITE-TIME GATE (P1, session-identity plan): a generic filename is refused at write time, with
    # the kind + the remedy in the error — not just flagged by a test-only hygiene check.
    with pytest.raises(ValueError, match="keyring.*generic|generic.*keyring"):
        require_locatable_name("/anywhere/keyring.json", kind="keyring")
    with pytest.raises(ValueError, match="join-keys"):
        require_locatable_name("~/Desktop/backup/join-keys.json")


def test_require_locatable_name_passes_proper_names_through():
    p = "/vault/custodian/mnem-archives/mnem-archives-keyring.json"
    assert require_locatable_name(p, kind="keyring") == p


def test_require_locatable_name_escape_hatch_is_migration_only(monkeypatch):
    # MNEM_ALLOW_GENERIC_KEYNAME=1 opens the gate for a deliberate legacy copy (migration); any other
    # value keeps it shut.
    monkeypatch.setenv(ALLOW_GENERIC_ENV, "1")
    assert require_locatable_name("keyring.json") == "keyring.json"
    monkeypatch.setenv(ALLOW_GENERIC_ENV, "0")
    with pytest.raises(ValueError):
        require_locatable_name("keyring.json")
