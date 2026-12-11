"""Phase 2d — the `credential` yObj: a CUSTODY RECORD for off-box secret material (the credentials/ folder).

The operator's key-custody table — seeds, node/GRANDPA/session keys, SA/deploy keys, DNS/TLS — the set
most dangerous to lose. It records WHAT the secret is, a NON-secret fingerprint, lifecycle, and WHERE it
lives (a custody edge), but NEVER the secret bytes. Structural tests always run; the schema test
validates against the resolved (base ⊕ credential 2.0.0) schema when a checkout is present.
"""
import pytest

import _yschema
from mnem_core.credential import (CREDENTIAL_KINDS, CREDENTIAL_YTYPE, SEALED_ON, STATUSES, STORED_ON,
                                credential_kuri, build_credential)


def test_a_minimal_credential_has_the_base_and_type_required_fields():
    c = build_credential("grandpa_key", name="validator-1-grandpa")
    assert c["ytype"] == CREDENTIAL_YTYPE
    assert c["credential_kind"] == "grandpa_key"
    for field in ("ytype", "ytype_label", "name", "label", "description", "uuid"):
        assert c[field], field
    assert c["status"] == "active"
    assert c["graph"] == []


def test_name_required_and_schema_safe():
    with pytest.raises(ValueError):
        build_credential("seed", name="")
    import re
    c = build_credential("seed", name="founder/cold-seed")
    assert re.fullmatch(r"[a-zA-Z0-9_-]+", c["name"])     # base's name pattern


def test_uuid_is_deterministic_per_named_credential():
    assert (build_credential("seed", name="founder-seed")["uuid"]
            == build_credential("seed", name="founder-seed")["uuid"])
    assert (build_credential("seed", name="founder-seed")["uuid"]
            != build_credential("seed", name="backup-seed")["uuid"])


def test_no_secret_field_can_ever_be_set():
    # the builder takes NO secret parameter — a raw seed structurally cannot enter a credential yObj
    with pytest.raises(TypeError):
        build_credential("seed", name="x", secret="my-12-word-mnemonic")  # type: ignore[call-arg]


def test_fingerprint_is_the_only_identifier_and_is_optional():
    c = build_credential("tls_key", name="rpc-tls", fingerprint="SHA256:abc123")
    assert c["fingerprint"] == "SHA256:abc123"
    assert "fingerprint" not in build_credential("tls_key", name="rpc-tls")  # omitted, never null


def test_lifecycle_and_rotation_policy_carried_when_given():
    c = build_credential("tls_key", name="rpc-tls", status="rotated", rotation_policy="90d via certbot",
                         valid_from="2026-01-01T00:00:00+00:00", valid_until="2026-04-01T00:00:00+00:00")
    assert c["status"] == "rotated"
    assert c["rotation_policy"] == "90d via certbot"
    assert c["valid_from"] == "2026-01-01T00:00:00+00:00"
    assert c["valid_until"] == "2026-04-01T00:00:00+00:00"


def test_sealed_on_device_and_stored_on_storage_are_custody_edges():
    c = build_credential("seed", name="founder-seed", sealed_on="devices/aa/bb/hww.yobj",
                         stored_on="storage/cc/dd/vault.yobj")
    sealed = next(e for e in c["graph"] if e["predicate"] == SEALED_ON)
    stored = next(e for e in c["graph"] if e["predicate"] == STORED_ON)
    assert sealed["ytype"] == "/ytypes/device/" and sealed["ytype_label"] == "Device"
    assert stored["ytype"] == "/ytypes/storage/" and stored["ytype_label"] == "Storage"
    for edge in (sealed, stored):
        for k in ("predicate", "ytype", "ytype_label", "yobj", "yobj_label"):  # base edge required set
            assert edge[k]


def test_out_of_vocabulary_enums_are_rejected():
    with pytest.raises(ValueError):
        build_credential("password", name="x")          # not a credential_kind
    with pytest.raises(ValueError):
        build_credential("seed", name="x", status="expired")
    assert "seed" in CREDENTIAL_KINDS and "tls_key" in CREDENTIAL_KINDS
    assert set(STATUSES) == {"active", "revoked", "rotated"}


def test_kuri_is_stable_and_content_addressed():
    c = build_credential("seed", name="founder-seed")
    assert credential_kuri(c) == credential_kuri(build_credential("seed", name="founder-seed"))
    assert credential_kuri(c).startswith("blake3://")


@pytest.mark.skipif(not _yschema.available("credential"), reason="yettagam checkout / jsonschema absent")
def test_demo_credential_validates_against_the_resolved_schema():
    c = build_credential("seed", name="founder-cold-seed", fingerprint="ed25519:abcd...",
                         status="active", rotation_policy="manual; air-gapped",
                         valid_from="2026-01-01T00:00:00+00:00",
                         sealed_on="devices/aa/bb/hww.yobj")
    _yschema.stamp("credential", c)   # ytype_version — mnem_core.schema.validate_yobj stamps this in production
    _yschema.validate("credential", c)                   # must NOT raise

    import jsonschema
    without_uuid = {k: v for k, v in c.items() if k != "uuid"}
    with pytest.raises(jsonschema.ValidationError):
        _yschema.validate("credential", without_uuid)
    without_kind = {k: v for k, v in c.items() if k != "credential_kind"}
    with pytest.raises(jsonschema.ValidationError):
        _yschema.validate("credential", without_kind)
