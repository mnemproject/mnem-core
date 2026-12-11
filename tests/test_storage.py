"""Phase 4: build_storage — the accession record for a byte-holder. A schema-valid /ytypes/storage/
(1.0.0): the book is bound via a custody:storedOn edge + fixity_anchor=root_kuri (no scalar `stores`
field), placed spatial:within a location. Validates against the REAL resolved (base ⊕ storage) schema
when a yettagam checkout is present."""
import pytest

import _yschema
from mnem_core.storage import (REPLICATES, STORAGE_YTYPE, STORED_ON, WITHIN, build_storage, storage_kuri)

ROOT = "blake3://" + "ab" * 32
BOOK = "mnem://BK/objects/"
LOC = "mnem://INV/objects/locations/1c/77/rack73.yobj"


def _storage(**kw):
    return build_storage("harddisk", fixity_anchor=ROOT, stores=BOOK, within=LOC,
                         serial_number="WD-ABC123", accessioned_at="2026-06-27",
                         media_lifetime="P5Y", **kw)


def test_shape_and_required_fields():
    s = _storage()
    assert s["ytype"] == STORAGE_YTYPE and s["storage_kind"] == "harddisk"
    assert s["fixity_anchor"] == ROOT and s["serial_number"] == "WD-ABC123" and s["status"] == "online"
    for f in ("ytype", "ytype_label", "name", "label", "description", "uuid", "graph"):
        assert f in s                                        # base-required carried


def test_bindings_are_graph_edges_not_scalar_fields():
    s = _storage()
    assert "stores" not in s and "within" not in s          # the schema has no such scalar fields
    preds = {(e["predicate"], e["yobj"]) for e in s["graph"]}
    assert (STORED_ON, BOOK) in preds                       # custody:storedOn -> the book
    assert (WITHIN, LOC) in preds                           # spatial:within -> the location


def test_replica_carries_an_identity_replicates_edge():
    src_record = "mnem://INV/objects/storage/aa/bb/source.yobj"
    s = _storage(replicates=src_record)
    preds = {(e["predicate"], e["yobj"]) for e in s["graph"]}
    assert (REPLICATES, src_record) in preds                 # one authoritative direction; reverse derived


def test_x_enum_vocab_enforced():
    with pytest.raises(ValueError):
        build_storage("floppy")                             # not a storage_kind
    with pytest.raises(ValueError):
        build_storage("harddisk", status="melted")          # not a status
    with pytest.raises(ValueError):
        build_storage("cloud_object_store", provider="oracle")


def test_uuid_and_kuri_are_deterministic():
    assert build_storage("harddisk", serial_number="X")["uuid"] == \
        build_storage("harddisk", serial_number="X")["uuid"]
    assert storage_kuri(_storage()) == storage_kuri(_storage())   # byte-for-byte reproducible


@pytest.mark.skipif(not _yschema.available("storage"), reason="yettagam checkout / jsonschema absent")
def test_validates_against_resolved_schema():
    # ytype_version — mnem_core.schema.validate_yobj stamps this in production
    _yschema.validate("storage", _yschema.stamp("storage", _storage()))                # harddisk — must NOT raise
    _yschema.validate("storage", _yschema.stamp("storage", build_storage(
        "cloud_object_store", provider="gcp", region="asia-southeast1",
        fixity_anchor=ROOT, stores=BOOK)))
