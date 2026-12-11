"""B3: the content leaf yObj builder — a schema-valid `document` whose source.ypath points at the bytes."""
import pytest

from mnem_core.files import parse_ypath
from mnem_core.leaf import build_document_leaf
from mnem_core.schema import YObjValidationError, validate_yobj

KURI = "blake3://" + "cd" * 32


def test_builds_a_schema_valid_document_leaf():
    leaf = build_document_leaf("BK", KURI, mime_type="video/mp4", native_path="/2019/wedding/ceremony.mp4")
    validate_yobj(leaf, require_schema=True)               # passes the bundled gate => no schema change
    assert leaf["ytype"] == "/ytypes/document/"
    assert leaf["source"]["mime_type"] == "video/mp4"


def test_leaf_enforces_required_structure_but_is_free_on_extra_fields():
    """A leaf is validated to its concrete type's required fields + structure (require_schema), yet the top
    level stays OPEN — it is free to carry extra descriptive fields the schema doesn't declare."""
    leaf = build_document_leaf("BK", KURI, mime_type="application/pdf")
    leaf["curatorial_note"] = "scanned from the 1998 binder"     # an extra field not in the schema
    leaf["arbitrary"] = {"any": "shape"}
    validate_yobj(leaf, require_schema=True)                      # extra fields tolerated (not strict)
    # but a MISSING required field (source) is rejected, and so is a typo'd/unknown leaf ytype
    with pytest.raises(YObjValidationError):
        validate_yobj({k: v for k, v in leaf.items() if k != "source"}, require_schema=True)
    with pytest.raises(YObjValidationError):
        validate_yobj({**leaf, "ytype": "/ytypes/documnet/"}, require_schema=True)   # typo'd type


def test_source_ypath_is_self_contained_and_points_at_the_kuri():
    leaf = build_document_leaf("BK", KURI, mime_type="image/jpeg")
    book, kuri = parse_ypath(leaf["source"]["ypath"])
    assert book == "BK"
    assert kuri == KURI


def test_native_path_recorded_as_provenance():
    leaf = build_document_leaf("BK", KURI, mime_type="video/mp4", native_path="/DCIM/100GOPRO/G1.MP4")
    assert leaf["provenance"]["native_path"] == "/DCIM/100GOPRO/G1.MP4"


def test_name_is_schema_safe_even_from_a_messy_label():
    leaf = build_document_leaf("BK", KURI, mime_type="application/pdf", native_path="/a b/c (1).pdf")
    import re
    assert re.fullmatch(r"[A-Za-z0-9_-]+", leaf["name"])   # schema name pattern
    validate_yobj(leaf, require_schema=True)


def test_missing_mime_type_is_a_validation_error():
    # source requires mime_type; omitting it must fail the gate (TypeError at call -> kw required)
    with pytest.raises(TypeError):
        build_document_leaf("BK", KURI)  # type: ignore[call-arg]


def test_same_inputs_are_deterministic():
    a = build_document_leaf("BK", KURI, mime_type="video/mp4", native_path="/x.mp4")
    b = build_document_leaf("BK", KURI, mime_type="video/mp4", native_path="/x.mp4")
    assert a == b   # deterministic uuid + fields -> identical bytes -> same kuri when stored
