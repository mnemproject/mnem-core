import mnem_core


def test_version_is_semver_triplet():
    parts = mnem_core.__version__.split(".")
    assert len(parts) == 3 and all(p.isdigit() for p in parts)
