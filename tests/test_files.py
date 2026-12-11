"""A1: the files/ byte-path + self-contained source.ypath convention (parse/format round-trips)."""
import pytest

from mnem_core.files import (
    files_path,
    is_files_path,
    kuri_from_files_path,
    parse_ypath,
    ypath_for,
)

KURI = "blake3://" + "ab" * 32  # 64 hex chars


def test_files_path_is_the_sharded_ydata_layout():
    assert files_path(KURI) == f"files/blake3/ab/ab/{'ab' * 32}.ydata"


def test_files_path_round_trips_to_the_kuri():
    assert kuri_from_files_path(files_path(KURI)) == KURI
    # tolerant of a leading slash
    assert kuri_from_files_path("/" + files_path(KURI)) == KURI


def test_ypath_is_self_contained_and_round_trips():
    yp = ypath_for("BK9", KURI)
    assert yp == f"/BK9/files/blake3/ab/ab/{'ab' * 32}.ydata"
    assert parse_ypath(yp) == ("BK9", KURI)


def test_is_files_path_detects_the_route():
    assert is_files_path("files/blake3/ab/ab/x.ydata")
    assert is_files_path("/files/blake3/ab/ab/x.ydata")   # leading slash tolerated
    assert not is_files_path("objects/2019/a.mp4")
    assert not is_files_path("2019/a.mp4")


def test_parse_ypath_rejects_a_book_relative_files_path():
    # a book-relative files path (no leading /<book>/) is not a self-contained ypath
    with pytest.raises(ValueError):
        parse_ypath(files_path(KURI))


def test_kuri_from_files_path_rejects_non_files_paths():
    with pytest.raises(ValueError):
        kuri_from_files_path("objects/a/b")
