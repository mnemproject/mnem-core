"""content.rsync — the ONE-cascade rule's transfer half: a book's closure moves between its local
store dir and its GCS prefix as ONE parallel `gcloud storage rsync`, because the on-disk layout is
byte-identical to the GCS key layout. These tests pin the argv, the not-applicable fallback (a
non-GCS pair → the caller runs sync_tree), and the fail-loud guard (a non-zero gcloud exit must NOT
read as a durable closure). No real gcloud or bucket — `runner`/`which` are injected.
"""
import types

import pytest

from mnem_core.cloud_store import CloudObjectStoreBackend, InMemoryObjectStore
from mnem_core.rsync import RsyncError, _gcs_uri, _local_root, rsync_book, rsync_command
from mnem_core.store import ContentStore, LocalDirBackend


def _local(tmp_path):
    return ContentStore(LocalDirBackend(tmp_path / "BK"))


def _gcs(bucket="my-bucket", prefix="pre/BK/"):
    """A GCS-backed store whose client exposes a bucket name (what the in-memory fake lacks) so the
    rsync path activates — mirrors GcsObjectStoreClient's `_bucket.name`."""
    client = InMemoryObjectStore()
    client._bucket = types.SimpleNamespace(name=bucket)     # the one attribute _gcs_uri introspects
    return ContentStore(CloudObjectStoreBackend(client, prefix=prefix))


def test_endpoints_introspect_the_two_backends(tmp_path):
    local = _local(tmp_path)
    gcs = _gcs()
    assert _local_root(local) == str((tmp_path / "BK"))
    assert _gcs_uri(gcs) == "gs://my-bucket/pre/BK/"
    assert _gcs_uri(local) is None                          # a local store is not a GCS endpoint
    assert _local_root(gcs) is None


def test_in_memory_fake_without_a_bucket_name_is_not_a_gcs_endpoint(tmp_path):
    plain = ContentStore(CloudObjectStoreBackend(InMemoryObjectStore(), prefix="BK/"))
    assert _gcs_uri(plain) is None                          # → callers fall back to sync_tree in tests


def test_rsync_command_up_and_down():
    up = rsync_command("/store/BK", "gs://b/BK/", direction="up")
    assert up == ["gcloud", "storage", "rsync", "--recursive", "/store/BK/", "gs://b/BK/"]
    down = rsync_command("/store/BK", "gs://b/BK/", direction="down", project="proj-1")
    assert down == ["gcloud", "storage", "rsync", "--recursive", "gs://b/BK/", "/store/BK/",
                    "--project", "proj-1"]
    with pytest.raises(ValueError):
        rsync_command("/s", "gs://b/", direction="sideways")


def test_rsync_book_falls_back_when_not_local_to_gcs(tmp_path):
    # local↔local (both LocalDirBackend) and in-memory GCS both return False → caller runs sync_tree
    assert rsync_book(_local(tmp_path / "a"), _local(tmp_path / "b"), direction="up",
                      which=lambda _: "/usr/bin/gcloud") is False
    plain_gcs = ContentStore(CloudObjectStoreBackend(InMemoryObjectStore(), prefix="BK/"))
    assert rsync_book(_local(tmp_path), plain_gcs, direction="up",
                      which=lambda _: "/usr/bin/gcloud") is False


def test_rsync_book_falls_back_when_gcloud_is_absent(tmp_path):
    assert rsync_book(_local(tmp_path), _gcs(), direction="up",
                      which=lambda _: None) is False         # no gcloud on PATH → DFS fallback


def test_rsync_book_runs_gcloud_up_for_a_gcs_origin(tmp_path):
    calls = []
    runner = lambda cmd: calls.append(cmd) or types.SimpleNamespace(returncode=0)
    ok = rsync_book(_local(tmp_path), _gcs(prefix="pre/BK/"), direction="up",
                    project="proj-x", runner=runner, which=lambda _: "/usr/bin/gcloud")
    assert ok is True
    assert calls == [["gcloud", "storage", "rsync", "--recursive",
                      str(tmp_path / "BK") + "/", "gs://my-bucket/pre/BK/", "--project", "proj-x"]]


def test_rsync_book_makes_the_dest_dir_and_runs_down(tmp_path):
    local_dir = tmp_path / "fresh" / "BK"                    # does NOT exist yet — a clone target
    calls = []
    runner = lambda cmd: calls.append(cmd) or types.SimpleNamespace(returncode=0)
    ok = rsync_book(ContentStore(LocalDirBackend(local_dir)), _gcs(prefix="BK/"), direction="down",
                    project="p", runner=runner, which=lambda _: "/usr/bin/gcloud")
    assert ok is True
    assert local_dir.is_dir()                                # rsync-down created the dest
    assert calls[0][:5] == ["gcloud", "storage", "rsync", "--recursive", "gs://my-bucket/BK/"]
    assert calls[0][5] == str(local_dir) + "/"


def test_rsync_book_raises_on_nonzero_exit(tmp_path):
    runner = lambda cmd: types.SimpleNamespace(returncode=1)
    with pytest.raises(RsyncError):
        rsync_book(_local(tmp_path), _gcs(), direction="up",
                   runner=runner, which=lambda _: "/usr/bin/gcloud")
