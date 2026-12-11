"""The cloud object-store backend: same Backend Protocol as local, same sharded key layout, write-once,
integrity-on-read — exercised over an in-memory fake client (no GCS, no creds)."""
import pytest

from mnem_core.cloud_store import CloudObjectStoreBackend, InMemoryObjectStore, ObjectStoreClient, object_key
from mnem_core.store import Backend, ContentError, ContentStore, LocalDirBackend, blake3_kuri

DATA = b"sealed content bytes"
KURI = blake3_kuri(DATA)


def test_object_key_matches_the_local_sharded_layout(tmp_path):
    # the cloud key (minus root) is byte-for-byte the path LocalDirBackend uses -> same place everywhere
    local_path = LocalDirBackend(tmp_path)._path(KURI)
    assert object_key(KURI) == "/".join(local_path.relative_to(tmp_path).parts)


def test_object_key_honors_a_prefix():
    assert object_key(KURI, prefix="books/").startswith("books/blake3/")


def test_backend_satisfies_the_store_Backend_protocol():
    assert isinstance(CloudObjectStoreBackend(InMemoryObjectStore()), Backend)


def test_round_trips_through_a_ContentStore():
    store = ContentStore(CloudObjectStoreBackend(InMemoryObjectStore()))
    kuri = store.put(DATA)
    assert kuri == KURI
    assert store.get(kuri) == DATA
    assert store.has(kuri)


def test_write_once_identical_bytes_is_a_noop_and_a_conflict_alarms():
    """Create-preconditioned writes (content-plane-simplification §3): re-pushing IDENTICAL bytes is
    the normal idempotent no-op; a name occupied by DIFFERENT bytes is a DETECTED `PreoccupiedName`
    alarm (the pre-occupied-content-name attack/typo class) — never a silent skip, never an
    overwrite."""
    from mnem_core.cloud_store import PreoccupiedName

    client = InMemoryObjectStore()
    backend = CloudObjectStoreBackend(client)
    backend.write(KURI, DATA)
    backend.write(KURI, DATA)                                   # identical re-push: fine
    client._objs[object_key(KURI)] = b"tampered"                # someone pre-occupied the name
    with pytest.raises(PreoccupiedName):
        backend.write(KURI, DATA)
    assert client.get_object(object_key(KURI)) == b"tampered"   # still not overwritten (create-only)


def test_get_rejects_tampered_bytes():
    client = InMemoryObjectStore()
    store = ContentStore(CloudObjectStoreBackend(client))
    store.put(DATA)
    client._objs[object_key(KURI)] = b"different bytes"  # corrupt at rest
    with pytest.raises(ContentError, match="integrity"):
        store.get(KURI)


def test_get_unknown_kuri_raises():
    store = ContentStore(CloudObjectStoreBackend(InMemoryObjectStore()))
    with pytest.raises(ContentError, match="unknown kuri"):
        store.get(KURI)


def test_prefix_isolates_namespaces():
    client = InMemoryObjectStore()
    CloudObjectStoreBackend(client, prefix="a/").write(KURI, DATA)
    assert CloudObjectStoreBackend(client, prefix="b/").exists(KURI) is False  # different prefix, miss
    assert CloudObjectStoreBackend(client, prefix="a/").exists(KURI) is True


def test_inmemory_client_signs_a_stand_in_url():
    # the redirect-target path: a private-bucket client mints a signed url (here, a deterministic stub)
    assert InMemoryObjectStore().signed_url(object_key(KURI), ttl_seconds=120).startswith("memory://signed/")


def test_signed_url_minter_maps_kuri_to_a_signed_url_at_the_per_book_object_key():
    from mnem_core.cloud_store import signed_url_minter
    mint = signed_url_minter(InMemoryObjectStore(), prefix="books/", ttl_seconds=60)
    url = mint("bk-uuid", KURI)          # two-arg per-book (book_uuid, kuri)
    # signs the SAME per-book object key the backend stores under: books/<book_uuid>/<sharded kuri>
    assert url == f"memory://signed/{object_key(KURI, 'books/bk-uuid/')}?ttl=60"


def test_signed_write_url_minter_mints_a_per_book_put_url():
    from mnem_core.cloud_store import signed_write_url_minter
    mint = signed_write_url_minter(InMemoryObjectStore(), prefix="books/", ttl_seconds=60)
    url = mint("bk-uuid", KURI)          # two-arg per-book — the shape authorize_write_request calls
    # a signed PUT at the SAME per-book key the read path resolves (durable actant push lands where reads look)
    assert url == f"memory://signed/{object_key(KURI, 'books/bk-uuid/')}?ttl=60&method=PUT"


def _fake_google_auth(monkeypatch, creds):
    """Install a stand-in `google.auth` (+ `.transport.requests`) so signed_url's fallback runs offline."""
    import sys
    import types
    google = sys.modules.get("google") or types.ModuleType("google")
    auth = types.ModuleType("google.auth")
    auth.default = lambda: (creds, "p")
    transport = types.ModuleType("google.auth.transport")
    requests_mod = types.ModuleType("google.auth.transport.requests")
    requests_mod.Request = lambda: "request"
    auth.transport = transport
    transport.requests = requests_mod
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.auth", auth)
    monkeypatch.setitem(sys.modules, "google.auth.transport", transport)
    monkeypatch.setitem(sys.modules, "google.auth.transport.requests", requests_mod)
    monkeypatch.setattr(google, "auth", auth, raising=False)


class _Blob:
    """generate_signed_url like google-cloud-storage's: the client's own creds cannot sign (AttributeError)."""
    def __init__(self):
        self.calls = []

    def generate_signed_url(self, **kw):
        self.calls.append(kw)
        if "credentials" not in kw and "access_token" not in kw:
            raise AttributeError("you need a private key to sign credentials")
        return "signed://" + ("key" if "credentials" in kw else "iam")


def _client_with(blob):
    from mnem_core.cloud_store import GcsObjectStoreClient
    client = object.__new__(GcsObjectStoreClient)          # no bucket, no network
    client._bucket = type("B", (), {"blob": lambda self, key: blob})()
    return client


def test_signed_url_signs_offline_with_a_key_file_beside_an_anonymous_client(monkeypatch):
    """arann's local object store: the emulator client is anonymous; GOOGLE_APPLICATION_CREDENTIALS names a
    local key. The URL is signed with that key directly — no token refresh (which would need the network)."""
    class KeyCreds:
        signer = object()

        def refresh(self, request):
            raise AssertionError("a key-file signer must not be refreshed")
    creds = KeyCreds()
    _fake_google_auth(monkeypatch, creds)
    blob = _Blob()
    assert _client_with(blob).signed_url("books/k", ttl_seconds=60, method="PUT") == "signed://key"
    assert blob.calls[-1]["credentials"] is creds and blob.calls[-1]["method"] == "PUT"


def test_signed_url_token_only_creds_still_use_the_iam_path(monkeypatch):
    class TokenCreds:
        service_account_email = "sa@p.iam.gserviceaccount.com"
        token = None

        def refresh(self, request):
            self.token = "tok"
    _fake_google_auth(monkeypatch, TokenCreds())
    blob = _Blob()
    assert _client_with(blob).signed_url("books/k") == "signed://iam"
    assert blob.calls[-1]["access_token"] == "tok"
