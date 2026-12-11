"""Cloud object-store backend (the cloud half of the content-store `Backend` Protocol).

Implements the same `store.Backend` interface as `LocalDirBackend`, over a cloud object store (GCS),
keyed by the SAME sharded layout ``<schema>/<ab>/<cd>/<hash>``. So a blob written here is addressable by
the identical kuri, and the media server's `RemoteBackend` GCS-mirror redirect resolves to the exact
object key — local, cloud, and the gateway all agree on where a kuri lives.

The object-store client is INJECTED (an `ObjectStoreClient` Protocol), so the backend's logic
(key derivation, write-once, integrity-on-read via `ContentStore`) is unit-tested with an in-memory fake
and the heavy `google-cloud-storage` dependency stays lazy + optional (imported only by the real
adapter, only when cloud mode actually runs).
"""
from __future__ import annotations

import os
from typing import Optional, Protocol, runtime_checkable

from .store import kuri_parts


def _gcs_timeout():
    """The per-call GCS timeout as ``(connect, read)`` seconds — the fail-FAST bound that keeps a
    degraded socket from HANGING the caller indefinitely (google-cloud-storage's own retry does not
    cover a half-open socket with no read deadline; a chain-watcher refresh once blocked ~16 min on a
    closed GCS socket, stalling the whole SERIAL block pipeline and stretching the anchor→projection
    gap into minutes). Override with ``MNEM_GCS_TIMEOUT`` = a single float (read) or ``connect,read``.
    A timeout surfaces as a NON-``ContentError`` exception, so a refresh treats it as the transient it
    is — skip + heal on the next anchor/sweep — never as a missing blob that would escalate to a
    wholesale rebuild."""
    raw = os.environ.get("MNEM_GCS_TIMEOUT")
    if not raw:
        return (10.0, 60.0)
    try:
        if "," in raw:
            c, r = raw.split(",", 1)
            return (float(c), float(r))
        return (10.0, float(raw))
    except ValueError:
        return (10.0, 60.0)


class PreoccupiedName(RuntimeError):
    """A create-preconditioned PUT collided with an EXISTING object holding DIFFERENT bytes — someone
    pre-occupied a content-addressed name with wrong bytes (content-plane-simplification §3: a
    prefix-condition typo enables targeted denial of a predictable name). This is an ALARM, not litter:
    only the custodian can delete/repair the object. A collision with IDENTICAL bytes is the normal
    idempotent re-push and never raises."""


class UnverifiableName(PreoccupiedName):
    """A STRICT create collided with an existing object whose identity could not be established.

    Distinct from its parent because the two mean opposite things to whoever is told. A
    `PreoccupiedName` says *somebody else holds this name with different bytes* — a fact about a
    rival. This says *the store could not tell me whether anybody holds it*: a metadata HEAD that
    failed for any reason, or no crc32c to compare with. Refusing is still right on a name whose
    occupancy is the whole signal — a spurious refusal costs a window, the alternative costs a write
    — but reporting it as a rival tells the author a fiction, and it is the wrong thing to act on: a
    rival means re-read and re-file, an unverifiable claim means try the same edit again.

    A subclass, so every existing `except PreoccupiedName` keeps catching it."""


def crc32c_b64(data: bytes) -> Optional[str]:
    """Base64 of the big-endian CRC32C of `data` — the exact form GCS stores in object metadata, so a
    locally-computed value compares byte-for-byte against a HEAD's `crc32c`. None when the
    `google-crc32c` lib isn't installed (callers then fall back to presence-only checks)."""
    try:
        import google_crc32c  # noqa: PLC0415 — ships with google-cloud-storage; absent on pure-local nodes
    except ImportError:
        return None
    import base64  # noqa: PLC0415
    return base64.b64encode(google_crc32c.value(bytes(data)).to_bytes(4, "big")).decode("ascii")


@runtime_checkable
class ObjectStoreClient(Protocol):
    """A minimal object store: put / get / exists / stat by key (+ an optional signed-URL minter for
    private buckets, used by the index to hand the media server a redirect target).

    `put_object` is CREATE-PRECONDITIONED: the write carries `ifGenerationMatch=0` semantics —
    colliding with an occupied name is a DETECTED event, never a silent overwrite. Identical bytes →
    an idempotent no-op; different bytes → `PreoccupiedName` (the alarm)."""

    def put_object(self, key: str, data: bytes, *, strict: bool = False) -> None: ...
    # ABSENCE CONTRACT: `get_object` raises `FileNotFoundError` (or `KeyError`) for an object that is not
    # there, and lets every other failure propagate verbatim. `store.ContentStore` keys its "unknown kuri"
    # translation and its shared-namespace fallback off exactly that, so a client whose backing service
    # signals absence in its own dialect must translate — see `GcsObjectStoreClient.get_object`.
    def get_object(self, key: str) -> bytes: ...
    def object_exists(self, key: str) -> bool: ...
    def stat_object(self, key: str) -> Optional[dict]: ...   # {size, crc32c|None} | None — metadata HEAD
    def delete_object(self, key: str) -> None: ...   # remove an object (safe migration); no-op if absent


def object_key(kuri: str, prefix: str = "") -> str:
    """The object key for a kuri: ``<prefix><schema>/<ab>/<cd>/<hash>`` — byte-for-byte the path layout
    `LocalDirBackend` uses (minus the filesystem root), so a kuri maps to the same place everywhere."""
    schema, digest = kuri_parts(kuri)
    return f"{prefix}{schema}/{digest[:2]}/{digest[2:4]}/{digest}"


def signed_url_minter(client, *, prefix: str = "", ttl_seconds: int = 300):
    """A `(book_uuid, kuri) -> signed GET url` callable for a PRIVATE object store. The index (which holds
    the creds) mints it so the media server can 302-redirect a private-bucket read — signing belongs with
    the brain, not the thin gateway. TWO-ARG + PER-BOOK: content is stored at the archiver's per-book layout
    `<prefix><book_uuid>/<schema>/<ab>/<cd>/<hash>` (see `build_stack`'s `CloudObjectStoreBackend` prefix), so
    the URL must be keyed by book_uuid — a fixed-prefix minter would sign where no read looks. `client` is an
    `ObjectStoreClient` offering `signed_url(key, ttl, method)`."""
    def mint(book_uuid: str, kuri: str) -> str:
        return client.signed_url(object_key(kuri, prefix=f"{prefix}{book_uuid}/"), ttl_seconds=ttl_seconds)

    return mint


def signed_write_url_minter(client, *, prefix: str = "", ttl_seconds: int = 300):
    """A `(book_uuid, kuri) -> signed PUT url` callable — the WRITE mirror of `signed_url_minter`. The index
    (the creds holder) mints it so a remote ACTANT can push sealed bytes DIRECTLY into the private content
    bucket (the authoritative store), instead of stranding them on the thin gateway's local disk. TWO-ARG +
    PER-BOOK: signs the SAME per-book key the read path resolves (`<prefix><book_uuid>/<schema>/…`), so a
    durable push lands EXACTLY where reads look. Content-addressing keeps it safe: the object key IS `kuri`'s
    sharded path, so a PUT can only write the bytes that hash to the authorized kuri. Wire into the index as
    `write_url_minter=signed_write_url_minter(client, prefix=prefix, ttl_seconds=ttl)` (the two-arg shape
    `authz.authorize_write_request` calls)."""
    def mint(book_uuid: str, kuri: str) -> str:
        return client.signed_url(object_key(kuri, prefix=f"{prefix}{book_uuid}/"),
                                 ttl_seconds=ttl_seconds, method="PUT")

    return mint


def presence_prober(client, *, prefix: str = ""):
    """A `(book_uuid, kuris) -> set of the kuris the bucket HOLDS` callable — the index's answer to the push
    negotiation, and the third member of the `signed_url_minter` / `signed_write_url_minter` family (same
    two-arg, per-book layout `<prefix><book_uuid>/<schema>/…`, so it probes exactly where reads resolve and
    writes land).

    Existence-only, deliberately: it uses `object_exists` (a HEAD), never a byte read, so answering "which of
    these 128 do you have?" costs 128 metadata calls INSIDE the deployment instead of 128 full object
    DOWNLOADS across the operator's link. That asymmetry is the whole point — the expensive side of the
    question moves to the side that can answer it cheaply.

    A probe that RAISES propagates: `/presence-batch` would rather 403 (client falls back to per-object
    `has()`) than answer "I hold none of these", which a pusher would read as "re-upload the world"."""
    def probe(book_uuid: str, kuris) -> set:
        pre = f"{prefix}{book_uuid}/"
        return {k for k in kuris if client.object_exists(object_key(k, prefix=pre))}

    return probe


class CloudObjectStoreBackend:
    """A `store.Backend` over an `ObjectStoreClient`. Write-once (content-addressed) BY PRECONDITION:
    `write` PUTs with create-only semantics (`ifGenerationMatch=0` on the real client) instead of
    the old exists-then-put — one round trip, race-free, and a name occupied by DIFFERENT bytes is a
    detected `PreoccupiedName` alarm rather than a silent skip. Integrity is enforced by
    `ContentStore.get` (re-hash on read), same as the local backend — the cloud is not trusted blindly."""

    def __init__(self, client: ObjectStoreClient, *, prefix: str = ""):
        self.client = client
        self.prefix = prefix

    def _key(self, kuri: str) -> str:
        return object_key(kuri, self.prefix)

    def write(self, kuri: str, data: bytes) -> None:
        self.client.put_object(self._key(kuri), data)

    def read(self, kuri: str) -> bytes:
        return self.client.get_object(self._key(kuri))

    def exists(self, kuri: str) -> bool:
        return self.client.object_exists(self._key(kuri))

    def stat(self, kuri: str) -> Optional[dict]:
        """Metadata HEAD — `{size, crc32c|None}` or None when absent. What the pre-CAS presence gate
        reads instead of downloading bytes (`content.replicate.verify_present_meta`)."""
        stat = getattr(self.client, "stat_object", None)
        return stat(self._key(kuri)) if callable(stat) else None

    def delete(self, kuri: str) -> None:
        self.client.delete_object(self._key(kuri))


class InMemoryObjectStore:
    """An in-memory `ObjectStoreClient` — for tests and a local simulation of cloud mode (no creds,
    no network). Models the CREATE-PRECONDITION exactly like the real client: an occupied name takes
    identical bytes as a no-op and raises `PreoccupiedName` on different bytes. `signed_url` returns a
    deterministic stand-in so the redirect path is exercisable."""

    def __init__(self):
        self._objs: dict[str, bytes] = {}

    def put_object(self, key: str, data: bytes, *, strict: bool = False) -> None:
        # `strict` is accepted and ignored ON PURPOSE: in memory the comparison can never fail, so
        # there is no unverifiable case to refuse. It is in the signature because the double must
        # take every argument the real client takes — a double that is simpler than reality in the
        # dimension under test is how a strict-mode caller passes here and 500s against GCS.
        data = bytes(data)
        if key in self._objs:                       # ifGenerationMatch=0 semantics
            if self._objs[key] == data:
                return                              # idempotent re-push of identical bytes
            raise PreoccupiedName(f"object {key!r} exists with different bytes")
        self._objs[key] = data

    def get_object(self, key: str) -> bytes:
        if key not in self._objs:
            raise KeyError(key)
        return self._objs[key]

    def object_exists(self, key: str) -> bool:
        return key in self._objs

    def stat_object(self, key: str) -> Optional[dict]:
        if key not in self._objs:
            return None
        return {"size": len(self._objs[key]), "crc32c": crc32c_b64(self._objs[key])}

    def list_objects(self, prefix: str) -> list:
        """Keys under `prefix` — the session-scratch enumeration; content-addressed
        readers never list (they tree-walk), so this exists for the `sessions/` carve-out only."""
        return sorted(k for k in self._objs if k.startswith(prefix))

    def delete_object(self, key: str) -> None:
        self._objs.pop(key, None)

    def signed_url(self, key: str, ttl_seconds: int = 300, method: str = "GET") -> str:
        base = f"memory://signed/{key}?ttl={ttl_seconds}"
        return base if method == "GET" else f"{base}&method={method}"


class GcsObjectStoreClient:
    """Thin adapter over a Google Cloud Storage bucket. Lazily imports `google-cloud-storage` (so the
    dep is needed only when cloud mode actually runs) and is exercised LIVE/attended — not in unit tests
    (those use `InMemoryObjectStore`). `signed_url` mints a V4 signed GET url, the redirect target the
    index hands the media server for a PRIVATE bucket."""

    def __init__(self, bucket_name: str, *, client=None, timeout=None):
        from google.cloud import storage  # lazy: keep the dep off the default import path

        self._bucket = (client or storage.Client()).bucket(bucket_name)
        self._timeout = timeout if timeout is not None else _gcs_timeout()

    def put_object(self, key: str, data: bytes, *, strict: bool = False) -> None:
        """CREATE-PRECONDITIONED, CHECKSUMMED PUT: `if_generation_match=0` makes the name
        write-once server-side (an overwrite would need delete, which the tenant role lacks anyway —
        this makes the collision DETECTED, not just prevented); `checksum="crc32c"` has GCS validate
        the upload in transit and reject a corrupted body. A 412 on an occupied name is then
        disambiguated by comparing the stored crc32c against these bytes': equal → the normal
        idempotent re-push (someone landed the same content first — fine, content-addressing);
        different → `PreoccupiedName`, the §3 alarm (a pre-occupied content name; custodian repair)."""
        from google.api_core import exceptions as gexc  # noqa: PLC0415 — ships with google-cloud-storage

        data = bytes(data)
        blob = self._bucket.blob(key)
        try:
            blob.upload_from_string(data, if_generation_match=0, checksum="crc32c")
        except gexc.PreconditionFailed:
            stored = self.stat_object(key)
            local = crc32c_b64(data)
            if stored and local and stored.get("crc32c") and stored["crc32c"] != local:
                raise PreoccupiedName(
                    f"object {key!r} is occupied by DIFFERENT bytes (stored crc32c "
                    f"{stored['crc32c']} != ours {local}) — a pre-occupied content name; only the "
                    f"custodian can repair it") from None
            if stored and stored.get("size") is not None and stored["size"] != len(data):
                raise PreoccupiedName(
                    f"object {key!r} is occupied by DIFFERENT bytes (stored size {stored['size']} "
                    f"!= ours {len(data)}) — a pre-occupied content name; only the custodian can "
                    f"repair it") from None
            if strict and not (stored and local and stored.get("crc32c")):
                # **THE CALLER SAID THE NAME DOES NOT GUARANTEE THE BYTES, so silence is not an
                # answer.** Falling through here is right for a kuri and wrong for a session claim:
                # `stat_object` returns `None` for ANY metadata failure (a 503, a timeout, a 403 on
                # one HEAD), and `crc32c_b64` returns `None` where `google-crc32c` is absent — in
                # which case the size compare above passes for two claim tokens, which are the same
                # length by construction. Either way the create-only guarantee would switch itself
                # off with nothing logged and nothing raised. Refuse instead, and say which it was:
                # a spurious refusal costs the caller a window, and the alternative costs a write.
                why = ("the stored object's metadata could not be read" if not stored else
                       "no crc32c was available to compare with" if not local else
                       "the stored object carries no crc32c")
                raise UnverifiableName(
                    f"object {key!r} is occupied and IDENTITY COULD NOT BE ESTABLISHED — {why}. The "
                    f"caller asked for a strict create (this name is not content-addressed, so "
                    f"occupancy is not evidence of identity); refusing rather than treating an "
                    f"unverifiable collision as a re-push") from None
            # identical bytes (or no way to compare — treat the content-addressed re-push as benign)

    def get_object(self, key: str) -> bytes:
        """ABSENCE IS `FileNotFoundError`, per the `ObjectStoreClient` contract. GCS signals a missing
        object as `google.api_core.exceptions.NotFound`, which is not a `FileNotFoundError` and not a
        `KeyError` — so without this translation the one exception type every caller keys off never
        arrived from the one client that runs in production.

        Two things were broken by that and are fixed here. `ContentStore.get`'s documented "unknown kuri"
        translation was dead in cloud mode, so a genuine miss surfaced as a raw `NotFound` to callers that
        catch `ContentError` (`replicate.verify_present`, `verify_stored(rehash=True)`, `Archiver.retrieve`'s
        two-failure-mode contract). And the shared-namespace fallback, which is armed by exactly this
        signal, could never fire against a real bucket while passing every test against the in-memory
        double — the double raised `KeyError` and the real client did not.

        Everything that is NOT absence still propagates VERBATIM: a 403 from a caller without
        `storage.objects.get`, a TLS failure, a timeout. Flattening those is how a permissions problem gets
        diagnosed for hours as a missing blob."""
        from google.api_core import exceptions as gexc  # noqa: PLC0415 — ships with google-cloud-storage

        try:
            return self._bucket.blob(key).download_as_bytes(timeout=self._timeout)
        except gexc.NotFound as exc:
            raise FileNotFoundError(f"no such object {key!r}") from exc

    def object_exists(self, key: str) -> bool:
        return self._bucket.blob(key).exists(timeout=self._timeout)

    def stat_object(self, key: str) -> Optional[dict]:
        """Metadata HEAD (`blob.reload`) — size + stored crc32c, no byte read. What the presence gate
        compares against the writer's recorded values (a cheap-correctness upgrade)."""
        blob = self._bucket.blob(key)
        try:
            blob.reload(timeout=self._timeout)
        except Exception:  # noqa: BLE001 — NotFound (or any metadata failure) reads as absent
            return None
        return {"size": blob.size, "crc32c": blob.crc32c}

    def list_objects(self, prefix: str) -> list:
        """Keys under `prefix` — needs `storage.objects.list`, which only the custodian, the
        app-session `sessions/` carve-out and a disk-tapping identity
        hold. Readers never enumerate the content namespace (they tree-walk); a tap mirrors a book's
        prefix onto disk."""
        return sorted(b.name for b in self._bucket.list_blobs(prefix=prefix))

    def list_object_sizes(self, prefix: str) -> list:
        """(key, size) under `prefix` — the same listing with each object's size, so a tap can cap the
        bytes it reads ahead BEFORE reading."""
        return sorted((b.name, b.size) for b in self._bucket.list_blobs(prefix=prefix))

    def delete_object(self, key: str) -> None:
        blob = self._bucket.blob(key)
        if blob.exists():           # idempotent: deleting an absent object is a no-op
            blob.delete()

    def signed_url(self, key: str, ttl_seconds: int = 300, method: str = "GET") -> str:
        """A V4 signed URL for `key`. `method="GET"` (default) is the read redirect the media server 302s to;
        `method="PUT"` is the WRITE mirror — a remote actant PUTs sealed bytes straight into the private
        bucket. Content-addressing bounds a PUT to the exact bytes of its kuri-keyed object."""
        import datetime

        exp = datetime.timedelta(seconds=ttl_seconds)
        blob = self._bucket.blob(key)
        try:
            # works when the process has a private key (SA key file / GOOGLE_APPLICATION_CREDENTIALS)
            return blob.generate_signed_url(version="v4", expiration=exp, method=method)
        except AttributeError:
            # On GCE the default SA has token-only creds (no private key) — sign via the IAM signBlob API
            # instead (the SA needs roles/iam.serviceAccountTokenCreator on itself). No key on disk.
            import google.auth  # noqa: PLC0415
            import google.auth.transport.requests  # noqa: PLC0415
            creds, _ = google.auth.default()
            if getattr(creds, "signer", None) is not None:
                # The CLIENT's credentials cannot sign but the default ones can: a key-file service account
                # beside an anonymous client — a local object-store emulator, whose client is
                # always anonymous. Sign offline with the key; no token exchange, no network.
                return blob.generate_signed_url(version="v4", expiration=exp, method=method, credentials=creds)
            creds.refresh(google.auth.transport.requests.Request())
            return blob.generate_signed_url(
                version="v4", expiration=exp, method=method,
                service_account_email=creds.service_account_email, access_token=creds.token)
