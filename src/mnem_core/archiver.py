"""Upload / retrieve flow — file content to a mnembook and get it back.

Composes the content byte layers (store + crypto) with an **injected mnembook client** (the chain
placement, duck-typed so `content` keeps no chain dependency). What is stored and content-addressed
is the **sealed** blob, so the kuri (== the arikuri filed on the channel) addresses *ciphertext*:
the store's integrity check still holds, and bytes at rest are encrypted — the read boundary. A
reader needs both the kuri (from the channel's arikuri list) and the content key to recover the
plaintext. The sealed blob is bound (AAD) to its channel, so it can't be replayed onto another.
"""
from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from .crypto import DecryptionError, seal, unseal
from .store import ContentStore


@runtime_checkable
class Mnembook(Protocol):
    """The chain-placement surface the flow needs (satisfied by mnembook.MnembookClient).

    The upload/retrieve flow needs only `add_arikuri`/`list_arikuris`. The shared commit tail
    (`content.commit_root`) also drives the COMMIT surface below off this same client — every
    anchor path (Stack's, and the inventory / request-book `PrincipalBook.anchor`) lands a
    commit through it. The commit methods are declared here so the tail's `chain` argument has
    a documented shape; the tail probes the v5/v6 methods defensively (`getattr` + fallback), so
    a thin fake that implements only the arikuri pair still works (it routes to the legacy path)."""

    def add_arikuri(self, kuri: str, channel_id: int, *, signer: Any) -> None: ...
    def list_arikuris(self, channel_id: int) -> list[str]: ...

    # --- the commit-tail surface (content.commit_root); v5/v6 methods are probed defensively ---
    def has_arikuri(self, kuri: str, channel_id: int) -> bool: ...
    def request_commit_lock(self, channel_id: int, *, signer: Any) -> Any: ...
    def release_commit_lock(self, channel_id: int, *, signer: Any) -> Any: ...
    def channel_commit_head(self, channel_id: int) -> Any: ...
    def channel_commit_size(self, channel_id: int) -> int: ...
    def channel_commit_policy(self, channel_id: int) -> dict: ...
    def supports_batch_commit(self) -> bool: ...
    def update_custodian_metadata(self, channel_id: int, *, from_kuri: Any, to_kuri: str,
                                  commit_kuri: str, signer: Any, **kwargs: Any) -> Any: ...
    def update_custodian_metadata_with_arikuris(self, channel_id: int, *, from_kuri: Any,
                                                to_kuri: str, commit_kuri: str, arikuris: Any,
                                                signer: Any, **kwargs: Any) -> Any: ...


def _context(channel_id: int) -> bytes:
    """AAD binding a sealed blob to its channel (a mnembook)."""
    return f"mnembook:{channel_id}".encode()


class Archiver:
    def __init__(self, store: ContentStore, mnembook: Mnembook):
        self.store = store
        self.mnembook = mnembook

    def archive(self, data: bytes, channel_id: int, *, key: bytes, public: bool = False,
                shared: bool = False) -> str:
        """Seal → content-address the sealed blob → store it, WITHOUT filing the arikuri on the chain.
        Returns the kuri. The chain placement is deferred (the async / lazy-chain path queues the arikuri
        in the outbox); `upload` is this plus the synchronous `add_arikuri`.

        `public=True` stores the bytes PLAINTEXT (no seal, no channel AAD) — for a leaf whose payload is
        ALREADY per-recipient sealed and must be readable WITHOUT the book's content key (e.g. a keydelivery
        grants leaf: sealed to the recipient's enc_key, but a guest can't hold the principal-book key to
        unwrap an outer seal). The same pattern channel_config uses (public bytes straight to the store).
        Read such a leaf RAW (`store.get(kuri)`), never via `retrieve` (which unseals).

        `shared=True` additionally puts the blob in the DEPLOYMENT-WIDE namespace instead of this book's,
        which is what makes one address serve every book that publishes the same bytes.

        THE TWO FLAGS ARE SEPARATE ON PURPOSE, and collapsing them into one would be a silent security
        change. `public=True` alone has existing callers — correspondence responses, email envelope records,
        keygrants leaves — whose bytes are plaintext because they are sealed by other means, NOT because
        anyone may read them. They stay in their book's own namespace, which is where the per-book signed-URL
        minters, the presence prober and the replication walkers all look. Only a caller that means "these
        bytes are meant to be world-readable" passes `shared`, and it has to say so."""
        if shared and not public:
            raise ValueError("archive(shared=True) requires public=True — a blob sealed to this book's "
                             "content key is unreadable to anyone else, so putting it in the shared "
                             "namespace publishes nothing and only makes the bytes reachable")
        blob = data if public else seal(data, key, context=_context(channel_id))
        return self.store.put(blob, shared=shared)

    def upload(self, data: bytes, channel_id: int, *, key: bytes, signer: Any, public: bool = False,
               shared: bool = False) -> str:
        """Seal → content-address the sealed blob → file the kuri as an arikuri on the channel.
        Returns the kuri (now an arikuri on the mnembook). `public=True` stores plaintext, `shared=True`
        puts it in the deployment-wide namespace (see `archive`)."""
        kuri = self.archive(data, channel_id, key=key, public=public, shared=shared)
        self.mnembook.add_arikuri(kuri, channel_id, signer=signer)
        return kuri

    def retrieve(self, kuri: str, channel_id: int, *, key: bytes) -> bytes:
        """Inverse of upload: fetch the sealed blob by kuri (the store verifies integrity by
        re-hashing), then unseal it with the content key + channel context.

        The two failure modes are DISTINCT and self-diagnosing — the ambiguity once cost a long
        investigation (a 'DecryptionError context mismatch', which turned out to be an ORPHANED store — the blob
        absent, not a bad key):
        - **`ContentError` ("unknown kuri")** — the blob is NOT in this store. The chain may attest the
          kuri (an arikuri) while the content never landed / lives on another node — an orphan / store
          desync. This is a REPLICATION problem, not a crypto one. (Verify-after-write, audit rule 2,
          now prevents anchoring such a root going forward.)
        - **`DecryptionError`** — the blob IS present but won't open: the content KEY is wrong, or it was
          sealed under a DIFFERENT channel context than `mnembook:{channel_id}` (content sealed on
          another channel, or read with the wrong per-book key). The message names the channel so the
          next occurrence says which — not a mystery."""
        sealed = self.store.get(kuri)                       # ContentError("unknown kuri") ⇒ orphan/desync
        return self.unseal(kuri, sealed, channel_id, key=key)

    def unseal(self, kuri: str, sealed: bytes, channel_id: int, *, key: bytes) -> bytes:
        """`retrieve`'s second half, for bytes the caller has ALREADY fetched and verified against `kuri`
        (a `ContentStore.read_batch` frame, or a `get` it kept) — so a many-object reader unseals exactly
        as `retrieve` does, with the same self-diagnosing `DecryptionError`, without fetching again."""
        try:
            return unseal(sealed, key, context=_context(channel_id))
        except DecryptionError as e:
            # A CHUNKED BLOB'S MANIFEST opens only under its own context (`content.chunked`). Asked for
            # as one buffer it is named, never reassembled into memory behind the caller's back.
            from . import chunked

            try:
                manifest = chunked.unseal_manifest(sealed, key, channel_id=channel_id)
            except DecryptionError:
                manifest = None            # neither context opens it: the wrong key or channel, below
            if manifest is not None:
                raise chunked.ChunkedBlobError(kuri, manifest) from None
            raise DecryptionError(
                f"cannot unseal {kuri} on channel {channel_id}: the blob is present but the content key "
                f"or the channel context ({_context(channel_id).decode()}) does not match what sealed it "
                f"— content sealed under a different channel or read with the wrong per-book key") from e

    # ---- chunked blobs (`content.chunked`) ---------------------------------------------------------

    def open_manifest(self, kuri: str, channel_id: int, *, key: bytes):
        """The `chunked.Manifest` at `kuri`, or `None` when `kuri` is an ordinary blob. A blob that opens
        under NEITHER context raises `retrieve`'s own `DecryptionError` — wrong key or channel."""
        from . import chunked

        sealed = self.store.get(kuri)
        try:
            return chunked.unseal_manifest(sealed, key, channel_id=channel_id)
        except DecryptionError:
            pass
        self.unseal(kuri, sealed, channel_id, key=key)       # raises if it is not a plain blob either
        return None

    def read_chunk(self, manifest, index: int, channel_id: int, *, key: bytes) -> bytes:
        """One chunk's plaintext, checked against its place: a chunk moved, reordered or spliced from
        another file fails to open (its AAD names the file id and the index), and a chunk of the wrong
        length is refused — the store already verified its bytes against its kuri."""
        from . import chunked

        kuri = manifest.chunks[index]
        sealed = self.store.get(kuri)
        try:
            plain = chunked.unseal_chunk(sealed, key, channel_id=channel_id, file_id=manifest.file_id,
                                         index=index)
        except DecryptionError as e:
            raise DecryptionError(f"chunk {index} ({kuri}) of a chunked blob will not open on channel "
                                  f"{channel_id}: wrong key, or a chunk out of its place") from e
        if len(plain) != manifest.chunk_length(index):
            raise chunked.ChunkedError(f"chunk {index} is {len(plain)} bytes; the manifest says "
                                       f"{manifest.chunk_length(index)}")
        return plain

    def read_range(self, manifest, start: int, end, channel_id: int, *, key: bytes) -> bytes:
        """Plaintext bytes `[start, end)` of a chunked blob, fetching only the chunks they fall in."""
        from . import chunked

        return b"".join(self.read_chunk(manifest, i, channel_id, key=key)[lo:hi]
                        for i, lo, hi in chunked.plan_range(manifest, start, end))

    def iter_plaintext(self, manifest, channel_id: int, *, key: bytes):
        """Every chunk's plaintext in order — the whole file with one chunk in memory — and the
        plaintext's blake3 checked at the end: a reader that consumed it all has read what was sealed."""
        import blake3 as _blake3

        from . import chunked

        h = _blake3.blake3()
        for i in range(len(manifest.chunks)):
            plain = self.read_chunk(manifest, i, channel_id, key=key)
            h.update(plain)
            yield plain
        if h.hexdigest() != manifest.blake3:
            raise chunked.ChunkedError("the chunked blob's plaintext does not hash to its manifest's blake3")

    def retrieve_from_channel(self, channel_id: int, *, key: bytes) -> dict[str, bytes]:
        """Eval-1 "retrieve it" over a mnembook: list the channel's arikuris and retrieve each
        kuri this node actually holds (a channel may reference content not synced locally).
        Single content key for now; per-content keys (multi-principal) arrive with C7."""
        out: dict[str, bytes] = {}
        for kuri in self.mnembook.list_arikuris(channel_id):
            if self.store.has(kuri):
                out[kuri] = self.retrieve(kuri, channel_id, key=key)
        return out
