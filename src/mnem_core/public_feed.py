"""The public-post derivation — the keyless read that turns a path projection delta into PUBLIC FEED rows.

WHY THIS EXISTS. Every other read of the lookup-path projection is scoped to one book — `entries_by_ytype`
says so out loud and explains what a cross-book variant would owe ("a query spanning books would hand back
rows nobody proved a right to"). The public timeline is the one cross-book question that owes nothing,
because the rows it returns are already published in the clear; this module is what decides which rows
those are.

It adds NO projection of its own. The path row for a public post carries the feed facts (`visibility`, the
record's `posted_at`, and a derived sort key), stamped through `Repository.put_public_post`, and the feed
is a plain query over the same store — no second entity, no second table, and nothing that can fall out of
step with the paths it lists. Deciding which rows get stamped is the only new thing the feed needed: the
cross-book query itself was always expressible, because a Datastore ancestor is a key PREFIX and a query
that supplies none spans every book.

THE AUTHORITY IS THE ANCHORED RECORD, AND ONLY THAT. A row exists because the bytes hanging off the
anchored tree say so — never because a request, a parameter, or an in-memory flag said so. This is the
public-mirror gate's rule (`public_mirror.anchored_visibility`: "visibility lives in the sealed, ANCHORED
record, and the writer re-reads it from the anchored tree — never from a request parameter") applied to the
listing surface instead of the byte surface. Concretely a path yields a row iff ALL of:

  1. its anchored bytes are READABLE WITHOUT A KEY — i.e. they are plaintext in the store. A private
     book's leaf is sealed, so it decodes to nothing here and can never enter the feed no matter what its
     cleartext would have claimed. This is the load-bearing half: publication in mnem IS writing the
     record in the clear, so "did the anchored tree publish these bytes?" is not a flag we trust, it is a
     fact we can only observe by succeeding at a keyless read;
  2. the record itself declares `visibility == "public"`. `unlisted` is byte-public but explicitly NOT
     listed (`directory_card`: "NOT listed in the public directory, but WATCHABLE BY LINK"), so the feed —
     a listing — takes `public` alone, narrower than the mirror's byte gate. No default: a record that
     carries no `visibility` is not PROVABLY public, and is refused;
  3. it carries a `posted_at` string — the record's OWN asserted time, which is the feed's sort key.

ORDERING IS `posted_at`, NEVER ANCHOR ORDER. Which book's anchor landed first is an artifact of watcher
scheduling and channel traffic; the reader asked for a timeline. So the row carries the record's asserted
time and the projection sorts on it (see `Repository.public_feed`).

COST. This is the one place the refresh reads LEAF bytes — everywhere else the walk is folder-only and
keyless-by-never-touching-a-leaf. Two cheap gates keep that from becoming "read every blob in every book":
only `.yobj` paths are candidates (a record is a yObj; a photo or a video leaf is not), and only ones whose
carried `size` is under `MAX_RECORD_BYTES` (the size the folder entry already stated — free). Everything
else is skipped without a read.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Iterable, Mapping, Optional

from .store import ContentError

PUBLIC = "public"
RECORD_SUFFIX = ".yobj"

# A `posted_at` must be SHORT and must PARSE as an ISO-8601 timestamp (`valid_posted_at`).
#
# `posted_at` is MEMBER-WRITTEN and otherwise unbounded, and the feed's sort key is derived from it and
# INDEXED. A record asserting a 60 kB `posted_at` produced a 60 kB indexed value — ~40x over Datastore's
# 1500-byte cap on an indexed property — which fails at write time, on the one backend an in-memory fake
# cannot model, and after the root advanced, so it is not retryable: one member could stop their own book
# projecting at all.
#
# THE LENGTH CAP IS NOT REDUNDANT WITH THE PARSE, and it is worth saying why, because the opposite was
# once asserted here and it was wrong. `datetime.fromisoformat` accepts UNBOUNDED FRACTIONAL DIGITS, so
# `"2026-01-01T00:00:00." + "9" * 60000` parses cleanly (verified on CPython 3.13). "A valid timestamp is
# short" is an assumption about a parser, not a property of one. The cap is the bound; the parse is the
# meaning.
#
# The parse earns its place separately: a string that does not parse as a time is not an assertion of a
# time, and a surface whose entire job is to order records BY time then has nothing to order it by.
# `"9999-99-99"` is refused here for the same reason it would be refused as a date anywhere else.
#
# NEITHER of them makes the sort key unique — `fromisoformat` also accepts ANY character as the date/time
# separator, so a validated `posted_at` may contain the `|` that `index.repository.feed_cursor` builds its
# key with. That key owns its own uniqueness; see its docstring.
MAX_POSTED_AT_CHARS = 64
# A record yObj is small. The carried `size` (stated by the parent folder entry — already in hand, no read)
# gates the candidate set, so a large public blob at a `.yobj` path is skipped rather than pulled into
# memory on every refresh.
MAX_RECORD_BYTES = 65536


class PublicFeedUnavailable(ContentError):
    """The store could not be READ, so whether a path is a public post is UNKNOWN.

    This is not "not public", and the difference is the whole reason the class exists. "Not public" is a
    fact of the anchored bytes and is final, so it de-lists the row. "Unknown" is a fact about the store
    this second — and de-listing on it is PERMANENT even though the condition is transient, because a
    refresh advances the book's root and the next delta from that root is empty. The post de-listed by a
    one-off socket error would never be re-examined and never come back.

    So it is raised, and raised BEFORE the repository is touched, exactly like `RefreshIntegrityError`:
    the projection stays at its last good root, and the next anchor or sweep re-derives from the same
    base. A transient condition then retries itself; a deterministic one keeps failing loudly, which is
    the honest outcome for a store that cannot serve bytes the anchored tree references."""


def valid_posted_at(value: Any) -> Optional[str]:
    """`value` IF it is a short, parseable ISO-8601 timestamp, else None. BOTH checks are load-bearing:
    `fromisoformat` accepts unbounded fractional digits, so the parse does not bound the string and the
    length cap is not redundant. See the note above `MAX_POSTED_AT_CHARS`."""
    if not isinstance(value, str) or not value or len(value) > MAX_POSTED_AT_CHARS:
        return None
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return value


def public_post_record(store: Any, kuri: str, *, size: Optional[int] = None) -> Optional[dict]:
    """The record at `kuri` IF the anchored bytes prove it is a public post, else None. RAISES
    `PublicFeedUnavailable` when the bytes could not be read at all.

    Keyless: `store.get` fetches + integrity-checks the blob and nothing unseals it, so a SEALED leaf
    yields ciphertext, fails to decode, and returns None. That is the gate, not an edge case — a private
    book cannot reach this function's `True` branch even if its cleartext claims `visibility: public`.

    THE TWO KINDS OF FAILURE ARE NOT THE SAME FAILURE, and one `except Exception` spanning both is how a
    transient store error silently un-publishes a still-public post for good:

      * the read SUCCEEDED and the bytes are not a public post — sealed (hence not JSON), not an object,
        wrong or absent `visibility`, no parseable `posted_at`. A fact of the anchored tree, and final:
        return None and let the caller de-list.
      * the blob is ABSENT — the anchored tree references bytes this store does not hold. Also final, and
        deliberately NOT this module's alarm: `refresh_tree(verify_leaves=True)` already owns that
        condition and raises `RefreshIntegrityError` for it. A refresh WITHOUT that flag projects such a
        tree today, and the feed must not quietly turn every refresh into a verifying one — so an absent
        leaf is simply not provably public, and is not listed.
      * the read FAILED for any other reason — integrity mismatch, a socket, a 403. NOTHING was learned
        about the record. Raise, so the caller leaves the existing row exactly as it is and retries later.

    THE SPLIT IS BY CALL SITE, NOT BY EXCEPTION CLASS, and that distinction is the whole guard. The
    question is "did bytes arrive", and only WHICH CALL raised can answer it: anything out of `store.get`
    means they did not, anything out of `json.loads` means they did. So the parse is caught BROADLY on
    purpose. Narrowing it to the exceptions a parser is documented to raise is a trap, and a worse one
    than the bare `except` it replaces: `json.loads` also raises `RecursionError` on deeply nested input
    — a `RuntimeError`, not a `ValueError` — so a 32 kB nested-array `.yobj` (well inside
    `MAX_RECORD_BYTES`) would escape a `(ValueError, UnicodeDecodeError)` tuple, propagate as
    "unreadable", and wedge the book: the root never advances, nothing projects, every retry is
    identical. That is member-writable and backend-independent, where the bug this function exists to fix
    was Datastore-only. Catch what a parser CAN raise, not what its documentation lists.

    `store.has` then separates absence from failure on the read side — the same split `ContentStore.get`
    itself documents, translating GENUINE absence and letting a permissions or transport error propagate
    verbatim, precisely so the two are not confused."""
    if size is not None and size > MAX_RECORD_BYTES:
        return None
    try:
        raw = store.get(kuri)
    except Exception as e:  # noqa: BLE001 — absence, integrity, transport: told apart below, not here
        try:
            absent = not store.has(kuri)
        except Exception:  # noqa: BLE001 — if even the probe fails, nothing is known: unknown, not absent
            absent = False
        if absent:
            return None
        raise PublicFeedUnavailable(f"cannot read {kuri} to decide its visibility: {e}") from e
    try:
        record = json.loads(raw)
    except Exception:  # noqa: BLE001 — DELIBERATELY BROAD; see below. Bytes arrived: this cannot mean
        #                               "could not read", so every outcome here is the same final verdict.
        return None                    # bytes came back and are not a JSON record — sealed, or not one
    if not isinstance(record, dict) or record.get("visibility") != PUBLIC:
        return None
    posted_at = valid_posted_at(record.get("posted_at"))
    if posted_at is None:
        return None
    return record


def derive_public_posts(store: Any, book_uuid: str, upserts: Mapping[str, str],
                        removals: Iterable[str] = (),
                        sizes: Optional[Mapping[str, int]] = None) -> tuple[list[dict], list[str]]:
    """`(rows, dropped_paths)` for one book's projection delta.

    Every upserted path is classified: a candidate whose anchored bytes prove it public becomes a row;
    EVERY OTHER upserted path is DROPPED. The drop half matters as much as the add half — a post whose new
    version narrows `visibility` to `granted`, or whose path stopped being a record at all, must lose its
    feed row on the same delta that changed it, or the feed keeps serving a listing the anchored tree no
    longer supports. Removals are dropped for the same reason. Order within the pair is the caller's:
    apply drops first (a path that flipped both ways ends on its new state).

    RAISES `PublicFeedUnavailable` if any candidate's bytes could not be read — the whole delta, not just
    that path, because a partial answer written against an advanced root is one that never gets revisited.
    This is why it is a separate function from `write_public_posts`: everything that can fail happens
    here, so a caller can do all of it BEFORE it touches the repository."""
    sizes = sizes or {}
    rows: list[dict] = []
    dropped: list[str] = [p for p in removals]
    for path, kuri in upserts.items():
        record = (public_post_record(store, kuri, size=sizes.get(path))
                  if path.endswith(RECORD_SUFFIX) else None)
        if record is None:
            dropped.append(path)
            continue
        rows.append({"book_uuid": book_uuid, "path": path, "kuri": kuri,
                     "posted_at": record["posted_at"]})
    return rows, dropped


def feeds_this(repository: Any) -> bool:
    """Does this repository carry the feed surface at all? A repository without it (an older impl, or a
    caller wiring only the path projection) skips the derivation entirely — no reads, no failures. The
    feed is a derived cache: its absence degrades to "no feed", never to a failed refresh of the
    projection that IS load-bearing."""
    return hasattr(repository, "put_public_post")


def write_public_posts(repository: Any, book_uuid: str, rows: list, dropped: Iterable[str]) -> int:
    """Write an ALREADY-DERIVED verdict. Cannot fail on store bytes — it does not read any; that is the
    split. Returns how many rows were upserted."""
    for path in dropped:                       # drops first — a path that flipped lands on its new state
        repository.remove_public_post(book_uuid, path)
    for row in rows:
        repository.put_public_post(**row)
    return len(rows)


def apply_public_posts(store: Any, repository: Any, book_uuid: str, upserts: Mapping[str, str],
                       removals: Iterable[str] = (), sizes: Optional[Mapping[str, int]] = None) -> int:
    """Derive + write one book's public-post rows. Convenience for callers that have nothing to order
    against the derivation; `refresh_tree` calls the two halves separately so the derivation lands before
    the path write. Raises `PublicFeedUnavailable` from the derive half, before anything is written.

    THIS IS ALSO THE REBUILD. A wholesale refresh passes the whole projection as `upserts`, and because
    the feed facts ride on path rows, the `put_book` that preceded it already cleared every stamp in the
    book — so re-deriving from the full path set reconstructs exactly what any sequence of deltas to the
    same root produced. There is deliberately no separate `rebuild_` entry point clearing the stamps
    first: it would be a second way to say the same thing, and one no test could tell from the first.
    `test_public_feed.py::test_a_rebuild_reconstructs_the_incremental_feed` pins the property."""
    if not feeds_this(repository):
        return 0
    rows, dropped = derive_public_posts(store, book_uuid, upserts, removals, sizes)
    return write_public_posts(repository, book_uuid, rows, dropped)
