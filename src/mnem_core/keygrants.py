"""K1 — content-key distribution.

A listener can only decrypt if they hold the book's content key, sealed to their key (keywrap). This gives
those wrapped keys a **discoverable home**: a per-book **key-grant yObj** mapping each recipient's public
key → the content key wrapped to it. A new listener fetches this yObj, finds their entry, and unwraps with
their private key. The entries are individually sealed, so the yObj itself is **cleartext + content-
addressed + safe to serve openly** — only the holder of a recipient private key recovers the content key.

The content key is bound to the book via the keywrap `context`, so a grant for book A can't be unwrapped
as book B. Where the yObj's kuri is recorded (the channel's `functional_metadata`, or the principal
registry) is the home-wiring, separate from this logic.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Any, Optional

from .keywrap import (KeyUnwrapError, PUB_V2_LEN, WRAP_SCHEME_V2, seal_key_to, seal_key_to_v2, unwrap_key,
                      unwrap_key_scheme)

KEYGRANTS_YTYPE = "/ytypes/keygrants/"

# A keyring grants leaf always carries a book's CONTENT key, so its `purpose` is exactly the `purpose`
# path component `content.vault.vault_path(...)` (vault.py:75) stamps when it deposits that same key —
# ONE vocabulary, not two (a grant's purpose and the vault copy's purpose must be the same word, so a key
# is matched back to what it unlocks the same way in both homes). `artifact_naming` uses this literal too
# ("content-key"); do NOT invent a synonym here. The value is hard-coded, not read from vault, so the two
# staying in step is something a test PINS — a drift is a caught regression, not a silent follow.
CONTENT_KEY_PURPOSE = "content-key"

# The on-book grants leaf is ROLE-LABELLED + project-grouped (plan B10):
#   /keyring/<role>/<aa>/<bb>/<project_uuid>/<book_uuid>.yobj
# mirroring the book_registrations grouped shard (`content.taxonomy.grouped_path`): the `<role>` segment
# names the recipient's relationship (writer / reader / …), `<aa>/<bb>` hash-shards the project so the
# parent folder stays bounded, `<project_uuid>/` lists ONE project's grants, and the leaf is keyed on the
# granted book. THE ROLE SEGMENT IS CLEARTEXT AND IS NOT AUTHORITY — it is a LABEL, not a partition: the
# key wrapped inside unlocks the WHOLE book whatever the folder says (this is why the layout is
# "role-LABELLED", never "role-partitioned"). Authority is which key is wrapped INSIDE the leaf (the inner X25519
# seal); no reader may derive who-can-do-what from the path's role (the leaf is deliberately unsealed so a
# guest can reach it, and a book's own writer could otherwise mint a self-promoting twin under a
# higher-role folder). `keyring_book_of` reads only the LEAF STEM (the book uuid), never the role, on
# purpose, and selection MERGES every leaf rather than trusting one (see `select_grants_paths`).
KEYRING_FOLDER = "keyring"
_SHARD_LEVELS, _SHARD_WIDTH = 2, 2   # same geometry as content.taxonomy (levels × width, right-padded)

# Book-local type doc (single construction + validation gate — yettagam-software-design's single-gate
# doctrine; this was a sealed dict with no schema until this pass). uuid = book_uuid (already a real UUID,
# and the grants leaf's own natural key — one leaf per book, always rebuilt+superseded in place).
#
# $version 1.1.0 (was 1.0.0) — B10 ADDED the optional `purpose` field. The bump is load-bearing: book-local
# type registration is register-or-UPGRADE on a `$version` mismatch (`_ensure_type` → `local_type_state`,
# the F1 fix), and `Databook.file_record` validates strict (`additionalProperties: False`) against the
# BOOK's OWN copy — so without the bump, the first grants leaf carrying `purpose` would be REJECTED on every
# book an older build provisioned (the exact bug an earlier fix closed for `book_registration.origin_request`).
# `purpose`
# $version 1.2.0 — ADDED the optional `schemes` map (recipient public key hex → wrap scheme, e.g.
# "x25519+ml-kem-1024/v2"), post-quantum plan Q1.3. A recipient with no entry is v1 (`x25519/v1`), so every
# leaf written before this bump still reads, and a v1-only envelope is emitted WITHOUT the field (byte-
# identical to before). This build only READS it; writers start recording it in the v2-grants step.
# `purpose`
# is OPTIONAL (not in `required`) so the change is additive: a pre-1.1.0 leaf with no `purpose` still
# validates against the upgraded doc, and a book AHEAD of this build is left alone (never downgraded).
KEYGRANTS_TYPE_DOC = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.2.0",
    "$role": "type-definition", "name": "keygrants", "label": "Key Grants",
    "description": "Book-local: a per-book key-grant yObj mapping each recipient's public key to the "
                   "book's content key wrapped to it. Cleartext + content-addressed; each "
                   "`grants` entry is individually sealed, so only the holder of a recipient private key "
                   "recovers the content key.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "schema": {"type": "object",
               "properties": {"book_uuid": {"type": "string"}, "grants": {"type": "object"},
                              "purpose": {"type": "string"},
                              "schemes": {"type": "object"}},
               "required": ["book_uuid", "grants"]},
}


def _ensure_type(book: Any, *, key: bytes, signer: Any) -> Optional[dict]:
    """Register-or-UPGRADE the book-local `keygrants` type. Returns the type-def leaf's `_pending` record
    (`{path, kuri, change}`) when it FILED one this call, else None. The caller MUST append a returned
    record to `book._pending` so the type-definition leaf rides the same anchor's `documents`/`leaf_kuris`
    — mirrors `physical.inventory._define_record_type`; otherwise a real tree write goes un-attested.

    Version-aware via `local_type_state`, so BUMPING `KEYGRANTS_TYPE_DOC["$version"]` is all it takes for a
    new property (the role-partitioned keyring's `purpose`, plan B10) to reach a book an older build
    provisioned. This used to be if-absent-only, which is what made a new field un-fileable on every
    existing operator book (the same root cause as `book_registration.origin_request`)."""
    from .book_local_types import (TYPE_ABSENT, TYPE_AHEAD, TYPE_CURRENT, TYPE_MAJOR_MISMATCH,
                                   define_local_type, local_type_path, local_type_state)
    from .cascade import normalize_path

    state = local_type_state(book, KEYGRANTS_TYPE_DOC, key=key)
    # TYPE_MAJOR_MISMATCH is hands-off like AHEAD: never auto-reconcile a non-additive (MAJOR) gap here.
    if state in (TYPE_CURRENT, TYPE_AHEAD, TYPE_MAJOR_MISMATCH):
        return None
    kuri = define_local_type(book, KEYGRANTS_TYPE_DOC, key=key, signer=signer)
    return {"path": normalize_path(local_type_path("keygrants")), "kuri": kuri,
            "change": "added" if state == TYPE_ABSENT else "modified"}


def _context(book_uuid: str) -> bytes:
    """Domain-separate the keywrap by book → a grant can't be replayed across books."""
    return f"mnem-content-key:{book_uuid}".encode("utf-8")


def _shard_prefix(key: str) -> str:
    """The `<aa>/<bb>` shard directory prefix for `key` — the SAME geometry as `content.taxonomy`
    (`_SHARD_LEVELS` × `_SHARD_WIDTH`, right-padded with '0' when the key is short). Kept in step so a
    keyring leaf shards identically to book_registrations' grouped shard."""
    n = _SHARD_LEVELS * _SHARD_WIDTH
    padded = key if len(key) >= n else (key + "0" * n)[:n]
    return "/".join(padded[i * _SHARD_WIDTH:(i + 1) * _SHARD_WIDTH] for i in range(_SHARD_LEVELS))


def _safe_component(value: str, what: str) -> str:
    """One path component, validated. `role` comes from a best-effort chain/label lookup and
    `project_uuid` / `book_uuid` from the custody ledger — externally influenced values built into a path,
    so a `/` or `..` (or a leading dot, or whitespace) that would ESCAPE the `/keyring` subtree is rejected
    LOUDLY here rather than silently writing a grant outside its home."""
    if not value or not isinstance(value, str):
        raise ValueError(f"keyring path needs a non-empty {what} (got {value!r})")
    if "/" in value or "\\" in value or value.startswith(".") or value.strip() != value:
        raise ValueError(f"keyring {what} {value!r} is not a single safe path component "
                         "(no '/', '\\', leading '.', or surrounding whitespace)")
    return value


def keyring_group_dir(role: str, project_uuid: str) -> str:
    """The listable directory of ONE (role, project)'s grants leaves:
    `/keyring/<role>/<aa>/<bb>/<project_uuid>` (no trailing slash). List this to enumerate that role's
    grants for a project — the O(project) read the grouped layout buys."""
    role = _safe_component(role, "role")
    project_uuid = _safe_component(project_uuid, "project_uuid")
    return f"/{KEYRING_FOLDER}/{role}/{_shard_prefix(project_uuid)}/{project_uuid}"


def keyring_leaf_path(role: str, project_uuid: str, book_uuid: str) -> str:
    """The role-labelled, project-grouped grants-leaf path (plan B10):
    `/keyring/<role>/<aa>/<bb>/<project_uuid>/<book_uuid>.yobj`. The `<role>` is a cleartext label, NOT
    authority and NOT a partition (see the module note). The leaf is keyed on `book_uuid` — one grants leaf
    per granted book per (role, project)."""
    book_uuid = _safe_component(book_uuid, "book_uuid")
    return f"{keyring_group_dir(role, project_uuid)}/{book_uuid}.yobj"


def flat_keyring_leaf_path(book_uuid: str) -> str:
    """The LEGACY un-grouped grants-leaf path `/keyring/<book_uuid>.yobj` — where grants were filed before
    B10 grouped them. It is still a LIVE write target (any writer without the role/project resolvers wired,
    e.g. the hosted control plane's console, files here), so readers merge it in alongside any grouped leaf
    (`select_grants_paths`) rather than letting either layout shadow the other."""
    book_uuid = _safe_component(book_uuid, "book_uuid")
    return f"/{KEYRING_FOLDER}/{book_uuid}.yobj"


def is_grouped_keyring_path(path: str) -> bool:
    """True iff `path` is a role-labelled grouped grants leaf (B10 layout), False for the legacy flat
    `/keyring/<book>.yobj`. Decided by DEPTH — a grouped leaf is `/keyring/<role>/<aa>/<bb>/<proj>/<book>`
    (≥ 6 segments) — never by reading the role segment (which is not authority): ANY role string, known or
    not, yields a grouped leaf, so there is no whitelist a role name can fall outside of."""
    segs = [s for s in str(path).strip("/").split("/") if s]
    return len(segs) >= 6 and segs[0] == KEYRING_FOLDER


def keyring_book_of(path: str) -> str:
    """The book_uuid a keyring leaf is FOR — its filename stem — for BOTH layouts. Reads ONLY the leaf
    stem, never the `<role>` path segment: the role is cleartext and carries no authority, so matching a
    leaf to its book must not depend on it (a writer could otherwise file a twin under a higher-role folder
    and have it picked up)."""
    stem = str(path).rstrip("/").rsplit("/", 1)[-1]
    return stem[:-5] if stem.endswith(".yobj") else stem


def select_grants_paths(candidate_paths, book_uuid: str) -> "list[str]":
    """EVERY keyring leaf in `candidate_paths` (from a folder listing) that carries grants for `book_uuid`,
    in a deterministic MERGE ORDER — legacy flat twins first, then grouped leaves, each group sorted.
    The caller reads them ALL and merges (`merge_grants`); it must never read only one.

    WHY NOT "PICK THE BEST ONE" (the earlier lesson, correctly applied). Several leaves for the same book can
    legitimately coexist: a writer with the role/project resolvers wired files a grouped leaf while one
    without them (the hosted control plane's console) files the FLAT leaf, and `role` is recomputed from mutable
    chain state on every delivery, so a read grant then a write grant land under `reader/` then `writer/`.
    Any rule that PREFERS one candidate (by layout, or by `sorted(...)[0]`) therefore makes the other
    leaf's grants invisible — and since each leaf is a full snapshot, "invisible" means a delivered key that
    cannot be unwrapped, with the delivery having reported success. Merging is what makes every writer's
    write readable: the maps are cleartext and keyed by recipient public key, each value is individually
    sealed, so a union can only ADD reachable grants and an alien entry simply fails to unwrap.

    Ordering here is for DETERMINISM only (a stable last-wins on the rare same-recipient collision, where
    both values wrap the same content key anyway) — never for correctness. In particular do NOT reason
    about which layout "sorts last": with hex book uuids and lowercase role words a flat twin can never
    sort after a `reader/`/`writer/` grouped leaf (`[0-9a-f]` < `r`), so the flat-sorts-last hazard an earlier
    fix hit
    under `/projects/` does not even arise here — which is exactly why a sort-order-shaped argument must not
    be what the layout's safety rests on."""
    grouped, flat = [], []
    for p in candidate_paths:
        if keyring_book_of(p) != book_uuid:
            continue
        (grouped if is_grouped_keyring_path(p) else flat).append(p)
    return sorted(flat) + sorted(grouped)


def merge_grants(leaves, book_uuid: str) -> Optional[dict]:
    """Merge several `keygrants` leaves for `book_uuid` (in `select_grants_paths` order) into ONE envelope
    whose `grants` map is the UNION of theirs — the read half of the no-shadowing rule above. Later leaves
    win a same-recipient collision (both wrap the same content key, so either unwraps). Leaves for another
    book, or non-dict junk, are SKIPPED (a grants leaf names its own book; merging across books would
    produce entries that cannot unwrap under this book's keywrap context). Returns None if nothing merged,
    so the caller can still tell "no grant on file" from "an empty grant"."""
    merged: dict = {}
    schemes: dict = {}
    purpose = None
    seen = False
    for leaf in leaves:
        if not isinstance(leaf, dict) or leaf.get("book_uuid") != book_uuid:
            continue
        entries = leaf.get("grants")
        if not isinstance(entries, dict):
            continue
        seen = True
        merged.update(entries)
        # A recipient's scheme travels with the leaf whose grant WON (later leaf wins), so a grant is never
        # paired with another leaf's scheme: drop the older entry, then take this leaf's if it records one.
        leaf_schemes = leaf.get("schemes") if isinstance(leaf.get("schemes"), dict) else {}
        for recipient in entries:
            schemes.pop(recipient, None)
            if recipient in leaf_schemes:
                schemes[recipient] = leaf_schemes[recipient]
        if leaf.get("purpose"):
            purpose = leaf["purpose"]
    if not seen:
        return None
    return _envelope(book_uuid, merged, purpose=purpose or CONTENT_KEY_PURPOSE, schemes=schemes)


def _envelope(book_uuid: str, grants: dict, *, purpose: str = CONTENT_KEY_PURPOSE,
              schemes: "dict | None" = None) -> dict:
    env = {
        "ytype": KEYGRANTS_YTYPE, "ytype_label": "Key Grants",
        "name": f"keygrants-{book_uuid[:8]}", "label": f"key grants for {book_uuid[:8]}…",
        "description": f"content-key grants for book {book_uuid}",
        "uuid": book_uuid, "graph": [],
        "book_uuid": book_uuid, "grants": grants, "purpose": purpose,
    }
    if schemes:
        env["schemes"] = dict(schemes)
    return env


def empty_grants(book_uuid: str, *, purpose: str = CONTENT_KEY_PURPOSE) -> dict:
    return _envelope(book_uuid, {}, purpose=purpose)


def add_grant(grants_yobj: dict, content_key: bytes, recipient_public: bytes, *,
              hybrid_public: "bytes | None" = None) -> dict:
    """Return a new key-grant yObj with `content_key` wrapped to `recipient_public` added (idempotent per
    recipient — re-granting overwrites). Does not mutate the input. PRESERVES the leaf's existing `purpose`
    (defaulting to `CONTENT_KEY_PURPOSE`) so extending a grant never drops the field.

    The grant stays keyed by the recipient's X25519 public key (their `enc_key`), whatever the wrap. With
    `hybrid_public` (the recipient's published 1600-byte X25519+ML-KEM-1024 key, whose X25519 half must be
    `recipient_public`) the key is sealed v2 and `schemes[recipient]` records it; without it the grant is v1
    and any older scheme label for that recipient is dropped, so a re-grant never leaves a stale v2 label."""
    book_uuid = grants_yobj["book_uuid"]
    schemes = dict(grants_yobj.get("schemes") or {})
    if hybrid_public is not None:
        hybrid_public = bytes(hybrid_public)
        if len(recipient_public) != 32 or len(hybrid_public) != PUB_V2_LEN or hybrid_public[:32] != bytes(recipient_public):
            raise ValueError("hybrid_public must be the recipient's 1600-byte hybrid key, whose X25519 half "
                             "is recipient_public")
        wrapped = seal_key_to_v2(content_key, hybrid_public, context=_context(book_uuid))
        schemes[recipient_public.hex()] = WRAP_SCHEME_V2
    else:
        wrapped = seal_key_to(content_key, recipient_public, context=_context(book_uuid))
        schemes.pop(recipient_public.hex(), None)
    grants = dict(grants_yobj.get("grants", {}))
    grants[recipient_public.hex()] = wrapped.hex()
    return _envelope(book_uuid, grants, purpose=grants_yobj.get("purpose", CONTENT_KEY_PURPOSE),
                     schemes=schemes)


def validate_grants(book: Any, grants_yobj: dict, *, key: bytes, signer: Any) -> Optional[dict]:
    """Register the book-local `keygrants` type (if not already) and schema-validate `grants_yobj` — call
    this BEFORE filing it. Mutates `grants_yobj` in place (stamps `ytype_version`). The delivery caller
    (the auto-approver) keeps its own file/pending/anchor bookkeeping; this is just the
    single construction+validation gate every yObj must pass through before it's persisted.

    Returns the type-def leaf's `_pending` record when a book-local type was FILED this call (else None);
    the caller MUST append it to `book._pending` so the type definition is attested by the anchor commit
    (see `_ensure_type`)."""
    from .book_local_types import book_local_resolver
    from .schema import validate_yobj

    typedef = _ensure_type(book, key=key, signer=signer)
    validate_yobj(grants_yobj, strict=True, require_schema=True, load=book_local_resolver(book, key=key))
    return typedef


def grant_for(grants_yobj: dict, recipient_public: bytes) -> Optional[bytes]:
    """The wrapped content key for `recipient_public`, or None if this recipient has no grant."""
    w = grants_yobj.get("grants", {}).get(recipient_public.hex())
    return bytes.fromhex(w) if w else None


def scheme_for(grants_yobj: dict, recipient_public: bytes) -> Optional[str]:
    """The wrap scheme recorded for `recipient_public`'s grant, or None (= `x25519/v1`, the only scheme before
    schemes were recorded)."""
    schemes = grants_yobj.get("schemes")
    return schemes.get(recipient_public.hex()) if isinstance(schemes, dict) else None


def unwrap_content_key(grants_yobj: dict, recipient_private: bytes, recipient_public: bytes) -> bytes:
    """A listener recovers the book's content key from their grant. Raises `KeyUnwrapError` if there is no
    grant for them, or the private key / book context doesn't match (the AEAD check fails)."""
    wrapped = grant_for(grants_yobj, recipient_public)
    if wrapped is None:
        raise KeyUnwrapError("no content-key grant for this recipient")
    return unwrap_key_scheme(wrapped, recipient_private, scheme=scheme_for(grants_yobj, recipient_public),
                             context=_context(grants_yobj["book_uuid"]))


# ---- Packet-2 keyring (the JOINER side of ops/seal-content-key.py) ---------------------------------
# The onboarding bootstrap key does NOT ride the grants-leaf shape above — it rides INLINE in the
# join_response `keyring` (Packet 2), because `content.keydelivery` explicitly does not auto-deliver the
# FIRST key (the joiner isn't `find_principal`-resolvable until they sign set_principal_channel). So
# `ops/collect-keys.py` (which reads the on-chain grants leaf — now the role-partitioned
# `/keyring/<role>/<aa>/<bb>/<project_uuid>/<book_uuid>.yobj`, with the legacy flat `/keyring/<book>.yobj`
# still resolved as a fallback) will NOT find the bootstrap key — unwrap it with THIS, and use collect-keys
# only for SUBSEQUENT auto-delivered grants.

def seal_keyring_entry(book_uuid: str, channel, content_key: bytes, enc_key_hex: str, *,
                       hybrid_public: "bytes | None" = None, book_label: "str | None" = None) -> dict:
    """Build ONE Packet-2 `keyring` entry: `{bookUUID, channel, book_label, sealed_key_b64, sha256[, scheme]}`, the
    shape `unwrap_keyring_entry` opens (and `ops/seal-content-key.py::seal_book_key_entry` builds in the archivist).
    Sealed under the per-book context. With `hybrid_public` (the joiner's 1600-byte hybrid key, whose X25519 half is
    `enc_key_hex`) the entry is v2 and records `scheme`; without it, v1 with no `scheme` (byte-compatible with before).

    This is the mechanical sealer: it does NOT choose the scheme. A custodian sealing to a joiner goes through
    `keydelivery.join_keyring_entry`, which picks v2 by the joiner's `enc_keys[]` entry and fails closed for a joiner
    that carries a PQ-seed entry. The raw key never appears in the entry."""
    content_key = bytes(content_key)
    if len(content_key) != 32:
        raise ValueError(f"content key must be 32 bytes, got {len(content_key)}")
    recipient = bytes.fromhex(str(enc_key_hex))
    if len(recipient) != 32:
        raise ValueError("enc_key_hex must be the joiner's 32-byte X25519 public key")
    scheme = None
    if hybrid_public is not None:
        hybrid_public = bytes(hybrid_public)
        if len(hybrid_public) != PUB_V2_LEN or hybrid_public[:32] != recipient:
            raise ValueError("hybrid_public must be the joiner's 1600-byte hybrid key, whose X25519 half is enc_key")
        sealed = seal_key_to_v2(content_key, hybrid_public, context=_context(book_uuid))
        scheme = WRAP_SCHEME_V2
    else:
        sealed = seal_key_to(content_key, recipient, context=_context(book_uuid))
    entry = {"bookUUID": book_uuid, "channel": str(channel), "book_label": book_label or book_uuid,
             "sealed_key_b64": base64.b64encode(sealed).decode("ascii"),
             "sha256": hashlib.sha256(sealed).hexdigest()}
    if scheme:
        entry["scheme"] = scheme
    return entry


def unwrap_keyring_entry(entry: dict, recipient_private: bytes) -> bytes:
    """Recover ONE Packet-2 `keyring` entry's content key. The entry is
    `{bookUUID, channel, [book_label,] sealed_key_b64, sha256}` exactly as
    `ops/seal-content-key.py::seal_book_key_entry` builds it:
      - `sealed_key_b64` = base64(`seal_key_to(content_key, joiner_enc_public, context=_context(bookUUID))`);
      - `sha256`         = sha256(**the sealed blob**) — a DELIVERY-INTEGRITY checksum of the WRAPPED bytes,
                           **NOT** the hash of the plaintext key. (Hashing the unwrapped key gives a
                           different digest — a real misread that looks like a wrong-key alarm; it isn't.)
    We verify that checksum first, then AEAD-unwrap under the SAME per-book context, so a tampered or
    cross-book entry fails loud (`KeyUnwrapError`). The entry's `scheme` decides the unwrap: absent = v1 (the
    32-byte key or a 96-byte bundle opens it), `x25519+ml-kem-1024/v2` = v2 (needs the 96-byte bundle)."""
    book_uuid = entry.get("bookUUID") or entry.get("book_uuid")
    if not book_uuid:
        raise KeyUnwrapError("keyring entry has no bookUUID")
    if "sealed_key_b64" not in entry:
        raise KeyUnwrapError(f"keyring entry for {book_uuid} has no sealed_key_b64")
    sealed = base64.b64decode(entry["sealed_key_b64"])
    declared = entry.get("sha256")
    if declared and hashlib.sha256(sealed).hexdigest() != declared:
        raise KeyUnwrapError(f"keyring entry sha256 mismatch for {book_uuid} — delivery corrupted or tampered")
    return unwrap_key_scheme(sealed, recipient_private, scheme=entry.get("scheme"), context=_context(book_uuid))


def unwrap_join_keyring(join_response: dict, recipient_private: bytes) -> "dict[str, bytes]":
    """Every content key in a Packet-2 `join_response.keyring`, unwrapped with the joiner's enc-PRIVATE →
    `{bookUUID: content_key_bytes}`. Verifies each entry's delivery checksum + per-book context. Raises
    `KeyUnwrapError` on any bad entry. Empty keyring → `{}` (e.g. a re-join whose keys already delivered)."""
    out: "dict[str, bytes]" = {}
    for entry in join_response.get("keyring", []) or []:
        book_uuid = entry.get("bookUUID") or entry.get("book_uuid")
        out[book_uuid] = unwrap_keyring_entry(entry, recipient_private)
    return out
