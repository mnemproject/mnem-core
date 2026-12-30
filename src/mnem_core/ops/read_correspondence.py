#!/usr/bin/env python3
"""Read a custodian's correspondence REPLY — the OPERATOR side of `content.correspondence` (self-serve).

When you file a `message` to your custodian (ops/file-request.py), they answer it AND deliver the answer into
YOUR OWN principal book — because you filed over the KEYLESS R3 ingress and were never delivered the request
book's content key, so the custodian's `response` on that request-book yObj is SEALED and unreadable to you.
The answer lands at `/correspondence/<YYYY-MM>/<DD>/<request-uuid>.yobj` in your principal book (date-sharded
on the request's stable `created_at`, mirroring the custodian's request book): a PUBLIC (book-unsealed) leaf
whose `sealed` field is the answer text sealed to your enc_key. This tool reads it — exactly
`ops/collect-keys.py` adapted to the correspondence tree:

  1. WALK the `/correspondence` shard tree in your principal book via the index's folder listing, signed
     (`GET /books/{pb}/list?folder=<shard>`, one level per call — the index lists direct children only), or
     just the one leaf matching `--request-uuid`;
  2. for each leaf, get a read capability for its kuri via the SIGNED `/authorize-request` endpoint — you
     authenticate by KEY POSSESSION (a device token vouched for by a chain-key delegation), NOT an unsigned
     self-claim (the same reason collect-keys uses `/authorize-request`, not the host-boundary `/authorize`);
  3. fetch the leaf RAW from the media gateway (public bytes → no book key needed);
  4. `content.correspondence.open_response_leaf` with your enc_private → the answer text.

**Resumable cursor (a SEEN-set, not a water-mark).** A local statefile
(`<keyfile-dir>/correspondence-cursor.json`, per principal book) records the request uuids already read; each
poll LISTS the whole shard tree (cheap — a folder GET, no fetch, no decrypt) but only
FETCHES+unwraps leaves whose uuid is UNSEEN, then records the ones it read. The expensive per-leaf work stays
O(unread); the cursor is ON by default.

Why a seen-SET and NOT a positional high-water-mark: a reply is filed by the REQUEST's stable `created_at`
(its shard), but the custodian ANSWERS (delivers) requests in arbitrary order and arbitrarily later, so a
leaf can land in an ALREADY-POLLED shard — even below a leaf read earlier (a same-day request answered after
one with a lexically-larger uuid, or an old request answered today). A single `(date, uuid)` water-mark would
skip such a late arrival FOREVER. Dedupe by leaf IDENTITY (uuid) never can: unseen ⇒ read, seen ⇒ skip,
order-independent. (This is the one place the reply side must diverge from `inventory.list_requests`, whose
sort key IS arrival order and so is safe to water-mark.)

`--all` re-reads every reply (ignores the seen-set for selection; still records what it read, so it doubles
as a cursor reconcile). A targeted `--request-uuid` read is always cursor-independent. Legacy flat
`/correspondence/<uuid>.yobj` leaves (from before sharding) carry the same uuid key, so they dedupe uniformly
— read once, then seen. A pre-existing cursor in the old `after_path`/`legacy_done` format is treated as an
empty seen-set (one safe full re-read, then steady-state) — a re-read is idempotent, never a data loss.

No content key in, the answer out. Requires your chain key (`sr25519_mnemonic`) to sign the request and your
`enc_private_hex` to unwrap the sealed answer (both in your join-keys.json).

  ops/read-correspondence.py --index https://index.example.com --principal-book <your-pb-uuid> \
      --keyfile ~/.mnem-archivist/<deployment>/join-keys.json \
      [--request-uuid <uuid> [--created-at <iso>]] [--all] [--cursor-file <path>] \
      [--media https://media.example.com]

THE OPERATOR VAULT (vault V2) supplies all four of those: bind an identity (`--deployment`/`--identity`,
or let a single-option vault default) and the enc key + mnemonic come from its `keys/join-keys.json`, the
index/media from the deployment's `deployment.json`, the principal book from `identity.json`, and the
CURSOR lives at the identity's `state/correspondence-cursor.json` — identity-scoped, because two seats on
one archive have two different inboxes and one shared cursor would hide one operator's replies from the
other. An explicit flag always wins.

  ops/read-correspondence.py --deployment <name> [--identity <who>] [--all]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from mnem_core.ops import vault_cli as vcli  # the ONE door into the operator vault

# The signed request's freshness/delegation lifetime — matches ops/collect-keys.py (the index re-checks
# freshness on its own clock; the delegation only has to outlive the round-trip).
_DELEGATION_TTL_S = 3600


def _post(url: str, body: dict) -> "tuple[int, dict]":
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req) as r:  # noqa: S310 — operator-provided index URL
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, {"detail": e.read().decode(errors="replace")}


def _misdirect_hint(out: dict, prefix: str = "") -> None:
    """The index's 421 (misdirected — this index does not serve the book's channel) carries the endpoint
    that DOES, in its body. This is a keyless box: print the operator the one-line fix (retry against the
    advertised index). The 421 body arrives as raw text in `detail`."""
    body = out
    if isinstance(out.get("detail"), str):
        try:
            body = json.loads(out["detail"])
        except (ValueError, TypeError):
            body = out
    endpoint = body.get("index_endpoint") if isinstance(body, dict) else None
    print(f"{prefix}this index does not serve this book — its channel is published to {endpoint}; "
          f"retry with --index {endpoint}", file=sys.stderr)


def _get_json(url: str, headers: "dict | None" = None) -> "tuple[int, dict]":
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req) as r:  # noqa: S310 — operator-provided index URL
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, {"detail": e.read().decode(errors="replace")}


def _get(url: str, headers: dict) -> bytes:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req) as r:      # 302→signed URL is followed transparently by urllib
        return r.read()


def _default_media(index_url: str) -> str:
    # index.<domain> → media.<domain> by convention; override with --media
    return index_url.replace("//index.", "//media.", 1) if "//index." in index_url else index_url


CORRESPONDENCE_FOLDER = "/correspondence"
RELAY_FOLDER = "/relay"
DISCOVERY_FOLDER = "/discovery"
DEPLOYMENTS_FOLDER = "/deployments"

# The three lanes an operator's principal book carries, each a `<root>/<YYYY-MM>/<DD>/<uuid>.yobj` shard
# tree keyed on the REQUEST's uuid. One walk, one cursor discipline, three readers — because the only thing
# that differs is which ytype is expected and which opener unseals it.
#
# `discovery` was the gap this tool shipped with: the operator skill's own worked example told an operator
# to poll for the custodian's curated share with this command, and the share lands in `/discovery` — so the
# documented flow answered "no new /correspondence leaves" while the share sat unread one folder over.
LANES = {
    "correspondence": CORRESPONDENCE_FOLDER,
    "relay": RELAY_FOLDER,
    "discovery": DISCOVERY_FOLDER,
    # The fourth lane, and the only one that is not an answer to an ask: what the custodian is RUNNING for
    # this operator. It was built, delivered and anchored (`DeploymentDeliverer`) while THIS reader knew
    # nothing about it — so the record landed in the operator's own book and no operator tool could open
    # it. A lane nothing reads is a lane that does not exist.
    "deployments": DEPLOYMENTS_FOLDER,
}


# ── pure walk / prune / cursor core (no I/O — unit-tested in isolation) ──────────────────────────────────

def _is_leaf(path: str) -> bool:
    return str(path).endswith(".yobj")


def _is_sharded_leaf(path: str, root_folder: str = CORRESPONDENCE_FOLDER) -> bool:
    """A leaf at the sharded home `<root>/<YYYY-MM>/<DD>/<uuid>.yobj` (4 segments), vs. a LEGACY flat
    `<root>/<uuid>.yobj` (2 segments). Both carry the SAME uuid key, so both dedupe uniformly against the
    seen-set; this only decides which twin to prefer when a request has both (the sharded one)."""
    top = root_folder.strip("/")
    parts = [s for s in str(path).split("/") if s]
    return _is_leaf(path) and len(parts) == 4 and parts[0] == top


def _wins(candidate: str, incumbent: str, root_folder: str) -> bool:
    """Which of two leaves carrying the SAME uuid the operator should be shown.

    A sharded leaf still beats a legacy flat twin — that was the original rule and it stands. What it did
    not cover is TWO SHARDED leaves with one uuid, which the deterministic request uuid makes ordinary: a
    request's uuid is seeded from kind+target+requester+params, so re-asking the same question (`discover`
    scope=projects, say) yields the IDENTICAL uuid with a NEW `created_at` — and `discovery_path` shards on
    `created_at`, so the answer lands in a DIFFERENT shard rather than superseding the old one. The seed
    exists so an identical re-ask supersedes; the shard exists so the tree scales; together they make
    siblings.

    The old rule then resolved that collision by accident of walk order (`stack.pop()` is LIFO over
    folders, and any sharded leaf overwrote the incumbent), so a custodian could answer a re-ask and the
    operator would keep being shown a WEEKS-OLD answer to the same question, with the new one enumerated
    and silently discarded. Seen live: one `discover` uuid in three date shards, and the Reading Room's
    mailbox showing an older share in place of the newest answer.

    So among sharded leaves the NEWEST shard wins. The shard path is fixed-width date segments
    (`<root>/<YYYY-MM>/<DD>/<uuid>.yobj`), so lexical order IS date order — no parsing, and a malformed
    path simply loses to a well-formed one rather than raising."""
    cand_sharded = _is_sharded_leaf(candidate, root_folder)
    if not cand_sharded:
        return False                              # a legacy flat leaf never displaces anything
    if not _is_sharded_leaf(incumbent, root_folder):
        return True                               # …but a sharded one always displaces a flat twin
    return candidate > incumbent


def _leaf_uuid(path: str) -> str:
    """The request uuid a `/correspondence` leaf carries — its basename without `.yobj`. STABLE across a
    re-delivery (supersede-in-place keeps the same leaf) and IDENTICAL for a legacy flat leaf and its sharded
    twin, so it is the natural seen/dedupe key — independent of WHERE in the tree the leaf sits, which is
    exactly why it survives a reply delivered late/out-of-order into an already-polled shard."""
    base = str(path).rsplit("/", 1)[-1]
    return base[:-len(".yobj")] if base.endswith(".yobj") else base


def leaf_identity(path: str, root_folder: str) -> str:
    """What makes two leaves THE SAME leaf, per lane.

    The three date-sharded lanes file one leaf per REQUEST, named for its uuid, and the same request can
    appear in two shards (a legacy flat twin, or a re-file) — so identity is the uuid and the duplicate is
    collapsed. `/deployments` is filed by PLACEMENT instead: `/deployments/<project_uuid>/<code_book>/
    service.yobj`, one per (project, code book), and EVERY leaf is named `service.yobj`. Keying that on the
    basename makes every deployment in the book collapse onto the single id `service`, and an operator with
    four running services sees one. Identity there is the path."""
    return str(path) if str(root_folder).rstrip("/") == DEPLOYMENTS_FOLDER else _leaf_uuid(str(path))


def walk_all_leaves(list_fn: "Callable[[str], list[dict]]",
                    root_folder: str = CORRESPONDENCE_FOLDER) -> "list[dict]":
    """List-only walk of the ENTIRE `<root_folder>` shard tree with `list_fn(folder) -> [entry,…]` (each
    entry a `{path, kuri, …}` dict from the index folder listing). Returns ONE entry per request uuid — a
    sharded leaf wins over a legacy flat twin. Descends every folder the tree actually has; deliberately NOT
    path-pruned, because a leaf is filed by the REQUEST's `created_at` yet the custodian may deliver it
    arbitrarily later and in any order, so a leaf can appear in ANY past shard between polls — no shard is
    ever provably complete. Listing is a cheap GET (no fetch, no decrypt); the expensive
    per-leaf authorize+fetch+unwrap stays O(unread) via the caller's seen-set. Correctness over list calls."""
    by_uuid: "dict[str, dict]" = {}
    stack = [root_folder]
    while stack:
        folder = stack.pop()
        for e in list_fn(folder):
            p = str(e.get("path", ""))
            if _is_leaf(p):
                u = leaf_identity(p, root_folder)
                if u not in by_uuid or _wins(p, str(by_uuid[u].get("path", "")), root_folder):
                    by_uuid[u] = e
            else:
                stack.append(p)
    return list(by_uuid.values())


def select_unread(entries: "list[dict]", seen: "set[str]") -> "list[dict]":
    """The leaf entries whose request uuid is NOT in `seen`, sorted by path (date-then-uuid, newest last).
    Skip is by leaf IDENTITY (uuid), never a positional water-mark — so a reply delivered late into an
    already-polled shard is still read, never skipped."""
    fresh = [e for e in entries if _leaf_uuid(str(e.get("path", ""))) not in seen]
    return sorted(fresh, key=lambda e: str(e.get("path", "")))


# ── I/O: folder listing + cursor statefile ──────────────────────────────────────────────────────────────

class ListingRefused(Exception):
    """The index would not list the book for this key: nothing is known about what is in it."""


def _list_folder(index_url: str, principal_book: str, folder: str, sign=None) -> "list[dict]":
    """The DIRECT children of `folder` in `principal_book` (one level — the index resolver lists direct children
    only). Each entry carries `path` (+ `kuri` for leaves), the kuri to name in the signed `/authorize-request`.
    `sign()` gives the headers of one signed listing (`list_signer`): an index may ask for them. Empty on any
    other non-200; a refusal raises `ListingRefused`, for it is not the same as no reply."""
    q = urllib.parse.urlencode({"folder": folder})
    status, out = _get_json(f"{index_url.rstrip('/')}/books/{principal_book}/list?{q}",
                            sign() if sign is not None else None)
    if status in (401, 403):
        raise ListingRefused(f"the index refused to list {folder} in {principal_book} ({status}): this key may not "
                             f"read it, or this machine's clock is wrong")
    if status != 200:
        return []
    return list(out.get("entries", []))


def list_signer(mnemonic: str, principal_book: str):
    """`sign()` for `_list_folder`: the headers of one signed listing. The chain key signs one delegation, on the
    first call; each listing then has its own token from the device key."""
    made: list = []

    def sign() -> dict:
        from mnem_core import reqauth
        if not made:
            from substrateinterface import Keypair
            kp = Keypair.create_from_mnemonic(mnemonic, ss58_format=42)
            made.append((kp.ss58_address, reqauth.signer_delegate(kp)))
        address, delegate = made[0]
        return reqauth.list_request_headers(address, delegate, principal_book, route="list", now=int(time.time()),
                                            nonce=os.urandom(8).hex())
    return sign


def _cursor_file(keyfile: "str | None", override: "str | None") -> str:
    """The LEGACY cursor home — beside the keyfile. The vault-native home is the identity's
    `state/correspondence-cursor.json` (`_vault_cli.cursor_path`); this is the vault-less fallback."""
    if override:
        return os.path.expanduser(override)
    base = os.path.dirname(os.path.expanduser(keyfile)) if keyfile else "."
    return os.path.join(base, "correspondence-cursor.json")


def _load_seen(path: str, store_key: str) -> "set[str]":
    """The set of request uuids already read for `store_key` (the principal book, or `<book>:relay` for the
    relay lane — a SEPARATE key so relay reads never mask correspondence reads in the same statefile), from
    the cursor store. Missing/corrupt — OR a legacy `after_path`/`legacy_done` cursor with no `seen` list —
    → an EMPTY set (one safe full re-read; a re-read is idempotent, never a data loss)."""
    try:
        with open(path) as fh:
            store = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return set()
    entry = store.get(store_key) or {}
    return set(entry.get("seen") or [])


def _save_seen(path: str, store_key: str, seen: "set[str]") -> None:
    store: dict = {}
    if os.path.exists(path):
        try:
            with open(path) as fh:
                store = json.load(fh)
        except json.JSONDecodeError:
            store = {}
    store[store_key] = {"seen": sorted(seen)}
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as fh:
        json.dump(store, fh, indent=1)
    os.chmod(path, 0o600)


def _find_entry_for_uuid(index_url: str, principal_book: str, request_uuid: str,
                         created_at: "str | None", root_folder: str = CORRESPONDENCE_FOLDER,
                         sign=None) -> "dict | None":
    """The one leaf entry for `request_uuid` under `root_folder` — cursor-independent. With `created_at`,
    probe just its day shard + the legacy root; without it, walk the whole tree and match the `<uuid>.yobj`
    basename."""
    suffix = f"/{request_uuid}.yobj"
    if created_at and len(created_at) >= 10:
        day = f"{root_folder}/{created_at[:7]}/{created_at[8:10]}"
        for folder in (day, root_folder):
            for e in _list_folder(index_url, principal_book, folder, sign):
                if str(e.get("path", "")).endswith(suffix):
                    return e
        return None
    for e in walk_all_leaves(lambda f: _list_folder(index_url, principal_book, f, sign), root_folder):
        if str(e.get("path", "")).endswith(suffix):
            return e
    return None


def authorize_request_body(requester: str, chain_sign, book_uuid: str, kuri: str, *, now: int,
                           nonce: str, ttl_seconds: int = _DELEGATION_TTL_S, device=None) -> dict:
    """The `/authorize-request` body — a fresh ephemeral device key, a chain-key delegation vouching for it
    (signed ONCE by `chain_sign`, the cold chain key), and a device-signed request token over (book, kuri).
    NO unsigned `principal` field. The exact shape ops/collect-keys.py builds (same R3 verifier on the
    index authenticates both)."""
    from mnem_core import reqauth

    device = device or reqauth.new_device_key()
    delegation = reqauth.make_delegation(requester, reqauth.device_pub_hex(device), now + ttl_seconds,
                                         chain_sign=chain_sign)
    tok = reqauth.sign_request(device, book_uuid, kuri, now, nonce)
    return {"token": {"book": tok.book, "kuri": tok.kuri, "ts": tok.ts, "nonce": tok.nonce,
                      "signature": tok.signature},
            "delegation": {"address": delegation.address, "device_pub": delegation.device_pub,
                           "expiry": delegation.expiry, "signature": delegation.signature}}


def build_signed_authorize_request(mnemonic: str, book_uuid: str, kuri: str, *, now: int,
                                   nonce: str, ttl_seconds: int = _DELEGATION_TTL_S,
                                   device=None) -> "tuple[dict, str]":
    """`authorize_request_body` over the real chain key: derive the requester ss58 address from the
    `sr25519_mnemonic` and sign the delegation with it. Returns (body, requester). Mirrors
    ops/collect-keys.py so the same index verifier authenticates both. Substrate lives ONLY here."""
    from substrateinterface import Keypair

    chain_kp = Keypair.create_from_mnemonic(mnemonic, ss58_format=42)
    requester = chain_kp.ss58_address
    body = authorize_request_body(requester, lambda m: chain_kp.sign(m).hex(), book_uuid, kuri,
                                  now=now, nonce=nonce, ttl_seconds=ttl_seconds, device=device)
    return body, requester


def _authorized_bytes(index_url: str, media: str, principal_book: str, path: str, kuri: str,
                      mnemonic: str) -> "bytes | None":
    """Mint a read capability for one kuri and fetch its RAW bytes off the media gateway — or None, having
    said why. Split out of `_read_leaf` so the LANE DISPATCH (which ytype is expected, which opener runs)
    is testable without a network: the first cut of that test monkeypatched a function that did not exist
    and so asserted nothing about the dispatch at all."""
    body, _requester = build_signed_authorize_request(mnemonic, principal_book, kuri,
                                                     now=int(time.time()), nonce=os.urandom(8).hex())
    status, grant = _post(f"{index_url.rstrip('/')}/authorize-request", body)
    if status == 421:
        _misdirect_hint(grant, prefix=f"{path}: ")
        return None
    if status != 200:
        print(f"{path}: authorize-request failed ({status}): {grant.get('detail')}", file=sys.stderr)
        return None
    headers = {"x-mnem-capability": grant["capability"]}
    if grant.get("redirect_url"):
        headers["x-mnem-redirect"] = grant["redirect_url"]
    return _get(f"{media.rstrip('/')}/{principal_book}/objects{path}", headers)


def _read_leaf(index_url: str, media: str, principal_book: str, entry: dict, mnemonic: str,
               enc_priv: bytes, *, relay: bool = False, lane: str = "correspondence") -> "dict | None":
    """Mint a read cap for one leaf, fetch it RAW, and open it → the payload dict (or None on a mint/fetch/
    unwrap failure, reported to stderr).

    `lane` picks the expected ytype and its opener: a `correspondence_response` reply, a
    `correspondence_relay` (a request routed to this operator), a `discovery_response` — the custodian's
    CURATED coordinates, sealed to this operator alone — or a `deployment_record`, the standing fact of what
    is RUNNING for this operator (the one lane that answers no ask). `relay=True` is the pre-lane spelling,
    kept so an existing caller does not change meaning."""
    import mnem_core.correspondence as _corr
    import mnem_core.envelope as _env
    from mnem_core.keywrap import KeyUnwrapError

    if relay:
        lane = "relay"
    expected_ytype = {"relay": _corr.RELAY_YTYPE,
                      "discovery": _corr.DISCOVERY_RESPONSE_YTYPE,
                      "deployments": _corr.DEPLOYMENT_YTYPE}.get(lane, _corr.RESPONSE_YTYPE)
    open_leaf = {"relay": _corr.open_relay_leaf,
                 "discovery": _corr.open_discovery_leaf,
                 "deployments": _corr.open_deployment_leaf}.get(lane, _corr.open_response_leaf)

    path, kuri = entry["path"], entry.get("kuri")
    if not kuri:
        print(f"{path}: no kuri in the listing — skipping", file=sys.stderr)
        return None
    raw = _authorized_bytes(index_url, media, principal_book, path, kuri, mnemonic)
    if raw is None:
        return None
    # A well-formed leaf is a CLEARTEXT-JSON envelope. Anything else — a leaf sealed the OLD (wrong) way as
    # opaque book bytes, or some foreign yObj that happens to sit here — is not ours to read: skip it with a
    # note rather than crashing the whole run (raw sealed bytes aren't even UTF-8).
    kind = {"relay": "correspondence_relay", "discovery": "discovery_response"}.get(
        lane, "correspondence_response")
    try:
        leaf = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        print(f"{path}: not a readable {kind} leaf (sealed/foreign bytes — likely delivered the old way; "
              f"ask the custodian to redeliver) — skipping", file=sys.stderr)
        return None
    # An INBOUND EMAIL leaf (`/ytypes/email/`) rides the SAME /correspondence shard tree (the operator's
    # correspondence IS the site of their mailbox). Render its cleartext meta ALWAYS, and — with the enc
    # private key — open the sealed body (subject/text). NOT a relay leaf, so only in the correspondence lane.
    if lane == "correspondence" and isinstance(leaf, dict) and leaf.get("ytype") == _env.EMAIL_YTYPE:
        out = {"kind": "email", "uuid": leaf.get("uuid"), "to": leaf.get("to"), "from": leaf.get("from"),
               "envelope_from": leaf.get("envelope_from"), "received_at": leaf.get("received_at"),
               "verdicts": leaf.get("verdicts"), "quarantined": leaf.get("quarantined"),
               "message_id_hash": leaf.get("message_id_hash")}
        try:
            body = _env.open_email_body(leaf, enc_priv)   # subject is SEALED — recovered here
            out.update({"subject": body.get("subject"), "text": body.get("text"),
                        "html": body.get("html")})
        except (KeyUnwrapError, KeyError) as e:
            out["error"] = f"could not open the sealed body ({e}) — is this your enc_private?"
        return out
    if not isinstance(leaf, dict) or leaf.get("ytype") != expected_ytype or "sealed" not in leaf:
        print(f"{path}: not a {kind} envelope (ytype={leaf.get('ytype') if isinstance(leaf, dict) else '?'}) — skipping",
              file=sys.stderr)
        return None
    try:
        return open_leaf(leaf, enc_priv)                  # unwrap the sealed payload with my enc-private
    except KeyUnwrapError as e:
        print(f"{path}: could not open the sealed answer ({e}) — is this your enc_private?", file=sys.stderr)
        return None
    except Exception as e:  # noqa: BLE001 — a bad leaf must not take the LANE down with it
        # `open_discovery_leaf` in particular raises well beyond KeyUnwrapError: ValueError when the
        # cleartext `scope` disagrees with the sealed one, ValueError out of the re-run `validate_shared`,
        # a JSON decode error after unpadding, KeyError on a missing request_uuid. Uncaught, any of them
        # escapes the poll loop — discarding every leaf already read in that batch, skipping `_save_seen`,
        # and dying on the same leaf on every future poll. One bad leaf would block the lane permanently.
        # The realistic trigger is not tampering but VERSION SKEW between the custodian's builder and the
        # operator's validator.
        print(f"{path}: {type(e).__name__} opening this {kind} ({e}) — skipping. If this persists, your "
              f"`content` may be out of step with the custodian's.", file=sys.stderr)
        return None


def vault_defaults(ctx) -> dict:
    """Everything this tool needs, projected out of ONE bound identity — the endpoints, the principal book,
    the two keys, and the identity-scoped cursor path. Separate from `main` so the projection is testable
    without a network or an argparse namespace."""
    keys = ctx.join_keys() or {}
    eps = vcli.endpoints(ctx)
    return {"index": eps.get("index"), "media": eps.get("media"),
            "principal_book": vcli.principal_book(ctx),
            "sr25519_mnemonic": keys.get("sr25519_mnemonic"),
            "enc_private_hex": keys.get("enc_private_hex"),
            "cursor_file": vcli.cursor_path(ctx)}


def _words_in(folder: str, stem: str = "") -> "list[str]":
    """The PQ words kept in `folder`: the current ones, then a rotation's. A file that is none is skipped."""
    import glob
    at = os.path.join(folder, stem)
    out = []
    for path in [at + "pq-words.json", at + "pq-words.next.json",
                 *sorted(glob.glob(glob.escape(at) + "pq-words.retired-*.json"), reverse=True)]:
        try:
            with open(path, encoding="utf-8") as fh:
                words = " ".join(str(json.load(fh).get("pq_mnemonic") or "").split())
        except (OSError, ValueError, AttributeError):
            continue
        if words and words not in out:
            out.append(words)
    return out


def reader_key(ctx, kf: dict, keyfile: "str | None") -> bytes:
    """The private key the answers open with. A born-native identity's comes from its PQ words, in its vault seat or beside
    `--keyfile`, and it refuses plainly without them: its join keys hold only the classical half, which opens nothing that
    is sealed to it (`register_join.reader_private`). A rotation moves the words aside while the join keys keep their enc
    key, so every phrase kept there is tried; only one that gives that very key is used."""
    from mnem_core.ops import register_join as rj
    if not rj.is_born_native(ctx, kf):
        return rj.reader_private(kf, born_native=False, pq_words=None)
    from mnem_core import operator_vault as ov
    from mnem_core.pq_seed import derive_pq_identity
    kept = _words_in(ov.keys_dir(ctx.root, ctx.deployment, ctx.identity)) if ctx is not None else []
    path = os.path.abspath(os.path.expanduser(keyfile)) if keyfile else ""
    if path.endswith("join-keys.json"):
        kept += _words_in(os.path.dirname(path), os.path.basename(path)[:-len("join-keys.json")])
    mine = str(kf.get("enc_public_hex") or "").lower()
    for words in kept:
        try:
            if derive_pq_identity(words).x25519_public.hex() == mine:
                return rj.reader_private(kf, born_native=True, pq_words=words)
        except ValueError:             # not a phrase at all
            continue
    return rj.reader_private(kf, born_native=True, pq_words=kept[0] if kept else None)       # refuses, and says which


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Read a custodian's correspondence reply (operator side).")
    ap.add_argument("--index", default=None,
                    help="the index origin, e.g. https://index.example.com (default: the bound identity's)")
    ap.add_argument("--principal-book", default=None,
                    help="YOUR principal book uuid (default: the bound identity's, from identity.json)")
    ap.add_argument("--keyfile", default=None,
                    help="join-keys.json (enc_private_hex + sr25519_mnemonic). Default: the bound "
                         "identity's keys/join-keys.json in the operator vault.")
    ap.add_argument("--request-uuid", default=None,
                    help="read only the reply to this message uuid (cursor-independent, default: new leaves)")
    ap.add_argument("--created-at", default=None,
                    help="with --request-uuid: the message's created_at, to jump straight to its date shard")
    ap.add_argument("--all", action="store_true",
                    help="re-read every reply, ignoring the seen-set (still records what it read)")
    ap.add_argument("--lane", choices=sorted(LANES), default=None,
                    help="which lane of your principal book to read: `correspondence` (the custodian's "
                         "replies, the default), `relay` (requests ROUTED to you as a role-holder — answer "
                         "these back on the origin request book), or `discovery` (the custodian's CURATED "
                         "coordinates, sealed to you, in answer to a `discover` ask)")
    ap.add_argument("--relay", action="store_true",
                    help="alias for --lane relay")
    ap.add_argument("--cursor-file", default=None,
                    help="cursor statefile (default: correspondence-cursor.json beside the keyfile)")
    ap.add_argument("--media", default=None, help="the media gateway (default: index host with media.)")
    vcli.add_vault_args(ap)
    args = ap.parse_args(argv)

    # Bind unless the operator already passed everything by hand — an explicit flag always wins, so a fully
    # specified legacy invocation never has to have a vault at all.
    ctx = None
    if args.deployment or args.identity or not (args.index and args.principal_book and args.keyfile):
        # a --keyfile names its own seat: read THAT seat's principal book, not the active identity's
        ctx = vcli.bind(args, required=bool(args.deployment or args.identity),
                        seat=vcli.seat_of_keyfile(args.keyfile), seat_source=f"--keyfile {args.keyfile}",
                        follow_active=not args.keyfile)
    vd = vault_defaults(ctx) if ctx is not None else {}
    if ctx is not None:
        print(vcli.describe(ctx), file=sys.stderr)

    args.index = vcli.fill(args.index, vd.get("index"))
    args.principal_book = vcli.fill(args.principal_book, vd.get("principal_book"))
    if not args.index or not args.principal_book:
        print("need an index origin and YOUR principal book — pass --index/--principal-book, or bind an "
              "identity whose vault records them (--deployment/--identity, after a register-join).",
              file=sys.stderr)
        return 2

    # The lane: /correspondence (custodian replies to me) vs /relay (requests routed to me as role-holder).
    # A SEPARATE cursor key per lane so relay reads never mask correspondence reads in the same statefile.
    lane = args.lane or ("relay" if args.relay else "correspondence")
    root_folder = LANES[lane]
    # A SEPARATE cursor key per lane, so a read of one lane never marks another's leaves as seen. The
    # default lane keeps its bare key, so an existing statefile is not orphaned by the rename.
    store_key = args.principal_book if lane == "correspondence" else f"{args.principal_book}:{lane}"

    if args.keyfile:
        with open(os.path.expanduser(args.keyfile)) as fh:
            kf = json.load(fh)
    else:
        kf = {**((ctx.join_keys() or {}) if ctx is not None else {}),
              **{k: vd.get(k) for k in ("enc_private_hex", "sr25519_mnemonic")}}
    if not kf.get("enc_private_hex"):
        print("no enc_private_hex — the sealed answer is opened with YOUR X25519 private key. Pass "
              "--keyfile, or bind an identity holding keys/join-keys.json.", file=sys.stderr)
        return 2
    enc_priv = reader_key(ctx, kf, args.keyfile)
    mnemonic = kf.get("sr25519_mnemonic")
    if not mnemonic:
        print("keyfile has no sr25519_mnemonic — the signed read endpoint authenticates by key possession "
              "(the unsigned `/authorize` path is host-boundary-only). Provide the mnemonic.", file=sys.stderr)
        return 2

    media = args.media or vd.get("media") or _default_media(args.index)
    sign = list_signer(mnemonic, args.principal_book)

    # ── targeted: the one leaf for --request-uuid (cursor-independent) ───────────────────────────────────
    if args.request_uuid:
        try:
            entry = _find_entry_for_uuid(args.index, args.principal_book, args.request_uuid, args.created_at,
                                         root_folder, sign)
        except ListingRefused as e:
            print(str(e), file=sys.stderr)
            return 1
        if entry is None:
            print(f"no {root_folder} leaf for {args.request_uuid} in {args.principal_book} — not "
                  f"answered/routed yet, or wrong uuid.", file=sys.stderr)
            return 1
        ans = _read_leaf(args.index, media, args.principal_book, entry, mnemonic, enc_priv, lane=lane)
        if ans is None:
            return 1
        print(json.dumps(ans, indent=2))
        return 0

    # ── full poll: list the whole shard tree, fetch only the UNSEEN leaves, then record what we read ─────
    # The cursor is IDENTITY-scoped in the vault (`state/correspondence-cursor.json`): two seats on one
    # archive have two inboxes, and a shared cursor would let one operator's poll mark the other's replies
    # as already read. Explicit --cursor-file still wins; the legacy beside-the-keyfile home is the
    # fallback for a vault-less run.
    cursor_file = (os.path.expanduser(args.cursor_file) if args.cursor_file
                   else (vd.get("cursor_file") or _cursor_file(args.keyfile, None)))
    prior_seen = _load_seen(cursor_file, store_key)
    seen = set() if args.all else prior_seen           # --all ignores the seen-set for SELECTION only

    try:
        entries = walk_all_leaves(lambda f: _list_folder(args.index, args.principal_book, f, sign), root_folder)
    except ListingRefused as e:
        print(str(e), file=sys.stderr)
        return 1
    to_read = select_unread(entries, seen)
    if not to_read:
        print(f"no new {root_folder} leaves in {args.principal_book}"
              + ("" if args.all else " since the last read (use --all to re-read everything)") + ".",
              file=sys.stderr)
        return 1

    answers, newly_read = [], set()
    for entry in to_read:
        ans = _read_leaf(args.index, media, args.principal_book, entry, mnemonic, enc_priv, lane=lane)
        if ans is not None:
            answers.append(ans)
            newly_read.add(_leaf_uuid(str(entry.get("path", ""))))
        # A leaf that FAILED to read is simply not recorded → retried on the next poll. Because dedupe is
        # per-uuid (not a positional water-mark), a transient failure on one leaf never advances past — nor
        # silently drops — any OTHER reply, whatever its shard or order of arrival.
    if not answers:
        return 1

    # Persist prior ∪ this run's successes — under --all too, so --all doubles as a cursor reconcile. Never
    # write leaves we didn't actually read: an unread (failed) leaf stays out of `seen` and is retried.
    _save_seen(cursor_file, store_key, prior_seen | newly_read)

    print(json.dumps(answers if len(answers) > 1 else answers[0], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
