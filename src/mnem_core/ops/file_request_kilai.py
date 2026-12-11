#!/usr/bin/env python3
"""File a governance request into a custodian's REQUEST BOOK VIA KILAI — no node, no ingress, no GCP.

The node-less twin of `ops/file-request.py`. Where `file-request.py` R3-signs a `filer="request"`
envelope and POSTs it to the custodian's INDEX INGRESS (spool + drain rebuild + file), THIS files the
request DIRECTLY through kilai's remote-actant SHALLOW push: content crosses over the media GATEWAY, the
anchor over the keyless chain RELAY (`RelayMnembook`), and the operator's chain key never leaves the
machine. It retires the ingress dependency for the operator↔custodian correspondence / request lane — an
operator SEATED as an actant on the request book (their seat in ch4 is their mailbox up, granted at join)
writes their own ask straight to the book, so an App-Engine index (which serves no `/ingest` spool) is no
longer required.

The leaf is IDENTICAL to the one the ingress drain would file: the request yObj is built by the SAME
builder the drain uses (`physical.requests.build_request`, `status` forced to `pending`, `requester` = the
signer's own ss58 — matching `ingest_filer`'s walls) and stored at the SAME date-shard path
(`physical.requests.shard_path` — `requests/<YYYY-MM>/<DD>/<uuid>.yobj`) as canonical-JSON bytes SEALED
with the request-book key (requests ARE sealed on the ingress path — `ingest_filer` files with the book
key — so the custodian's request loop unseals it exactly as before).

`pull_request` is NOT filed here — it rides kilai's own push-conflict flow into the per-book numbered
queue (`physical.requests.pr_shard_path`), never the date shards this tool writes.

FLOW
  build the request yObj (`build_request`, requester = signer ss58, status pending) -> date-shard path
  (`shard_path`) -> KilaiLocal SHALLOW-clone the request book over the relay+gateway origin (copies
  nothing) -> stage the leaf SEALED at the shard path -> push_shallow (the O(commit) delta anchor over
  `RelayMnembook`).

THE OPERATOR VAULT (vault V2) supplies all of it. Bind an identity (`--deployment`/`--identity`, or let a
single-option vault default) and the signer (`keys/join-keys.json`), the relay bearer (`keys/relay.token`),
the index + media endpoints (`deployment.json`) and the CUSTODIAN'S REQUEST BOOK coords
(`custodian{request_book, request_channel}`) all come from the bound identity — so the everyday
correspondence call is just `--kind message --target … --params …`. An explicit flag or env var always
wins; the vault fills what was not passed. Without `--identity` the filing seat is the machine's ACTIVE
identity for the deployment (`ops/identity.py show`); a deployment holding two identities and no active one
REFUSES to guess which seat is filing.

ENV (no MNEM_RPC required; each is filled from the vault when unset)
  MNEM_RELAY_URL          the keyless chain-relay (the node-less anchor path; +MNEM_RELAY_TOKEN if bearer)
  MNEM_CLOUD_STORE_REF    the media GATEWAY (https://media…, not gs://) — remote-actant content path
  MNEM_INDEX_URL          the index that mints per-object write/read authorizations for the gateway
  MNEM_OPERATOR_MNEMONIC  the SIGNER (the operator's OWN — its ss58 IS the requester)
  the REQUEST-BOOK KEY    via MNEM_KEYRING_PATH (key_for(book)) or MNEM_CONTENT_KEY_HEX

  MNEM_RELAY_URL=… MNEM_CLOUD_STORE_REF=https://media.<domain> MNEM_INDEX_URL=https://index.<domain> \
  MNEM_OPERATOR_MNEMONIC=<signer> MNEM_KEYRING_PATH=… ops/file-request-kilai.py \
      --book <request-book-uuid> --channel <n> --kind message --target <subject> \
      --params '{"body":"hello custodian"}' [--in-reply-to <uuid>] [--amount <plancks>] \
      [--relay-url https://relay.<domain>] [--as <throwaway worktree dir>]

  A new project or book names its parent namespace with --namespace /team (params.namespace; optional
  for now). A create_book with --namespace and no project_id files a book that belongs to NO project
  (NS1c), which the custodian approves by hand and no standing rule ever does (Q-A3). A new namespace is `--kind create_namespace --target /entities --params
  '{"display":"Entities","sealed":false,"admin":true}'` (exactly those three params).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

from mnem_core.ops import vault_cli as vcli  # the ONE door into the operator vault


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


#: the kinds that carry a parent `params.namespace` (NS1a)
NAMESPACE_KINDS = ("new_project", "create_book")


def with_namespace(params, namespace, kind):
    """Fold `--namespace` into the request params: the parent namespace path a `new_project` or
    `create_book` is placed under (`/team`). Optional for now (NS1a); the custodian validates it at
    filing. Only those two kinds carry it: any other kind is refused (a `create_namespace` names its path
    in `--target`)."""
    if not namespace:
        return params
    if kind not in NAMESPACE_KINDS:
        hint = " (create_namespace names its path in --target)" if kind == "create_namespace" else ""
        raise SystemExit(f"--namespace is only for {' and '.join(NAMESPACE_KINDS)}, not {kind}{hint}")
    merged = dict(params or {})
    if merged.get("namespace") not in (None, namespace):
        raise SystemExit("--namespace and --params.namespace disagree; name it once")
    merged["namespace"] = namespace
    return merged


def _parse_params(raw):
    if raw is None:
        return None
    params = json.loads(raw)
    if not isinstance(params, dict):
        raise SystemExit("--params must be a JSON object")
    return params


def _request_type_resolver():
    """A `load` (name -> type-doc) that serves the book-local `request` type from
    `physical.requests.REQUEST_LOCAL_TYPE` (what `book_local_resolver` reads from the request book's
    `/.ytypes/`) and falls back to the global bundle for its parents (`/ytypes/base/`). Used to run the
    SAME `validate_yobj` gate the ingress drain runs WITHOUT depending on the shallow clone having fetched
    the book's `/.ytypes/` — so the leaf is stamped + validated identically off-line."""
    from mnem_core.schema import _load, ytype_name
    from mnem_core.request_record import REQUEST_LOCAL_TYPE

    def load(name: str) -> dict:
        if ytype_name(name) == "request":
            return REQUEST_LOCAL_TYPE
        return _load(ytype_name(name))   # global fallback (base.ytype, …)

    return load


def build_request_leaf(args, *, requester: str, created_at: str) -> dict:
    """Build the request yObj via the SAME builder the ingress drain uses
    (`physical.requests.build_request`), matching `ingest_filer`'s semantics: `status` is FORCED to
    `pending` (a filed ask never arrives pre-fulfilled — only the authority's loop advances it) and the
    uuid is the deterministic function of the fields (never client-chosen). `requester` is the SIGNER's
    own ss58 — the operator files in its own name.

    Then runs the SAME gate `ingest_filer` runs before serializing — `validate_yobj(strict, require_schema,
    load=…)` — which MUTATES the yObj in place to stamp `ytype_version` (required by base.ytype) from the
    request type's `$version`. Without this the kilai-filed leaf differs from the ingress leaf by exactly
    `{ytype_version}` and is schema-non-conformant at file time. Returns the STAMPED request dict."""
    from mnem_core.schema import validate_yobj
    from mnem_core.request_record import build_request

    if args.kind == "pull_request":
        raise SystemExit(
            "pull_request is filed by kilai's push handoff into the per-book numbered queue, not this "
            "tool. Run the push with the request book named:\n"
            "  ops/kilai.py push --as <worktree> --branch <b> --pr-book <request book> --pr-channel <n>\n"
            "A push that cannot land (conflicted, or held off the commit-lock) then files the PR itself, "
            "after shipping the tip's closure to origin so the merger can resolve it.")
    # **`label` AND `description` ARE WHAT THE CUSTODIAN READS**, and until now this tool could not
    # send them: `build_request` has taken both for as long as the console has shown them, and the
    # only filer that passed them was a builder that does not file. So every request filed this way
    # reached the console as a bare kind and target, and the operator's own sentence about what they
    # were asking for — written, reviewed, and sitting in the script that composed the ask — was
    # dropped at the last step. A request leaf is immutable, so it is dropped permanently.
    request = build_request(
        args.kind, args.target, requester, created_at=created_at,
        amount=args.amount,
        params=with_namespace(_parse_params(args.params), getattr(args, "namespace", None), args.kind),
        label=args.label or None, description=args.description or None,
        in_reply_to=args.in_reply_to, status="pending")
    validate_yobj(request, strict=True, require_schema=True, load=_request_type_resolver())
    return request


def request_shard_path(request: dict) -> str:
    """The request leaf's path — `physical.requests.shard_path` (the SAME date shard
    `ingest_filer`/`derive_request_path` route non-pull_request kinds to), keyed on the request's
    stable `created_at`, so the custodian's request loop reads an identical leaf. `pull_request` (the ONE
    kind that lives in the per-book numbered queue, not the date shards) is not filed by this tool."""
    from mnem_core.request_record import shard_path

    if request.get("kind") == "pull_request":
        raise SystemExit("pull_request lives in the per-book numbered queue, not the date shards — file "
                         "it via `ops/kilai.py push --pr-book <request book> --pr-channel <n>`")
    return shard_path(request["created_at"], request["uuid"])


# The statuses that mean the custodian has ACTED — DERIVED from the request vocabulary rather than
# re-listed, so the two requester lanes cannot drift apart. `physical.requests.ingest_filer` refuses a
# re-file over ANYTHING that is not `pending`, and this lane now says the same thing.
#
# `routed` was the one that mattered and the one an earlier hand-written list omitted: a routed request
# carries `routed_to`/`routed_at`, so a same-day re-file over it wipes the custodian's routing and presents
# to the role-holder as an unrouted new request. Deriving removes the class of mistake, not just that
# instance — a status added to the vocabulary later is covered without anyone remembering to.
def _decided_statuses() -> tuple:
    from mnem_core.request_record import REQUEST_STATUSES

    return tuple(s for s in REQUEST_STATUSES if s != "pending")


DECIDED_STATUSES = _decided_statuses()


def _decided_prior(kl, path: str) -> "str | None":
    """The status of the leaf already at `path` on origin, when the custodian has acted on it — else None.

    Best-effort by construction: a leaf that is not there, not readable, or not JSON is simply not a
    decision to warn about, and must never block a legitimate first filing. Reads through kilai's shallow
    path resolve (O(depth)), so it costs one folder walk rather than a clone."""
    import json as _json
    try:
        prior = _json.loads(kl.read_shallow(path))
    except Exception:  # noqa: BLE001 — absent/unreadable/not-JSON: nothing to advise about
        return None
    status = prior.get("status") if isinstance(prior, dict) else None
    return status if status in DECIDED_STATUSES else None


def file_via_kilai(*, book_uuid: str, channel: int, request: dict, path: str, origin_stack,
                   local_stack, key: bytes, signer, dep_dir: str, now: str, project_path: str = None,
                   force: bool = False):
    """SHALLOW-clone the request book over the (relay+gateway) origin, stage the request leaf SEALED at
    its date-shard path, and push_shallow (the delta anchor over the stack's chain client — a
    `RelayMnembook` in the node-less path). Returns (KilaiLocal, PushResult).

    Stored bytes = `canonical_json(request)` SEALED with the request-book key — byte-identical to what
    `ingest_filer` writes on the ingress path (`json.dumps(yobj, sort_keys=True, separators=(",",":"))`
    == `canonical_json`, filed with the book key, ytype `/ytypes/request/`), so the custodian's request
    loop unseals the SAME request."""
    from mnem_core.kilai import KilaiLocal
    from mnem_core.tree import canonical_json
    from mnem_core.request_record import REQUEST_YTYPE

    kl = KilaiLocal.clone(origin_book_uuid=book_uuid, origin_channel_id=channel,
                          origin_stack=origin_stack, local_stack=local_stack, key=key,
                          project_path=project_path or os.path.join(dep_dir, "clone-project.json"),
                          signer=signer, shallow=True)
    # ADVISORY, NOT A GATE — and the difference is the point. You hold this book's content key and an
    # actant seat, so you can write any bytes at any path in it; nothing here could stop you, and the
    # gateway cannot either (it authorizes a kuri over sealed bytes, and the relay sees only a root
    # transition). What this catches is the HONEST mistake: an identical re-ask lands on the SAME leaf
    # (`build_request`'s uuid is deterministic), so re-running this command over a request the custodian has
    # already DECIDED overwrites their decision with a fresh `pending` — and the console then shows a clean
    # request with the decline nowhere in it. On a live deployment that ended in the declined grant
    # landing on chain.
    #
    # The pattern, which `physical.requests.ingest_filer` already enforces on the ingress lane: a settled
    # exchange is not reopened — file a NEW request, using `--in-reply-to` to continue the thread.
    prior = _decided_prior(kl, path)
    if prior and not force:
        raise SystemExit(
            f"the request at {path} is already {prior!r} — the custodian has acted on it, and re-filing "
            f"this identical ask would overwrite their decision with a fresh `pending`.\n"
            f"  File a NEW request instead, continuing the thread:\n"
            f"      --in-reply-to {request.get('uuid')}\n"
            f"  (A re-ask is a new question, not an edit of a settled one. Pass --supersede if you really "
            f"mean to overwrite it — nothing prevents you; this is a speed bump, not a wall.)")
    # `load=` hands kilai's own gate the SAME resolver `build_request_leaf` validated against, so this lane
    # keeps working off-line: `request` is a book-local type, and without this the gate would look for
    # `/.ytypes/request.ytype` in a shallow clone that deliberately never fetched it and refuse the very
    # leaf this function already validated.
    kl.stage(path, canonical_json(request).encode(), recorded_at=now, ytype=REQUEST_YTYPE,
             load=_request_type_resolver())
    res = kl.push_shallow(signer=signer, committed_at=now)
    return kl, res


@contextlib.contextmanager
def scoped_env(values: dict):
    """Apply `values` to `os.environ` for the duration of the block, then restore it exactly.

    `bootstrap.kilai.build_stacks` reads its wiring from the process env (its contract), so the vault's values
    have to be there when it runs — but they include the operator's MNEMONIC and relay BEARER, and leaving
    them in the ambient env exports them to every child process this run ever spawns. `build_stacks`
    captures what it needs at construction (the keypair, the relay client's token), so the window is
    exactly this block."""
    previous = {k: os.environ.get(k) for k in values}
    os.environ.update({k: v for k, v in values.items() if v is not None})
    try:
        yield
    finally:
        for k, old in previous.items():
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old


def build_stacks_from_env(dep_dir: str, book_uuid: str, channel: int):
    """The (origin, local, key, signer) tuple for the SHALLOW remote-actant worktree — delegated to
    `bootstrap.kilai.build_stacks` so the relay/gateway/keyring wiring (and the no-node isolation invariant:
    MNEM_RELAY_URL set ⇒ NO `SubstrateInterface`) is shared with the kilai CLI, never re-implemented."""
    from mnem_core.ops import kilai
    return kilai.build_stacks(dep_dir, book_uuid, channel, shallow=True)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="File a governance request into a custodian's request book "
                                             "via kilai (node-less: relay anchor + gateway content).")
    ap.add_argument("--book", default=None,
                    help="the custodian's request book uuid (default: the bound identity's custodian "
                         "request_book from the vault)")
    ap.add_argument("--channel", default=None, type=int,
                    help="the request-book channel (default: the vault's custodian request_channel)")
    ap.add_argument("--kind", required=True, help="request kind (message, create_book, new_project, create_namespace, "
                    "grant_balance, …)")
    ap.add_argument("--target", required=True, help="the subject — per-kind (create_book: the book label; "
                    "create_namespace: the new namespace path, e.g. /entities)")
    ap.add_argument("--params", default=None,
                    help='JSON object for kinds that carry params, e.g. message: \'{"body":"…"}\'')
    ap.add_argument("--namespace", default=None,
                    help="the parent namespace path for new_project / create_book, e.g. /team "
                         "(sets params.namespace; optional for now)")
    ap.add_argument("--in-reply-to", default=None,
                    help="uuid of a prior request this one continues (a threaded `message` follow-up)")
    ap.add_argument("--amount", type=int, default=None, help="plancks (grant_balance only)")
    ap.add_argument("--created-at", default=None, help="ISO created_at (defaults to now, UTC) — the shard key")
    ap.add_argument("--supersede", action="store_true",
                    help="file even when the custodian has already ACTED on this exact request. An "
                         "identical re-ask lands on the same leaf, so this OVERWRITES their decision with "
                         "a fresh `pending` — normally you want a NEW request with --in-reply-to instead. "
                         "Nothing prevents you either way; the check is a speed bump, not a wall.")
    ap.add_argument("--no-relay", action="store_true",
                    help="dial the chain over MNEM_RPC instead of the relay: drops MNEM_RELAY_URL "
                         "and MNEM_RELAY_TOKEN so `build_stacks` takes the node path")
    ap.add_argument("--label", default="", help="the one-line name the custodian's console shows")
    ap.add_argument("--description", default="", help="what is being asked for, in the requester's "
                    "own words — the console shows it beside the params")
    ap.add_argument("--relay-url", default="", help="the PUBLIC keyless chain-relay (usually == "
                    "$MNEM_RELAY_URL); informational — the anchor rides $MNEM_RELAY_URL from the env")
    ap.add_argument("--as", dest="dep_dir", default="",
                    help="the throwaway worktree dir (default: a fresh temp dir; nothing here is authoritative)")
    vcli.add_vault_args(ap)
    return ap


def resolve_target(args, ctx) -> "tuple[str, int]":
    """`(book, channel)` for the request — BOTH from the flags, or BOTH from the bound identity's custodian
    request book. Pure, so the fallback is unit-testable.

    NEVER HALF AND HALF. `--book other-book` with no `--channel` used to take the channel from the vault's
    custodian record, filing a leaf into a channel that book may not live on — the anchor lands against the
    wrong channel's ACL and the leaf is sealed with a key the readers of that channel do not hold. A
    coordinate pair is one fact: if the operator names either half, they own both."""
    if args.book is not None or args.channel is not None:
        return args.book, args.channel
    if ctx is None:
        return None, None
    return vcli.request_book_coords(ctx)


def needs_vault(args) -> bool:
    """Does this run need the vault at all? Only when the operator NAMED an identity, or the target coords
    were not supplied.

    An UNCONDITIONAL bind was wrong twice over: it exit-2'd a fully specified legacy call against a
    multi-identity vault (bricking the run for precisely the multi-identity operator the vault exists
    for), and when the vault happened to hold exactly one option it bound SILENTLY and then filled the
    unset env from an unrelated deployment — the wrong bearer, the wrong content key, or a request SIGNED
    AS THE WRONG IDENTITY."""
    return bool(args.deployment or args.identity) or not (args.book and args.channel is not None)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    ctx = (vcli.bind(args, required=bool(args.deployment or args.identity))
           if needs_vault(args) else None)
    if ctx is not None:
        print(vcli.describe(ctx), file=sys.stderr)
    args.book, args.channel = resolve_target(args, ctx)
    if not args.book or args.channel is None:
        raise SystemExit("no request book to file into — pass BOTH --book and --channel, or bind an "
                         "identity whose deployment.json carries custodian{request_book, "
                         "request_channel} (--deployment/--identity).")

    dep_dir = args.dep_dir or tempfile.mkdtemp(prefix="file-request-kilai-")
    os.makedirs(dep_dir, exist_ok=True)
    # **THE CHAIN DOOR IS THE OPERATOR'S TO CHOOSE** — the same gap `ops/kilai-as-operator.py` has.
    # `build_stacks` picks by `bool(MNEM_RELAY_URL)` and `env_from_context` fills that variable from
    # the deployment record every time, so this tool could only ever anchor over the relay. That is
    # fine where the relay answers and useless where it does not: one deployment's relay rejects this
    # operator's bearer (`/chain/channel-metadata?channel=4 -> HTTP 401`), so filing a request there
    # failed on the FIRST READ, before anything was built or staged.
    #
    # `--no-relay` drops the keys rather than blanking them: `env_from_context` only fills a key
    # that is falsy, so a blank would be refilled and the flag would do nothing.
    wiring = dict(vcli.env_from_context(ctx, os.environ) if ctx is not None else {})
    if args.no_relay:
        wiring.pop("MNEM_RELAY_URL", None)
        wiring.pop("MNEM_RELAY_TOKEN", None)
        os.environ.pop("MNEM_RELAY_URL", None)
        os.environ.pop("MNEM_RELAY_TOKEN", None)
        if not (wiring.get("MNEM_RPC") or os.environ.get("MNEM_RPC")):
            print("--no-relay needs MNEM_RPC set to a node to dial (e.g. wss://rpc.example.org).",
                  file=sys.stderr)
            return 2
    # Captured where `build_stacks` will read it, so the receipt cannot disagree with the anchor.
    _door_was_relay = bool(wiring.get("MNEM_RELAY_URL") or os.environ.get("MNEM_RELAY_URL"))
    with scoped_env(wiring):
        origin_stack, local_stack, key, signer = build_stacks_from_env(dep_dir, args.book, args.channel)

    requester = signer.ss58_address   # the operator files in its OWN name (matches ingest_filer's wall)
    now = _now()
    created_at = args.created_at or now
    request = build_request_leaf(args, requester=requester, created_at=created_at)
    path = request_shard_path(request)

    _kl, res = file_via_kilai(book_uuid=args.book, channel=args.channel, request=request, path=path,
                              origin_stack=origin_stack, local_stack=local_stack, key=key,
                              signer=signer, dep_dir=dep_dir, now=now, force=args.supersede)

    ok = res.kind in ("fast_forward", "up_to_date")
    print(f"filed {args.kind} request {request['uuid']} (target={args.target!r}) as {requester} into "
          # **THE DOOR IS REPORTED, NOT ASSUMED.** This line read "over the relay" unconditionally,
          # which was true while the relay was the only door and became a lie the moment --no-relay
          # existed: the first RPC filing printed "over the relay" about an anchor the relay had
          # just rejected with a 401. A receipt that names the wrong transport is worse than one
          # that names none, because it is the line somebody quotes when they debug the next failure.
          f"request book {args.book} (channel {args.channel}) at {path} via kilai over "
          # **DERIVED FROM THE ENV build_stacks READ, NOT FROM THE FLAG.** Conditioning on
          # `args.no_relay` was the same bug one branch over: in the no-vault path a run with only
          # MNEM_RPC exported takes the node and no flag was passed, so the receipt said "the
          # relay" about an anchor the relay never saw. The door is whatever
          # `bool(MNEM_RELAY_URL)` was at construction; read that.
          f"{'the relay' if _door_was_relay else 'the node (MNEM_RPC)'}: "
          f"{res.kind}; origin root now {res.origin_root}")
    if not ok:
        print(f"push did not land cleanly ({res.kind}); conflicts={getattr(res, 'conflicts', None)}",
              file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
