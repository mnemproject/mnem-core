"""kilai LIVE WIRING — the deployment stacks + worktree state a kilai worktree runs on.

The split against ``content.kilai``: THAT module is the pure worktree machinery (``KilaiLocal`` — clone,
commit, merge, push) which takes its two chain-touching collaborators as injected seams so ``content/``
never imports ``bootstrap``. THIS module is the other side of those seams — it BUILDS the origin + local
``Stack``s from the operator's environment (``bootstrap_plan.default_config`` + the archivist's
``bootstrap.stack.build_stack``, INJECTED through ``stack_surface.register_stack_wiring`` together with the index
factories, B11 wave c) and persists the on-disk worktree state. It lived in the archivist's ``bootstrap`` (the
layer that already depends on ``content``) until B11 wave c moved it here as ``mnem_core.kilai_stacks``; the
archivist's ``bootstrap.kilai`` is now an alias of this module, and registers the builder.

It used to live in ``ops/kilai.py`` (the operator CLI). ``ops/`` is a script directory with no
``__init__.py`` and is never staged into a service image, so the custodian's deploy tooling
reaching into it for ``_build_stacks``/``save_worktree`` only ever worked when the repo root happened to be
on ``sys.path`` — in production it raised ``No module named 'ops'``. The seam is public here
(:func:`build_stacks`) because two packages depend on it; ``ops/kilai.py`` imports it back so every CLI
call site is unchanged.

ENV CONTRACT (unchanged, `ops/timeline.py`'s): MNEM_RPC, MNEM_OPERATOR_MNEMONIC, MNEM_STORE_DIR +
MNEM_INDEX_DB (or MNEM_CLOUD_STORE_REF), MNEM_INDEX_URL, MNEM_RELAY_URL (+ MNEM_RELAY_TOKEN), and the book
key via MNEM_KEYRING_PATH or MNEM_CONTENT_KEY_HEX.
"""
from __future__ import annotations

import json
import os
import secrets as _secrets
from typing import Any, Optional
import time as _time
import urllib.error
import urllib.request

STATE_FILE = "kilai.json"


def _post_json(url: str, body: dict):  # pragma: no cover — live wiring (the mint is unit-tested with a fake)
    """POST a JSON body, return (status, parsed_json). Used for the index `/authorize-request` mint on the
    gateway (remote-actant) origin path."""
    # Through the kept-alive pool: every `/authorize-*` round trip of a commit goes to the same index,
    # and each paid its own TLS handshake (see `content.http_pool`). `HTTPError` below is unchanged.
    from .http_pool import request
    from .transport import index_post_timeout
    try:
        status, raw = request("POST", url, body=json.dumps(body).encode(),
                              headers={"Content-Type": "application/json"}, timeout=index_post_timeout())
        return status, json.loads(raw.decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception:  # noqa: BLE001
            return e.code, {"detail": str(e)}


# ---------------------------------------------------------------------------
# worktree state on disk (kilai.json under the deployment dir)
# ---------------------------------------------------------------------------

def worktree_state_path(dep_dir: str) -> str:
    return os.path.join(dep_dir, STATE_FILE)


def _write_state(dep_dir: str, state: dict) -> None:
    with open(worktree_state_path(dep_dir), "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def save_state(dep_dir: str, origin, *, shallow: bool = False,
               local_root_kuri: "str | None" = None, pending_actions: int = 0) -> None:
    """Persist the origin identity + both bases so a later invocation re-attaches the same worktree.

    The SHAPE is owned by `content.kilai.worktree_state`, not by this module — `content.commit_tracking`
    reads it back through `content.kilai.read_worktree_lineage`, so neither side guesses at the other's
    format. Prefer :func:`save_worktree`, which derives the local root + pending count from a live
    worktree."""
    from .kilai import worktree_state
    _write_state(dep_dir, worktree_state(origin, shallow=shallow, local_root_kuri=local_root_kuri,
                                         pending_actions=pending_actions))


def save_worktree(dep_dir: str, kl) -> None:
    """Persist a LIVE worktree's full state — including its own local root and any buffered unpushed work.

    Called after EVERY mutating command (not just clone/fetch/push): the local root is what answers
    "is my draft or the chain newer?", so a `file`/`rm`/`commit` that did not refresh it would leave the
    freshness view reporting a root the tree has already moved off."""
    from .kilai import state_of
    _write_state(dep_dir, state_of(kl))


#: Where a checked-out working copy lands INSIDE a worktree dir. The worktree dir itself is kilai's own
#: bookkeeping — `kilai.json`, `index.db`, `origin-index.db`, `pending-log.json`, and the whole replicated
#: `store/` — none of which is source. Materializing on top of it would make the deploy's build context the
#: union of the app and the local content store: `gcloud app deploy` uploads its context wholesale, so every
#: sealed blob of the book (and its sqlite indexes) would be shipped to App Engine and baked into the image.
#: The source gets its own subdirectory, and THAT is the build context.
SOURCE_SUBDIR = "src"


def materialise_worktree(dep_dir: str, kl, *, branch: str) -> str:
    """Check `branch` out of a live worktree into `<dep_dir>/src` and return that path — the step that
    turns a cloned codebook into a directory a builder can consume.

    `KilaiLocal.clone` writes no working copy (it replicates sealed blobs into the local store and loads a
    tree over them), so before this existed a `fork_codebook` handed the deploy a directory holding
    kilai's bookkeeping and no source at all. The refusal lives in `KilaiLocal.checkout`: an empty
    or undecryptable tree raises `CheckoutError` and leaves nothing behind, rather than returning a
    directory that looks like a build context and is not one.

    It lives HERE, next to `build_stacks`/`save_worktree`, for the same reason they do: `content.kilai`
    owns the worktree machinery and must not know what a deploy is, while the custodian's tooling must not
    reach into archivist internals. This is the archivist-side composition both call through, and it is
    plain enough to test against a real book."""
    src = os.path.join(dep_dir, SOURCE_SUBDIR)
    kl.checkout(branch, src)
    return src


def load_state(dep_dir: str):
    """:func:`save_state`/:func:`save_worktree`'s reader — the persisted origin identity + fork base."""
    from .kilai import origin_from_state
    with open(worktree_state_path(dep_dir), encoding="utf-8") as f:
        d = json.load(f)
    return origin_from_state(d)


def is_shallow(dep_dir: str) -> bool:
    with open(worktree_state_path(dep_dir), encoding="utf-8") as f:
        return bool(json.load(f).get("shallow"))


# ---------------------------------------------------------------------------
# the live stacks
# ---------------------------------------------------------------------------

def make_rpc_resilient(si, *, tries: int = 6):  # pragma: no cover — live wiring
    """Make every chain call a SHORT, SELF-HEALING call: on a dropped websocket, reconnect and retry.

    A public RPC behind nginx (wss://rpc.<chain>.net) intermittently closes a connection mid-`recv()`,
    and a clone/push is many sequential state reads over one long-lived socket — a single drop aborts the
    whole op AND orphans the commit thread lock (`ChannelCustodianMetadataCommitThreadAlreadyLocked` on the
    next attempt). See laptop-multi-extrinsic-ops-fragile. substrateinterface's own `auto_reconnect` heals
    the SEND side but still lets a mid-request `recv()` raise, so we retry at the `rpc_request` funnel that
    every query/extrinsic passes through.

    A HALF-OPEN socket raises nothing at all — a load balancer dropping an idle wss leaves TCP up and `recv()`
    blocks forever, so the socket is dialed with a READ TIMEOUT (`mnembook.client.ws_options`) and the
    resulting `WebSocketTimeoutException` is treated as a drop here (a Reading Room worktree once
    wedged in `SSL_read` for minutes, every read and stage queued behind it).

    A dying socket doesn't always raise a transport error: a tunnel/proxy tearing down mid-`recv()` (seen
    live: `chain_getHead` over an SSH tunnel during a push) can hand back an EMPTY frame, which surfaces as
    `json.JSONDecodeError` from parsing the response — same root cause, so it gets the same reconnect+retry.

    READS (state/chain/system queries) are retried; extrinsic SUBMISSIONS (`author_submit*`) are NOT —
    re-sending a signed extrinsic risks a double-submit, so a submit that drops mid-wait still raises and
    the caller resumes deliberately (never blind-retry a chain write).

    ONE CALLER AT A TIME. A client is ONE websocket, and every request on it is a send followed by `recv()`s
    until the reply with its id arrives. Two threads on one socket each read frames meant for the other — a
    subscription loses the notification it waits for, a read takes a stranger's reply — and both can wait
    forever (an upload's ingest thread pushing while the page's status poll read the
    root wedged every request on the book). So the funnel is serialized per client, re-entrant because a
    subscription's `result_handler` may itself make a request on the same client. The lock is held for a
    call's whole life, so a LONG-LIVED subscription (`state_subscribeStorage`, `chain_subscribe*Heads`) needs a
    client of its own: on a shared one it would hold every other caller out."""
    import threading

    from websocket import WebSocketConnectionClosedException, WebSocketTimeoutException
    _orig = si.rpc_request
    one_at_a_time = threading.RLock()

    def _resilient(method, params, result_handler=None):
        with one_at_a_time:
            return _retrying(method, params, result_handler)

    def _retrying(method, params, result_handler):
        last = None
        for attempt in range(tries):
            try:
                return _orig(method, params, result_handler=result_handler)
            except (WebSocketConnectionClosedException, WebSocketTimeoutException, BrokenPipeError,
                    ConnectionError, OSError, json.JSONDecodeError) as exc:
                # a TIMEOUT is a dead socket too (half-open, silently dropped): same reconnect + retry
                if str(method).startswith("author_submit"):
                    raise  # a signed extrinsic — never blind-retry (double-submit); caller resumes
                last = exc
                try:
                    si.connect_websocket()  # rebuild the transport's socket
                except Exception:  # noqa: BLE001 — best effort; the next attempt will re-raise if still down
                    pass
                _time.sleep(min(0.5 * (2 ** attempt), 5.0))
        raise last

    si.rpc_request = _resilient
    return si


def build_stacks(dep_dir: str, book_uuid: str, channel_id: int, *, shallow: bool = False,
                 cache_writes: bool = True, cache_max_bytes: Optional[int] = None,
                 signer: Any = None, keyring: Any = None):  # pragma: no cover — live wiring
    """The ORIGIN deployment stack (from env, `ops/timeline.py`'s contract) + the LOCAL throwaway
    stack rooted under `dep_dir` — both on the SAME chain client. Returns (origin, local, key, signer).

    `shallow=True` wires the LOCAL stack's per-book store as a `CachingProxyBackend` over origin's store:
    reads pull only touched folders on demand (+ cache under `dep_dir/store`), writes go THROUGH to origin
    — so a shallow worktree appends to a large book without ever replicating it (push-before-anchor holds
    by construction).

    `keyring` (a `content.keyring.KeyRing`) is used instead of the file at `MNEM_KEYRING_PATH` when given — a
    service that collects a granted book's key at runtime holds it in memory and never writes it to disk."""
    from substrateinterface import Keypair, SubstrateInterface

    from .bootstrap_plan import default_config
    from .keyring import KeyRing
    from .stack_surface import stack_wiring

    # INJECTED, never imported: the archivist's `bootstrap.stack.build_stack` and its index factories
    # (`stack_surface.register_stack_wiring`). Read once per call, so a test that registers a fake is seen.
    build_stack, index_factories = stack_wiring()

    rpc = os.environ.get("MNEM_RPC")
    # THE IDENTITY IS INJECTED WHEN THE CALLER HAS ONE, and read from the env only when it does not.
    #
    # `MNEM_OPERATOR_MNEMONIC` is an OPERATOR-CLI concept: a person at a shell, holding their own seed.
    # The custodian's hand is not that — it runs with an injected signer (`ctx.signer`) and has never set
    # that variable. So a governed `deploy_service`, approved by a human, died on
    # `KeyError: 'MNEM_OPERATOR_MNEMONIC'` inside a Cloud Task.
    #
    # `live_kilai(cfg, signer)` already TOOK a signer and marked it `# noqa: ARG001` — unused. The seam was
    # designed for this and the implementation reached past it to the environment, which is the same shape
    # as the `ops` import that preceded it: a CLI assumption carried into a service.
    owner_kp = signer if signer is not None else Keypair.create_from_mnemonic(
        os.environ["MNEM_OPERATOR_MNEMONIC"], ss58_format=42)

    cloud_ref = os.environ.get("MNEM_CLOUD_STORE_REF")
    # A remote ACTANT (a joiner with no node) points MNEM_CLOUD_STORE_REF at the media GATEWAY
    # (`https://media…`) instead of a GCS bucket (`gs://…`): the origin store then reads/writes blobs over
    # the gateway's serve+accept routes, authorized per-object by the index's `/authorize-request` (the same
    # R3 door `collect-keys` uses). Needs MNEM_INDEX_URL for the mint. See content.gateway_backend.
    gateway = bool(cloud_ref) and cloud_ref.lower().startswith(("http://", "https://"))

    # CHAIN CLIENT: with a relay URL set, the ANCHOR goes through the keyless chain-relay's PREPARE path
    # (the relay composes and reserves the nonce, the operator signs the returned payload locally, the
    # relay submits) — no node connection at all. Otherwise dial the node RPC directly (unchanged). The
    # relay-backed client is passed to build_stack verbatim as `mnembook=`, so `chain_client` stays None.
    #
    # THE ANCHOR DOOR IS INDEPENDENT OF THE CONTENT DOOR. This used to read `and gateway`, which made the
    # relay reachable ONLY to an operator whose content also moved over the media gateway. The two are
    # orthogonal: how bytes move is a CREDENTIALS question (tier-1 direct bucket vs tier-2 gateway), while how
    # the root is anchored is a REACHABILITY question
    # (can this process dial the chain RPC at all). The combination the coupling forbade is the ordinary
    # one for a tenant whose RPC is VPC-internal: an actant holding a prefix-scoped SA — direct bucket
    # I/O, which the tier model explicitly blesses off-deployment — and no route to the node. Such an
    # operator was forced onto the per-blob gateway path for content it could have moved in one parallel
    # rsync (measured on a live deployment: hours of per-object round trips versus under a minute for a
    # book of a few thousand objects), or else into hand-copying blobs around the tool, which is exactly how a
    # deploy context
    # stops being derived from the book.
    relay_url = os.environ.get("MNEM_RELAY_URL")
    use_relay = bool(relay_url)
    si = None
    relay_mnembook = None
    if use_relay:
        from .mnembook.relay_client import RelayMnembook
        relay_mnembook = RelayMnembook(relay_url, keypair=owner_kp,
                                       token=os.environ.get("MNEM_RELAY_TOKEN"))
    else:
        if not rpc:
            raise SystemExit("no chain door: set MNEM_RPC to dial a node, or MNEM_RELAY_URL for the "
                             "node-less relay anchor path. The relay works with ANY content store "
                             "(local dir, gs:// bucket, or the media gateway) — it no longer requires a "
                             "gateway store, since content transport and anchor transport are separate.")
        from .mnembook.client import ws_options
        # a READ TIMEOUT on the socket: a half-open connection (an LB dropping an idle wss silently) must
        # RAISE so make_rpc_resilient can reconnect — a bare dial sat in SSL_read forever
        si = SubstrateInterface(url=rpc, ws_options=ws_options())
        make_rpc_resilient(si)

    # ORIGIN only: the managed projection belongs to the DEPLOYMENT. The LOCAL throwaway stack keeps its
    # own scratch db under dep_dir — it is a worktree, and pointing it at the master would let staged,
    # unpushed work mutate the index the deployment reads. Set in the cloud branch below.
    origin_ds = None
    origin_read_only = False
    if os.environ.get("MNEM_INDEX_DATASTORE_NAMESPACE") and os.environ.get("MNEM_CLOUD_STORE_REF", "").startswith("http"):
        # Gateway mode (an http media-gateway store) takes precedence over the cloud/datastore branch
        # below, so the shared-index read-through is NOT wired here — say so rather than leave an
        # operator believing they got it.
        print("[kilai] note: MNEM_INDEX_DATASTORE_NAMESPACE is set but the store is the media gateway; "
              "the shared-index read-through applies only to the gs:// cloud path — using a local scratch index.")
    gateway_factory = None
    if gateway:
        from .gateway_backend import (HttpGatewayBackend, make_gateway_batch_mint,
                                             make_gateway_batch_put, make_gateway_book_mint,
                                             make_gateway_mint, make_gateway_presence,
                                             make_gateway_put)
        index_url = os.environ["MNEM_INDEX_URL"]
        # ONE delegation per session, reused by every gateway authorization (content.reqauth.SessionDelegate): for
        # an identity held in a browser extension each chain-key signature is a popup
        # ONE per (address, ttl) in the process (content.reqauth.session_delegate), however often stacks are built
        # (content.reqauth.signer_delegate), shared with the index's signed listings (IndexReadClient)
        from .reqauth import signer_delegate
        _sign = signer_delegate(owner_kp)
        # a pure-STATIC resolver over MNEM_INDEX_URL: kilai holds no chain client here, so it can't re-read
        # the published binding, but it CAN follow the index's 421 hint once (a custodian re-published the
        # channel elsewhere) instead of failing loud on the stale endpoint. See content.endpoint_resolver.
        from .endpoint_resolver import static_resolver
        _idx_resolver = static_resolver(index=index_url)
        mint = make_gateway_mint(index_base=index_url, requester=owner_kp.ss58_address, chain_sign=_sign,
                                 now=lambda: int(_time.time()), nonce=lambda: _secrets.token_hex(8),
                                 post_json=_post_json, resolver=_idx_resolver)
        # DURABLE write: push blobs straight into the authoritative content bucket via an index-minted signed
        # PUT (the write mirror of the read redirect) — so content lands where the deployment reads it, not on
        # the gateway's ephemeral disk. FAILS LOUD if `/authorize-write` isn't available (an index that
        # predates it 403s) rather than silently stranding bytes on local disk — the operator waits for the
        # index to expose it. (Local/dev with no cloud bucket runs the local origin, not this gateway path.)
        put = make_gateway_put(index_base=index_url, requester=owner_kp.ss58_address, chain_sign=_sign,
                               now=lambda: int(_time.time()), nonce=lambda: _secrets.token_hex(8),
                               post_json=_post_json, resolver=_idx_resolver)
        # BATCH read authorization. Every check behind `/authorize-request` — the device signature, the
        # chain-key delegation, the on-chain listener set — is a per-BOOK fact; only the capability is
        # per-kuri. Paying the whole gate per object is what made an operator open a book in minutes:
        # measured against a live deployment, authorize ~1s + fetch, several seconds per object. The readers
        # know every kuri in a level before they read any of it, so they prefetch and this
        # collapses to one round trip per level. Per-object minting stays as the fallback.
        batch_mint = make_gateway_batch_mint(index_base=index_url, requester=owner_kp.ss58_address,
                                             chain_sign=_sign, now=lambda: int(_time.time()),
                                             nonce=lambda: _secrets.token_hex(8),
                                             post_json=_post_json, resolver=_idx_resolver)
        # BATCH write authorization — the write twin of `batch_mint`, and the same arithmetic: measured
        # against a live index, `/authorize-write` is over half a second, so a push of a few hundred files
        # spent minutes serially proving the same per-book fact once per file. One verification, N signed PUT URLs.
        batch_put = make_gateway_batch_put(index_base=index_url, requester=owner_kp.ss58_address,
                                           chain_sign=_sign, now=lambda: int(_time.time()),
                                           nonce=lambda: _secrets.token_hex(8),
                                           post_json=_post_json, resolver=_idx_resolver)
        # THE NEGOTIATION — the cost that dominated even the authorization. The gateway has no HEAD route,
        # so `exists()` probes by GETting the whole object: pushing a few hundred files to an origin that
        # already held
        # most of them downloaded the book to discover it need not send it. One question answers the lot.
        # Unavailable (an index predating the route) → per-object probes, exactly as before.
        presence = make_gateway_presence(index_base=index_url, requester=owner_kp.ss58_address,
                                         chain_sign=_sign, now=lambda: int(_time.time()),
                                         nonce=lambda: _secrets.token_hex(8),
                                         post_json=_post_json, resolver=_idx_resolver)
        # ONE TOKEN FOR THE WHOLE BOOK, and the seam that makes every layer above it reachable. This is
        # the backend every clone, fetch and push runs through, and it did not build a `book_mint` —
        # `make_gateway_book_mint` had NO callers at all — so `_book_mint` was None on every backend this
        # path produced, `prefetch_book` could not acquire anything, `read_batch` returned `{}`
        # unconditionally, and a whole series of fixes were inert while all of their suites passed.
        #
        # It is not the only construction in the repo: `apps/starter-fastapi/server.py` builds one too,
        # with neither this seam nor `batch_mint`/`presence`. That app is a minimal deployable sample and
        # is left alone deliberately — but "the only place" was wrong when this comment first claimed it,
        # and a wrong exclusivity claim is how the next seam gets added here and nowhere else.
        #
        # Traced on a real clone: about a thousand `ContentStore.get` calls totalling many minutes,
        # against a few dozen `read_batch` calls totalling milliseconds — the batch fired and answered
        # instantly with nothing,
        # because it had no grant to spend and no way to get one.
        #
        # Built exactly like `batch_mint`/`batch_put`/`presence` above, with the same arguments, and
        # degrading the same way: an index that does not offer `/authorize-prefix` makes the mint raise,
        # `prefetch_book` returns False WITHOUT latching `unavailable` (a raise may be a transient blip),
        # and the backend carries on with per-object mints, re-attempting at most once per
        # `BOOK_GRANT_RETRY_SECONDS`. Only a 200 carrying no capability is a definitive no.
        book_mint = make_gateway_book_mint(index_base=index_url, requester=owner_kp.ss58_address,
                                           chain_sign=_sign, now=lambda: int(_time.time()),
                                           nonce=lambda: _secrets.token_hex(8),
                                           post_json=_post_json, resolver=_idx_resolver)
        # ONE WRITE TOKEN FOR THE WHOLE BOOK: the committer's folder
        # and commit writes go through the media server's bulk write route on it, instead of one IAM-signed
        # PUT URL per object. An index without `/authorize-write-prefix` makes it raise, and the backend
        # keeps the signed PUTs, unchanged.
        from .gateway_backend import make_gateway_book_write_mint
        book_write_mint = make_gateway_book_write_mint(index_base=index_url, requester=owner_kp.ss58_address,
                                                       chain_sign=_sign, now=lambda: int(_time.time()),
                                                       nonce=lambda: _secrets.token_hex(8),
                                                       post_json=_post_json, resolver=_idx_resolver)
        # ONE memory for every backend this factory builds — a new backend is built per `book_store()`,
        # so a refusal remembered per instance was re-learned on every read (see `BookGrantMemory`).
        from .gateway_backend import BookGrantMemory
        grant_memory = BookGrantMemory()
        gateway_factory = lambda bu: HttpGatewayBackend(  # noqa: E731
            cloud_ref, bu, mint, put=put, batch_mint=batch_mint, batch_put=batch_put,
            presence=presence, book_mint=book_mint, grant_memory=grant_memory,
            book_write_mint=book_write_mint)
        origin_cfg = default_config("local",   # store is overridden by the factory; index_db is a scratch file
                                    storage_dir=os.path.join(dep_dir, "origin-scratch"),
                                    index_db_path=os.path.join(dep_dir, "origin-index.db"),
                                    inventory_channel_id=channel_id, inventory_book_uuid=book_uuid)
    elif cloud_ref:
        # `chain_url` is only ever used to CONSTRUCT a node client, and under the relay there is no node
        # client to construct (`build_stack` takes the relay verbatim as `mnembook=` and documents
        # `chain_client` as unused). So pass it only when we actually have one: `chain_url=rpc` with rpc
        # None would replace the mode's default with None — recording an unusable endpoint as though it
        # were a choice, on the very path where nothing dials it.
        # PROJECTION BACKEND. The default is a local sqlite file, which is a CLIENT-SIDE CACHE and not
        # the deployment's index — but on a tenant whose index is the managed Datastore one (the App
        # Engine shape), a local cache is both redundant and a hazard: `Databook._ensure_current` prefers
        # a successful `resume()` over the chain, so a stale db from an earlier run loads an OLD root and
        # anchoring onto it REGRESSES the book. Setting MNEM_INDEX_DATASTORE_NAMESPACE (or
        # MNEM_INDEX_BACKEND=datastore) points the stack at that same managed index instead: one master
        # projection, nothing local to go stale, and an ops write updates the index the deployment reads.
        # The NAMESPACE must be injected — `build_stack` self-builds `GoogleDatastoreClient()` with none,
        # which would silently read and write the DEFAULT namespace instead of the tenant's.
        # PROJECTION BACKEND. The ONE common index is the deployment's managed (Datastore) index; there
        # is NO local cache. Set MNEM_INDEX_DATASTORE_NAMESPACE to the tenant's namespace and the ORIGIN
        # stack READS that shared index directly (index_read_only — reads pass through, writes-on-load are
        # inert, so a read-only command can never clobber the master; the projection update still flows
        # through the R3-authed push door). Absent the var, the local-sqlite path below is unchanged.
        ds_namespace = os.environ.get("MNEM_INDEX_DATASTORE_NAMESPACE")
        want_datastore = bool(ds_namespace) or os.environ.get("MNEM_INDEX_BACKEND") == "datastore"
        if want_datastore and not ds_namespace:
            # S2 guard: a set-but-EMPTY namespace (or MNEM_INDEX_BACKEND=datastore with no namespace)
            # would resolve to the DEFAULT namespace — reading and writing ANOTHER tenant's index. Refuse.
            raise SystemExit(
                "MNEM_INDEX_BACKEND=datastore (or an empty MNEM_INDEX_DATASTORE_NAMESPACE) needs a "
                "non-empty MNEM_INDEX_DATASTORE_NAMESPACE — the tenant's Datastore namespace. Refusing "
                "to fall through to the DEFAULT namespace (another tenant's index).")
        if want_datastore:
            origin_ds = index_factories.datastore_client(namespace=ds_namespace)
            origin_read_only = True
            print(f"[kilai] origin index: shared Datastore namespace {ds_namespace!r} "
                  "(read-through, no local cache)")
            origin_cfg = default_config("cloud", cloud_store_ref=cloud_ref,
                                        inventory_channel_id=channel_id, inventory_book_uuid=book_uuid,
                                        **({"chain_url": rpc} if rpc else {}))
        else:
            origin_cfg = default_config("cloud", cloud_store_ref=cloud_ref,
                                        index_db_path=os.environ.get("MNEM_INDEX_DB", "./inv-index.db"),
                                        inventory_channel_id=channel_id, inventory_book_uuid=book_uuid,
                                        **({"chain_url": rpc} if rpc else {}))
    else:
        origin_cfg = default_config("local",
                                    storage_dir=os.environ.get("MNEM_STORE_DIR", "./inv-store"),
                                    index_db_path=os.environ.get("MNEM_INDEX_DB", "./inv-index.db"),
                                    inventory_channel_id=channel_id, inventory_book_uuid=book_uuid)
    local_cfg = default_config("local", storage_dir=os.path.join(dep_dir, "store"),
                               index_db_path=os.path.join(dep_dir, "index.db"),
                               inventory_channel_id=channel_id, inventory_book_uuid=book_uuid)
    # THE LOCAL INDEX OF A SHALLOW GATEWAY LANE IS A SCRATCH FILE NOTHING READS, so a landed delta does not
    # re-project into it (`Stack.refresh_index_on_anchor`). That lane's local stack is the one that anchors
    # (`KilaiLocal.push_shallow`, `KilaiWindow.commit` → `commit_window`), and `dep_dir/index.db` is made by
    # this lane alone: a shallow worktree has no local `TreeBook` (`KilaiLocal.book is None`), the lane reads
    # through origin (`read_shallow`, `open_book`), a real landing's refresh is pinned `from_root=` (a no-op re-drive's
    # diffs from the index's own root, to repair a crash between the chain update and the refresh), and the deployment's real index (at MNEM_INDEX_URL) is refreshed
    # server-side by the chain watcher. Measured on the deployed committer: ~1.1 s per lane, 7 serial leaf
    # GETs in `derive_public_posts` plus the mark, for rows nobody queries.
    #
    # NOT the other shapes. A FULL clone's local stack keeps a `TreeBook` whose `_book` freshen reads that
    # index. A shallow gs:// or local-origin worktree has no remote index at all (MNEM_INDEX_URL is the
    # gateway's), so `dep_dir/index.db` is the only projection the operator has, and `ops/kilai.py serve`
    # (start-serving.sh over `dep_dir/index.db`) reads it; there the refresh stays. The one thing this
    # costs on the gateway lane: a `serve` pointed at a gateway worktree no longer sees its own pushes in
    # that file — the master index at MNEM_INDEX_URL is the surface for it. And never ORIGIN: its index is
    # the one `open_book`/Databook resumes from, and origin does not anchor these deltas anyway.
    local_refresh = not (gateway and shallow)

    keyring_path = os.environ.get("MNEM_KEYRING_PATH")
    if keyring is not None or keyring_path:
        ring = keyring if keyring is not None else KeyRing.load(keyring_path)
        origin = build_stack(origin_cfg, chain_client=si, mnembook=relay_mnembook, keyring=ring,
                             datastore_client=origin_ds, index_read_only=origin_read_only,
                             content_backend_factory=gateway_factory)
        local = build_stack(local_cfg, chain_client=si, mnembook=relay_mnembook, keyring=ring,
                            content_backend_factory=shallow_factory(origin, dep_dir, cache_writes=cache_writes,
                                                            cache_max_bytes=cache_max_bytes)
                            if shallow else None,
                            refresh_index_on_anchor=local_refresh)
        key = origin.key_for(book_uuid)
    else:
        key = bytes.fromhex(os.environ["MNEM_CONTENT_KEY_HEX"])
        origin = build_stack(origin_cfg, chain_client=si, mnembook=relay_mnembook, content_key=key,
                             datastore_client=origin_ds, index_read_only=origin_read_only,
                             content_backend_factory=gateway_factory)
        local = build_stack(local_cfg, chain_client=si, mnembook=relay_mnembook, content_key=key,
                            content_backend_factory=shallow_factory(origin, dep_dir, cache_writes=cache_writes,
                                                            cache_max_bytes=cache_max_bytes)
                            if shallow else None,
                            refresh_index_on_anchor=local_refresh)
    return origin, local, key, owner_kp


def shallow_factory(origin_stack, dep_dir: str, *, cache_writes: bool = True,
                    cache_max_bytes: Optional[int] = None):  # pragma: no cover
    """A per-book `CachingProxyBackend`: a local dir cache under `dep_dir/store/<book>` in front of origin's
    own backend. The shallow worktree's store — lazy reads, write-through-to-origin (see `build_stacks`).

    **`cache_writes=False` WHERE `dep_dir` IS RAM.** A container's worktree lives in a `mkdtemp`,
    which on Cloud Run is tmpfs, so keeping a copy of every blob written costs the upload's size in
    memory for the life of the instance. Safe because `write` reaches origin unconditionally first,
    so what is not cached is still durable before anything can ask for it — and what IS cached
    under the flag is at most what the default caches, never more. The one cost to check first is the presence
    gate over a persisted `dep_dir`; `CachingProxyBackend` carries that argument in full. Defaulted
    ON so an operator on a laptop is unchanged.

    **`cache_max_bytes` WHERE LARGE FILES ARE READ BACK TOO** (a drive serving downloads): a blob larger
    than it is never kept, on a read as on a write. `None` is no ceiling."""
    from .store import CachingProxyBackend, LocalDirBackend
    return lambda bu: CachingProxyBackend(LocalDirBackend(os.path.join(dep_dir, "store", bu)),
                                          origin_stack.book_store(bu).backend,
                                          cache_writes=cache_writes, cache_max_bytes=cache_max_bytes)
