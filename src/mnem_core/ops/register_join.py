#!/usr/bin/env python3
"""Register a joiner AFTER the custodian accepts their Packet 1 — the JOINER's step-2, in ONE command.

`ops/join-request.py --poll` saves Packet 2 (`join-response.json`); this completes the joiner side, which
was previously a pile of hand-run steps (the recurring "how do I finish joining" archaeology):

  1. `set_principal_channel(<principal_channel>)` — the joiner's ONE self-keyed act (idempotent: skips if
     already set), signed with the join key (pre-funded at seat time). Points `PrincipalChannelOf[you]` at
     your principal book so `find_principal(you)` resolves + subsequent grants auto-deliver.
  2. Unwrap the Packet-2 `keyring` (the INLINE bootstrap keys — `content.keygrants.unwrap_join_keyring`)
     with your enc-PRIVATE and save them to a locatable keyring. NOTE: the bootstrap key rides INLINE in
     Packet 2, NOT an on-chain grants leaf — `ops/collect-keys.py` (which reads the role-partitioned
     grants leaf `/keyring/<role>/<aa>/<bb>/<project_uuid>/<book_uuid>.yobj`, B10, flat twin as fallback)
     will NOT find it; collect-keys is for SUBSEQUENT auto-delivered grants only.
  3. Read your `/whoami.yobj` (SEALED — with your own principal-book key) and VERIFY the custodian `(request_book, index_url)` pair
     resolves (`GET <index>/books/<request_book>/root_kuri` is a real root, not `unknown book`) — the pair
     whose loss strands you (see the operator recovery skill). Print it as your correspondence config, and CACHE it
     in the operator vault stamped with the root it was read at (`vault_cache_whoami` → the model's
     `refresh`), so `whoami` / `list projects` / every freshness check downstream has something to answer
     with. This is the FIRST refresh; the LATER ones are `ops/refresh-vault.py`, which is read-only with
     respect to the chain — re-running THIS script is a registration, not a refresh (step 1 re-submits
     when it cannot read the current channel, which is every private-RPC deployment).
  4. Record the deployment in `<DEP>/deployment.json` (a local pointer cache; the whoami is the truth).

THE OPERATOR VAULT (vault V2) is written WHENEVER the identity resolves in it — including the documented
`DEP=…` invocation below, where the deployment name comes from Packet 2 and the identity from the
workspace's own ss58. join-request writes the vault unconditionally, so a register-join that skipped it
left a half-populated tree (keys and Packet 2 present, no keyring, no endpoints, no principal book) and
every vault-bound script downstream refused. All four land: Packet 2 → `state/join-response.json`,
the unwrapped content keys → `keys/content-keyring.json`, the endpoints + custodian → the deployment's
`deployment.json`, and the principal-book coords → `identity.json`. The identity is chosen through
`ops/_vault_cli.bind` — a deployment holding two identities REFUSES rather than picking one.

A BORN-NATIVE IDENTITY (post-quantum build plan N1b; `ops/join-request.py` mints its PQ seed). Its principal, filed
by the custodian at seat from the verified Packet 1 (`joinpackets.principal_from_join_request`), carries its PQ-seed
`enc_keys[]` entry, so its grants are sealed v2. This script opens Packet 2's keyring with the 96-byte bundle from the
PQ seed alone (`pq_seed.bundle_from_pq_seed`), and FAILS CLOSED: a Packet 2 holding any keyring entry that is not v2
is refused before any act (a v1 seal to a PQ-seed recipient is what design PD1 forbids), and missing PQ words, or
words that do not give the identity's enc key, refuse with a plain message. An identity minted before N1b opens as
before (`recipient_keys.recipient_private`).

THE RELAY TOKEN COMES FROM `keys/relay.token`, NEVER OFF THE STORED PACKET 2. The vault relocates every
secret it finds into `keys/` and leaves `SECRET_PLACEHOLDER` behind, so a mechanical `resp["relay_token"]`
read out of the vault would send the literal string `"<in keys/relay.token>"` as a bearer and 401 a long
way from the cause. Read it with `ctx.relay_token()` / `read_state(..., with_secrets=True)`.

THE ARCHIVE'S NAME IS THE INTAKE'S, NEVER A TYPED ONE. The name is the tenant slug the custodian's intake
publishes (`GET <intake>/` → `deployments`, and Packet 2's `deployment`); it names the vault folder, and the
vault folder names every `https://<name>.local/…` permalink. So with `--intake-url` the name is DISCOVERED
(`--deployment` may be left out), and whenever an intake URL is known — the flag, or the deposit receipt
join-request saved — a typed `--deployment` that disagrees with it REFUSES, naming both. Packet 2's own
`deployment` is checked against the bound seat BEFORE any act, not only against the whoami afterwards.

Usage:
  # vault-native (the default): the identity carries the keys, the packet, the endpoints
  ops/register-join.py [--intake-url <the custodian's intake>] [--deployment <name>] [--identity <who>] \
      [--index https://index.<domain>] [--dry-run]
  # legacy workspace:
  DEP=~/.mnem-archivist/<name> ops/register-join.py [--index https://index.<domain>] [--dry-run]
  # run with the live venv, e.g. services/bootstrap/.venv/bin/python ops/register-join.py
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timezone

from mnem_core.ops import vault_cli as vcli
from mnem_core import operator_vault as ov


def is_born_native(ctx, kf: dict) -> bool:
    """A born-native identity: the vault record's marker (`operator_vault.is_pq_native`) or join keys that record the
    enc key as derived from the PQ seed. Never inferred from whether PQ words exist."""
    from mnem_core.ops.join_request import is_pq_minted
    if ctx is not None and ov.is_pq_native(getattr(ctx, "identity_json", None) or {}):
        return True
    return is_pq_minted(kf)


def pq_words_for(ctx, dep: "str | None") -> "str | None":
    """The identity's PQ words, from the vault seat (or the workspace a DEP run names). In process only."""
    if ctx is not None:
        words = (ov.read_pq_words(ctx.root, ctx.deployment, ctx.identity) or {}).get("pq_mnemonic")
        if words:
            return " ".join(str(words).split())
    if dep:
        from mnem_core.ops.join_request import read_pq_words
        return read_pq_words(dep)
    return None


def reader_private(kf: dict, *, born_native: bool, pq_words: "str | None") -> bytes:
    """The private key Packet 2's keyring opens with. A born-native identity: the 96-byte bundle from its PQ seed
    ALONE, after checking that the seed gives its enc key; refuses (plain, no word or key in the message) when the
    words are missing or do not. Otherwise `recipient_keys.recipient_private`, as before."""
    if not born_native:
        from mnem_core.recipient_keys import recipient_private
        return recipient_private(kf)
    if not pq_words:
        vcli.refuse("this identity was born PQ-native and its PQ words are not in the vault or the workspace; its "
                    "keys are sealed to its PQ seed and cannot be opened without them")
    from mnem_core.pq_seed import derive_pq_identity
    bundle = None
    try:
        ident = derive_pq_identity(pq_words)
        if ident.x25519_public.hex() == str(kf.get("enc_public_hex") or "").lower():
            bundle = ident.private_bundle
    except Exception:  # noqa: BLE001 — never echo the reason, which may quote the words
        bundle = None
    if bundle is None:
        vcli.refuse("this identity's PQ words do not give its enc key; refusing to open its keys with them")
    return bundle


def refuse_v1_keyring(resp: dict) -> None:
    """FAIL CLOSED for a born-native joiner: every Packet-2 keyring entry must be sealed v2 (its `scheme`). A v1 entry
    was sealed to the X25519 half alone, which design PD1 forbids for a recipient with a PQ-seed key; it is refused
    and nothing is stored."""
    from mnem_core.keywrap import WRAP_SCHEME_V2
    bad = [str(e.get("bookUUID") or e.get("book_uuid") or "?") for e in (resp.get("keyring") or [])
           if not isinstance(e, dict) or e.get("scheme") != WRAP_SCHEME_V2]
    if bad:
        vcli.refuse(f"Packet 2 seals {len(bad)} book key(s) to this born-native identity without the post-quantum "
                    f"(v2) scheme ({', '.join(bad[:5])}); refused, nothing registered. Ask the custodian to re-seat "
                    f"you with a toolbox that seals v2.")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_index(media: str) -> str:
    return media.replace("//media.", "//index.", 1) if media and "//media." in media else ""


def relay_set_principal_channel(relayer_url: str, token: "str | None", signer, channel_id: int, *,
                                factory=None):
    """Land the joiner's `set_principal_channel(channel_id)` over the keyless chain-relay — node-less, via
    the token-carrying `RelayMnembook` PREPARE path (the relay composes + reserves the nonce, the joiner
    sr25519-signs the returned payload, the relay submits). `set_principal_channel` funnels through
    `_submit`, which `RelayMnembook` overrides, so the bearer `token` rides every relay call. `factory` is
    injectable for tests (defaults to `RelayMnembook`). Keys never leave the machine."""
    if factory is None:
        from mnem_core.mnembook.relay_client import RelayMnembook
        factory = RelayMnembook
    rm = factory(relayer_url, keypair=signer, token=token)
    rm.set_principal_channel(channel_id=channel_id, signer=signer)
    return rm


class _Unknown:
    """A read that DID NOT HAPPEN or FAILED — never a value. `None` means "the chain answered, and the
    answer is: unset"; `UNKNOWN` means "nobody asked, or the ask failed", which is a completely different
    fact to report to an operator. Falsy on purpose so `if cur and …` guards stay correct; `repr` is
    `UNKNOWN` so an f-string that forgets to branch still prints something honest instead of `None`."""

    def __repr__(self) -> str:
        return "UNKNOWN"

    def __bool__(self) -> bool:
        return False


#: The sentinel for an unanswered chain read (see `_Unknown`). Compare with `is` / `is not`.
UNKNOWN = _Unknown()


def read_principal_channel(rpc_url: str, address: str, *, reachable: bool, connect=None) -> tuple:
    """Read `PrincipalChannelOf[address]` → `(client_or_None, current)`.

    `current` is an int (set), `None` (THE CHAIN ANSWERED: unset), or `UNKNOWN` (the read never happened —
    the RPC is unreachable, which is the NORMAL operator posture against a VPC-internal `ws://10.x` — or it
    raised). Collapsing those two into `None` is how `--dry-run` came to print `currently None` at an
    operator whose channel was already set, telling them to re-submit a seat they hold.

    The client is returned so the caller writes over the SAME connection it read on: a `connect` that blew
    up must not leave the write branch holding `None` and calling a method on it. `connect` is injectable
    for tests (defaults to `mnembook.client.connect`)."""
    if not reachable:
        return None, UNKNOWN
    if connect is None:
        from mnem_core.mnembook.client import connect
    mc = None
    try:
        mc = connect(rpc_url, auto_sign=True)
        return mc, mc.principal_channel_of(address)
    except Exception as e:  # noqa: BLE001 — a reachable socket that still won't answer is UNKNOWN, not unset
        print(f"  · could not read PrincipalChannelOf({address}) from {rpc_url} "
              f"({type(e).__name__}: {e}) — treating the current channel as UNKNOWN, not as unset.",
              file=sys.stderr)
        return mc, UNKNOWN


def describe_current_channel(cur, *, rpc_url: str, reachable: bool) -> str:
    """How to SAY `cur` to an operator. The whole point of the tri-state: an unknown never renders as a
    negative fact, and it names the reason plus what the real run would do about it."""
    if cur is UNKNOWN:
        why = (f"the join RPC {rpc_url} is unreachable from here — normal, it is usually VPC-internal; "
               f"the real run would use the relay prepare path" if not reachable
               else f"the chain read against {rpc_url} FAILED")
        return f"currently UNKNOWN ({why}). It may ALREADY be set — this run could not tell."
    if cur is None:
        return "currently None — the chain answered, and no principal channel is set"
    return f"currently {int(cur)}"


def _http_json(url: str, headers: "dict | None" = None) -> "tuple[int, dict]":
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=20) as r:  # noqa: S310 — deployment index URL
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:  # noqa: PERF203
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:  # noqa: BLE001
            return e.code, {}


def describe_book_resolution(index: "str | None", book: "str | None") -> str:
    """One line saying whether `GET <index>/books/<book>/root_kuri` resolves — with UNKNOWN as a THIRD
    answer. A transient index failure is not evidence about the book, and reporting it as "DID NOT
    resolve — ask the custodian" sends the operator to their custodian about a network blip (and, worse,
    makes a working correspondence pair look lost — the pair whose loss strands them)."""
    if not (index and book):
        return "· custodian request_book / index_url not in the whoami — ask the custodian for the pair"
    try:
        st, body = _http_json(f"{index.rstrip('/')}/books/{book}/root_kuri")
    except (urllib.error.URLError, OSError) as e:
        return (f"? custodian request_book {book} @ {index} — UNKNOWN, the index was not reachable "
                f"({type(e).__name__}: {e}). This says nothing about the book; retry.")
    if st == 200:
        if "root_kuri" in body:
            return f"✓ custodian request_book {book} @ {index} resolves"
        return (f"✗ custodian request_book {book} @ {index} DID NOT resolve (the index knows no such book) "
                f"— ask the custodian")
    if st == 404:
        return f"✗ custodian request_book {book} @ {index} DID NOT resolve (404 unknown book) — ask the custodian"
    return (f"? custodian request_book {book} @ {index} — UNKNOWN, the index answered HTTP {st}. "
            f"That is a fact about the index, not about the book; retry.")


def _read_leaf(index: str, media: str, book: str, path: str, mnemonic: str, *,
               content_key: bytes | None = None, channel: int | None = None) -> bytes:
    """Fetch a leaf by path over the gateway — the signed `/authorize-request` dance (device key + chain-key
    delegation → capability → gateway GET), same as ops/collect-keys.py. When `content_key` is given the leaf
    is SEALED and is unsealed with it under the channel context (the whoami is now sealed — the operator reads
    it with their OWN principal-book key); without it, the leaf is read raw (a genuinely public leaf)."""
    from mnem_core import reqauth
    from substrateinterface import Keypair
    kp = Keypair.create_from_mnemonic(mnemonic, ss58_format=42)
    st, listing = _http_json(f"{index.rstrip('/')}/books/{book}/list?folder={path.rsplit('/', 1)[0] or '/'}",
                             reqauth.list_request_headers(kp.ss58_address, reqauth.signer_delegate(kp), book, route="list",
                                                          now=int(time.time()), nonce=os.urandom(8).hex()))
    if st in (401, 403):
        raise SystemExit(f"the index refused to list {book} ({st}) — this key may not read it yet, or "
                         f"this machine's clock is wrong ({index})")
    kuri = next((e["kuri"] for e in listing.get("entries", []) if e.get("path") == path
                 and not e.get("is_folder")), None)
    if not kuri:
        raise SystemExit(f"{path} not projected on the index yet ({index}) — the custodian write may lag")
    body = reqauth.authorize_request_body(kp.ss58_address, lambda m: kp.sign(m).hex(), book, kuri,
                                          now=int(time.time()), nonce=os.urandom(8).hex())
    req = urllib.request.Request(f"{index.rstrip('/')}/authorize-request",
                                 data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310
        grant = json.loads(r.read())
    headers = {"x-mnem-capability": grant["capability"]}
    if grant.get("redirect_url"):
        headers["x-mnem-redirect"] = grant["redirect_url"]
    g = urllib.request.Request(f"{media.rstrip('/')}/{book}/objects{path}", headers=headers, method="GET")
    with urllib.request.urlopen(g, timeout=30) as r:  # noqa: S310 — 302 → signed URL followed transparently
        blob = r.read()
    if content_key is None:
        return blob
    from mnem_core.archiver import _context
    from mnem_core.crypto import unseal
    return unseal(blob, content_key, context=_context(int(channel)))


def vault_for(args, deployment: "str | None", ss58: "str | None"):
    """The vault context for an identity ALREADY known by (deployment, address) — the legacy-workspace
    bridge. `None` when the operator has no vault or this identity was never recorded in it (the pre-vault
    operator, whose flow must keep working); a refusal for anything that means the vault is confused
    (a corrupt record, one address matching two dirs), because those are wrong answers, not absent ones."""
    if not deployment or not ss58:
        return None
    root = vcli.resolve_root(args)
    if deployment not in ov.list_deployments(root):
        return None
    try:
        return ov.choose(root, deployment, ss58)
    except (ov.UnknownChoice, ov.NothingToChooseFrom):
        return None
    except ov.AmbiguousChoice as e:
        vcli.refuse(f"{ss58} matches {len(e.options)} identities under {deployment!r}: "
                    f"{', '.join(e.options)} — name one with --identity.")
    except ov.VaultError as e:
        vcli.refuse(f"the operator vault is unusable for {deployment!r}: {e}")


def _cache_remedy(exc: Exception) -> str:
    """What to actually DO about a failed whoami cache. Branching matters because the two refusals the
    model raises here are PERMANENT — re-running produces the identical failure, so "re-run, it is
    idempotent" is advice that loops:

      * `SecretConflict` — the whoami embeds `relay_token` (`content.joinpackets.build_whoami`), so ANY
        custodian bearer rotation between Packet 2 and the whoami re-file makes the incoming token differ
        from `keys/relay.token`, and the vault refuses to guess which is live. It stays uncacheable until
        the operator adopts one deliberately.
      * an identity/deployment MISMATCH — the whoami that was read belongs to someone else, or to another
        archive. Re-reading the same leaf reads the same wrong leaf.

    Anything else (a gateway blip, a permissions error) genuinely is worth re-running."""
    if isinstance(exc, ov.SecretConflict):
        return ("    → This is a relay-token ROTATION, and it will fail identically on every re-run.\n"
                "      Adopt the live bearer deliberately, then re-run:\n"
                "        python3 -c \"from content import operator_vault as ov; "
                "ov.write_relay_token(ov.vault_root(), '<deployment>', '<identity>', '<token>')\"")
    if isinstance(exc, ov.VaultError) and "mismatch" in str(exc).lower():
        return ("    → The whoami that was read is not this identity's (or not this deployment's). "
                "Re-running reads the same leaf.\n"
                "      Check WHICH principal book was read (--index / the principal_book in Packet 2), "
                "and which seat you bound (--deployment/--identity).")
    return "    → Re-run this command; the write is idempotent."


def _book_root(index: "str | None", book_uuid: "str | None") -> "str | None":
    """A book's current anchored root from the index (`GET /books/<uuid>/root_kuri`), or None.

    NEVER RAISES. `_http_json` catches `HTTPError` but not `URLError`, so a DNS failure, a refused
    connection or a timeout used to propagate out of the freshness read — and out of `vault_cache_whoami`
    BEFORE `refresh` was entered, leaving NO cache at all where the contract promises a cache with a null
    stamp. A transient index blip must degrade to "unknown root ⇒ STALE", not to "no whoami"."""
    if not (index and book_uuid):
        return None
    try:
        st, body = _http_json(f"{index.rstrip('/')}/books/{book_uuid}/root_kuri")
    except (urllib.error.URLError, OSError):
        return None
    return body.get("root_kuri") if st == 200 else None


def vault_cache_whoami(ctx, whoami: dict, *, index: "str | None", principal_book: "str | None",
                       principal_channel: "int | None" = None, read_at_root: "str | None" = None,
                       now: "str | None" = None) -> dict:
    """Land the whoami this run ALREADY READ into the vault as an ANCHOR-STAMPED cache. Returns the
    `operator_vault.refresh` summary (`{principal_root, fetched_at, books, projects, revoked}`).

    WHY THIS EXISTS (vault V3 review). `operator_vault.refresh` is the ONLY writer of `whoami.yobj` and its
    `state/sync.json` stamp, and until now NOTHING called it — no ops script did, and the skill's own
    freshness contract ("refresh before any grant-dependent act") therefore stood in front of every act
    with no way through. A registered operator's vault answered `ctx.whoami() -> (None, None)`,
    `is_fresh -> False` forever, `list_projects -> []`, and `VAULT.md` read "no whoami cached" no matter
    how long they had been seated. Step 3 of this script was already reading + unsealing the whoami to
    verify the custodian pair and then DISCARDING it — so the missing seam was here all along, and the
    fetcher is the read that just happened.

    The whoami is passed IN rather than re-fetched: `refresh`'s `fetch_whoami` seam exists precisely so the
    caller owns the read, and re-reading would double an authorize+gateway round trip for bytes already in
    hand. Everything else — the identity-scoped projections, the `deployment.json` merge (value replaces,
    absent preserves, null revokes), the `books/`+`projects/` stubs and the anchor stamp — is `refresh`'s,
    not re-implemented here: a second writer of the whoami cache is exactly the divergent-merge-policy bug
    `project_deployment` was consolidated to end.

    The stamp needs the root the cache was read AT, so pass `read_at_root` — the principal book's root read
    BEFORE the leaf. Order matters: reading the root afterwards stamps a cache with a root it was NOT read
    at, so a whoami re-filed in that window is stored stale but stamped current, and `is_fresh` answers True
    until the NEXT change — hiding one whole grant delta. Root-then-leaf can only ever be pessimistic (an
    older root ⇒ STALE ⇒ re-read), which is the direction a freshness check is allowed to be wrong in.
    Unknown root ⇒ a null stamp, which reads as STALE — never as fresh; the cache still lands, because it
    is the only copy of the operator's projects and roles."""
    def _read_current_root(book_uuid, _channel=None):
        return _book_root(index, book_uuid)

    # THE WHOAMI MUST BE THIS DEPLOYMENT'S. `refresh` guards the OPERATOR (a whoami for another address is
    # refused), but not the deployment: a whoami this operator legitimately holds on ANOTHER archive would
    # sail through and rewrite THIS deployment's endpoints — and flip `deployment.json.name` away from the
    # directory it lives in, so the file and its own path disagree about which archive it describes.
    incoming = str(((whoami or {}).get("deployment") or {}).get("name") or "").strip()
    if incoming and incoming != ctx.deployment:
        raise ov.VaultError(
            # The word "mismatch" is load-bearing: `_cache_remedy` matches on it to print the
            # PERMANENT remedy. Without it this fell through to "re-run, the write is idempotent",
            # which is the contradictory advice — and the re-run fails identically forever — that
            # `_cache_remedy` exists to stop printing.
            f"deployment mismatch: the whoami read for {ctx.identity!r} says deployment {incoming!r}, "
            f"but it is being cached under {ctx.deployment!r} — REFUSING. That would point this "
            f"deployment's endpoints at another archive's. Check which principal book was read, or "
            f"cache it under {incoming!r}.")

    root_kuri = read_at_root if read_at_root is not None else _read_current_root(principal_book)
    return ov.refresh(ctx, lambda _b, _c, ss58=None: (whoami, root_kuri),
                      read_current_root=_read_current_root, now=now)


def vault_record_registration(ctx, *, endpoints: dict, custodian: "dict | None", operator_address: str,
                              principal_channel: int, principal_book: "str | None", now: str) -> tuple:
    """Land everything register-join learned into the vault, each fact at its own level. Returns
    `(deployment_json_path, revoked_endpoints)`.

    THE SPLIT IS THE POINT and is asserted at this layer, not just the model's: `deployment.json` takes
    ONLY what is identity-independent (endpoints + custodian), while `operator_address` and
    `principal_book` — the two fields the proto-vault kept per-deployment — go to `identity.json`. A
    deployment-level copy of either is the one-identity-per-deployment regression, and this function is
    the one place an ops script could reintroduce it."""
    _dep_json, revoked = ov.project_deployment(
        ctx.root, ctx.deployment, endpoints, custodian=custodian,
        derived_from=f"join-response@{endpoints.get('name') or ctx.deployment}",
        extra={"registered_at": now})

    ident = ov.read_identity(ctx.root, ctx.deployment, ctx.identity) or {}
    ident["principal_book"] = {"channel": principal_channel, "uuid": principal_book}
    ident.setdefault("ss58", operator_address)
    ident["role"] = "operator"
    ov.write_identity(ctx.root, ctx.deployment, ctx.identity, ident)

    if principal_book:
        ov.write_book(ctx.root, ctx.deployment, ctx.identity, principal_book,
                      {"channel_id": principal_channel, "purpose": "principal", "role": "operator",
                       "source": "join-response", "synced_at": now})
    if custodian and custodian.get("request_book"):
        ov.write_book(ctx.root, ctx.deployment, ctx.identity, custodian["request_book"],
                      {"channel_id": custodian.get("request_channel"), "purpose": "request",
                       "role": "actant", "source": "join-response", "synced_at": now})
    ov.write_vault_md(ctx.root)
    ov.refresh_local_md(ctx.root)                  # LOCAL.md beside it; never fails the act
    return os.path.join(ov.deployment_dir(ctx.root, ctx.deployment), ov.DEPLOYMENT_NAME), revoked


def packet_needs_archiving(ctx) -> bool:
    """Is there a bound identity whose vault holds no Packet 2 yet? (The WRITE is separately gated on
    `--dry-run` at the call site, which is where the "would archive" line is printed.)"""
    return ctx is not None and ctx.state("join-response.json") is None


# ---- the archive's name comes from the intake (never typed, derived or defaulted) --------------------------

def intake_deployments(intake_url: str, *, fetch=None) -> list:
    """The archive names an intake fronts — `GET <intake>/` (`deployments`, keyed by name, the tenant slug).
    Raises OSError when the intake cannot be read (a network failure or a non-200), ValueError when it reads
    but advertises nothing. `fetch(url) -> (status, body)` is injectable for tests (defaults to `_http_json`)."""
    st, body = (fetch or _http_json)(intake_url.rstrip("/") + "/")
    if st != 200:
        raise OSError(f"the intake at {intake_url} answered HTTP {st}")
    deps = body.get("deployments") if isinstance(body, dict) else None
    if not isinstance(deps, dict):
        # a 200 that is not the intake's discovery object (a list, a proxy/captive page, a different service)
        # names no archive — never guessed from
        got = "an object without a deployments map" if isinstance(body, dict) else f"a {type(body).__name__}"
        raise ValueError(f"{intake_url} answered, but not with a mnem intake's discovery object (got {got}) — "
                         f"is this the custodian's intake URL?")
    names = sorted(deps.keys())
    if not names:
        raise ValueError(f"{intake_url} advertises no deployments — is it a mnem intake?")
    return names


def name_from_intake(intake_url: str, typed: "str | None" = None, *, fetch=None,
                     vault_root: "str | None" = None) -> str:
    """The archive's name per the intake. Untyped: the one archive it fronts (several → refuse, list them).
    Typed: returned only when the intake fronts that name; otherwise REFUSE, naming both — a typed name that
    is not the intake's would put this seat (and every `<name>.local` permalink) under the wrong archive."""
    names = intake_deployments(intake_url, fetch=fetch)
    if typed is None:
        if len(names) == 1:
            return names[0]
        vcli.refuse(f"the intake at {intake_url} fronts several archives ({', '.join(names)}) — name one with "
                    f"--deployment")
    if typed not in names:
        theirs = repr(names[0]) if len(names) == 1 else "one of " + ", ".join(repr(n) for n in names)
        vcli.refuse(f"--deployment {typed!r} disagrees with the intake: {intake_url} names this archive {theirs}. "
                    + (rename_remedy(typed, names[0], vault_root=vault_root) if len(names) == 1 else
                       "Name the one you joined with --deployment."))
    return typed


def rename_remedy(bound: str, current: str, *, vault_root: "str | None" = None) -> str:
    """What to DO when the bound name and the archive's current name differ. When the vault holds a folder
    under the current name, bind it. When it does not, the seat was joined (and its vault folder named) as
    `bound`, and the custodian's intake now calls the archive `current` — a slug rename, or the wrong seat.
    Pointing at `--deployment <current>` there sends the operator to a folder that does not exist."""
    try:
        held = current in ov.list_deployments(vault_root or ov.vault_root())
    except (OSError, ov.VaultError):
        held = False
    if held:
        return f"The vault holds {current!r}: re-run with --deployment {current!r}."
    return (f"The vault has no {current!r} folder: this seat was joined as {bound!r}, and the archive is now "
            f"called {current!r}. Nothing was signed. Confirm the rename with the custodian; if it is real, join "
            f"again through the intake (ops/join-request.py --intake-url <intake>) so the vault folder carries "
            f"{current!r} — do not re-run this under {bound!r}, which would keep minting {bound!r}.local links.")


def stored_intake(ctx, dep: "str | None") -> "tuple[str | None, str | None]":
    """`(intake_url, deployment)` from the deposit receipt join-request saved — the vault's
    `state/intake-receipt.json`, else the workspace's `intake-receipt.json` / `intake.json`. `(None, None)`
    when there is none (a markdown-packet join that never went through an intake)."""
    cands = []
    if ctx is not None:
        cands.append(ctx.state("intake-receipt.json"))
    if dep:
        for fn in ("intake-receipt.json", "intake.json"):
            path = os.path.join(dep, fn)
            if os.path.exists(path):
                try:
                    with open(path, encoding="utf-8") as f:
                        cands.append(json.load(f))
                except (OSError, ValueError):
                    continue
    for c in cands:
        if isinstance(c, dict) and (c.get("intake_url") or c.get("deployment")):
            return c.get("intake_url") or None, c.get("deployment") or None
    return None, None


def check_archive_name(bound: "str | None", *, packet: "str | None" = None, receipt: "str | None" = None,
                       intake_url: "str | None" = None, fetch=None, explicit_intake: bool = False,
                       vault_root: "str | None" = None) -> None:
    """Refuse, BEFORE any act, when the name this run is bound to (`bound`: the vault folder or the typed
    `--deployment`) disagrees with the archive's own name — Packet 2's `deployment`, the deposit receipt's, or
    the intake's (`intake_url`). Each refusal names both. An intake that cannot be read is a refusal when the
    operator passed it (`explicit_intake`), and a note otherwise (the receipt + Packet 2 still checked)."""
    if not bound:
        return
    for source, name in (("Packet 2", packet), ("the intake deposit receipt", receipt)):
        if name and name != bound:
            vcli.refuse(f"this run is bound to {bound!r}, but {source} names the archive {name!r} — REFUSING. "
                        + rename_remedy(bound, name, vault_root=vault_root))
    if intake_url:
        try:
            name_from_intake(intake_url, bound, fetch=fetch, vault_root=vault_root)
        except (OSError, ValueError, urllib.error.URLError) as e:
            if explicit_intake:
                vcli.refuse(f"could not read the archive's name from the intake at {intake_url} ({e})")
            print(f"  · could not re-read the archive's name from the intake at {intake_url} ({e}); "
                  f"checked against Packet 2 and the deposit receipt only", file=sys.stderr)


def warn_unrecorded_identity(args, deployment: "str | None", ss58: "str | None") -> None:
    """Say so when a vault EXISTS but this identity is not in it — never skip the vault writes silently.

    The half-populated tree that F3 fixed comes straight back if the names disagree (a mint run with
    `--name foo` against a Packet 2 that says `bar`, an identity minted on another machine): every vault
    write is skipped, nothing is said, and the operator discovers it later as a refusal from some other
    tool. `None` here means "no vault at all", which is the legitimate pre-vault operator and stays quiet."""
    root = vcli.resolve_root(args)
    deployments = ov.list_deployments(root)
    if not deployments:
        return
    print(f"  ! there is an operator vault at {root} ({', '.join(deployments)}), but {ss58} under "
          f"{deployment!r} is not in it — NOTHING was recorded there. The vault-bound tools "
          f"(file-request-kilai, collect-keys, read-correspondence) will not see this identity. Mint or "
          f"import it, or re-run with --deployment/--identity to name the seat.", file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Complete the joiner side after Packet 2 (self-keyed step-2).")
    ap.add_argument("--dep", default=os.environ.get("DEP"), help="deployment workspace (or set DEP)")
    ap.add_argument("--index", default=None, help="index origin (default: media→index of the response)")
    ap.add_argument("--keyring-out", default=None, help="where to save the unwrapped content keyring")
    ap.add_argument("--relayer", default=os.environ.get("MNEM_RELAYER"),
                    help="chain-relay base URL (or set MNEM_RELAYER; the join-response's relay_url is the "
                         "default). Used when the join RPC is a private ws:// the joiner can't reach — "
                         "set_principal_channel is signed LOCALLY and relayed over HTTP (keys never leave) "
                         "via the token-carrying RelayMnembook PREPARE path.")
    ap.add_argument("--relay-token", default=os.environ.get("MNEM_RELAY_TOKEN"),
                    help="the per-operator relay capability token (bearer). Defaults to the join-response's "
                         "relay_token / $MNEM_RELAY_TOKEN. Required when the relay is bearer-gated (it is in "
                         "prod) — without it every relay call 401s (the joiner's set_principal_channel too).")
    ap.add_argument("--sign-rpc", default=os.environ.get("MNEM_SIGN_RPC"),
                    help="DEPRECATED / ignored — the relay path now uses RelayMnembook's prepare path, which "
                         "sources metadata+nonce from the relay itself, so no separate read-RPC is needed. "
                         "Accepted for backward-compat; has no effect.")
    ap.add_argument("--dry-run", action="store_true", help="do everything read-only; sign nothing, write nothing")
    ap.add_argument("--intake-url", default=None, metavar="URL",
                    help="the custodian's intake. The archive's name is read from it (so --deployment may be "
                         "left out), and a typed --deployment that disagrees with it refuses. Default: the "
                         "intake in the deposit receipt join-request saved, when there is one.")
    vcli.add_vault_args(ap)
    args = ap.parse_args(argv)

    # THE NAME IS THE INTAKE'S. With --intake-url, --deployment defaults to the name the intake publishes and a
    # typed one must agree with it — checked here, before the vault is bound or anything is signed. A DEP run
    # takes its name from the workspace's Packet 2, which is checked against the intake below.
    if args.intake_url and not args.dep:
        try:
            args.deployment = name_from_intake(args.intake_url, args.deployment,
                                               vault_root=vcli.resolve_root(args))
        except (OSError, ValueError, urllib.error.URLError) as e:
            vcli.refuse(f"could not read the archive's name from the intake at {args.intake_url} ({e})")

    # THE VAULT IS AUTHORITATIVE WHENEVER THE IDENTITY RESOLVES IN IT — including a bare `DEP=` run, which
    # is what the skill and this script's own header tell operators to type. join-request writes the vault
    # unconditionally, so a register-join that skipped it left a HALF-POPULATED tree (join-keys and
    # Packet 2 present; no keyring, no endpoints, no principal_book) and every vault-bound script
    # downstream refused. Two writers of one identity plane must not disagree about when the vault is
    # authoritative. With DEP, the inputs still come from the workspace and the vault is resolved from the
    # data itself — deployment name from Packet 2, identity by ss58 — so nothing is guessed.
    ctx = None
    if args.deployment or args.identity or not args.dep:
        # a DEP workspace names its own seat: bind that address, never the machine's active identity
        ctx = vcli.bind(args, required=bool(args.deployment or args.identity),
                        seat=vcli.seat_of_keyfile(args.dep), seat_source=f"the workspace {args.dep}",
                        follow_active=not args.dep)
    dep = os.path.expanduser(args.dep) if args.dep else None
    if ctx is not None:
        print(vcli.describe(ctx), file=sys.stderr)
        kf = ctx.join_keys()
        if not kf:
            vcli.refuse(f"{ctx.deployment}/{ctx.identity} has no keys/join-keys.json in the vault — mint "
                        f"the identity with ops/join-request.py first.")
        resp = ctx.state("join-response.json")
        if resp is None:
            vcli.refuse(f"{ctx.deployment}/{ctx.identity} has no state/join-response.json — collect "
                        f"Packet 2 first (ops/join-request.py --poll).")
    elif dep:
        vcli.check_seat_vault(dep, vcli.resolve_root(args))   # the seat's vault, never another one
        kf = vcli.workspace_join_keys(dep)          # the legacy workspace copy, or the vault copy its seat names
        if kf is None:
            vcli.refuse(f"no identity minted in the workspace {dep} (no join-keys.json and no {vcli.SEAT_NAME})")
        resp = json.load(open(os.path.join(dep, "join-response.json")))
        # resolve the SAME identity in the vault from the workspace's own data (never a guess: the address
        # names exactly one seat), so the vault-native writes below happen on the documented DEP flow too.
        ctx = vault_for(args, resp.get("deployment"), kf.get("sr25519_address"))
        if ctx is not None:
            print(vcli.describe(ctx) + "  (resolved from the workspace)", file=sys.stderr)
        else:
            warn_unrecorded_identity(args, resp.get("deployment"), kf.get("sr25519_address"))
    else:
        raise SystemExit("set DEP (or --dep) to the deployment workspace, e.g. ~/.mnem-archivist/<name>, "
                         "or --deployment/--identity to act from the operator vault")
    if resp.get("status") != "accepted":
        raise SystemExit(f"join-response status is {resp.get('status')!r} — not accepted; poll again / ask custodian")

    # ONE NAME, CHECKED BEFORE ANY ACT. The seat's vault folder (or, on a vault-less DEP run, Packet 2's own
    # name) must be the archive's name as Packet 2, the deposit receipt and the intake give it. This used to
    # surface only at the whoami cache, AFTER set_principal_channel had been signed.
    receipt_url, receipt_name = stored_intake(ctx, dep)
    intake_checked = bool(args.intake_url and not args.dep)      # read once already, above
    check_archive_name(ctx.deployment if ctx is not None else resp.get("deployment"),
                       packet=resp.get("deployment"), receipt=receipt_name,
                       intake_url=None if intake_checked else (args.intake_url or receipt_url),
                       explicit_intake=bool(args.intake_url), vault_root=vcli.resolve_root(args))

    # BORN-NATIVE, checked BEFORE ANY ACT AND BEFORE ANYTHING IS STORED: the chain act below signs, and the
    # archiving just below files Packet 2 in the vault (where a re-run would read it back from `ctx.state`). So a
    # Packet 2 with a v1 keyring entry, or missing / wrong PQ words, leaves no half-registered seat and no stored
    # packet. `keygrants.unwrap_join_keyring` would open a v1 entry with the 96-byte PQ bundle too, so this check is
    # the ONLY thing standing between a born-native joiner and v1-sealed keys.
    born_native = is_born_native(ctx, kf)
    if born_native:
        refuse_v1_keyring(resp)
    recipient_key = reader_private(kf, born_native=born_native, pq_words=pq_words_for(ctx, dep))

    # ARCHIVE Packet 2 into the vault — AFTER the acceptance check and NEVER under --dry-run. Both walls
    # matter for the same reason: `write_state` relocates the packet's `relay_token` into
    # `keys/relay.token`, and that file refuses to be overwritten by a DIFFERENT token (deliberately — the
    # vault cannot tell which bearer is live). So a read-only dry run, or a run against a REJECTED packet,
    # would plant a token that permanently wedges every later real registration and every `--poll` behind
    # SecretConflict. A dry run against an unfamiliar packet is exactly what an operator does first.
    if packet_needs_archiving(ctx):
        # a packet collected before the vault existed (or by a --poll that could not record it): file it,
        # so the vault holds the same audit trail the workspace does. A token conflict is a WARNING here —
        # this registration does not depend on the stored copy.
        if args.dry_run:
            print(f"  [dry-run] would archive Packet 2 → {ctx.deployment}/{ctx.identity}/"
                  f"state/join-response.json (and its relay_token → keys/relay.token)")
        else:
            try:
                ov.write_state(ctx.root, ctx.deployment, ctx.identity, "join-response.json", resp)
            except ov.SecretConflict as e:
                print(f"  · Packet 2 not archived in the vault ({e})", file=sys.stderr)

    deployment = resp["deployment"]
    pchan = int(resp["principal_channel"])
    pbook = next((e.get("bookUUID") or e.get("book_uuid") for e in resp.get("keyring", [])
                  if int(e.get("channel", -1)) == pchan), None)
    media = resp.get("media", "")
    index = args.index or _default_index(media) or resp.get("content_index", "")
    addr = kf["sr25519_address"]
    print(f"# registering {addr} on {deployment} (principal channel {pchan})")

    # 1 · set_principal_channel — the joiner's one self-keyed act (idempotent), routed RPC-or-relayer.
    #     The join RPC is frequently a PRIVATE ws://10.x the joiner can't reach; the transport probes it
    #     with a SHORT timeout and, when it's unreachable, signs LOCALLY + relays the signed payload over
    #     HTTP instead of hanging ~60s on the dead socket. Both the pre-read and the write are
    #     reachability-guarded so neither wedges on the dead socket.
    from substrateinterface import Keypair
    from mnem_core.mnembook.transport import probe_reachable
    kp = Keypair.create_from_mnemonic(kf["sr25519_mnemonic"], ss58_format=42)
    rpc_url = resp["rpc"]
    # the relay is the joiner's node-less write path; the join-response's relay_url is the default endpoint.
    relayer_url = args.relayer or resp.get("relay_url") or resp.get("relayer")
    # The bearer, in precedence order: the flag/env, then the VAULT's `keys/relay.token`, then Packet 2 as
    # received. The vault copy comes FIRST of the two stored forms because a vault-stored Packet 2 has had
    # its token relocated and carries only `SECRET_PLACEHOLDER` — a string, not a token. Sending it 401s far
    # from the cause, so it is filtered out explicitly rather than trusted to never surface.
    relay_token = args.relay_token or (ctx.relay_token() if ctx else None) or resp.get("relay_token")
    if relay_token == ov.SECRET_PLACEHOLDER:
        relay_token = None
    rpc_reachable = probe_reachable(rpc_url)
    # TRI-STATE, deliberately: int | None (the chain answered "unset") | UNKNOWN (nobody could ask).
    # `mc` is None whenever there is no usable connection to write over, INCLUDING a `connect` that raised
    # on a socket the probe called reachable — the write branch keys off `mc`, not off the probe.
    mc, cur = read_principal_channel(rpc_url, addr, reachable=rpc_reachable)
    if cur is not UNKNOWN and cur and int(cur) == pchan:
        print(f"  ✓ principal_channel already {pchan}")
    elif args.dry_run:
        via = "rpc" if mc is not None else ("relayer" if relayer_url else "NO PATH — pass --relayer")
        print(f"  [dry-run] would set_principal_channel({pchan}) via {via} "
              f"({describe_current_channel(cur, rpc_url=rpc_url, reachable=rpc_reachable)})")
    elif mc is not None:
        mc.set_principal_channel(channel_id=pchan, signer=kp)
        print(f"  ✓ set_principal_channel({pchan}) — was {cur!r}")
    elif relayer_url:
        # Private/unreachable RPC → the joiner signs LOCALLY and relays over HTTP via the PROVEN, token-
        # carrying RelayMnembook PREPARE path (relay composes + reserves the nonce → the joiner sr25519-signs
        # the returned payload → relay submits). set_principal_channel funnels through `_submit`, which
        # RelayMnembook overrides, so the same call runs node-lessly with the bearer attached. Keys never
        # leave. (Replaces the old opaque submit_extrinsic path, which sent NO token → 401 on the bearer-
        # gated relay, and used a stale `extrinsic_hex` field the live relay does not accept.)
        if not relay_token:
            print("  ! no relay_token — the relay is bearer-gated in prod, so this will 401. Pass "
                  "--relay-token (or ensure the join-response carries relay_token / set $MNEM_RELAY_TOKEN).",
                  file=sys.stderr)
        print(f"  · join RPC {rpc_url} unreachable — set_principal_channel via relay {relayer_url} "
              f"(prepare path). The current channel is UNKNOWN from here, so this SUBMITS rather than "
              f"skips; re-setting the same channel is a no-op migration, not a second seat.")
        relay_set_principal_channel(relayer_url, relay_token, kp, pchan)
        print(f"  ✓ set_principal_channel({pchan}) via relay (token-carrying prepare path)")
    else:
        raise SystemExit(
            f"  ✗ join RPC {rpc_url} is not reachable and no relay configured — cannot set_principal_channel "
            "without hanging. Re-run with --relayer <chain-relay URL> and --relay-token <your relay_token> "
            "(both default from the join-response) to sign locally and submit over the relay.")

    # 2 · unwrap the Packet-2 keyring (INLINE bootstrap keys) → a locatable keyring file
    from mnem_core.keygrants import unwrap_join_keyring
    keys = unwrap_join_keyring(resp, recipient_key)
    if keys and not args.dry_run:
        written = []
        if ctx is not None:
            # VAULT-NATIVE: the identity's own keyring. Identity-scoped by construction — a keyring at
            # DEPLOYMENT level is the one-identity-per-deployment regression the vault exists to end.
            existing = (ov.read_keyring(ctx.root, ctx.deployment, ctx.identity) or {}).get("keys") or {}
            existing.update({bk: k.hex() for bk, k in keys.items()})
            written.append(ov.write_keyring(ctx.root, ctx.deployment, ctx.identity, existing))
        if args.keyring_out or (dep and ctx is None):
            # the workspace/explicit ring stays exactly where it was — an explicit --keyring-out is an
            # instruction, and a vault-less run has nowhere else to put it.
            out = os.path.expanduser(args.keyring_out or os.path.join(
                dep, f"{deployment}-{addr[:8]}-content-keyring.json"))
            store = json.load(open(out)) if os.path.exists(out) else {}
            store.update({bk: k.hex() for bk, k in keys.items()})
            json.dump(store, open(out, "w"), indent=1)
            os.chmod(out, 0o600)
            written.append(out)
        print(f"  ✓ unwrapped {len(keys)} inline key(s) → {', '.join(written)} (0600)")
    elif keys:
        print(f"  [dry-run] would unwrap {len(keys)} inline key(s) for {list(keys)}")
    else:
        print("  · no inline keyring entries (a re-join whose keys already delivered — use collect-keys)")

    # 3 · read the whoami (SEALED — read with our OWN principal-book key, unwrapped in step 2) + VERIFY the
    #     custodian correspondence pair resolves. The whoami is no longer public; the endpoints we needed
    #     pre-key came from Packet 2 (resp) above, and now that we hold the key we read the durable identity.
    corr = None
    who = whoami_root = None
    pbook_key = keys.get(pbook) if pbook else None  # the principal-book content key from the Packet-2 keyring
    if pbook and index and pbook_key:
        try:
            # ROOT FIRST, THEN THE LEAF. The stamp must be a root the cache is AT LEAST as new as; reading
            # it afterwards would stamp a whoami re-filed in the window at the NEW root, and `is_fresh`
            # would then answer True over a cache that already missed a grant change.
            whoami_root = _book_root(index, pbook)
            who = json.loads(_read_leaf(index, media, pbook, "/whoami.yobj", kf["sr25519_mnemonic"],
                                        content_key=pbook_key, channel=pchan))
            corr = who.get("custodian", {})
            rb, ridx = corr.get("request_book"), corr.get("index_url", index)
            # SAME CLASS AS THE CHANNEL READ. A 5xx, a timeout or a DNS failure is NOT evidence that the
            # custodian pair is broken — it used to print the same "DID NOT resolve — ask the custodian"
            # as a real 404, sending operators to their custodian about an index blip. Only a 404 (or a
            # 200 with no root) is a fact about the BOOK; everything else is a fact about the network.
            print("  " + describe_book_resolution(ridx, rb))
            print(f"      custodian={corr.get('address')} request_channel={corr.get('request_channel')}")
        except (Exception, SystemExit) as e:  # noqa: BLE001 — never fail the register on a read; `_read_leaf` exits
            print(f"  · whoami not readable yet ({type(e).__name__}: {e})")
    elif pbook and not pbook_key:
        print("  · principal-book key not in the Packet-2 keyring (re-join whose keys already delivered) — "
              "read the sealed whoami with your saved keyring, or use ops/collect-keys.py")
    else:
        print("  · could not locate principal book / index to read whoami — pass --index")

    # 4 · record the deployment (local pointer cache; the whoami is the source of truth)
    if not args.dry_run:
        # ONLY what Packet 2 actually carries. A key present with `None` is a TOMBSTONE to the projection
        # (the V2 revocation spelling), so emitting `relay_url: None` for a packet that merely omits it
        # would retract the operator's own chain-write endpoint on their first registration.
        endpoints = {k: v for k, v in
                     {"name": deployment, "rpc": resp.get("rpc"), "genesis": resp.get("genesis"),
                      "media": media, "index": index,
                      "relay_url": resp.get("relay_url") or resp.get("relayer")}.items() if v}
        if ctx is not None:
            # Written through the MODEL's projection (`vault_record_registration` → `project_deployment`),
            # not assembled here: deployment.json is documented as a projection with ONE merge policy, and
            # a second hand-maintaining writer made that docstring false — no `derived_from` stamp, no
            # tombstone, and its own idea of what counts as a value (Packet 2 sends `""` for an
            # unpublished media/index, which blanked the gateway a previously-registered seat on the SAME
            # deployment was using).
            reg_path, revoked = vault_record_registration(
                ctx, endpoints=endpoints, custodian=corr, operator_address=addr,
                principal_channel=pchan, principal_book=pbook, now=_now_iso())
            if revoked:
                print(f"  · endpoints retracted by this registration: {', '.join(revoked)}")
            print(f"  ✓ recorded → {reg_path}")

            # 4b · CACHE THE WHOAMI — AFTER the Packet-2 projection, deliberately. Both writers go through
            # `project_deployment`, so whichever runs LAST owns `deployment.json`, and the whoami is the
            # custodian's AUTHORITATIVE, maintained copy of the endpoints while Packet 2 is a snapshot
            # frozen at seat time. Cached first, it was silently reverted: after a custodian index
            # migration, deployment.json kept the OLD index stamped `derived_from: join-response@…` while
            # whoami.yobj named the new one — and re-running this script, which the skill offers as THE
            # refresh, "refreshed" every vault-bound tool back onto the dead endpoint.
            # Guarded + downgraded to a warning (the F2 discipline): the chain act has already landed, and
            # a vault write that cannot complete must never turn a successful join into a failure.
            # `refresh` pre-flight-checks every refusal, so it lands whole or changes nothing.
            if who is not None:
                try:
                    summary = vault_cache_whoami(ctx, who, index=index, principal_book=pbook,
                                                 principal_channel=pchan, read_at_root=whoami_root,
                                                 now=_now_iso())
                    stamp = summary.get("principal_root") or "unknown root — reads as STALE"
                    print(f"  ✓ whoami cached in the vault @ {stamp} "
                          f"({len(summary.get('projects') or [])} project(s), "
                          f"{len(summary.get('books') or [])} book(s))")
                    if summary.get("revoked"):
                        print(f"  · endpoints retracted by the whoami: {', '.join(summary['revoked'])}")
                except Exception as e:  # noqa: BLE001 — never block a completed registration
                    print(f"  ! the whoami was NOT cached in the vault ({type(e).__name__}: {e}) — "
                          f"`whoami`/`list projects` will read empty and every freshness check will "
                          f"answer STALE until it is.\n{_cache_remedy(e)}", file=sys.stderr)
        if dep:
            # The WORKSPACE copy is written whenever there is a workspace — unchanged, including its
            # identity-scoped fields, because pre-vault tooling reads this file and this flow does not get
            # to break it. The vault's copy above is the one the vault-bound scripts read.
            reg_path = os.path.join(dep, "deployment.json")
            reg = json.load(open(reg_path)) if os.path.exists(reg_path) else {}
            reg.update(endpoints)
            reg.update({"role": "operator", "operator_address": addr,
                        "principal_book": {"channel": pchan, "uuid": pbook},
                        "custodian": corr or reg.get("custodian"), "registered_at": _now_iso()})
            json.dump(reg, open(reg_path, "w"), indent=2)
            print(f"  ✓ recorded → {reg_path}")
    elif ctx is not None and who is not None:
        print("  [dry-run] would cache the whoami + its anchor stamp in the vault")
    print("# done — you can now file requests over kilai+relay (the primary node-less path): "
          "ops/file-request-kilai.py --book <request-book> --channel <request_channel> --kind message "
          "--target '<subject>' --params '{\"body\":\"…\"}'  (needs $MNEM_RELAY_TOKEN + your request-book "
          "key from the unwrapped keyring; the legacy ops/file-request.py ingress lane 404s on a stateless "
          "index — see mnem-correspondence).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
