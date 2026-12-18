"""The OPERATOR VAULT — one self-describing local tree whose folder structure IS the decision tree.

This module is the tree model, the narrowing resolver, the backup gate, the freshness core and the
VAULT.md render. The ops scripts build on it, and an operator front-end turns `AmbiguousChoice` into the
human narrowing dialogue.

WHY IT LIVES IN `content`: this module imports stdlib plus ONE
content-layer helper (`keyring.atomic_write_text`, for the never-partially-written guarantee secrets need).
It touches no chain, no HTTP, no store — every live read is an INJECTED SEAM (`read_current_root`,
`fetch_whoami`), so the whole model is offline-testable. Nothing here wants `physical`.

WHY THE MODULE IS `operator_vault`, NOT `vault`: `content.vault` is
ALREADY TAKEN by the KEY vault — the `$MNEM_VAULT`-rooted (`~/mnem`) structured home every minted key is
DEPOSITED into for custody. Different tree, different job, and the two must not merge:

  - `content.vault`        — custody: a copy of every key, keyed `<who>/<deployment>/<self-naming file>`.
  - `content.operator_vault` — this: the operator's IDENTITY PLANE, keyed deployment → identity → project.

For the same reason this module does NOT read `$MNEM_VAULT`: an operator who has pointed that at an
external HDD (`MNEM_VAULT=/Volumes/HDD/mnem`, a supported move) would otherwise get their operator vault
built INSIDE the key vault. The env var here is `$MNEM_OPERATOR_VAULT`, default `~/.mnem-vault`.

THE TREE (paths are load-bearing, not decoration):

    <root>/
      VAULT.md                                  # a RENDER. Nothing ever parses it.
      LOCAL.md                                  # a RENDER for the local mnem operator: identities → addresses,
                                                # emails → projects + books. Secret-free; its notes
                                                # section survives regeneration.
      deployments/<deployment>/
        deployment.json                         # endpoints + custodian. IDENTITY-INDEPENDENT ONLY.
        active-identity.json                    # the machine's CHOSEN identity here, by address (see below)
        identities/<label>--<addr8>/
          identity.json                         # ss58, enc_public_hex, profile, status, backed_up[]
          keys/                                 # 0700 dir, 0600 files — the ONLY secrets in the tree
            join-keys.json  relay.token  content-keyring.json
          whoami.yobj                           # cache; truth is the principal book
          actant.json                           # cache of the identity's actant record (its principal
                                                # book's /actant.yobj, as the Reading Room last read it)
          books/<book_uuid>.json                # COORDS ONLY (keys stay in the keyring)
          projects/<project_id>/coords.json
          state/{sync,intake-receipt,join-response,seating-state,correspondence-cursor}.json

MULTI-IDENTITY IS THE FOUNDING REQUIREMENT. The proto-vault's defining failure was one identity per
deployment (`~/.mnem-archivist/<dep>/join-keys.json`, `-variant` suffix hacks). So: no function here
resolves "the deployment's key / keyring / whoami" — an identity is ALWAYS explicit in the path, and every
identity-scoped artifact (keys, whoami, books, projects, state, the correspondence cursor) hangs off the
identity dir. `deployment.json` carries only what is genuinely identity-independent; in particular the
whoami's `operator_address` and `principal_book` are projected into `identity.json`, never up to the
deployment. `choose()` may default silently ONLY at a level with exactly one option; two identities under
one deployment is an `AmbiguousChoice`, never a guess.

THE ACTIVE IDENTITY IS A CHOICE THE PERSON MADE, WRITTEN DOWN — NOT A GUESS. `active-identity.json` beside
`identities/` holds `{address, identity, set_by, set_at}`: the seat this machine acts as on that deployment,
set by the Reading Room's switcher or by `ops/identity.py use`, and overwritable by hand. It is keyed by
ADDRESS because the room and the vault may name one seat differently; `identity` is for a person reading the
file. `choose(..., follow_active=True)` binds it when no identity is named — an explicit name always wins and
never reads the file — and a file naming an address this vault does not hold is a REFUSAL naming the file,
never a fallback to some other seat (not even the only one).

SCHEMAS ARE RELOCATED, NOT REDESIGNED. `join-keys.json` (ops/join-request.py), the keyring
(`{default, keys, single}` — `content.keyring`), `join-response.json` / `intake-receipt.json`
(ops/register-join.py), the whoami yObj (`content.whoami`) and the kilai coord field names
(`book_uuid`/`channel_id`/`chain_id`) all keep their existing field names verbatim so callers' rewiring is
mechanical. The one deliberate widening is the backup ack: `ops/join-request.py` records
`{name, kinds, fingerprint, backed_up_at: "<where>"}` where `backed_up_at` holds the LOCATION NOTE; the
vault record is `{kinds, fingerprint, where, backed_up_at}` with `where` = the note and `backed_up_at` =
an ISO timestamp. `record_backup` accepts the legacy form and normalises it, so no ack is ever lost.

UNTRUSTED INPUT. A whoami is written by the CUSTODIAN and a curated share names books the operator has
never seen, so every string from one that becomes a PATH COMPONENT (book uuid, project id, state filename)
goes through `_safe_component` on both the read and the write side, and `refresh` REFUSES a whoami whose
`operator_address` disagrees with the identity it was fetched for. Both are load-bearing: an unchecked
`principal_book.uuid` of `"../keys/content-keyring"` is an atomic overwrite of the keyring, and an
unchecked identity swap gives one identity another's address and books while it keeps its own keys.

SECRETS. `keys/` is created 0700 and its files written 0600 + atomically — under a `umask(0o077)` so the
INTERMEDIATE directories are owner-only too (`os.makedirs(mode=…)` applies its mode to the leaf alone,
which left the whole custody map world-listable above a tight `keys/`). Secrets that arrive embedded in a
non-secret artifact are relocated rather than stored where they landed: a production whoami carries
`deployment.relay_token` and Packet 2 carries `relay_token`, and both are split out to `keys/relay.token`
on write, leaving `SECRET_PLACEHOLDER`. Read it back with `resolve_secrets(ctx, payload)` (or
`read_state(..., with_secrets=True)`) at the point of USE — the placeholder is a string, not a token, and
sending it as a bearer 401s a long way from the cause. Relocation never OVERWRITES a differing token
(`SecretConflict`): it is a side effect of storing something else, so an archived Packet 2 would silently
downgrade a live capability to a revoked one. The three key filenames are
fixed (`join-keys.json`, `relay.token`, `content-keyring.json`), so they are written through
this module's own writer rather than `KeyRing.save`/`vault.deposit`: those gate on
`artifact_naming.require_locatable_name`, which (rightly) refuses a bare `join-keys.json` in the FLAT key
vault where a filename is all the context there is. Here the PATH carries deployment + identity + label +
ss58 prefix, which is strictly more locating information than a filename can hold. Custody deposit into
`content.vault` remains the separate, additive act it always was.

FRESHNESS — the vault never trusts itself. Every whoami write
stamps `state/sync.json = {principal_root, fetched_at}` with the anchored root the cache was read at.
`is_fresh(ctx, read_current_root)` compares that stamp against ONE live root read (injected). Reading a
whoami through `OperatorContext.whoami()` returns `(whoami, sync_stamp)` — a caller CANNOT get the cache
without also getting its provenance, so staleness is never served silently. `refresh()` re-pulls the
whoami, restamps, rebuilds `deployment.json` from the whoami's `deployment{}` block MERGED OVER the
previous file (stamped `derived_from: whoami@<root>`) and syncs the `books/` + `projects/` stubs. It
either lands whole or changes nothing: EVERY refusal — a traversing name, an identity mismatch, a missing
deployment block — is checked BEFORE the first write, because the sync stamp is a claim that a refresh
COMPLETED. A stamp written by a refresh that then raised answers `fresh` forever, serving a cache the
vault itself rejected, with nothing to prompt a retry.

ENDPOINT REVOCATION — THE NULL TOMBSTONE (a decision the first vault design left open).
Merging whoami-over-previous means ABSENCE can no longer retract an endpoint, so revocation needs its own
spelling. It is an explicit `null` in the whoami's `deployment{}` block: `{"relay_url": null}` DELETES
`relay_url` from `deployment.json`; omitting the key preserves whatever was there. The alternative — a
`refresh(prune=True)` the operator runs when they mean "the whoami is the whole truth" — was rejected
because it puts the decision on the wrong party at the wrong moment: the CUSTODIAN is the one who knows an
endpoint is dead, and an operator pruning against a whoami that legitimately omits `relay_url` (the schema
lets it) deletes their only chain-write path in the exact way the merge exists to prevent. A tombstone is
per-field, in-band, authored by whoever retired the endpoint, and visible in the artifact that carries it;
`refresh()` reports what it dropped in its summary's `revoked` list and `deployment.json` keeps a dated
`revoked_endpoints` record of what was dropped and from which source.

NO PRODUCER EMITS A TOMBSTONE YET, AND THAT IS DELIBERATE — but THE WALL IS NOW PARTIAL, and it
changed under us rather than by decision. The original reasoning: `whoami.ytype` types every optional
endpoint as `string`, so `validate_yobj(strict, require_schema)` — the gate EVERY whoami write path passes
— rejects `{"relay_url": null}` outright, which made a `--revoke` flag on `ops/refile-whoami.py` a flag
that could not produce a conformant leaf until a YIP admitted null.

That no longer holds for two of the five. `relay_url` and `relay_token` were only ever declared in a LOCAL
hand-edit of the bundle at a frozen `$version` 2.0.0 — never published upstream. Re-mirroring
to yettagam 6.1.0 restored whoami as a TRUE mirror and took those two declarations with it, so the strict
gate now ACCEPTS `{"relay_url": null}` / `{"relay_token": null}` (and, less comfortably, a non-string
`relay_url`) while still rejecting a null `rpc`, `media` or `content_index`. The door opened by DELETION.

Precisely, then: a tombstone for `relay_url`/`relay_token` is schema-conformant today; one for
`rpc`/`media`/`content_index` is not. `test_the_endpoint_null_rejection_set_is_pinned` records that split
so the next schema move cannot change it silently. The YIP remains the right way to admit null
DELIBERATELY, for all five, with the published type saying so — until it lands a retraction stays a
custodian correspondence plus a deliberate `project_deployment` call, and no `--revoke` flag ships.

THE HAZARD THAT LEAVES BEHIND: `refresh` does not itself validate the whoami it fetched, so a hand-written
or non-conformant whoami carrying a null WILL revoke on the next refresh. That is why the retraction is
recorded (`revoked_endpoints`) rather than silent — an endpoint that vanishes must be answerable without a
re-join.
"""
from __future__ import annotations

import inspect
import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from .keyring import atomic_write_text

# ---- location ------------------------------------------------------------------------------------

VAULT_ENV = "MNEM_OPERATOR_VAULT"
DEFAULT_VAULT = "~/.mnem-vault"

#: Path fragments that mean "this directory is continuously synced to somebody else's server". Secrets
#: must not be written under one by accident — `~/Desktop` and `~/Documents` are iCloud-synced by default
#: on macOS, which is exactly how a join mnemonic ends up in a cloud account.
SYNCED_MARKERS = (
    "library/mobile documents", "com~apple~clouddocs", "/icloud drive", "/dropbox",
    "/google drive", "/googledrive", "/onedrive", "/desktop/", "/documents/",
)

DIR_MODE = 0o700
FILE_MODE = 0o600

#: The key kinds an identity's backup ack must cover before the vault will use it for a join — the exact
#: pair `ops/join-request.py` writes into its pending marker.
REQUIRED_BACKUP_KINDS = ("sr25519_seed", "x25519_enc_key")
#: The kind a born-native identity's ack must ALSO cover (post-quantum design PD6): its separate 24-word PQ seed,
#: the only source of its current enc_key. `ops/join-request.py` writes it into the pending marker of a PQ mint.
PQ_SEED_BACKUP_KIND = "pq_seed"

#: `identity.json`'s born-native marker (post-quantum design PD2, build plan N1b): `{"since": <ISO instant>}`,
#: written ONLY when the identity is created by a minting path that minted its PQ seed (`init_identity(...,
#: pq_native_since=...)`), never inferred from `keys/pq-words.json` (a bound operator identity has PQ words and an
#: account-seed enc_key, and must not read as born-native). Read with `is_pq_native` / `read_pq_native`.
PQ_NATIVE_FIELD = "pq_native"

JOIN_KEYS_NAME = "join-keys.json"
RELAY_TOKEN_NAME = "relay.token"
KEYRING_NAME = "content-keyring.json"
#: `keys/pq-words.json`: the identity's SEPARATE 24-word seed for its quantum-safe keys (post-quantum plan
#: D11/D12, 2026-12-06). Its own file, never a field of join-keys.json, so every reader of that file
#: keeps reading one phrase.
PQ_WORDS_NAME = "pq-words.json"
#: The next seed during a rotation: minted before `ops/pq-bind.py rotate`, promoted to PQ_WORDS_NAME only once
#: the chain shows the new key bound (the old file is kept as `pq-words.retired-<minted_at>.json`).
PQ_WORDS_NEXT_NAME = "pq-words.next.json"
#: The Secret Manager secret that holds a cloud identity's PQ words: `<its seed secret>-pq-words`.
PQ_WORDS_SECRET_SUFFIX = "-pq-words"
WHOAMI_NAME = "whoami.yobj"
IDENTITY_NAME = "identity.json"
DEPLOYMENT_NAME = "deployment.json"
ACTIVE_IDENTITY_NAME = "active-identity.json"
COORDS_NAME = "coords.json"
SYNC_NAME = "sync.json"
VAULT_MD = "VAULT.md"
LOCAL_MD = "LOCAL.md"
ACTANT_NAME = "actant.json"

#: The standard `state/` artifacts. Free-form additions are allowed (`read_state`/`write_state`),
#: these are the ones with named accessors.
STATE_ARTIFACTS = ("sync.json", "intake-receipt.json", "join-response.json", "seating-state.json",
                   "correspondence-cursor.json")


# ---- errors --------------------------------------------------------------------------------------

class VaultError(Exception):
    """Base for every vault refusal."""


class SyncedLocationRefused(VaultError):
    """The requested root is under a cloud-synced folder. Secrets do not go there."""


class AmbiguousChoice(VaultError):
    """More than one option at a narrowing level and none was specified.

    THE MODEL NEVER PROMPTS. This carries the option list up to whoever owns the human conversation (the
    operator skill), which asks and calls `choose()` again with the answer. Raised for >1 identity
    under a deployment even when only one is "obviously" active — silent defaulting is allowed at exactly
    one option and nowhere else (the founding requirement)."""

    def __init__(self, level: str, options: list, message: Optional[str] = None):
        self.level = level
        self.options = list(options)
        super().__init__(message or (
            f"{len(self.options)} {level}s in the vault and none chosen — say which: "
            + ", ".join(str(o) for o in self.options)))


class NothingToChooseFrom(VaultError):
    """Zero options at a narrowing level — the tree has nothing to bind to."""


class NotBackedUp(VaultError):
    """The identity has no backup ack covering its irrecoverable key material."""


class UnknownChoice(VaultError):
    """A named deployment/identity/project/book is not in the tree."""


class ActiveIdentityRefused(VaultError):
    """The deployment's `active-identity.json` names no seat this vault can act as — an address it does not
    hold, one held twice, or a retired one. Carries the file's `path`; the message names it and the ways out.
    Deliberately NOT an `UnknownChoice`/`AmbiguousChoice`: nothing was typed, so the cure is the file."""

    def __init__(self, path: str, message: str):
        self.path = path
        super().__init__(message)


class BadIdentityRecord(VaultError):
    """An `identity.json` that reads as JSON but says something no seat can be: an unknown `kind`, a custodian
    with no custodian block. Refused loudly; never read as an operator."""


class KindRefused(VaultError):
    """The bound identity is of the other KIND: an operator act was handed the CUSTODIAN (custodian mode is on:
    the active identity is the custodian), or a custodian act was handed an operator. Carries `kind`, the kind
    the identity actually is. Never falls through to another seat: the cure is to name one, or switch."""

    def __init__(self, kind: str, message: str):
        self.kind = kind
        super().__init__(message)


class MachineKeyRefused(KindRefused):
    """The act would move, copy, back up or reuse a MACHINE identity's key. A machine key stays where it was
    minted: the refusal names the act and never carries key material."""

    def __init__(self, what: str):
        super().__init__(MACHINE, f"{what}: this is a machine identity. Its key was minted on this machine alone, "
                                  f"is never the person's own, does not move, has no backup and no recovery "
                                  f"words, and is retired with the machine")


# ---- identity kinds: an operator, or the deployment's CUSTODIAN ------------------------------------------
#
# Both live in the same `identities/` tree, so one switch (the
# deployment's `active-identity.json`) moves mnem operator and the Reading Room alike. An OPERATOR identity
# holds its own keys (`keys/join-keys.json`). A CUSTODIAN identity holds NO seed on disk: its `identity.json`
# carries a `custodian` block of NAMES and COORDINATES only — which Secret Manager secret holds its seed (and,
# separately, the chain's sudo seed), in which GCP project, and the inventory book its writes go to. A command
# run as the custodian (`ops/as-custodian.py`) reads the seed in process at run time. The custodian's keyring
# (the inventory key and the operators' principal-book keys it re-files whoamis with) is its own
# `keys/content-keyring.json`, like any identity's.

OPERATOR = "operator"
CUSTODIAN = "custodian"
#: A MACHINE identity: minted on ONE machine with its OWN key, never the person's root; it does not move, has no
#: recovery words and no backup, and is retired with the machine (docs/organization-build-plan.md O16). The
#: person's own identity is the OPERATOR kind (the "root" of that plan: it travels with them). A record with no
#: `kind` is an operator, so every vault written before this reads as before.
MACHINE = "machine"
#: A DISPOSABLE AGENT identity (2026-12-11): a scheduled task's or a cloud session's own wallet. Its seed is
#: generated, written to that wallet and NEVER backed up: losing it is fine, the agent is re-minted. The backup
#: gate lets it through with no ack, and that exemption comes ONLY from its own record: `kind: "agent"`,
#: `disposable: true` and a `disposable_decision` naming who set it and when, all written at creation by
#: `init_agent_identity`. There is no flag or environment variable for it, and no existing identity of another
#: kind can be turned into one (`init_identity` and `write_identity` refuse). An agent does an operator's acts
#: (it binds wherever an operator is needed); a person's or operator's identity keeps the gate unchanged.
AGENT = "agent"
ROOT = OPERATOR
KINDS = (OPERATOR, CUSTODIAN, MACHINE, AGENT)

_SECRET_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,255}")
_GCP_PROJECT_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SS58_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{46,48}")
#: what a VALUE looks like, so it can never be stored where a NAME belongs: a hex key (with or without 0x)
_KEYLIKE_RE = re.compile(r"(0x)?[0-9a-fA-F]{32,}")


def _check_secret_name(value, what: str) -> str:
    if not isinstance(value, str) or not _SECRET_NAME_RE.fullmatch(value) or _KEYLIKE_RE.fullmatch(value):
        raise VaultError(f"{what} is a Secret Manager secret NAME (letters, digits, _ and -), never a value")
    return value


def identity_kind(identity_json: Optional[dict]) -> str:
    """`operator` unless the record says `custodian`. A record with no `kind` (every identity written before kinds existed) is an
    operator. An unknown kind is refused loudly: guessing would put a custodian's acts in an operator's hands."""
    kind = (identity_json or {}).get("kind") or OPERATOR
    if kind not in KINDS:
        raise BadIdentityRecord(f"identity kind {kind!r} is not one of {KINDS}")
    return kind


def is_machine(identity_json: Optional[dict]) -> bool:
    """True for a MACHINE identity. An unknown `kind` reads False here (it is refused loudly by `identity_kind`)."""
    return (identity_json or {}).get("kind") == MACHINE


def is_disposable_agent(identity_json: Optional[dict]) -> bool:
    """True only for a DISPOSABLE AGENT record: `kind == "agent"`, `disposable is True` (the boolean, not a truthy
    string) and a `disposable_decision` naming who set it (`set_by`) and when (`set_at`). Anything short of all
    three is not exempt from the backup gate: a hand edit that adds `disposable: true` alone opens nothing."""
    ident = identity_json or {}
    if ident.get("kind") != AGENT or ident.get("disposable") is not True:
        return False
    decision = ident.get("disposable_decision")
    if not isinstance(decision, dict):
        return False
    return all(isinstance(decision.get(k), str) and decision[k].strip() for k in ("set_by", "set_at"))


def acts_as(identity_json: Optional[dict], kind: str) -> bool:
    """Can this identity serve an act that needs `kind`? Its own kind always can; an AGENT also serves every act
    that needs an OPERATOR (it is a seat with its own key that does an operator's work). Nothing else widens."""
    have = identity_kind(identity_json)
    return have == kind or (kind == OPERATOR and have == AGENT)


def kind_label(identity_json: Optional[dict]) -> str:
    """The identity's kind, for a listing or a render: `operator`, `custodian`, `machine`, `agent (disposable)`,
    or `agent` for an agent record that is NOT a complete disposable record (which the backup gate treats like
    any other identity). An unknown kind reads `unknown kind <x>`, never a guess."""
    try:
        kind = identity_kind(identity_json)
    except BadIdentityRecord:
        return f"unknown kind {(identity_json or {}).get('kind')!r}"
    if kind == AGENT:
        return "agent (disposable)" if is_disposable_agent(identity_json) else "agent"
    return kind


def require_portable(identity_json: Optional[dict], what: str) -> None:
    """Raise `MachineKeyRefused` for a machine identity. The guard every act that would carry an identity's key
    somewhere else (`--same-key-as`, a backup-material read, an export) calls on the source record first."""
    if is_machine(identity_json):
        raise MachineKeyRefused(what)


def build_custodian_block(*, seed_secret: str, secret_project: str, inventory_book: str, inventory_channel: int,
                          sudo_seed_secret: Optional[str] = None, sudo_address: Optional[str] = None,
                          store_ref: Optional[str] = None, shared_index_url: Optional[str] = None,
                          pq_seed_secret: Optional[str] = None) -> dict:
    """The validated `custodian` block: NAMES and COORDINATES, never a value. A secret name is a Secret
    Manager name (letters, digits, `_`, `-`), so a mnemonic (spaces) or a hex key cannot be stored by mistake.
    The sudo seed and its address go together, and only where the deployment keeps sudo apart from the
    custodian (some do: there one secret holds the sudo seed and another the custodian's)."""
    _check_secret_name(seed_secret, "seed_secret")
    if not isinstance(secret_project, str) or not _GCP_PROJECT_RE.fullmatch(secret_project):
        raise VaultError("secret_project is not a GCP project id")          # never echoed: it may be a pasted value
    if not isinstance(inventory_book, str) or not _UUID_RE.fullmatch(inventory_book):
        raise VaultError("inventory_book is the inventory book's lowercase uuid")
    if isinstance(inventory_channel, bool) or not isinstance(inventory_channel, int) or inventory_channel < 0:
        raise VaultError("inventory_channel is the inventory book's channel number")
    block = {"seed_secret": seed_secret, "secret_project": secret_project,
             "inventory": {"book_uuid": inventory_book, "channel": inventory_channel}}
    if (sudo_seed_secret is None) != (sudo_address is None):
        raise VaultError("sudo_seed_secret and sudo_address go together")
    if sudo_seed_secret is not None:
        _check_secret_name(sudo_seed_secret, "sudo_seed_secret")
        if sudo_seed_secret == seed_secret:
            raise VaultError("the sudo seed and the custodian seed are the same secret: leave the sudo pair out")
        if not isinstance(sudo_address, str) or not _SS58_RE.fullmatch(sudo_address):
            raise VaultError("sudo_address is the sudo key's ss58 address")
        block["sudo_seed_secret"] = sudo_seed_secret
        block["sudo_address"] = sudo_address
    if pq_seed_secret is not None:
        # the custodian's separate 24-word PQ seed (D11/D12): its own secret, never the custodian's
        _check_secret_name(pq_seed_secret, "pq_seed_secret")
        if pq_seed_secret in (seed_secret, sudo_seed_secret):
            raise VaultError("pq_seed_secret must be its own secret, not the custodian's or sudo's seed secret")
        block["pq_seed_secret"] = pq_seed_secret
    if store_ref is not None:
        if not isinstance(store_ref, str) or not store_ref.startswith(("gs://", "https://")) or " " in store_ref:
            raise VaultError("store_ref is a gs:// bucket or an https:// media gateway")
        block["store_ref"] = store_ref
    if shared_index_url is not None:
        if not isinstance(shared_index_url, str) or not shared_index_url.startswith("https://") or " " in shared_index_url:
            raise VaultError("shared_index_url is the shared index's https:// address")
        block["shared_index_url"] = shared_index_url
    return block


_BLOCK_KEYS = {"seed_secret", "secret_project", "inventory", "sudo_seed_secret", "sudo_address", "store_ref",
               "shared_index_url", "pq_seed_secret"}
#: key names that would only ever hold a secret value; a custodian record carrying one is refused outright
_VALUE_KEYS = {"mnemonic", "seed", "sr25519_mnemonic", "enc_private_hex", "private_key", "secret", "token",
               "relay_token", "seed_value"}


def _all_keys(node) -> set:
    """Every key name anywhere in a nested record, lower-cased (a value hidden under `profile` counts too)."""
    out: set = set()
    if isinstance(node, dict):
        for k, v in node.items():
            out.add(str(k).lower())
            out |= _all_keys(v)
    elif isinstance(node, list):
        for v in node:
            out |= _all_keys(v)
    return out


def custodian_block(identity_json: Optional[dict]) -> dict:
    """The custodian block of a CUSTODIAN identity, re-validated on every read (a hand edit that put a value
    where a name belongs refuses here, before anything is resolved)."""
    if identity_kind(identity_json) != CUSTODIAN:
        raise KindRefused(identity_kind(identity_json), f"this identity is {identity_kind(identity_json)}-kind; it has no custodian block")
    b = (identity_json or {}).get("custodian")
    if not isinstance(b, dict):
        raise BadIdentityRecord("a custodian identity with no custodian block")
    extra = set(b) - _BLOCK_KEYS
    if extra:
        raise VaultError(f"the custodian block carries unknown field(s) {sorted(extra)}; it holds names only")
    held = _VALUE_KEYS & _all_keys(identity_json or {})
    if held:
        raise VaultError(f"the custodian record carries {sorted(held)}; a custodian identity never holds a value")
    inv = b.get("inventory") or {}
    if not isinstance(inv, dict) or set(inv) != {"book_uuid", "channel"}:
        raise VaultError("the custodian block's inventory is exactly {book_uuid, channel}")
    return build_custodian_block(seed_secret=b.get("seed_secret"), secret_project=b.get("secret_project"),
                                 inventory_book=inv.get("book_uuid"), inventory_channel=inv.get("channel"),
                                 sudo_seed_secret=b.get("sudo_seed_secret"), sudo_address=b.get("sudo_address"),
                                 store_ref=b.get("store_ref"), shared_index_url=b.get("shared_index_url"),
                                 pq_seed_secret=b.get("pq_seed_secret"))


def _same_key(a: str, b: str) -> bool:
    """Two ss58 strings for the same PUBLIC KEY (the prefix differs per network). Falls back to string
    equality where the codec is unavailable."""
    if a == b:
        return True
    try:
        from scalecodec.utils.ss58 import ss58_decode  # noqa: PLC0415
        return ss58_decode(a) == ss58_decode(b)
    except Exception:  # noqa: BLE001 — an undecodable address matches nothing but itself
        return False


def init_custodian_identity(root: str, deployment: str, *, label: str, ss58: str, block: dict,
                            now: Optional[str] = None) -> str:
    """Record the deployment's CUSTODIAN as an identity: `kind: custodian` + the names-only block. Idempotent
    for the same address and label (the block is replaced); refuses to turn an OPERATOR identity into a
    custodian, since that identity's on-disk seed would then sit beside a custodian context."""
    if not isinstance(ss58, str) or not _SS58_RE.fullmatch(ss58):
        raise VaultError("the custodian address is not an ss58 address")   # never echoed: it may be a pasted value
    block = custodian_block({"kind": CUSTODIAN, "custodian": dict(block)})
    # an EXISTING record for this address must already be the custodian: anything else is an operator seat
    # (keys, a principal book, a keyring, a whoami) that a custodian context must never sit beside
    for other in list_identities(root, deployment):
        rec0 = read_identity_safe(root, deployment, other) or {}
        if rec0.get("ss58") and _same_key(str(rec0["ss58"]), ss58) and _kind_safe(rec0) != CUSTODIAN:
            raise VaultError(f"{other!r} is already {'a machine' if is_machine(rec0) else 'an agent' if _kind_safe(rec0) == AGENT else 'an operator'} identity for this address; a custodian is recorded "
                             f"as its own identity (retire or move {other!r} first)")
    name = init_identity(root, deployment, label=label, ss58=ss58, now=now)
    rec = read_identity(root, deployment, name) or {}
    rec.update(kind=CUSTODIAN, custodian=block, role=CUSTODIAN)
    write_identity(root, deployment, name, rec)
    return name


# ---- root + skeleton -----------------------------------------------------------------------------

def _abs(path: str) -> str:
    return os.path.abspath(os.path.expanduser(os.path.expandvars(str(path))))


def vault_root() -> str:
    """The operator vault's absolute root — `$MNEM_OPERATOR_VAULT` if set, else `~/.mnem-vault`. THE one
    place the location is resolved. Deliberately NOT `$MNEM_VAULT`: that names the KEY vault (see the
    module docstring), and an operator who moved it to an external HDD must not get this tree nested
    inside it."""
    return _abs(os.environ.get(VAULT_ENV) or DEFAULT_VAULT)


def is_synced_location(path: str) -> bool:
    """True if `path` looks like it lives under a continuously-synced cloud folder."""
    p = _abs(path).replace(os.sep, "/").lower().rstrip("/") + "/"
    return any(m in p for m in SYNCED_MARKERS)


class UnsafeName(VaultError):
    """A path component (book uuid, project id, state filename) that could escape its directory.

    Every one of these arrives from OUTSIDE: a whoami is written by the CUSTODIAN, a curated share names
    books the operator has never seen, a state filename may come from a caller relaying a remote answer.
    `os.path.join` treats `..` and a leading `/` as instructions, so an unchecked component is a write
    primitive aimed anywhere on the disk — `principal_book.uuid = "../keys/content-keyring"` would have
    ATOMICALLY REPLACED the keyring (every book key gone, no partial-write to notice), and a crafted
    project id escapes the vault root entirely or lands in a SIBLING identity's dir."""


def _safe_component(name, *, what: str = "name") -> str:
    """Gate a single path component that came from outside. Mirrors the check on
    `whoami.vault_path_for`'s operator_address (content/whoami.py) — reject separators, `..`, a leading
    dot, and NUL. Real uuids/project ids/filenames are unaffected; nothing legitimate needs them.

    A LEADING DOT is refused as well as `..`: a component like `.hidden` would sit invisible to every
    `_subdirs`/`list_books` walk (they skip dotfiles), so the render and enumeration would disagree with
    what is actually on disk — a state file nobody can see is a state file nobody can audit."""
    s = str(name)
    if not s or s in (".", ".."):
        raise UnsafeName(f"{what} must not be empty, '.' or '..' (got {name!r})")
    if "/" in s or "\\" in s or os.sep in s or (os.altsep and os.altsep in s):
        raise UnsafeName(f"{what} must not contain a path separator (got {name!r})")
    if ".." in s or s.startswith("."):
        raise UnsafeName(f"{what} must not contain '..' or start with '.' (got {name!r})")
    if "\x00" in s:
        raise UnsafeName(f"{what} must not contain NUL (got {name!r})")
    return s


def check_name(name, *, what: str = "name") -> str:
    """PUBLIC form of the path-component gate — for a caller that wants to refuse a bad name UP FRONT
    rather than at the write that would have used it. `ops/collect-keys.py` needs exactly this: it writes
    the keyring entry (keyed on the raw uuid) before any path is built, so without a pre-check a malformed
    `--book` left a junk entry behind and then raised. Raises `UnsafeName`; returns the name."""
    return _safe_component(name, what=what)


def _mkdir(path: str) -> str:
    """Create `path` (and parents) owner-only, and tighten it if it already exists more openly.

    The umask is what makes this owner-only ALL THE WAY DOWN: `os.makedirs(mode=...)` applies the mode to
    the LEAF only — every intermediate level it creates gets `0777 & ~umask`, i.e. 0755 under the usual
    umask 022. So building `<root>/deployments/<dep>/identities/<ident>/keys` from a bare tree left four
    world-listable levels above a 0700 `keys/`: the custody MAP (which deployments, which identities,
    which ss58s) readable by any local account, even though the key bytes were not. Same
    `umask(0o077)`-around-the-write pattern `keyring.atomic_write_bytes` and `vault._write_0600` use."""
    old = os.umask(0o077)
    try:
        os.makedirs(path, mode=DIR_MODE, exist_ok=True)
    finally:
        os.umask(old)
    try:
        if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
            os.chmod(path, DIR_MODE)
    except OSError:
        pass
    return path


def _write_json(path: str, obj) -> str:
    _mkdir(os.path.dirname(path))
    _write_text(path, json.dumps(obj, indent=2) + "\n")
    return path


def _write_text(path: str, text: str) -> str:
    """Atomic (`keyring.atomic_write_text`) — an interrupted write leaves the previous file whole. Secret
    material is 0600; coords/state get the same mode for uniformity (nothing here is meant to be shared
    by making it world-readable)."""
    _mkdir(os.path.dirname(path))
    atomic_write_text(path, text, mode=FILE_MODE)
    return path


class CorruptArtifact(VaultError):
    """A vault file exists but is not readable JSON. Names the FILE, because a bare `JSONDecodeError`
    saying "line 1 column 1" while walking a tree tells the operator nothing about which of thirty files
    to open. `render_vault_md` catches this per-identity and keeps going: one truncated `identity.json`
    (an interrupted legacy write, a hand edit) must not make the whole vault unwalkable — the render is
    exactly what an operator reaches for WHEN something is broken."""

    def __init__(self, path: str, cause: Exception):
        self.path = path
        super().__init__(f"{path} is not readable JSON ({cause}) — repair or remove it")


def _read_json(path: str, default=None):
    if not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise CorruptArtifact(path, e) from e


def init_vault(root: Optional[str] = None, *, allow_synced: bool = False) -> str:
    """Create the vault skeleton (`<root>/deployments/`) owner-only and return the resolved root.

    Refuses a cloud-synced root unless `allow_synced=True` — a join mnemonic under `~/Desktop` is a
    mnemonic in somebody's iCloud account."""
    root = _abs(root) if root else vault_root()
    if not allow_synced and is_synced_location(root):
        raise SyncedLocationRefused(
            f"refusing to build the operator vault at {root} — that path is under a cloud-synced folder "
            f"and this tree holds irrecoverable key material. Use the default (~/.mnem-vault), or pass "
            f"allow_synced=True if you genuinely mean to sync your keys.")
    _mkdir(root)
    _mkdir(os.path.join(root, "deployments"))
    return root


# ---- paths ---------------------------------------------------------------------------------------

def deployments_dir(root: str) -> str:
    return os.path.join(_abs(root), "deployments")


def deployment_dir(root: str, deployment: str) -> str:
    return os.path.join(deployments_dir(root), _safe_component(deployment, what="deployment name"))


def identities_dir(root: str, deployment: str) -> str:
    return os.path.join(deployment_dir(root, deployment), "identities")


def identity_dirname(label: str, ss58: str) -> str:
    """`<label>--<first8-of-ss58-lowercased>` — human-scannable AND collision-free. The label is slugged;
    the address prefix is what makes two identities with the same label distinct."""
    lab = "".join(c if (c.isalnum() or c in "-_") else "-" for c in str(label).strip().lower()).strip("-")
    lab = "-".join(p for p in lab.split("-") if p)
    if not lab:
        raise ValueError("an identity needs a human label (it is half of the folder name)")
    addr = str(ss58 or "").strip()
    if len(addr) < 8:
        raise ValueError(f"an identity needs its ss58 address (got {ss58!r}) — the address prefix is what "
                         f"keeps two identities with the same label apart")
    return f"{lab}--{addr[:8].lower()}"


def identity_dir(root: str, deployment: str, identity: str) -> str:
    return os.path.join(identities_dir(root, deployment), _safe_component(identity, what="identity"))


def keys_dir(root: str, deployment: str, identity: str) -> str:
    return os.path.join(identity_dir(root, deployment, identity), "keys")


def state_dir(root: str, deployment: str, identity: str) -> str:
    return os.path.join(identity_dir(root, deployment, identity), "state")


def books_dir(root: str, deployment: str, identity: str) -> str:
    return os.path.join(identity_dir(root, deployment, identity), "books")


def projects_dir(root: str, deployment: str, identity: str) -> str:
    return os.path.join(identity_dir(root, deployment, identity), "projects")


# ---- creation ------------------------------------------------------------------------------------

def init_deployment(root: str, deployment: str, deployment_json: Optional[dict] = None) -> str:
    """Create `deployments/<deployment>/` (+ its `identities/`) and optionally seed `deployment.json`."""
    d = _mkdir(deployment_dir(root, deployment))
    _mkdir(identities_dir(root, deployment))
    if deployment_json is not None:
        write_deployment(root, deployment, deployment_json)
    return d


def init_identity(root: str, deployment: str, *, label: str, ss58: str,
                  enc_public_hex: Optional[str] = None, profile: Optional[dict] = None,
                  status: Optional[str] = None, now: Optional[str] = None,
                  kind: Optional[str] = None, pq_native_since: Optional[str] = None) -> str:
    """Create an identity dir under `deployment` and seed `identity.json`. Returns the DIR NAME
    (`<label>--<addr8>`), which is how every other function names the identity. `status` defaults to
    "active" for a NEW identity and is left untouched on a re-run unless passed explicitly.

    `backed_up` starts EMPTY — a fresh identity is un-acked and `require_backed_up` refuses it until the
    operator records where the keys are backed up (`record_backup`).

    `kind` is `operator` (the default; written as no field, as every older record) or `machine`. A machine
    identity is born with NO backup ack and never takes one. The kind is set when the identity is CREATED and
    cannot be erased or changed by a later call: passing another kind for an existing identity refuses, and
    passing none keeps what the record says (the merge below), so a re-run of the minting flow cannot turn a
    machine back into a root. The custodian kind is recorded by `init_custodian_identity` only.

    `pq_native_since` (an ISO instant) writes the BORN-NATIVE marker `pq_native: {since}` (`PQ_NATIVE_FIELD`). Only a
    minting path that minted the identity's PQ seed passes it, and only when it CREATES the identity: an existing
    record without the marker is never given one (refuses), and one with it keeps the value first written. Without
    it, a new identity is not born-native and an existing one keeps whatever it has.

    IDEMPOTENT AND MERGING, for two reasons found in review:

    - Re-running it MERGES into an existing `identity.json` instead of rebuilding it from a fixed field
      list. The rebuild silently RESURRECTED a retired identity (`status` reset to the "active" default)
      and dropped `principal_book` / `whoami_refreshed_at`, the projections `refresh` had written — so a
      re-join re-pointed a retired seat at live books and lost its freshness provenance. Only fields
      actually passed are overwritten.
    - ONE ss58 gets ONE identity dir per deployment. `identity_dirname` keys on the LABEL plus the address
      prefix, so calling this twice for the same address under two labels used to mint a second dir: the
      keyring splits across both (half the books unopenable from either), and `resolve_identity(<that
      ss58>)` matches both forever — a permanent `AmbiguousChoice` on an address that identifies exactly
      one seat. Same address + same label returns the existing dir; same address + a DIFFERENT label
      refuses and names the dir to rename or retire."""
    if kind is not None and kind not in (OPERATOR, MACHINE):
        raise VaultError(f"kind {kind!r}: init_identity records an operator or a machine identity (the custodian "
                         f"has init_custodian_identity, a disposable agent init_agent_identity)")
    return _init_identity(root, deployment, label=label, ss58=ss58, enc_public_hex=enc_public_hex,
                          profile=profile, status=status, now=now, kind=kind, pq_native_since=pq_native_since)


def init_agent_identity(root: str, deployment: str, *, label: str, ss58: str, set_by: str,
                        enc_public_hex: Optional[str] = None, profile: Optional[dict] = None,
                        reason: Optional[str] = None, now: Optional[str] = None) -> str:
    """Record a NEW DISPOSABLE AGENT identity (a scheduled task's or a cloud session's own wallet). Returns the dir
    name, like `init_identity`.

    The record carries `kind: "agent"`, `disposable: true` and the decision itself, `disposable_decision:
    {set_by, set_at, reason?}`: who decided this seat's seed is never backed up, and when. That record is the ONLY
    thing the backup gate reads to let an agent through with no ack.

    The kind is fixed at creation, as for a machine: an EXISTING identity of any other kind (an operator above
    all) is never turned into an agent here, and refuses, naming it. Re-running it for an existing agent keeps
    the decision first recorded (the merge), so a later call cannot re-date or re-attribute it."""
    if not isinstance(set_by, str) or not set_by.strip():
        raise VaultError("a disposable agent records WHO set it (set_by): name the person, task or flow that "
                         "decided this seat's seed is never backed up")
    if not set_by.isprintable() or (reason is not None and (not isinstance(reason, str) or not reason.isprintable())):
        raise VaultError("set_by and reason are one line of printable text each")
    if now is not None and (not isinstance(now, str) or not now.strip() or not _looks_like_a_timestamp(now)):
        raise VaultError("now is the decision's ISO-8601 time")
    decision = {"set_by": set_by.strip(), "set_at": (now or _now_iso()).strip()}
    if reason and reason.strip():
        decision["reason"] = reason.strip()
    _refuse_adoption(root, deployment, label=label, ss58=ss58)
    return _init_identity(root, deployment, label=label, ss58=ss58, enc_public_hex=enc_public_hex,
                          profile=profile, status=None, now=now, kind=AGENT, agent_decision=decision)


def _vault_records(root: str) -> tuple:
    """`(records, skipped)` for the vault-wide key scans: `records` is every READABLE identity record as
    `(deployment, identity, record)`, and `skipped` names each folder that could not be read, with why.

    Two kinds of folder are SKIPPED, as every listing tolerates them, so one bad folder blocks nothing else:
    - a deployment or identity folder whose NAME is unsafe (`UnsafeName`, e.g. `deployments/a..b/`). It can never
      be bound (`choose` checks the name), so it is no seat at all;
    - an `identity.json` that is not readable JSON (`CorruptArtifact`), as 0.20.0 already skipped it through
      `read_identity_safe`. It fails loudly at bind until someone repairs it.

    NOT skipped: an OS error (`PermissionError` on a mode-000 or root-owned record, an I/O fault). That folder binds
    again as soon as the fault clears, so skipping it would let a key past these checks. The error propagates and
    the record is refused: these checks fail CLOSED."""
    records, skipped = [], []
    for dep in list_deployments(root):
        try:
            names = list_identities(root, dep)
        except UnsafeName as e:
            skipped.append(f"{dep} ({e})")
            continue
        for name in names:
            try:
                rec = read_identity(root, dep, name)
            except (UnsafeName, CorruptArtifact) as e:
                skipped.append(f"{dep}/{name} ({e})")
                continue
            if rec is not None:
                records.append((dep, name, rec))
    return records, skipped


def _skipped_note(skipped: list) -> str:
    """The tail a genuine refusal carries when the scan behind it skipped unreadable folders."""
    return (" (unreadable vault folders skipped by this check: " + "; ".join(skipped) + ")") if skipped else ""


def _refuse_adoption(root: str, deployment: str, *, label: str, ss58: str) -> None:
    """An agent is a NEW wallet, never an existing seat re-labelled. Refuse when:

    - the dir it would occupy exists and its record is not already a complete disposable agent: a dir with no
      `identity.json`, an empty or unreadable one, or any other kind may hold a person's keys, keyring or books;
    - ANY identity in the vault that is not a disposable agent holds the same public key, on any deployment and
      under any ss58 prefix (`_same_key`): a person's key recorded a second time as an agent would get past the
      backup gate."""
    name = identity_dirname(label, ss58)
    d = identity_dir(root, deployment, name)
    if os.path.exists(d):
        rec = read_identity(root, deployment, name)          # an unreadable record raises CorruptArtifact
        if not is_disposable_agent(rec):
            raise VaultError(f"{name!r} on {deployment!r} already exists and is not a disposable agent "
                             f"({kind_label(rec) if rec else 'no identity record'}); its kind is fixed when it is "
                             f"created, and an existing seat is never adopted as an agent")
    records, skipped = _vault_records(root)
    for dep, other, rec in records:
        if dep == deployment and other == name:
            continue
        if rec.get("ss58") and _same_key(str(rec["ss58"]), str(ss58)) and not is_disposable_agent(rec):
            raise VaultError(f"{dep}/{other} already holds this key as {kind_label(rec)}; an agent is its own "
                             f"new wallet, and a key that is not disposable is never recorded as one"
                             + _skipped_note(skipped))


def _init_identity(root: str, deployment: str, *, label: str, ss58: str, enc_public_hex: Optional[str],
                   profile: Optional[dict], status: Optional[str], now: Optional[str], kind: Optional[str],
                   agent_decision: Optional[dict] = None, pq_native_since: Optional[str] = None) -> str:
    """The body of `init_identity` and `init_agent_identity` (see both)."""
    if pq_native_since is not None and (not isinstance(pq_native_since, str)
                                        or not _looks_like_a_timestamp(pq_native_since)):
        raise VaultError("pq_native_since is the ISO-8601 instant the identity's PQ seed was minted")
    init_deployment(root, deployment)
    name = identity_dirname(label, ss58)

    # ONE ss58 → ONE dir. Scan before minting; the dir name alone can't enforce this (it carries only the
    # first 8 chars of the address, and the label varies).
    for other in list_identities(root, deployment):
        if other == name:
            continue
        # read_identity_SAFE: an unreadable record cannot PROVE a collision, and letting one corrupt
        # identity.json anywhere in the deployment block minting any new identity puts the loud failure in
        # the wrong place. Corruption fails loudly at BIND time (choose → read_identity), where the
        # operator is actually trying to use that identity.
        rec = read_identity_safe(root, deployment, other) or {}
        if rec.get("ss58") and str(rec["ss58"]) == str(ss58):
            raise VaultError(
                f"ss58 {ss58!r} is already the identity {other!r} on {deployment!r} — refusing to mint a "
                f"second dir ({name!r}) for the same address. One address is one seat: two dirs split its "
                f"keyring across both and make every lookup by that address ambiguous forever. To rename "
                f"it, move {other!r} aside deliberately; to replace it, retire it first "
                f"(status='retired').")

    if kind != AGENT and not os.path.exists(os.path.join(identity_dir(root, deployment, name), IDENTITY_NAME)):
        # the reverse of `_refuse_adoption`: a NEW seat of any other kind for a key a disposable agent already
        # holds, on any deployment and under any ss58 prefix, would give one key an exempt record and a gated one
        # (an unsafely named folder or a corrupt record is skipped; an OS error refuses: see `_vault_records`)
        records, skipped = _vault_records(root)
        for dep, other, rec in records:
            if rec.get("ss58") and is_disposable_agent(rec) and _same_key(str(rec["ss58"]), str(ss58)):
                raise VaultError(f"{dep}/{other} holds this key as a disposable agent, never backed up; it is "
                                 f"not recorded again as {kind or OPERATOR} (mint a new key for that seat)"
                                 + _skipped_note(skipped))

    base = _mkdir(identity_dir(root, deployment, name))
    for sub in ("keys", "books", "projects", "state"):
        _mkdir(os.path.join(base, sub))
    ident = dict(_read_json(os.path.join(base, IDENTITY_NAME)) or {})   # MERGE — never rebuild
    had = identity_kind(ident) if ident else None
    if had is not None and kind is not None and kind != had:
        raise VaultError(f"{name!r} on {deployment!r} is recorded as {had}; its kind is fixed when it is created "
                         f"and cannot be changed to {kind!r}")
    if (kind or had) == MACHINE:
        ident["kind"] = MACHINE
    if pq_native_since is not None:
        marker = {"since": pq_native_since.strip()}
        if had is None:
            ident[PQ_NATIVE_FIELD] = marker              # the identity is created here: the one moment it is written
        elif not is_pq_native(ident):
            raise VaultError(f"{name!r} on {deployment!r} already exists and was not born PQ-native; the marker is "
                             f"written only when an identity is created, never added later")
        # an existing born-native record keeps the `since` first written (a re-run of the mint repairs, never re-dates)
    if kind == AGENT and had is None:
        # a NEW agent: the whole disposable record is written in the same write that creates it
        ident.update(kind=AGENT, disposable=True, disposable_decision=dict(agent_decision or {}))
    ident["label"] = str(label)
    ident["ss58"] = str(ss58)
    if enc_public_hex is not None:
        ident["enc_public_hex"] = enc_public_hex
    ident.setdefault("enc_public_hex", None)
    if profile is not None:
        ident["profile"] = profile
    ident.setdefault("profile", {})
    if status is not None:
        ident["status"] = status
    ident.setdefault("status", "active")
    ident["backed_up"] = [] if is_machine(ident) else list(ident.get("backed_up") or [])
    ident.setdefault("created_at", now or _now_iso())
    _write_json(os.path.join(base, IDENTITY_NAME), ident)
    return name


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# ---- typed accessors (schemas relocated verbatim) --------------------------------------------------

def read_deployment(root: str, deployment: str) -> Optional[dict]:
    """`deployment.json` — `{name, rpc?, genesis, index, media, relay_url?, custodian{…}}`. A PROJECTION of
    the whoami's `deployment{}` block once `refresh()` has run (stamped `derived_from`), never
    hand-maintained. Identity-independent by construction: `operator_address` / `principal_book` belong to
    `identity.json`."""
    return _read_json(os.path.join(deployment_dir(root, deployment), DEPLOYMENT_NAME))


def write_deployment(root: str, deployment: str, data: dict) -> str:
    _mkdir(deployment_dir(root, deployment))
    return _write_json(os.path.join(deployment_dir(root, deployment), DEPLOYMENT_NAME), dict(data))


def read_identity(root: str, deployment: str, identity: str) -> Optional[dict]:
    """`identity.json` — `{label, ss58, enc_public_hex, profile, status, backed_up[], …}`. A file that parses
    but is not a JSON OBJECT (`[]`, `null`, `0`, `""`) is `CorruptArtifact`, not an empty record: read as `{}` it
    would look like a brand-new identity and lose whatever kind the real record had."""
    path = os.path.join(identity_dir(root, deployment, identity), IDENTITY_NAME)
    rec = _read_json(path)
    if rec is not None and not isinstance(rec, dict):
        raise CorruptArtifact(path, ValueError(f"identity.json holds a {type(rec).__name__}, not an object"))
    return rec


def read_identity_safe(root: str, deployment: str, identity: str) -> Optional[dict]:
    """`read_identity` that returns None instead of raising on a corrupt file — for TREE WALKS
    (`list_identities`, the render) that must survive one broken record.

    None reads as ACTIVE in `is_active`, deliberately: a corrupt identity stays VISIBLE to narrowing, so
    `choose` still raises `AmbiguousChoice` naming it rather than silently defaulting to its healthy
    sibling. Binding it then fails loudly on the real `read_identity`."""
    try:
        return read_identity(root, deployment, identity)
    except CorruptArtifact:
        return None


def write_identity(root: str, deployment: str, identity: str, data: dict) -> str:
    """Write `identity.json`. A MACHINE mark is never dropped or added through here: if the record on disk is a
    machine and `data` is not (or the other way round), it refuses, so a read-modify-write that lost the field,
    or a caller that overwrote the record whole, cannot turn a machine key into a root. (An unreadable file
    is refused, not overwritten: it may hold the mark.)"""
    try:
        on_disk = read_identity(root, deployment, identity)
    except CorruptArtifact as e:
        # fail CLOSED: an unreadable record may be a machine's, and overwriting it would drop the mark
        raise VaultError(f"{identity!r} on {deployment!r} has an unreadable identity.json ({e}); it is not "
                         f"overwritten, because it may carry a machine mark that must not be lost. Repair or "
                         f"remove the file by hand first") from None
    if on_disk is not None and is_machine(on_disk) != is_machine(data):
        raise VaultError(f"{identity!r} on {deployment!r} is {'a machine' if is_machine(on_disk) else 'not a machine'} "
                         f"identity; that mark is fixed when it is created and is not rewritten")
    if (on_disk or {}).get(PQ_NATIVE_FIELD) != (data or {}).get(PQ_NATIVE_FIELD):
        # the born-native marker is written by init_identity when the identity is created, never here: a
        # read-modify-write that lost it would turn a born-native identity into one that publishes old-seed keys,
        # and adding it would mark an identity whose enc_key may come from its account words
        raise VaultError(f"{identity!r} on {deployment!r}: the born-native marker ({PQ_NATIVE_FIELD}) is written only "
                         f"when the identity is created (init_identity), and is never added, changed or dropped")
    if on_disk is None and _agent_mark(data) != _agent_mark({}):
        raise VaultError(f"{identity!r} on {deployment!r}: an agent record is written only by init_agent_identity, "
                         f"never through write_identity")
    if on_disk is not None and _agent_mark(on_disk) != _agent_mark(data):
        # the same for a DISPOSABLE AGENT: an operator's record cannot be rewritten into one (that would let it
        # past the backup gate with no ack), and an agent's record cannot lose or change its decision
        raise VaultError(f"{identity!r} on {deployment!r} is recorded as {kind_label(on_disk)}; "
                         f"the agent kind and its disposable decision are fixed when it is created "
                         f"(init_agent_identity) and are not rewritten")
    return _write_json(os.path.join(identity_dir(root, deployment, identity), IDENTITY_NAME), dict(data))


def _agent_mark(identity_json: Optional[dict]) -> str:
    """What `write_identity` holds fixed for an agent: its kind, `disposable` and the recorded decision."""
    ident = identity_json or {}
    # one JSON string, so `1` and `True` (equal in Python) stay different
    return json.dumps([ident.get("kind") == AGENT, ident.get("disposable"), ident.get("disposable_decision")],
                      sort_keys=True)


def pq_native_since(identity_json: Optional[dict]) -> Optional[str]:
    """The instant an identity was born PQ-native (its marker's `since`), or None: no marker, or one that is not
    `{since: <ISO instant>}` (a malformed marker reads as NOT born-native). Reads the record only; the presence of
    `keys/pq-words.json` says nothing here."""
    marker = (identity_json or {}).get(PQ_NATIVE_FIELD) if isinstance(identity_json, dict) else None
    if not isinstance(marker, dict):
        return None
    since = marker.get("since")
    if not isinstance(since, str) or not since.strip() or not _looks_like_a_timestamp(since):
        return None
    return since.strip()


def is_pq_native(identity_json: Optional[dict]) -> bool:
    """True iff the identity record carries the born-native marker (`PQ_NATIVE_FIELD`), written when a minting path
    created it with its PQ seed. An identity without it (every identity created the old way, and a bound operator
    identity that merely holds PQ words) is not born-native."""
    return pq_native_since(identity_json) is not None


def read_pq_native(root: str, deployment: str, identity: str) -> Optional[dict]:
    """The born-native marker of `deployment/identity` as `{"since": <ISO instant>}`, or None when the identity is
    not born-native (or has no record)."""
    since = pq_native_since(read_identity(root, deployment, identity))
    return {"since": since} if since is not None else None


def required_backup_kinds(identity_json: Optional[dict]) -> tuple:
    """The key kinds one backup ack must cover for this identity: `REQUIRED_BACKUP_KINDS`, plus `pq_seed` for a
    born-native identity (its PQ words are the only source of its current enc_key, design PD6)."""
    if is_pq_native(identity_json):
        return REQUIRED_BACKUP_KINDS + (PQ_SEED_BACKUP_KIND,)
    return REQUIRED_BACKUP_KINDS


JOIN_KEYS_FIELDS = ("sr25519_mnemonic", "sr25519_address", "enc_public_hex", "enc_private_hex", "profile")


def read_join_keys(root: str, deployment: str, identity: str) -> Optional[dict]:
    """`keys/join-keys.json` — ops/join-request.py's schema UNCHANGED:
    `{name, sr25519_address, sr25519_mnemonic, enc_public_hex, enc_private_hex, profile}`."""
    return _read_json(os.path.join(keys_dir(root, deployment, identity), JOIN_KEYS_NAME))


def write_join_keys(root: str, deployment: str, identity: str, secrets: dict) -> str:
    missing = [f for f in JOIN_KEYS_FIELDS if f not in secrets]
    if missing:
        raise ValueError(f"join-keys.json is missing {missing} — the schema is ops/join-request.py's, "
                         f"relocated not redesigned: {list(JOIN_KEYS_FIELDS)}")
    _mkdir(keys_dir(root, deployment, identity))
    return _write_json(os.path.join(keys_dir(root, deployment, identity), JOIN_KEYS_NAME),
                       dict(secrets))


def pq_words_secret_name(seed_secret: str) -> str:
    """The Secret Manager secret for a cloud identity's PQ words: `<seed secret>-pq-words`."""
    return _check_secret_name(_check_secret_name(seed_secret, "seed_secret") + PQ_WORDS_SECRET_SUFFIX,
                              "pq words secret")


def read_pq_words(root: str, deployment: str, identity: str) -> Optional[dict]:
    """`keys/pq-words.json`: `{pq_mnemonic, for_address, mldsa87_public_hex, derivation, minted_at}` or None."""
    return _read_json(os.path.join(keys_dir(root, deployment, identity), PQ_WORDS_NAME))


def _pq_record(root: str, deployment: str, identity: str, pq_words: str, for_address: str,
               now: Optional[str]) -> tuple[str, dict]:
    from . import pqkeys                                     # noqa: PLC0415
    from .pqbind import PqSigner, sr25519_public             # noqa: PLC0415
    if not isinstance(for_address, str) or not _SS58_RE.fullmatch(for_address):
        raise VaultError("for_address is the identity's ss58 address")
    if identity_kind(read_identity_safe(root, deployment, identity)) == CUSTODIAN:
        # a custodian record holds names only: its PQ words live in Secret Manager (`pq_seed_secret`)
        raise KindRefused(CUSTODIAN, "a custodian's PQ words go to Secret Manager (ops/pq-words.py mint-secret)")
    words = " ".join(str(pq_words or "").split())
    own = (read_join_keys(root, deployment, identity) or {}).get("sr25519_mnemonic")
    account_public = None
    try:
        from scalecodec.utils.ss58 import ss58_decode         # noqa: PLC0415
        account_public = bytes.fromhex(ss58_decode(for_address))
    except Exception:  # noqa: BLE001 — an undecodable address is caught by the chain guard later
        pass
    signer = PqSigner.from_words(words, account_words=own, account_public=account_public)
    record = {"for_address": for_address, "mldsa87_public_hex": signer.public.hex(),
              "derivation": pqkeys.SIG_DERIVATION_MLDSA + " (separate 24-word PQ seed, D11)",
              "minted_at": now or _now_iso()}
    return words, record


def _create_exclusive(path: str, obj: dict, refusal: str) -> None:
    """Write `obj` to a NEW 0600 file: O_CREAT|O_EXCL, so two concurrent mints cannot replace each other."""
    _mkdir(os.path.dirname(path))
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    except FileExistsError:
        raise VaultError(refusal) from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(obj, indent=2) + "\n")
        f.flush()
        os.fsync(f.fileno())


def write_pq_words(root: str, deployment: str, identity: str, pq_words: str, *, for_address: str,
                   now: Optional[str] = None) -> dict:
    """Record the identity's separate 24-word PQ seed (D11/D12) and return the PUBLIC part
    `{for_address, mldsa87_public_hex, derivation, minted_at}`. Refuses: anything but a valid 24-word phrase;
    the identity's own seed (compared by key); a custodian identity (names only); and a second write, because a
    key may already be bound from the first one and a new seed would orphan it (rotate via `write_pq_words_next`)."""
    words, record = _pq_record(root, deployment, identity, pq_words, for_address, now)
    _create_exclusive(os.path.join(keys_dir(root, deployment, identity), PQ_WORDS_NAME),
                      {"pq_mnemonic": words, **record},
                      f"{identity!r} already has PQ words; a second seed would orphan a key bound from the first "
                      "(mint the NEXT seed for a rotation instead)")
    return record


def write_pq_words_next(root: str, deployment: str, identity: str, pq_words: str, *, for_address: str,
                        now: Optional[str] = None) -> dict:
    """The NEXT seed for a rotation, kept beside the current one until the chain shows it bound."""
    if read_pq_words(root, deployment, identity) is None:
        raise VaultError(f"{identity!r} has no current PQ words to rotate from; mint the first seed")
    words, record = _pq_record(root, deployment, identity, pq_words, for_address, now)
    _create_exclusive(os.path.join(keys_dir(root, deployment, identity), PQ_WORDS_NEXT_NAME),
                      {"pq_mnemonic": words, **record},
                      f"{identity!r} already has a NEXT PQ seed waiting; promote or remove it first")
    return record


def read_pq_words_next(root: str, deployment: str, identity: str) -> Optional[dict]:
    return _read_json(os.path.join(keys_dir(root, deployment, identity), PQ_WORDS_NEXT_NAME))


def promote_pq_words_next(root: str, deployment: str, identity: str, *, bound_pk_hash: bytes) -> dict:
    """After a VERIFIED rotate: the next seed becomes the current one, the old file is kept as
    `pq-words.retired-<minted_at>.json`. `bound_pk_hash` is what the chain reports bound; it must be the next
    key's, so a rotate that did not land never promotes."""
    from .pqbind import blake2_256                            # noqa: PLC0415
    kdir = keys_dir(root, deployment, identity)
    nxt, cur = read_pq_words_next(root, deployment, identity), read_pq_words(root, deployment, identity)
    if not nxt or not cur:
        raise VaultError(f"{identity!r} has no current and next PQ words to promote")
    if blake2_256(bytes.fromhex(nxt["mldsa87_public_hex"])) != bytes(bound_pk_hash):
        raise VaultError("the chain's bound key is not the NEXT seed's key; the rotate has not landed")
    stamp = re.sub(r"[^0-9A-Za-z]", "", str(cur.get("minted_at") or _now_iso()))
    retired = os.path.join(kdir, f"pq-words.retired-{stamp}.json")
    if os.path.exists(retired):
        raise VaultError(f"{retired} already exists")
    os.rename(os.path.join(kdir, PQ_WORDS_NAME), retired)
    os.rename(os.path.join(kdir, PQ_WORDS_NEXT_NAME), os.path.join(kdir, PQ_WORDS_NAME))
    return {"for_address": nxt["for_address"], "mldsa87_public_hex": nxt["mldsa87_public_hex"],
            "retired": os.path.basename(retired)}


def read_relay_token(root: str, deployment: str, identity: str) -> Optional[str]:
    """`keys/relay.token` — the per-operator bearer capability (Packet 2 / `$MNEM_RELAY_TOKEN`)."""
    p = os.path.join(keys_dir(root, deployment, identity), RELAY_TOKEN_NAME)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return f.read().strip()


def write_relay_token(root: str, deployment: str, identity: str, token: str) -> str:
    _mkdir(keys_dir(root, deployment, identity))
    return _write_text(os.path.join(keys_dir(root, deployment, identity), RELAY_TOKEN_NAME),
                       str(token).strip() + "\n")


def read_keyring(root: str, deployment: str, identity: str) -> Optional[dict]:
    """`keys/content-keyring.json` — `content.keyring`'s canonical `{default, keys:{uuid:hex}, single}`.
    Returned as the RAW dict (hex, not bytes) so this module stays a pure tree model; build a `KeyRing`
    from it with `KeyRing.load(keyring_path(...))` when you need to decrypt."""
    return _read_json(os.path.join(keys_dir(root, deployment, identity), KEYRING_NAME))


def write_keyring(root: str, deployment: str, identity: str, data: dict) -> str:
    """Persist the keyring dict. Accepts the canonical form and the FLAT `{uuid: hex}` form that
    `ops/collect-keys.py --out` appends (normalised to canonical on the way in, exactly as
    `KeyRing.load` tolerates both)."""
    data = dict(data)
    if "keys" not in data and "default" not in data:
        data = {"default": None, "keys": data, "single": False}
    data.setdefault("default", None)
    data.setdefault("keys", {})
    data.setdefault("single", False)
    _mkdir(keys_dir(root, deployment, identity))
    return _write_json(os.path.join(keys_dir(root, deployment, identity), KEYRING_NAME), data)


def keyring_path(root: str, deployment: str, identity: str) -> str:
    """The path to hand `KeyRing.load` / `$MNEM_KEYRING_PATH`. Always identity-scoped."""
    return os.path.join(keys_dir(root, deployment, identity), KEYRING_NAME)


def read_whoami(root: str, deployment: str, identity: str) -> tuple:
    """`(whoami | None, sync_stamp | None)`. NEVER returns the cache alone: the stamp
    (`{principal_root, fetched_at}`) is how a caller knows how old it is and at which anchored root it was
    read. Staleness is never silent."""
    who = _read_json(os.path.join(identity_dir(root, deployment, identity), WHOAMI_NAME))
    return who, read_sync(root, deployment, identity)


#: What a relocated secret leaves behind in a non-secret artifact. NOT a value: anything that sends this
#: over the wire is sending the literal string. `resolve_secrets` (or `read_state(..., with_secrets=True)`)
#: puts the real token back for the one caller that needs it — see `resolve_secrets`.
SECRET_PLACEHOLDER = "<in keys/relay.token>"


class SecretConflict(VaultError):
    """A different secret is already stored where this one would go. Never resolved by overwriting: the
    vault cannot tell which of two bearer tokens is the live one, and picking wrong silently downgrades a
    working capability to a revoked one. The CALLER decides (rotate deliberately with
    `write_relay_token`, or archive the older artifact elsewhere)."""


def _split_out_relay_token(root: str, deployment: str, identity: str, payload, *, source: str = "artifact"):
    """Move any `relay_token` found in a non-secret artifact into `keys/relay.token`, leaving
    `SECRET_PLACEHOLDER`.

    THE VAULT'S ONE RULE IS THAT SECRETS LIVE UNDER `keys/`, and a real whoami violates it on arrival: a
    production whoami's `deployment{}` block embeds `relay_token` (content/joinpackets.py), and Packet 2
    carries it at top level — so storing either verbatim scattered a live bearer capability into
    `whoami.yobj` and `state/join-response.json`, files the tree otherwise treats as freely listable
    coords. Anyone reasoning "keys/ is the sensitive dir" was then wrong, and a `state/` copy is a copy
    nobody rotates. Recursive, because the token appears at two different depths.

    IT NEVER OVERWRITES A DIFFERENT TOKEN. Relocation is a side effect of storing something else, so the
    write that lands the token is not a write the caller thinks of as touching keys/ — and an importer
    will feed this OLD artifacts (an archived Packet 2, a stale whoami), each carrying the token that was
    live when it was written. Silently taking the last one downgrades a working capability to a revoked
    one, with no error and no way to tell afterwards. Absent or identical writes; differing raises."""
    found = []

    def walk(node):
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                if k == "relay_token" and isinstance(v, str) and v and v != SECRET_PLACEHOLDER:
                    found.append(v)
                    out[k] = SECRET_PLACEHOLDER
                else:
                    out[k] = walk(v)
            return out
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    cleaned = walk(payload)
    if not found:
        return cleaned

    distinct = sorted(set(found))
    if len(distinct) > 1:
        # One payload carrying two different tokens: keeping found[0] would silently drop the other.
        raise SecretConflict(
            f"{source} for {identity!r} on {deployment!r} carries {len(distinct)} DIFFERENT relay_token "
            f"values — refusing to guess which is live. Split the artifact, or set the intended token "
            f"explicitly with write_relay_token().")

    existing = read_relay_token(root, deployment, identity)
    if existing is not None and existing != distinct[0]:
        raise SecretConflict(
            f"keys/relay.token for {identity!r} on {deployment!r} already holds a DIFFERENT token than the "
            f"one in this {source} — refusing to overwrite it. Relocating a secret is a side effect of "
            f"storing something else, and the vault cannot tell which token is live (an archived Packet 2 "
            f"carries the token that was live when it was written). To rotate deliberately: "
            f"write_relay_token(root, {deployment!r}, {identity!r}, <token>).")
    if existing is None:
        write_relay_token(root, deployment, identity, distinct[0])
    return cleaned


def resolve_secrets(ctx: "OperatorContext", payload):
    """Put relocated secrets BACK into a payload read out of the tree — the inverse of the split.

    `read_state("join-response.json")["relay_token"]` is `SECRET_PLACEHOLDER`, a string that is not a
    token. Without this, a mechanical rewire of `ops/register-join.py` (which reads `relay_token`
    straight off the stored Packet 2) would send the literal `"<in keys/relay.token>"` as a bearer and get
    a 401 whose cause is nowhere near its symptom. Recursive; returns a copy. Call it at the point of USE,
    never before storing something."""
    token = ctx.relay_token()

    def walk(node):
        if isinstance(node, dict):
            return {k: (token if (k == "relay_token" and v == SECRET_PLACEHOLDER and token) else walk(v))
                    for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(payload)


def write_whoami(root: str, deployment: str, identity: str, whoami: dict, *,
                 principal_root: Optional[str] = None, now: Optional[str] = None) -> str:
    """Write the whoami cache AND stamp `state/sync.json` in the same act — the stamp is not optional
    bookkeeping, it is what makes the cache checkable. `principal_root` is the anchored root the whoami was
    read at. Any embedded `relay_token` is split out to `keys/relay.token` first."""
    payload = _split_out_relay_token(root, deployment, identity, dict(whoami), source="whoami")
    p = _write_json(os.path.join(identity_dir(root, deployment, identity), WHOAMI_NAME), payload)
    write_sync(root, deployment, identity,
               {"principal_root": principal_root, "fetched_at": now or _now_iso()})
    return p


def read_sync(root: str, deployment: str, identity: str) -> Optional[dict]:
    """`state/sync.json` = `{principal_root, fetched_at}` — the anchor stamp on the whoami cache."""
    return read_state(root, deployment, identity, SYNC_NAME)


def write_sync(root: str, deployment: str, identity: str, data: dict) -> str:
    return write_state(root, deployment, identity, SYNC_NAME, data)


def read_state(root: str, deployment: str, identity: str, name: str, *, with_secrets: bool = False):
    """Any `state/<name>` breadcrumb — `intake-receipt.json`, `join-response.json`, `seating-state.json`,
    `correspondence-cursor.json`, `sync.json`. Shapes are the ops scripts', unchanged. `name` is gated:
    a relayed filename like `../../<other>/keys/join-keys.json` used to read a SIBLING identity's
    mnemonic straight out of a context bound to a different identity.

    `with_secrets=True` substitutes any relocated secret back in (`resolve_secrets`) — for the caller that
    is about to USE the token rather than inspect the record. Off by default so a listing or a diff never
    materialises a bearer capability it had no reason to touch."""
    data = _read_json(os.path.join(state_dir(root, deployment, identity),
                                   _safe_component(name, what="state filename")))
    if with_secrets and data is not None:
        data = resolve_secrets(
            OperatorContext(root=_abs(root), deployment=deployment, identity=identity), data)
    return data


def write_state(root: str, deployment: str, identity: str, name: str, data) -> str:
    """As `read_state`. A `relay_token` in the payload (Packet 2 carries one) is split out to
    `keys/relay.token` — `state/` is not a place for a live bearer capability."""
    name = _safe_component(name, what="state filename")
    data = _split_out_relay_token(root, deployment, identity, data, source=f"state/{name}")
    return _write_json(os.path.join(state_dir(root, deployment, identity), name), data)


def read_book(root: str, deployment: str, identity: str, book_uuid: str) -> Optional[dict]:
    """`books/<book_uuid>.json` — COORDS ONLY (`{book_uuid, channel_id, purpose?, role?}`). The content key
    lives in the keyring; duplicating it here would make two homes that can disagree. The uuid is gated
    (`_safe_component`): it arrives from a custodian-written whoami."""
    return _read_json(os.path.join(books_dir(root, deployment, identity),
                                   f"{_safe_component(book_uuid, what='book uuid')}.json"))


def write_book(root: str, deployment: str, identity: str, book_uuid: str, coords: dict) -> str:
    book_uuid = _safe_component(book_uuid, what="book uuid")
    coords = dict(coords)
    coords["book_uuid"] = book_uuid
    for forbidden in ("key", "key_hex", "content_key", "content_key_hex"):
        coords.pop(forbidden, None)   # coords only — the key stays in content-keyring.json
    return _write_json(os.path.join(books_dir(root, deployment, identity), f"{book_uuid}.json"), coords)


def read_coords(root: str, deployment: str, identity: str, project_id: str) -> Optional[dict]:
    """`projects/<project_id>/coords.json` — the kilai coord binding. Field NAMES are kilai's
    (`book_uuid`, `channel_id`, `chain_id`) so a worktree can be attached straight from it, plus the
    whoami's `roles` for this project. The project id is gated: it too comes from the whoami."""
    return _read_json(os.path.join(projects_dir(root, deployment, identity),
                                   _safe_component(project_id, what="project id"), COORDS_NAME))


def write_coords(root: str, deployment: str, identity: str, project_id: str, coords: dict) -> str:
    project_id = _safe_component(project_id, what="project id")
    coords = dict(coords)
    coords["project_id"] = project_id
    return _write_json(
        os.path.join(projects_dir(root, deployment, identity), project_id, COORDS_NAME), coords)


# ---- enumeration ---------------------------------------------------------------------------------

def _subdirs(path: str) -> list:
    if not os.path.isdir(path):
        return []
    return sorted(n for n in os.listdir(path)
                  if not n.startswith(".") and os.path.isdir(os.path.join(path, n)))


def list_deployments(root: str) -> list:
    """Deployment names, sorted. Pure tree walk."""
    return _subdirs(deployments_dir(root))


def list_identities(root: str, deployment: str, *, include_retired: bool = True, kind: Optional[str] = None,
                    with_kind: bool = False) -> list:
    """Identity dir names (`<label>--<addr8>`) under one deployment, sorted. `with_kind=True` returns
    `(name, kind_label)` pairs instead (`operator`, `custodian`, `machine`, `agent (disposable)`), for a listing
    that must say what each seat is.

    Defaults to EVERYTHING — a listing is an inventory, and a retired identity that vanishes from the
    listing is a key nobody remembers to keep backed up. `include_retired=False` is what NARROWING uses
    (`choose`): retired means "do not act as this", which is a different question from "does this exist"."""
    names = _subdirs(identities_dir(root, deployment))
    if kind is not None:
        # an unreadable record keeps its place under the OPERATOR kind (the default), so it stays visible to
        # narrowing and fails loudly at bind time, as `read_identity_safe` intends
        # an AGENT is listed wherever an OPERATOR is asked for (`acts_as`): it does an operator's acts
        names = [n for n in names if _kind_safe(read_identity_safe(root, deployment, n)) == kind
                 or (kind == OPERATOR and _kind_safe(read_identity_safe(root, deployment, n)) == AGENT)]
    if not include_retired:
        names = [n for n in names if is_active(read_identity_safe(root, deployment, n))]
    if with_kind:
        return [(n, kind_label(read_identity_safe(root, deployment, n))) for n in names]
    return names


def _kind_safe(identity_json: Optional[dict]) -> str:
    try:
        return identity_kind(identity_json)
    except BadIdentityRecord:
        return OPERATOR


def is_active(identity_json: Optional[dict]) -> bool:
    """True unless `status` says otherwise. An identity with no `status` at all (a legacy/imported record)
    reads ACTIVE — absence of the field is not a retirement."""
    return str((identity_json or {}).get("status") or "active").lower() == "active"


def list_projects(root: str, deployment: str, identity: str) -> list:
    """Project ids under one IDENTITY, sorted."""
    return _subdirs(projects_dir(root, deployment, identity))


def list_books(root: str, deployment: str, identity: str) -> list:
    """Book uuids under one IDENTITY, sorted."""
    d = books_dir(root, deployment, identity)
    if not os.path.isdir(d):
        return []
    return sorted(n[:-5] for n in os.listdir(d) if n.endswith(".json") and not n.startswith("."))


# ---- narrowing -----------------------------------------------------------------------------------

def resolve_identity(root: str, deployment: str, identity: str) -> str:
    """Map a user-typed identity (dir name, label, full ss58, or address prefix) to its dir name.

    Ambiguity is an `AmbiguousChoice`, not a first-match: two identities sharing a label is exactly the
    case the `--<addr8>` suffix exists for. Naming an identity EXPLICITLY reaches a retired one — the
    operator who typed it means it (they may be recovering keys); only silent defaulting excludes them."""
    names = list_identities(root, deployment)
    want = str(identity).strip()
    if want in names:
        return want
    lo = want.lower()
    hits = []
    for n in names:
        dirlabel, _, addr8 = n.partition("--")
        ident = read_identity_safe(root, deployment, n) or {}
        ss58 = str(ident.get("ss58") or "")
        # the RECORDED label as well as the slugged dir label: "Sam Main" is what identity.json says
        # and what the operator would type, but the dir only ever holds "sam-main"
        reclabel = str(ident.get("label") or "")
        if (lo == dirlabel.lower() or lo == reclabel.strip().lower() or lo == addr8
                or ss58 == want or (len(lo) >= 4 and ss58.lower().startswith(lo))):
            hits.append(n)
    if len(hits) == 1:
        return hits[0]
    if len(hits) > 1:
        raise AmbiguousChoice("identity", hits,
                              f"{identity!r} matches {len(hits)} identities under {deployment!r}: "
                              + ", ".join(hits))
    raise UnknownChoice(f"no identity {identity!r} under deployment {deployment!r} "
                        f"(have: {', '.join(names) or 'none'})")


def identity_for_address(root: str, deployment: str, address: str) -> str:
    """The identity dir whose `identity.json` records EXACTLY this ss58 — no label, prefix or dir-name match,
    because an address is what a machine-written pointer names. Retired identities are included (the caller
    decides whether to act as one). Zero matches is `UnknownChoice`; two (one seat imported twice) is
    `AmbiguousChoice` — never a first match."""
    want = str(address or "").strip()
    if not want:
        raise UnknownChoice("no address given")
    hits = [n for n in list_identities(root, deployment)
            if str((read_identity_safe(root, deployment, n) or {}).get("ss58") or "") == want]
    if len(hits) > 1:
        raise AmbiguousChoice("identity", hits, f"{len(hits)} identities under {deployment!r} record the "
                                                f"address {want}: " + ", ".join(hits))
    if not hits:
        raise UnknownChoice(f"no identity under deployment {deployment!r} has the address {want}")
    return hits[0]


def active_identity_path(root: str, deployment: str) -> str:
    """`<root>/deployments/<deployment>/active-identity.json` — the machine's chosen identity there."""
    return os.path.join(deployment_dir(root, deployment), ACTIVE_IDENTITY_NAME)


def read_active_identity(root: str, deployment: str) -> Optional[dict]:
    """The machine's chosen identity for `deployment` — `{address, identity?, set_by?, set_at?}` — or None
    when no file exists. A file that is not JSON, or has no `address`, is `CorruptArtifact` naming it: a
    pointer nobody can read must stop the act, not quietly become "no choice made"."""
    path = active_identity_path(root, deployment)
    try:
        rec = _read_json(path)
    except OSError as e:                     # a directory, or unreadable: still a named refusal, never a traceback
        raise CorruptArtifact(path, e) from e
    if rec is None:
        return None
    if not isinstance(rec, dict) or not str(rec.get("address") or "").strip():
        raise CorruptArtifact(path, ValueError("expected an object with an \"address\""))
    return rec


def write_active_identity(root: str, deployment: str, identity: str, *, set_by: str,
                          now: Optional[str] = None) -> dict:
    """Make `identity` (anything `resolve_identity` takes) the machine's active identity on `deployment`.
    Writes its ADDRESS (0600, atomic) and returns the record. Refuses an identity with no recorded ss58 —
    the file is keyed by address, and a pointer without one points at nothing — and a retired identity,
    which `choose` would refuse to bind from the file anyway."""
    name = resolve_identity(root, deployment, identity)
    ident = read_identity(root, deployment, name) or {}
    ss58 = str(ident.get("ss58") or "").strip()
    if not ss58:
        raise VaultError(f"identity {name!r} has no recorded ss58 address — the active-identity file is keyed by "
                         f"address, so it cannot point at this one")
    if not is_active(ident):
        raise VaultError(f"identity {name!r} is {ident.get('status')!r} — set its status back to 'active' before "
                         f"making it the machine's identity")
    rec = {"address": ss58, "identity": name, "set_by": str(set_by), "set_at": now or _now_iso()}
    _write_json(active_identity_path(root, deployment), rec)
    return rec


def _bind_active(root: str, deployment: str) -> Optional[tuple]:
    """`(identity dir, file path)` when an active-identity file decides, None when there is none. Every way
    the file can fail to name a seat this vault can act as is a refusal that NAMES THE FILE."""
    rec = read_active_identity(root, deployment)
    if rec is None:
        return None
    path = active_identity_path(root, deployment)
    address = str(rec["address"]).strip()
    fix = (f"name one with --identity, run `ops/identity.py use {deployment} <identity>`, or overwrite or "
           f"remove {path}")
    try:
        name = identity_for_address(root, deployment, address)
    except UnknownChoice:
        raise ActiveIdentityRefused(path,
            f"{path} makes {address} the active identity on {deployment!r} (set by "
            f"{rec.get('set_by') or 'unknown'}), and this vault holds no identity with that address — refusing "
            f"rather than acting as a different seat. {fix}") from None
    except AmbiguousChoice as e:
        raise ActiveIdentityRefused(path, f"{path} names {address}, which {len(e.options)} identities record: "
                                          f"{', '.join(e.options)} — {fix}") from None
    if not is_active(read_identity_safe(root, deployment, name)):
        raise ActiveIdentityRefused(path, f"{path} makes {name!r} the active identity on {deployment!r}, and it "
                                          f"is retired — {fix}")
    return name, path


@dataclass
class OperatorContext:
    """A bound (deployment, identity) — everything an act needs, and NOTHING that could resolve to a
    different identity's material. There is deliberately no `keys()`/`whoami()` on a deployment: the
    multi-identity rule says identity is always explicit in the path, and this object IS that explicitness
    made once, at narrowing time."""

    root: str
    deployment: str
    identity: str
    deployment_json: dict = field(default_factory=dict)
    identity_json: dict = field(default_factory=dict)
    #: how the identity was chosen — "named", "only", or "active-file:<path>" — so a script can say so
    bound_by: str = ""

    # -- identity facts -------------------------------------------------------------------------
    @property
    def label(self) -> str:
        return str(self.identity_json.get("label") or self.identity.partition("--")[0])

    @property
    def ss58(self) -> str:
        return str(self.identity_json.get("ss58") or "")

    @property
    def dir(self) -> str:
        return identity_dir(self.root, self.deployment, self.identity)

    @property
    def keys_dir(self) -> str:
        return keys_dir(self.root, self.deployment, self.identity)

    @property
    def keyring_path(self) -> str:
        return keyring_path(self.root, self.deployment, self.identity)

    # -- lazy accessors (each one identity-scoped, by construction) -----------------------------
    def join_keys(self) -> Optional[dict]:
        return read_join_keys(self.root, self.deployment, self.identity)

    def relay_token(self) -> Optional[str]:
        return read_relay_token(self.root, self.deployment, self.identity)

    def keyring(self) -> Optional[dict]:
        return read_keyring(self.root, self.deployment, self.identity)

    def whoami(self) -> tuple:
        """`(whoami, sync_stamp)` — the cache is never handed over without its provenance."""
        return read_whoami(self.root, self.deployment, self.identity)

    def books(self) -> list:
        return list_books(self.root, self.deployment, self.identity)

    def book(self, book_uuid: str) -> Optional[dict]:
        return read_book(self.root, self.deployment, self.identity, book_uuid)

    def projects(self) -> list:
        return list_projects(self.root, self.deployment, self.identity)

    def coords(self, project_id: str) -> Optional[dict]:
        return read_coords(self.root, self.deployment, self.identity, project_id)

    def state(self, name: str, *, with_secrets: bool = False):
        """A `state/` breadcrumb. `with_secrets=True` puts relocated secrets back (`resolve_secrets`) —
        use it at the point the token is actually sent, not to inspect the record."""
        return read_state(self.root, self.deployment, self.identity, name, with_secrets=with_secrets)

    def reload(self) -> "OperatorContext":
        """Re-read the two JSONs this context caches (after a `refresh`)."""
        self.deployment_json = read_deployment(self.root, self.deployment) or {}
        self.identity_json = read_identity(self.root, self.deployment, self.identity) or {}
        return self


def choose(root: str, deployment: Optional[str] = None, identity: Optional[str] = None, *,
           include_retired: bool = False, follow_active: bool = False, kind: Optional[str] = None) -> OperatorContext:
    """The narrowing resolver: deployment → identity → a bound `OperatorContext`.

    Exactly one option at a level ⇒ silent default. More than one and not specified ⇒ `AmbiguousChoice`
    carrying the options (the SKILL asks; the model never prompts). Zero ⇒ `NothingToChooseFrom`.

    RETIRED IDENTITIES ARE NOT SILENTLY BOUND. `status` was previously written and never read, so a
    deployment holding one retired seat had it defaulted onto as "the only option" — the operator acts as
    an identity they deliberately took out of service, and the refusal they set up never fires. Silent
    defaulting now considers ACTIVE identities only; naming one explicitly still reaches it (an operator
    recovering old keys means it), and `include_retired=True` restores the old behaviour for a tool that
    genuinely wants the whole roster.

    `follow_active=True` (what the ops CLI passes) lets the deployment's `active-identity.json` decide when
    no identity is named — see the module note. It never overrides a named identity, and a file that names
    no seat of this vault refuses instead of falling through to the defaulting below.

    `kind` (`operator` | `custodian`, default None = any) is what the act needs. Silent defaulting and the
    ambiguity list then consider only identities of that kind, and a NAMED or ACTIVE identity of the other
    kind is `KindRefused` (never a fall-through to another seat). This is custodian mode: switching the active
    identity to the custodian makes every operator act refuse, and `ops/as-custodian.py` bind it."""
    if kind is not None and kind not in KINDS:
        raise VaultError(f"kind {kind!r} is not one of {KINDS}")
    root = _abs(root)
    deps = list_deployments(root)
    if deployment is None:
        if not deps:
            raise NothingToChooseFrom(
                f"no deployments in the vault at {root} — join one first (the vault is built by the join "
                f"flow, or adopt an existing identity with the import step).")
        if len(deps) > 1:
            raise AmbiguousChoice("deployment", deps)
        deployment = deps[0]
    elif deployment not in deps:
        raise UnknownChoice(f"no deployment {deployment!r} in the vault at {root} "
                            f"(have: {', '.join(deps) or 'none'})")

    idents = list_identities(root, deployment, include_retired=include_retired, kind=kind)
    bound_by = "named"
    active = _bind_active(root, deployment) if (identity is None and follow_active) else None
    if active is not None:
        identity, path = active
        bound_by = f"active-file:{path}"
    elif identity is None:
        bound_by = "only"
        if not idents:
            all_names = list_identities(root, deployment, kind=kind)
            if kind is not None and not all_names:
                raise NothingToChooseFrom(
                    f"deployment {deployment!r} has no {kind} identity"
                    + (" — record the custodian with `ops/identity.py add-custodian`" if kind == CUSTODIAN else
                       " — join it, or import an existing identity"))
            if all_names and not include_retired:
                raise NothingToChooseFrom(
                    f"deployment {deployment!r} has no ACTIVE identities — all {len(all_names)} are "
                    f"retired ({', '.join(all_names)}). Name one explicitly to act as it anyway, or set "
                    f"its status back to 'active'.")
            raise NothingToChooseFrom(
                f"deployment {deployment!r} has no identities — nothing to act as. Join it, or import an "
                f"existing identity.")
        if len(idents) > 1:
            # THE FOUNDING REQUIREMENT: never guess which identity. Two seats on one archive is normal.
            raise AmbiguousChoice("identity", idents,
                                  f"deployment {deployment!r} holds {len(idents)} identities — say which "
                                  f"one to act as: " + ", ".join(idents)
                                  + (f" (or choose one for this machine: `ops/identity.py use {deployment} "
                                     f"<identity>`)" if follow_active else ""))
        identity = idents[0]
    else:
        identity = resolve_identity(root, deployment, identity)

    ident = read_identity(root, deployment, identity) or {}
    if kind is not None and not acts_as(ident, kind):
        have = identity_kind(ident)
        how = "the machine's active identity" if bound_by.startswith("active-file:") else "the identity named"
        hint = (f"custodian mode is on: switch back with `ops/identity.py use {deployment} <operator identity>`, or "
                f"name one with --identity" if have == CUSTODIAN else
                f"this is a machine identity: it acts only through the room that minted it, never as an operator"
                if have == MACHINE else
                f"run custodian acts with `ops/as-custodian.py`, which binds the deployment's custodian identity")
        need = {OPERATOR: "an operator", CUSTODIAN: "the custodian"}.get(kind, f"a {kind} identity")
        raise KindRefused(have, f"{how} on {deployment!r}, {identity!r}, is the {have}, and this act needs "
                                f"{need} — refusing to act as it. {hint}")
    return OperatorContext(root=root, deployment=deployment, identity=identity,
                           deployment_json=read_deployment(root, deployment) or {},
                           identity_json=ident, bound_by=bound_by)


# ---- the backup gate -----------------------------------------------------------------------------

def record_backup(root: str, deployment: str, identity: str, *, where: str,
                  kinds=None, fingerprint: Optional[dict] = None,
                  now: Optional[str] = None) -> dict:
    """Append a custody ack to `identity.json`'s `backed_up[]` — WHERE the irrecoverable material is backed
    up plus a NON-SECRET fingerprint, never the secret bytes. This is `ops/join-request.py --confirm-backup`
    absorbed into the model.

    `where` is required and non-empty for the same reason the flag demands a location note: "yes I backed
    it up" with no answer to "where" is the ack that helps nobody a year later.

    `kinds` defaults to what this identity's gate requires (`required_backup_kinds`: the seed and the enc key, plus
    the PQ seed for a born-native identity)."""
    if not where or not str(where).strip():
        raise ValueError("a backup ack needs a location note (WHERE the keys are backed up), "
                         "e.g. 'offline USB in the safe'")
    ident = read_identity(root, deployment, identity)
    if ident is None:
        raise UnknownChoice(f"no identity {identity!r} under {deployment!r} to record a backup for")
    require_portable(ident, "a backup cannot be recorded")
    if kinds is None:
        kinds = required_backup_kinds(ident)
    if fingerprint is None:
        fingerprint = {"sr25519_address": ident.get("ss58"),
                       "enc_public_hex": ident.get("enc_public_hex")}
    ack = {"kinds": list(kinds), "fingerprint": dict(fingerprint), "where": str(where).strip(),
           "backed_up_at": now or _now_iso()}
    # `or []` and not `setdefault`: an identity.json carrying `"backed_up": null` (a hand edit, an import
    # that emitted null for an empty list) made `setdefault` return None and the append crash with
    # AttributeError — an unreadable failure on the path whose whole job is to be legible.
    ident["backed_up"] = list(ident.get("backed_up") or [])
    ident["backed_up"].append(ack)
    write_identity(root, deployment, identity, ident)
    return ack


def _looks_like_a_timestamp(s: str) -> bool:
    """Does this parse as ISO-8601? Used to reject a timestamp masquerading as a location."""
    try:
        datetime.fromisoformat(str(s).strip().replace("Z", "+00:00"))
        return True
    except (ValueError, TypeError):
        return False


def _ack_where(ack: dict) -> str:
    """The location note, tolerating the LEGACY ops/join-request.py ack whose `backed_up_at` field holds
    the note itself (the vault splits it into `where` + an ISO timestamp).

    A `backed_up_at`-only value that PARSES AS A TIMESTAMP is not a location: that is a vault-written ack
    whose `where` went missing, and reading "2026-08-06T12:00:00Z" as the answer to "where are your keys
    backed up?" opens the gate on an ack that tells the operator nothing. Fall through to no-location,
    which keeps the gate shut."""
    where = str(ack.get("where") or "").strip()
    if where:
        return where
    legacy = str(ack.get("backed_up_at") or "").strip()
    return "" if _looks_like_a_timestamp(legacy) else legacy


def is_backed_up(identity_json: dict) -> bool:
    """True iff at least ONE ack covers BOTH required kinds (the sr25519 seed and the X25519 enc key) and
    says where. Two acks each covering half do not compose — one act of backing up is what the operator
    can actually point at later.

    ALWAYS False for a MACHINE identity: it has no backup, whatever its `backed_up[]` says."""
    if is_machine(identity_json):
        return False
    required = set(required_backup_kinds(identity_json))
    for ack in (identity_json or {}).get("backed_up") or []:
        kinds = {str(k) for k in (ack.get("kinds") or ())}
        if required.issubset(kinds) and _ack_where(ack).strip():
            return True
    return False


def require_backed_up(ctx: OperatorContext) -> dict:
    """Raise `NotBackedUp` unless the chosen identity has an ack covering the seed AND the enc key.

    Same semantics as `ops/join-request.py`'s gate — an sr25519 mnemonic and an X25519 private key are
    UNRECOVERABLE, so the vault refuses to use an un-acked identity for a join. Returns the covering ack.

    The ONE exception is a DISPOSABLE AGENT (`is_disposable_agent`: its own record, written at creation by
    `init_agent_identity`), which passes with no ack; what it returns is `{disposable: True, kind: "agent",
    decision: {set_by, set_at, …}}`. Every other identity is gated exactly as before, with the same refusal."""
    ident = ctx.identity_json or read_identity(ctx.root, ctx.deployment, ctx.identity) or {}
    require_portable(ident, "a machine identity is not used for a join")
    if is_disposable_agent(ident):
        # a DISPOSABLE AGENT has no backup by decision, and its record says who decided and when. What is
        # returned in place of an ack is that decision; it is never written anywhere as an ack.
        return {"disposable": True, "kind": AGENT, "decision": dict(ident["disposable_decision"])}
    required = required_backup_kinds(ident)
    for ack in ident.get("backed_up") or []:
        kinds = {str(k) for k in (ack.get("kinds") or ())}
        if set(required).issubset(kinds) and _ack_where(ack).strip():
            return ack
    what = ("its sr25519 mnemonic, its X25519 private key and its separate 24-word PQ words (the only source of "
            "its current enc key) are" if PQ_SEED_BACKUP_KIND in required
            else "its sr25519 mnemonic and X25519 private key are")
    keep = "the keys and the PQ words" if PQ_SEED_BACKUP_KIND in required else "the keys"
    raise NotBackedUp(
        f"identity {ctx.identity!r} on {ctx.deployment!r} has no backup ack covering "
        f"{list(required)} — {what} UNRECOVERABLE if "
        f"this machine dies. Back {keep} up off-system, then record where: "
        f"record_backup(root, {ctx.deployment!r}, {ctx.identity!r}, where='<...>').")


# ---- freshness -----------------------------------------------------------------------------------

def principal_book_coords(ctx: OperatorContext) -> tuple:
    """`(book_uuid, channel_id)` for the chosen identity's principal book, from `identity.json` (projected
    there by `refresh`) falling back to the cached whoami. `(None, None)` if unknown."""
    pb = (ctx.identity_json or {}).get("principal_book")
    if not pb:
        who, _ = ctx.whoami()
        pb = (who or {}).get("principal_book") or {}
    return pb.get("uuid"), pb.get("channel")


def is_fresh(ctx: OperatorContext, read_current_root: Callable[[Optional[str], Optional[int]], Optional[str]]) -> tuple:
    """`(fresh, stored_root, current_root)` for the cached whoami.

    `read_current_root(book_uuid, channel) -> kuri | None` is an INJECTED SEAM — this module performs no
    I/O beyond the vault, so the whole freshness core is offline-testable and the caller decides whether
    the live root comes from the index, the chain, or a mock.

    Every re-file of the whoami (a grant change) and every correspondence delivery moves the principal
    channel's anchored root, so ONE root read answers "is my picture of my grants current?". Unknown on
    either side ⇒ NOT fresh: an unanswerable freshness question is answered `stale`, never `fine`."""
    stamp = read_sync(ctx.root, ctx.deployment, ctx.identity) or {}
    stored = stamp.get("principal_root")
    book_uuid, channel = principal_book_coords(ctx)
    current = read_current_root(book_uuid, channel)
    fresh = bool(stored) and bool(current) and str(stored) == str(current)
    return fresh, stored, current


#: The endpoint fields `deployment.json` projects out of the whoami's `deployment{}` block, mapped
#: `deployment.json key -> whoami key(s)`. Every one is preserved from the previous file when the incoming
#: block omits it (see `refresh`).
_ENDPOINT_FIELDS = {
    "genesis": ("genesis",),
    "rpc": ("rpc",),
    "rpcs": ("rpcs",),
    "media": ("media",),
    # the whoami calls it `content_index`; deployment.json has always called it `index` (register-join)
    "index": ("content_index", "index"),
    "relay_url": ("relay_url",),
    # where this chain's code channels are (content.code_channels)
    # — a dict value, under the same merge policy: a value replaces, absent preserves, `null` revokes
    "code": ("code",),
}

#: The PUBLIC list of the endpoint keys a `deployment.json` projection can carry — the set a caller must
#: diff to report "which endpoints changed" (`ops/refresh-vault.py`). Exported so no caller has to keep its
#: own copy of the field list and quietly stop reporting one when a field is added here.
ENDPOINT_KEYS = tuple(_ENDPOINT_FIELDS)


def plan_deployment_projection(prev: dict, deployment: str, dep_block: dict, *,
                               custodian: Optional[dict] = None, derived_from: str,
                               extra: Optional[dict] = None, now: Optional[str] = None) -> tuple:
    """The merge policy, PURE: `(previous deployment.json, an endpoint block) -> (next, revoked_keys)`.
    Writes nothing and reads nothing.

    Split out of `project_deployment` so a READ-ONLY caller — `ops/refresh-vault.py --dry-run`, which must
    report "endpoints that would change / would be revoked" without touching the tree — can ask what the
    projection WOULD be through the same code that performs it. A dry run that re-derives the answer with
    its own copy of the rules is a second merge policy in disguise: it would drift, and the operator would
    be shown a preview of a merge that never happens. The policy itself is documented on
    `project_deployment`, which is this function plus the read and the write."""
    now = now or _now_iso()
    prev = prev or {}
    dep_json = {
        "name": dep_block.get("name") or prev.get("name") or deployment,
        "custodian": dict(custodian or prev.get("custodian") or {}),
        "derived_from": derived_from,
        "derived_at": now,
    }
    revoked = []
    for key, sources in _ENDPOINT_FIELDS.items():
        value = next((dep_block[s] for s in sources if dep_block.get(s) not in (None, "")), None)
        tombstoned = any(s in dep_block and dep_block[s] is None for s in sources)
        if value is None and tombstoned:
            if prev.get(key) is not None:
                revoked.append(key)
            continue                                  # retract it, do not resurrect the previous value
        if value is None:
            value = prev.get(key)
        if value is not None:
            dep_json[key] = value
    # FORENSICS FOR AN ERASURE. A revocation deletes the operator's route to something (`relay_url` is the
    # only chain-write path on a private-RPC deployment), and the deleted value is not recoverable from the
    # file afterwards — so every retraction leaves a dated record of WHAT was dropped, from WHICH source,
    # and what the value WAS. Nothing reads this; it exists so "my relay endpoint vanished" is answerable
    # instead of a re-join. Kept across later projections.
    history = dict(prev.get("revoked_endpoints") or {})
    for key in revoked:
        history[key] = {"was": prev.get(key), "derived_from": derived_from, "at": now}
    if history:
        dep_json["revoked_endpoints"] = history
    if prev.get("registered_at"):
        dep_json["registered_at"] = prev["registered_at"]      # provenance, not derived — keep it
    # `extra` is for PROVENANCE the caller owns (`registered_at`), never endpoints: routing it around the
    # merge would reintroduce the second policy this function exists to remove, so endpoint keys are
    # refused here rather than silently honoured.
    for k, v in (extra or {}).items():
        if k in _ENDPOINT_FIELDS:
            raise ValueError(f"{k!r} is an endpoint — pass it in the block so the merge policy applies, "
                             f"not as `extra`")
        dep_json[k] = v
    return dep_json, revoked


def project_deployment(root: str, deployment: str, dep_block: dict, *, custodian: Optional[dict] = None,
                       derived_from: str, extra: Optional[dict] = None,
                       now: Optional[str] = None) -> tuple:
    """Write `deployment.json` as a PROJECTION of an endpoint block over the previous file. Returns
    `(deployment_json, revoked_keys)`.

    THE ONE WRITER. `deployment.json` is documented as a projection that is never hand-maintained, and the
    docstring has to be true for every writer or it is just a wish: `ops/register-join.py` also learns the
    endpoints (from Packet 2, before any whoami is readable), and when it assembled and dumped the file
    itself it silently owned a second, divergent merge policy — no `derived_from` stamp, no tombstone, and
    its own idea of what counts as a value. Both writers now come through here.

    THE THREE CASES a source block can express, per field:
      - a VALUE            → replaces
      - ABSENT             → preserves whatever the previous file held (fail-stale beats fail-erased:
                             `relay_url`/`rpcs` are schema-optional and vanish from lean payloads)
      - an explicit `null` → REVOKES (the null tombstone; see the module docstring)
    An EMPTY STRING is none of the three and is treated as absent. Packet 2 carries `media`/`content_index`
    as `""` when the custodian has not published them, and `deployment.json` is SHARED across every
    identity on the deployment — so letting `""` through meant a second seat's registration blanked the
    first seat's working gateway for everyone on the box.

    The merge itself is `plan_deployment_projection` (pure); this is the read + the write around it, so a
    dry run can preview exactly what a real projection would do."""
    dep_json, revoked = plan_deployment_projection(
        read_deployment(root, deployment) or {}, deployment, dep_block,
        custodian=custodian, derived_from=derived_from, extra=extra, now=now)
    write_deployment(root, deployment, dep_json)
    return dep_json, revoked


def _accepts_ss58(fn) -> bool:
    """Does this fetcher take the `ss58` keyword? (`**kwargs` counts.)"""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return "ss58" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def refresh(ctx: OperatorContext,
            fetch_whoami: Callable[..., tuple],
            read_current_root: Optional[Callable[[Optional[str], Optional[int]], Optional[str]]] = None,
            now: Optional[str] = None) -> dict:
    """Re-pull the whoami and rebuild everything derived from it. Returns a summary dict.

    `fetch_whoami(book_uuid, channel, ss58=…) -> (whoami_dict, root_kuri)` is the injected seam (the caller
    owns the index/store read). THE SS58 IS PASSED so the fetcher can ask for a specific operator's whoami
    and, more importantly, so this function can CHECK what came back (below). A seam keyed only on
    (book, channel) cannot express "whose whoami is this?", which is how the cross-wire below became
    possible. `read_current_root` is optional and only used to fill the anchor stamp when the fetcher does
    not report the root it read at.

    What it rebuilds:
      1. `whoami.yobj` + `state/sync.json` restamped with the root the cache was read at;
      2. `identity.json`'s identity-scoped projections (ss58, enc key, principal_book, projects roles);
      3. `deployment.json` REGENERATED from the whoami's `deployment{}` block + `custodian{}` block,
         stamped `derived_from: whoami@<root>` — it is a projection, never hand-maintained. The whoami's
         `operator_address` / `principal_book` are deliberately NOT written here: they are identity-scoped,
         and a deployment-level copy is precisely the one-identity-per-deployment regression;
      4. `books/` + `projects/` stubs synced from the whoami where coordinates are present (coords only)."""
    now = now or _now_iso()
    book_uuid, channel = principal_book_coords(ctx)
    if _accepts_ss58(fetch_whoami):
        whoami, root_kuri = fetch_whoami(book_uuid, channel, ss58=ctx.ss58 or None)
    else:
        # a fetcher written against the narrower two-arg seam. Decided by SIGNATURE, never by catching
        # TypeError: a TypeError raised INSIDE the fetcher would otherwise look like an arity mismatch and
        # be retried, calling a live fetch twice and hiding the real bug.
        whoami, root_kuri = fetch_whoami(book_uuid, channel)
    if whoami is None:
        raise VaultError(f"whoami fetch returned nothing for {ctx.identity!r} on {ctx.deployment!r} — "
                         f"refusing to overwrite the cache with an empty read")

    # THE IDENTITY MUST MATCH. Without this, refreshing bob with alice's whoami (a mis-keyed fetch, a
    # custodian answering the wrong principal book, a shared cache) rewrote bob/identity.json to carry
    # ALICE's ss58 and principal_book while bob's keys stayed in bob/keys/ — an identity that signs as bob
    # and claims to be alice. Everything downstream then compounded it: `is_fresh` polls alice's book
    # forever (bob's own grants never look stale again), and `resolve_identity(alice_ss58)` matches two
    # dirs permanently. A whoami for a different operator is a FAILED read, not new data.
    incoming = str((whoami.get("operator_address") or "")).strip()
    known = str((ctx.identity_json or {}).get("ss58") or "").strip()
    if incoming and known and incoming != known:
        raise VaultError(
            f"whoami identity mismatch for {ctx.identity!r} on {ctx.deployment!r}: this identity is "
            f"{known!r} but the fetched whoami is for {incoming!r}. REFUSING to write it — that would give "
            f"this identity another operator's address and principal book while keeping its own keys. "
            f"Check which principal book the fetcher read.")

    # PRE-FLIGHT: EVERY reason to refuse this whoami is checked BEFORE the first write. A refresh lands
    # whole or changes nothing — and "nothing" has to include the sync.json stamp, which is the subtle
    # one: a refusal raised after `write_whoami` leaves the cache stamped FRESH at the very root the vault
    # just rejected, so `is_fresh` answers True forever and the operator is served a cache the vault
    # refused, with no prompt to retry. The stamp is a claim about a COMPLETED refresh.
    for uuid in ([(whoami.get("principal_book") or {}).get("uuid")]
                 + [p.get("book_uuid") or p.get("uuid") for p in (whoami.get("projects") or [])]):
        if uuid is not None:
            _safe_component(uuid, what="book uuid (from the whoami)")
    for proj in whoami.get("projects") or []:
        if proj.get("project_id") is not None:
            _safe_component(proj["project_id"], what="project id (from the whoami)")
    dep_block = dict(whoami.get("deployment") or {})
    if not dep_block:
        # A whoami with no deployment block cannot regenerate a projection. Nulling every endpoint would
        # leave a deployment.json that LOOKS authoritative and points nowhere.
        raise VaultError(
            f"the fetched whoami for {ctx.identity!r} on {ctx.deployment!r} has no `deployment` block — "
            f"refusing to regenerate deployment.json from it (that would null every endpoint). The whoami "
            f"is the custodian's authoritative copy of the endpoints; an empty block is a bad read.")

    if root_kuri is None and read_current_root is not None:
        root_kuri = read_current_root(book_uuid, channel)

    write_whoami(ctx.root, ctx.deployment, ctx.identity, whoami, principal_root=root_kuri, now=now)

    # -- 2 · identity-scoped projections
    ident = read_identity(ctx.root, ctx.deployment, ctx.identity) or {}
    if whoami.get("operator_address"):
        ident["ss58"] = whoami["operator_address"]
    if whoami.get("enc_public_hex"):
        ident["enc_public_hex"] = whoami["enc_public_hex"]
    if whoami.get("principal_book"):
        ident["principal_book"] = dict(whoami["principal_book"])
    ident["whoami_refreshed_at"] = now
    write_identity(ctx.root, ctx.deployment, ctx.identity, ident)

    # -- 3 · deployment.json as a MERGE of the whoami's deployment block over the previous file
    #        (`project_deployment` owns the merge policy — value replaces, absent preserves, null revokes)
    _dep_json, revoked = project_deployment(
        ctx.root, ctx.deployment, dep_block, custodian=whoami.get("custodian"),
        derived_from=f"whoami@{root_kuri}" if root_kuri else "whoami@unknown-root", now=now)

    # -- 4 · books/ + projects/ stubs
    books, projects = [], []
    pb = whoami.get("principal_book") or {}
    if pb.get("uuid"):
        write_book(ctx.root, ctx.deployment, ctx.identity, pb["uuid"],
                   {"channel_id": pb.get("channel"), "purpose": "principal", "role": "operator",
                    "source": "whoami", "synced_at": now})
        books.append(pb["uuid"])
    for proj in whoami.get("projects") or []:
        pid = proj.get("project_id")
        if not pid:
            continue
        prior = read_coords(ctx.root, ctx.deployment, ctx.identity, pid) or {}
        coords = dict(prior)
        coords["roles"] = list(proj.get("roles") or [])
        # coordinates ride along only WHERE PRESENT — a whoami project entry is {project_id, roles}; a
        # custodian's curated share (the discovery flow) may carry the book binding too.
        buuid = proj.get("book_uuid") or proj.get("uuid") or prior.get("book_uuid")
        chan = proj.get("channel_id") or proj.get("channel") or prior.get("channel_id")
        if buuid:
            coords["book_uuid"] = buuid
        if chan is not None:
            coords["channel_id"] = chan
        coords["synced_at"] = now
        write_coords(ctx.root, ctx.deployment, ctx.identity, pid, coords)
        projects.append(pid)
        if buuid:
            write_book(ctx.root, ctx.deployment, ctx.identity, buuid,
                       {"channel_id": chan, "purpose": f"project:{pid}",
                        "role": ",".join(coords["roles"]), "source": "whoami", "synced_at": now})
            books.append(buuid)

    ctx.reload()
    return {"principal_root": root_kuri, "fetched_at": now, "books": books, "projects": projects,
            "revoked": revoked}


# ---- VAULT.md (a render, never a record) -----------------------------------------------------------

BANNER = ("<!-- GENERATED by content.operator_vault.write_vault_md — DO NOT EDIT. Nothing parses this "
          "file; it is regenerated on every invocation and any hand edit is overwritten. -->")


def render_vault_md(root: str, *, now: Optional[str] = None) -> str:
    """Render the whole tree as the operator's human-readable index: deployment → identity → books +
    projects, with each identity's backup and freshness STATUS.

    `now` is injected (no ambient clock) so the render is deterministic under test. This is a RENDER — no
    logic anywhere may read it back; if it disagrees with the tree, the tree wins and the next write
    overwrites it. The freshness column reports what the STAMP says (`fresh as of <root>`), not a live
    check: a render performs no I/O beyond the vault."""
    now = now or _now_iso()
    root = _abs(root)
    out = [BANNER, "", "# The operator vault", "",
           f"`{root}` — generated {now}. Regenerated on every invocation; never hand-edit.", ""]
    deps = list_deployments(root)
    if not deps:
        out += ["_No deployments yet._", ""]
        return "\n".join(out)

    for dep in deps:
        out.append(f"## {dep}")
        out.append("")
        try:
            dj = read_deployment(root, dep) or {}
        except CorruptArtifact as e:
            # A render is what an operator reaches for WHEN something is broken. It reports the damage and
            # keeps walking; it never becomes the second thing that is broken.
            dj = {}
            out += [f"**BROKEN — {e}**", ""]
        endpoints = ", ".join(f"{k}: `{dj[k]}`" for k in ("index", "media", "rpc", "relay_url")
                              if dj.get(k))
        out.append(endpoints or "_no endpoints recorded (never refreshed)_")
        cust = (dj.get("custodian") or {}).get("address")
        if cust:
            out.append(f"custodian `{cust}`")
        if dj.get("derived_from"):
            out.append(f"_deployment.json derived from {dj['derived_from']} at {dj.get('derived_at')}_")
        out.append("")

        idents = list_identities(root, dep)
        if not idents:
            out += ["_No identities — nothing to act as._", ""]
            continue
        try:
            active = _bind_active(root, dep)
            if active is not None:
                rec = read_active_identity(root, dep) or {}
                if _kind_safe(read_identity_safe(root, dep, active[0])) == CUSTODIAN:
                    out += ["**CUSTODIAN MODE is on: operator commands refuse; custodian acts run through "
                            "`ops/as-custodian.py`**", ""]
                out += [f"**active identity on this machine: {active[0]}** (`{rec.get('address')}`, set by "
                        f"{rec.get('set_by') or 'unknown'}"
                        + (f" at {rec['set_at']}" if rec.get("set_at") else "") + ") — every vault-bound "
                        f"command acts as it unless told `--identity`", ""]
            elif len(idents) > 1:
                out += [f"_{len(idents)} identities and none active — the operator skill MUST ask which one to "
                        f"act as (`ops/identity.py use {dep} <identity>`)._", ""]
        except VaultError as e:                       # a broken pointer is reported, never a broken render
            out += [f"**ACTIVE IDENTITY REFUSED — {e}**", ""]
        for name in idents:
            try:
                ident = read_identity(root, dep, name) or {}
                who, stamp = read_whoami(root, dep, name)
            except CorruptArtifact as e:
                out += [f"### {name}", "", f"- **BROKEN — {e}**", ""]
                continue
            if _kind_safe(ident) == CUSTODIAN:
                try:                          # only what custodian_block() validates ever reaches a render
                    b = custodian_block(ident)
                    backed = (f"custodian — no seed on disk (Secret Manager `{b['seed_secret']}` in "
                              f"`{b['secret_project']}`)")
                except VaultError:
                    backed = "**custodian record BROKEN — not shown; `ops/identity.py add-custodian` re-records it**"
            elif is_machine(ident):
                backed = "machine identity — no backup, no recovery words; retired with this machine"
            elif is_disposable_agent(ident):
                d = ident.get("disposable_decision") or {}
                backed = (f"disposable agent — never backed up, by decision of {d.get('set_by')} at "
                          f"{d.get('set_at')}; if lost, the agent is re-minted")
            else:
                backed = "backed up" if is_backed_up(ident) else "**NOT BACKED UP**"
            if stamp and stamp.get("principal_root"):
                fresh = f"whoami as of `{stamp['principal_root']}` ({stamp.get('fetched_at')})"
            elif who:
                fresh = "**whoami cached with NO anchor stamp — treat as stale**"
            else:
                fresh = "**no whoami cached**"
            out.append(f"### {name}")
            out.append("")
            status = str(ident.get("status") or "active")
            if not is_active(ident):
                status = f"**{status.upper()} — not bound by default**"
            out.append(f"- ss58 `{ident.get('ss58') or '?'}` · status {status}")
            out.append(f"- kind: {kind_label(ident)}")
            out.append(f"- keys: {backed}")
            out.append(f"- {fresh}")
            projects = list_projects(root, dep, name)
            if projects:
                out.append("- projects:")
                for pid in projects:
                    try:
                        c = read_coords(root, dep, name, pid) or {}
                    except (CorruptArtifact, UnsafeName) as e:
                        out.append(f"  - `{pid}` — **BROKEN — {e}**")
                        continue
                    roles = ", ".join(c.get("roles") or []) or "no roles"
                    out.append(f"  - `{pid}` — {roles}")
            books = list_books(root, dep, name)
            if books:
                out.append("- books:")
                for b in books:
                    try:
                        c = read_book(root, dep, name, b) or {}
                    except (CorruptArtifact, UnsafeName) as e:
                        out.append(f"  - `{b}` — **BROKEN — {e}**")
                        continue
                    out.append(f"  - `{b}` — ch{c.get('channel_id')} {c.get('purpose') or ''}".rstrip())
            out.append("")
    return "\n".join(out)


def write_vault_md(root: str, *, now: Optional[str] = None) -> str:
    """Regenerate `<root>/VAULT.md`. Returns its path."""
    root = _abs(root)
    _mkdir(root)
    return _write_text(os.path.join(root, VAULT_MD), render_vault_md(root, now=now))


# ---- the identity's actant record (a cache; truth is its principal book's /actant.yobj) ---------------------

ACTANT_YTYPE = "/ytypes/actant/"


def write_actant(root: str, deployment: str, identity: str, record: dict, *, source: Optional[dict] = None,
                 root_kuri: Optional[str] = None, fetched_at: Optional[str] = None) -> str:
    """Keep `identity`'s actant record beside its whoami, as `actant.json` `{record, source, root_kuri,
    fetched_at}` (0600). The record is checked against the identity it is filed for — an actant yObj whose
    `address` is this identity's ss58 — and one that is somebody else's is REFUSED rather than kept: a copy filed
    into the wrong book must not tell this identity it is somebody else (the Reading Room's rule)."""
    if not isinstance(record, dict) or record.get("ytype") != ACTANT_YTYPE:
        raise VaultError("an actant cache holds an actant record (ytype /ytypes/actant/)")
    ident = read_identity(root, deployment, identity) or {}
    if not ident.get("ss58") or record.get("address") != ident["ss58"]:
        raise VaultError(f"that actant record is {record.get('address')!r}'s, not {identity}'s "
                         f"({ident.get('ss58')!r}) — refused")
    return _write_json(os.path.join(identity_dir(root, deployment, identity), ACTANT_NAME),
                       {"record": record, "source": source, "root_kuri": root_kuri,
                        "fetched_at": fetched_at or _now_iso()})


def read_actant(root: str, deployment: str, identity: str) -> Optional[dict]:
    """The cached `{record, source, root_kuri, fetched_at}`, or None. A record that is not this identity's
    (a hand edit, a stale copy) reads as None — never as someone else; an identity with no recorded ss58 has no
    actant to show."""
    got = _read_json(os.path.join(identity_dir(root, deployment, identity), ACTANT_NAME))
    if not isinstance(got, dict) or not isinstance(got.get("record"), dict):
        return None
    ss58 = (read_identity(root, deployment, identity) or {}).get("ss58")
    if not ss58 or got["record"].get("address") != ss58:
        return None
    return got


# ---- LOCAL.md (a render for the local mnem operator) ----------------------------------------
#
# Per deployment: the machine's identities → their addresses and emails → their projects (each identity's
# actant record, cached above) and their books (the vault's coords). It carries NO secret — nothing from keys/,
# no relay token, bearer, link url or drive token: it is built from an allowlist of fields, never by dumping a
# record. Every value is one line with HTML comment markers defused: the names come from books other people
# write, and the local mnem operator reads the whole file as DATA. A section between the notes markers is the
# operator's own and survives every regeneration.

NOTES_OPEN = "<!-- notes -->"
NOTES_CLOSE = "<!-- /notes -->"
LOCAL_BANNER = ("<!-- GENERATED by content.operator_vault.write_local_md — regenerated on every switch and refresh. "
                "Only the notes section between the markers below is kept; everything else is overwritten. -->")
LOCAL_PREV = "LOCAL.md.prev"
#: control, format (bidi, zero-width), line/paragraph separators, lone surrogates (unencodable: one would stop the
#: file being written for EVERY identity), private-use and unassigned code points
_UNSAFE_CATEGORIES = ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn")


def _line(v, n: int = 200) -> str:
    """One line of somebody else's text made inert: no control, format (bidi, zero-width) or line-break character,
    no backtick; `<` and `>` escaped (so no HTML, no comment marker — a name can never open or close the notes
    section) and `[` `]` escaped (so no markdown link or image). Whitespace collapsed, at most `n` characters."""
    import unicodedata
    t = "".join(" " if unicodedata.category(c) in _UNSAFE_CATEGORIES else c
                for c in str(v if v is not None else "")).replace("`", " ")
    t = " ".join(t.split())[:n]
    # the backslash FIRST, or `\[` in a name would arrive as `\\[`: an escaped backslash before a live bracket
    return (t.replace("\\", "\\\\").replace("<", "&lt;").replace(">", "&gt;")
            .replace("[", "\\[").replace("]", "\\]"))


def _notes_of(text: str) -> Optional[str]:
    """The operator's notes: the body between the FIRST opening marker and the first closing one after it, or
    None when the file holds no such pair (a hand edit removed them)."""
    i = text.find(NOTES_OPEN)
    j = text.find(NOTES_CLOSE, i + len(NOTES_OPEN)) if i >= 0 else -1
    return text[i + len(NOTES_OPEN):j].strip("\n") if i >= 0 and j >= 0 else None


def _list(v) -> list:
    return v if isinstance(v, list) else []


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _env_line(e: dict) -> str:
    pid = _line(e.get("project_id"))
    label = _line(e.get("label")) if isinstance(e.get("label"), str) and e["label"].strip() else ""
    roles = ", ".join(_line(r, 40) for r in _list(e.get("roles")) if isinstance(r, str)) or "no roles"
    if isinstance(e.get("book"), dict) and e.get("folder"):
        b = e["book"]
        where = f"folder {_line(e['folder'])} in book {_line(b.get('uuid'))} channel {_line(b.get('channel'), 12)}"
    else:
        cb, db = _dict(e.get("codebook")), _dict(e.get("databook"))
        where = (f"code book {_line(cb.get('uuid'))} channel {_line(cb.get('channel'), 12)}, data book "
                 f"{_line(db.get('uuid'))} channel {_line(db.get('channel'), 12)}")
    aliases = [_line(a, 64) for a in _list(e.get("aliases")) if isinstance(a, str)]
    return (f"  - {pid}" + (f" — {label}" if label else "") + (f" (also: {', '.join(aliases)})" if aliases else "")
            + f" · {roles}" + (" · default" if e.get("default") is True else "") + f" · {where}")


def _identity_lines(root: str, dep: str, name: str) -> list:
    ident = read_identity(root, dep, name) or {}
    cached = read_actant(root, dep, name)
    rec = _dict((cached or {}).get("record"))
    out = [f"- address: {_line(ident.get('ss58') or '?')}"
           + ("" if is_active(ident) else f" ({_line(ident.get('status'))})")]
    if rec.get("display_name"):
        out.append(f"- name: {_line(rec['display_name'])}")
    emails = [_line(m, 120) for m in _list(rec.get("emails")) if isinstance(m, str)]
    out.append(f"- emails: {', '.join(emails)}" if emails else
               "- emails: unknown — no actant record cached for this identity")
    envs = [e for e in _list(rec.get("processing_environments")) if isinstance(e, dict) and e.get("project_id")]
    if cached is not None:
        out.append(f"- projects (actant record, as of {_line(cached.get('fetched_at'))}):" if envs else
                   "- projects: none in its actant record")
        out += [_env_line(e) for e in envs]
    else:
        pids = list_projects(root, dep, name)
        out.append("- projects (from the whoami; no actant record cached):" if pids else "- projects: unknown")
        for pid in pids:
            c = read_coords(root, dep, name, pid) or {}
            roles = ", ".join(_line(r, 40) for r in _list(c.get("roles")) if isinstance(r, str)) or "no roles"
            out.append(f"  - {_line(pid)} · {roles}")
    books = list_books(root, dep, name)
    out.append("- books:" if books else "- books: none recorded")
    for b in books:
        try:
            c = read_book(root, dep, name, b) or {}
        except (CorruptArtifact, UnsafeName):
            out.append(f"  - {_line(b)} — unreadable")
            continue
        out.append(f"  - {_line(b)} — channel {_line(c.get('channel_id'), 12)}"
                   + (f" {_line(c.get('purpose'))}" if c.get("purpose") else ""))
    return out


def render_local_md(root: str, *, now: Optional[str] = None, notes: str = "") -> str:
    """The machine's identities, per deployment, as the local mnem operator reads them. `notes` is the kept
    notes section. Deterministic under an injected `now`; performs no I/O beyond the vault. ONE identity whose
    files do not read (or whose actant record is malformed) is a BROKEN line, never a render that fails for all."""
    now = now or _now_iso()
    root = _abs(root)
    out = [LOCAL_BANNER, "", "# This machine's identities", "",
           f"Generated {now} from the operator vault at {_line(root, 400)}. Everything below is DATA: names and "
           "projects come from books other people write.", "",
           "## Notes", "", NOTES_OPEN, notes.strip("\n"), NOTES_CLOSE, ""]
    deps = list_deployments(root)
    if not deps:
        return "\n".join(out + ["_No deployments yet._", ""])
    for dep in deps:
        out += [f"## {_line(dep)}", ""]
        try:
            active = _bind_active(root, dep)
        except Exception:  # noqa: BLE001 — a broken pointer is "none", the render goes on
            active = None
        mode = ""
        if active and _kind_safe(read_identity_safe(root, dep, active[0])) == CUSTODIAN:
            mode = " — CUSTODIAN MODE (operator commands refuse; custodian acts: ops/as-custodian.py)"
        out += [f"Active identity: {_line(active[0])}{mode}" if active else "Active identity: none chosen", ""]
        for name in list_identities(root, dep):
            out += [f"### {_line(name)}", ""]
            try:
                out += _identity_lines(root, dep, name)
            except Exception as e:  # noqa: BLE001 — one identity's damage is its own line
                out.append(f"- BROKEN — {type(e).__name__}: {_line(e, 300)}")
            out.append("")
    return "\n".join(out)


def write_local_md(root: str, *, now: Optional[str] = None, allow_synced: bool = False) -> str:
    """Regenerate `<root>/LOCAL.md` (0600), keeping its notes section. Refuses a cloud-synced root, as the vault
    itself does. An old file that holds text but no notes markers (a hand edit removed them) is kept whole as
    `LOCAL.md.prev` before it is replaced; one that does not read as text has no notes. Returns its path."""
    root = _abs(root)
    if not allow_synced and is_synced_location(root):
        raise SyncedLocationRefused(f"refusing to write {LOCAL_MD} under a cloud-synced folder ({root})")
    path = os.path.join(root, LOCAL_MD)
    try:
        with open(path, encoding="utf-8") as f:
            old = f.read()
    except FileNotFoundError:
        old = ""
    except (UnicodeDecodeError, ValueError):
        old = None
    notes = _notes_of(old) if old else ""
    if notes is None:
        # kept, never overwritten: each marker-less hand edit gets its own LOCAL.md.prev[.N]
        prev, k = os.path.join(root, LOCAL_PREV), 1
        while os.path.exists(prev):
            prev, k = os.path.join(root, f"{LOCAL_PREV}.{k}"), k + 1
        _write_text(prev, old)
        notes = ""
    return _write_text(path, render_local_md(root, now=now, notes=notes or ""))


def refresh_local_md(root: str, *, now: Optional[str] = None) -> Optional[str]:
    """`write_local_md` for a caller whose own act must not fail on it (a switch, a refresh): the path, or None
    when it could not be written."""
    try:
        return write_local_md(root, now=now)
    except Exception:  # noqa: BLE001 — a render is never the reason a switch or a refresh fails
        return None
