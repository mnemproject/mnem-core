"""The ops layer's ONE door into the operator vault.

Every operator-side script resolves its identity through `bind(args)` here and NOWHERE else. That is the
point of the module: the proto-vault's defining failure was that each script worked out "the deployment's
key / keyring / whoami" on its own, which only has an answer when a deployment holds exactly ONE identity.
It does not. So the narrowing lives in `content.operator_vault.choose()` (the model, which never prompts)
and this module turns its refusals into CLEAN CLI errors — exit 2, the option list, the flag that resolves
it. A script handed only a deployment that holds two identities REFUSES; it never picks.

THE MACHINE'S ACTIVE IDENTITY. When no `--identity` is passed, `bind` follows the deployment's
`active-identity.json` (`<vault>/deployments/<dep>/active-identity.json`, keyed by ADDRESS — the same file the
Reading Room's switcher writes). That is a choice the person made, so it is not a guess: mnem operator always
runs as it, `ops/identity.py use <deployment> <identity>` changes it, and so does overwriting the file. An
explicit `--identity` always wins for that one command. A file naming an address this vault does not hold is a
refusal naming the file — never a fallback to another seat.

A WORKSPACE OR KEYFILE ALREADY NAMES A SEAT. A script handed `DEP=<workspace>` or `--keyfile` is acting for
the address in that file, whatever the machine's active identity is. Such a caller passes `seat=<that ss58>`
(`seat_of_keyfile`): `bind` then binds the vault identity with exactly that address and never reads the
active file, and an `--identity` naming a different seat is refused. Mixing one seat's keys with another
seat's vault record is how one identity's packet lands in another's state.

WHAT IT ADDS TO EVERY SCRIPT

    --vault <path>        the operator vault root ($MNEM_OPERATOR_VAULT, default ~/.mnem-vault).
                          NOT $MNEM_VAULT — that is the KEY vault (content/vault.py), a different tree.
    --deployment <name>   which custodian domain (level 1)
    --identity <who>      which identity under it (level 2) — dir name, label, ss58, or address prefix

PRECEDENCE. An explicit flag or env var always beats the vault: these scripts had a CLI surface before the
vault existed and it still works verbatim. The vault fills what was not passed (`env_from_context`,
`fill`), so the vault is the DEFAULT source of truth without ever silently overriding something the
operator typed.

EXIT CODES. 2 for every refusal raised here — the same code argparse uses for "you did not give me enough
to act", which is exactly what an `AmbiguousChoice` is. The message always names the flag that ends the
ambiguity, because a refusal an operator cannot act on is just a crash with better manners.
"""
from __future__ import annotations

import argparse
import os
import sys

from mnem_core import operator_vault as ov

#: Every refusal in this module exits with this. Same code argparse uses for a usage error.
EXIT_REFUSED = 2


def _abs(path: str) -> str:
    return os.path.abspath(os.path.expanduser(os.path.expandvars(str(path))))


def add_vault_args(ap: argparse.ArgumentParser, *, group_title: str = "operator vault"):
    """Add `--vault/--deployment/--identity` to a parser. Idempotent-safe per parser."""
    g = ap.add_argument_group(group_title)
    g.add_argument("--vault", default=None, metavar="PATH",
                   help=f"the operator vault root (default ${ov.VAULT_ENV} or {ov.DEFAULT_VAULT}). "
                        f"NOT $MNEM_VAULT — that names the separate key-custody vault.")
    g.add_argument("--deployment", default=None, metavar="NAME",
                   help="which deployment (custodian domain) in the vault to act on")
    g.add_argument("--identity", default=None, metavar="WHO",
                   help="which identity under that deployment to act AS — dir name, label, full ss58 or "
                        "address prefix. Default: the machine's active identity for the deployment "
                        "(ops/identity.py show); nothing here ever guesses which seat you meant.")
    return ap


def resolve_root(args) -> str:
    """The vault root for this invocation: `--vault`, else `$MNEM_OPERATOR_VAULT`, else `~/.mnem-vault`."""
    explicit = getattr(args, "vault", None)
    return _abs(explicit) if explicit else ov.vault_root()


class Refusal(SystemExit):
    """A refusal that carries its SENTENCE as well as its exit code.

    `SystemExit(2)` is right for a terminal — the shell reads the code and the human reads stderr — and
    WRONG for an in-process caller, which sees `str(e) == "2"`. The Reading Room imports these ops modules
    and calls them directly, so a backup-confirmation refusal reached the operator as the single character
    `2` while its actual sentence went to the server's log. Subclassing keeps both contracts:
    `.code` stays the integer the CLI exits with, and `str(...)` is the sentence any caller can surface."""

    def __init__(self, message: str, code: int = EXIT_REFUSED):
        super().__init__(code)
        self.message = str(message)

    def __str__(self) -> str:
        return self.message


def refuse(message: str):
    """Print a refusal to stderr and exit 2 — carrying the message on the exception too, so a caller that
    imports this module (rather than running it) can show the operator the reason. Never returns."""
    print(message, file=sys.stderr)
    raise Refusal(message)


_PLURAL = {"identity": "identities", "deployment": "deployments", "project": "projects", "book": "books"}


def _ambiguity_message(root: str, e: ov.AmbiguousChoice, *, follow_active: bool = True) -> str:
    plural = _PLURAL.get(e.level, f"{e.level}s")
    what = "this deployment holds" if e.level == "identity" else f"the vault at {root} holds"
    also = (" or choose this machine's identity with `ops/identity.py use <deployment> <identity>`"
            if e.level == "identity" and follow_active else "")
    return (f"{what} {len(e.options)} {plural}: " + ", ".join(str(o) for o in e.options)
            + f"\n  — name one with --{e.level} <{e.level}>{also}. (Refusing to pick: acting as the wrong "
              f"identity signs, writes and reads as somebody you did not mean to be.)")


#: A DEP workspace minted by `ops/join-request.py` holds THIS instead of keys (identity plan I2): which vault
#: identity it belongs to. Nothing in it is secret; the keys are only in the vault (and the key-custody copy).
SEAT_NAME = "seat.json"


def write_workspace_seat(dep: str, *, deployment: str, identity: str, address: str, root: str) -> str:
    """Record which vault identity a DEP workspace belongs to (0600, atomic). Returns its path."""
    import json
    path = os.path.join(_abs(dep), SEAT_NAME)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"deployment": deployment, "identity": identity, "address": address, "vault": _abs(root)}, f,
                  indent=2)
    os.replace(tmp, path)
    return path


def read_workspace_seat(dep) -> "dict | None":
    """The workspace's seat pointer, or None when it has none (a legacy workspace, or nothing minted)."""
    if not dep:
        return None
    import json
    try:
        with open(os.path.join(_abs(dep), SEAT_NAME), encoding="utf-8") as f:
            seat = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        refuse(f"{os.path.join(_abs(dep), SEAT_NAME)} is unreadable; repair or remove it")
    if not isinstance(seat, dict) or not all(isinstance(seat.get(k), str) and seat.get(k)
                                             for k in ("deployment", "identity", "address", "vault")):
        refuse(f"{os.path.join(_abs(dep), SEAT_NAME)} is not a seat record")
    if not os.path.isabs(seat["vault"]) or not os.path.isdir(os.path.join(seat["vault"], "deployments")):
        refuse(f"{os.path.join(_abs(dep), SEAT_NAME)} names {seat['vault']!r}, which is not an operator vault")
    try:
        ov.identity_dir(seat["vault"], seat["deployment"], seat["identity"])   # safe-name checks on both parts
    except ov.UnsafeName as e:
        refuse(f"{os.path.join(_abs(dep), SEAT_NAME)} names an unusable identity: {e}")
    return seat


def check_seat_vault(dep, root: str) -> None:
    """A workspace whose seat lives in ANOTHER operator vault refuses: binding the current vault instead would
    skip the backup gate and record state in a vault that does not hold the keys being signed with.

    Compared by REAL path: a vault reached through a symlink on one run and by its own path on the next is the
    same vault, and refusing it would strand the workspace for no reason."""
    seat = read_workspace_seat(dep)
    if seat is not None and os.path.realpath(_abs(seat["vault"])) != os.path.realpath(_abs(root)):
        refuse(f"the workspace {dep} belongs to the operator vault at {seat['vault']}, and this run uses {_abs(root)}"
               f" — pass --vault {seat['vault']} (or set ${ov.VAULT_ENV}) to act for it")


def workspace_join_keys(dep) -> "dict | None":
    """The join keys of the identity a DEP workspace is for, or None when nothing is minted there.

    A LEGACY workspace (`<dep>/join-keys.json`, every mint before I2 and the Reading Room until I3) is read as
    it was. A workspace with a SEAT reads the keys from the vault identity it names, and the keys must be that
    seat's address: a vault entry that has since been replaced with another seat's keys refuses."""
    if not dep:
        return None
    import json
    legacy = os.path.join(_abs(dep), "join-keys.json")
    seat = read_workspace_seat(dep)
    if os.path.exists(legacy):
        with open(legacy, encoding="utf-8") as f:
            keys = json.load(f)
        if seat is not None and str(keys.get("sr25519_address") or "") != seat["address"]:
            refuse(f"the workspace {dep} holds join-keys.json for {keys.get('sr25519_address')} and a seat for "
                   f"{seat['address']}; refusing to guess which identity it is")
        return keys
    if seat is None:
        return None
    keys = ov.read_join_keys(seat["vault"], seat["deployment"], seat["identity"])
    if not keys:
        refuse(f"the workspace {dep} belongs to {seat['deployment']}/{seat['identity']}, and the vault at "
               f"{seat['vault']} holds no keys for it")
    if str(keys.get("sr25519_address") or "") != seat["address"]:
        refuse(f"the vault keys for {seat['deployment']}/{seat['identity']} are not {seat['address']}'s (the "
               f"workspace {dep} names that seat); refusing to act with another seat's keys")
    return keys


def seat_of_keyfile(path) -> "str | None":
    """The ss58 a `join-keys.json` (a DEP workspace's, or a `--keyfile`) is for — its `sr25519_address` and
    NOTHING else is read out of it. A DEP workspace with a seat pointer answers with the seat's address.
    None when nothing names an address."""
    if not path:
        return None
    p = _abs(path)
    if os.path.isdir(p):
        if not os.path.exists(os.path.join(p, "join-keys.json")) and os.path.exists(os.path.join(p, SEAT_NAME)):
            return (read_workspace_seat(p) or {}).get("address") or None
        p = os.path.join(p, "join-keys.json")
    try:
        import json
        with open(p, encoding="utf-8") as f:
            addr = (json.load(f) or {}).get("sr25519_address")
    except (OSError, ValueError, AttributeError):
        return None
    return str(addr).strip() or None if addr else None


def _bind_seat(root: str, deployment, identity, seat: str, seat_source: str):
    """Bind the identity a workspace/keyfile names (see the module note). Never reads the active file."""
    if identity is not None:
        ctx = ov.choose(root, deployment, identity)
        if ctx.ss58 != seat:                       # an identity with NO recorded address cannot be shown to match
            refuse(f"--identity {identity} is {ctx.ss58 or 'an identity with no recorded address'}, but "
                   f"{seat_source} is {seat}'s — refusing to act with one seat's keys over another seat's vault "
                   f"record. Drop one of them.")
        return ctx
    if deployment is None:
        deps = ov.list_deployments(root)
        if len(deps) != 1:
            return ov.choose(root, None, None)        # raises the deployment-level refusal, with the options
        deployment = deps[0]
    elif deployment not in ov.list_deployments(root):
        return ov.choose(root, deployment, None)      # raises UnknownChoice naming what exists
    try:
        name = ov.identity_for_address(root, deployment, seat)
    except ov.UnknownChoice:
        refuse(f"{seat_source} is {seat}'s, and the vault at {root} holds no identity with that address on "
               f"{deployment!r} — refusing to bind another seat to it. Name the seat with --identity, or record "
               f"this one in the vault (ops/join-request.py / ops/register-join.py).")
    return ov.choose(root, deployment, name)


def bind(args, *, required: bool = True, seat: "str | None" = None, seat_source: str = "the keyfile",
         follow_active: bool = True, kind: str = ov.OPERATOR):
    """Narrow (`--deployment`, `--identity`) to a bound `OperatorContext`, or exit 2 with a usable message.

    `required=False` returns None when the vault is EMPTY and neither flag was passed — the legacy-flag
    path (`--dep`, `--keyfile`) still works for an operator who has not built a vault yet. Passing either
    flag makes the vault authoritative: a bad name is then a refusal, never a silent fallback.

    With no `--identity`, the deployment's `active-identity.json` decides (`ov.choose(follow_active=True)`);
    a file that names no seat of this vault is `ActiveIdentityRefused`, shown verbatim (it names the file).

    `seat=<ss58>` is for a caller whose own inputs (a DEP workspace, a `--keyfile`) already name a seat: it
    binds exactly that address and ignores the active file (`_bind_seat`). Such a caller passes
    `follow_active=False` as well, so a workspace whose keyfile names NO address still refuses between
    several identities rather than falling through to the active one.

    `kind` is the kind of identity the act needs — `operator` for every operator script (the default), so
    CUSTODIAN MODE (the active identity is the deployment's custodian) makes them refuse instead of acting as
    the custodian; `ops/as-custodian.py` passes `custodian`."""
    root = resolve_root(args)
    deployment = getattr(args, "deployment", None)
    identity = getattr(args, "identity", None)
    if not required and deployment is None and identity is None and not ov.list_deployments(root):
        return None
    try:
        if kind == ov.OPERATOR and os.environ.get(CUSTODIAN_RUN_MARKER):
            refuse("this process runs inside a custodian run (ops/as-custodian.py) — an operator command never runs "
                   "there, so it cannot sign with the custodian's seed while naming an operator")
        if seat:
            ctx = _bind_seat(root, deployment, identity, seat, seat_source)
            if not ov.acts_as(ctx.identity_json, kind):     # an agent serves an operator act
                refuse(f"{seat_source} is {seat}'s, recorded as the {ov.identity_kind(ctx.identity_json)} — this act "
                       f"needs {'an operator' if kind == ov.OPERATOR else 'the custodian'}"
                       + (" (a machine identity acts only through the room that minted it)"
                          if ov.is_machine(ctx.identity_json) else ""))
            return ctx
        return ov.choose(root, deployment, identity, follow_active=follow_active, kind=kind)
    except ov.AmbiguousChoice as e:
        refuse(_ambiguity_message(root, e, follow_active=follow_active and not seat))
    except ov.NothingToChooseFrom as e:
        refuse(f"{e}\n  (vault root: {root})")
    except (ov.UnknownChoice, ov.ActiveIdentityRefused, ov.KindRefused) as e:
        refuse(str(e))
    except ov.CorruptArtifact as e:
        refuse(f"the vault is unreadable: {e}")
    except ov.UnsafeName as e:
        refuse(f"the vault holds an unusable name: {e}")
    except ov.VaultError as e:                      # any other model refusal, still exit 2 not a traceback
        refuse(str(e))


def ensure_identity(root: str, deployment: str, *, label: str, ss58: str, **kw) -> str:
    """`init_identity` with the model's refusals turned into exit-2 messages (used by the minting flows)."""
    try:
        return ov.init_identity(root, deployment, label=label, ss58=ss58, **kw)
    except (ov.VaultError, ValueError) as e:
        refuse(f"cannot record this identity in the vault at {root}: {e}")


# ---- projections a script needs (pure — unit-tested without a vault on disk) ------------------------

def fill(value, fallback):
    """`value` if it is set, else `fallback`. The precedence rule in one place: an explicit flag/env wins,
    the vault fills the gap."""
    return value if (value not in (None, "")) else fallback


def request_book_coords(ctx) -> tuple:
    """`(request_book_uuid, request_channel)` for the chosen identity's CUSTODIAN — from
    `deployment.json`'s `custodian{}` block (the projection `refresh` maintains), falling back to any book
    in the identity's `books/` marked `purpose: "request"`. `(None, None)` when unknown."""
    cust = (getattr(ctx, "deployment_json", None) or {}).get("custodian") or {}
    book = cust.get("request_book")
    chan = cust.get("request_channel")
    if book:
        return book, (int(chan) if chan is not None else None)
    for uuid in ctx.books():
        try:
            coords = ctx.book(uuid) or {}
        except ov.VaultError:
            continue
        if str(coords.get("purpose") or "").startswith("request"):
            ch = coords.get("channel_id")
            return uuid, (int(ch) if ch is not None else None)
    return None, None


def principal_book(ctx) -> "str | None":
    """The bound identity's OWN principal book uuid (where its replies and grants land)."""
    uuid, _channel = ov.principal_book_coords(ctx)
    return uuid


def endpoints(ctx) -> dict:
    """The deployment's endpoint projection, normalised to the names the ops scripts use:
    `{index, media, rpc, relay_url, genesis}`. Missing keys are simply absent."""
    dj = getattr(ctx, "deployment_json", None) or {}
    out = {}
    for k in ("index", "media", "rpc", "relay_url", "genesis"):
        if dj.get(k):
            out[k] = dj[k]
    return out


#: vault → env mapping for the kilai/relay wiring (`bootstrap.kilai.build_stacks`'s contract). `MNEM_CLOUD_STORE_REF`
#: takes the MEDIA gateway in the remote-actant path, which is what an operator acting from the vault always is.
def _refuse_chain_name_override(ctx, base_env: dict) -> None:
    """A run bound to a vault deployment refuses an `MNEM_CHAIN_NAME` naming another archive: that override
    outranks the vault in `content.permalink.chain_name_for`, so it would mint the wrong `<name>.local`."""
    from mnem_core.permalink import ArchiveNameConflict, check_chain_name_override  # noqa: PLC0415
    try:
        check_chain_name_override(ctx.deployment, base_env)
    except ArchiveNameConflict as e:
        refuse(str(e))


def env_from_context(ctx, base_env: dict) -> dict:
    """A copy of `base_env` with the vault's values filled in WHERE THE ENV IS UNSET.

    Pure and dict-in/dict-out so the mapping is testable without a process env. The env wins deliberately:
    an operator who exported `MNEM_INDEX_URL` to point at a second index means it.

    OPERATORS ONLY: a custodian identity holds no seed on disk and its acts go through `custodian_env`, so a
    custodian context refuses here rather than produce an operator env with the custodian's endpoints."""
    if not ov.acts_as(ctx.identity_json, ov.OPERATOR):     # an operator, or an agent doing an operator's acts
        refuse(f"{ctx.identity} is the custodian; operator tooling does not run as it (custodian acts: "
               f"ops/as-custodian.py)")
    if base_env.get(CUSTODIAN_RUN_MARKER):
        refuse("this environment is a custodian run's (ops/as-custodian.py); an operator env is never built on it")
    _refuse_chain_name_override(ctx, base_env)
    exported = (base_env.get("MNEM_DEPLOYMENT") or "").strip()
    if exported and exported != ctx.deployment:
        # the one value the env does NOT win on: it names the archive (the `<name>.local` permalink host), and
        # a stale export would name another one
        refuse(f"the environment sets MNEM_DEPLOYMENT={exported!r}, but the bound identity is under "
               f"{ctx.deployment!r} (the vault's name for the archive). Unset it, or bind the deployment it names.")
    env = dict(base_env)
    eps = endpoints(ctx)
    joink = ctx.join_keys() or {}
    candidates = {
        "MNEM_OPERATOR_MNEMONIC": joink.get("sr25519_mnemonic"),
        "MNEM_RELAY_TOKEN": ctx.relay_token(),
        "MNEM_KEYRING_PATH": ctx.keyring_path if os.path.exists(ctx.keyring_path) else None,
        "MNEM_INDEX_URL": eps.get("index"),
        "MNEM_CLOUD_STORE_REF": eps.get("media"),
        "MNEM_RELAY_URL": eps.get("relay_url"),
        "MNEM_DEPLOYMENT": ctx.deployment,       # the archive's name → bootstrap.plan.default_config's vault step
    }
    for k, v in candidates.items():
        if v and not env.get(k):
            env[k] = str(v)
    return env


def read_secret(name: str, project: str) -> str:
    """A Secret Manager secret's latest value, IN PROCESS, through the operator's own gcloud login. Never
    printed, never logged, never in an error message (a failure names the secret and the exit code only)."""
    import subprocess  # noqa: PLC0415
    out = subprocess.run(["gcloud", "secrets", "versions", "access", "latest", "--secret", name,
                          "--project", project], capture_output=True, text=True)
    if out.returncode != 0:
        refuse(f"could not read the secret {name!r} in project {project!r} (gcloud exit {out.returncode}); is "
               f"gcloud signed in as an account allowed to read it?")
    value = out.stdout.strip()
    if not value:
        refuse(f"the secret {name!r} in project {project!r} is empty")
    return value


def _address_of(mnemonic: str) -> str:
    from substrateinterface import Keypair  # noqa: PLC0415 — the chain client lives in the service venvs
    try:
        return Keypair.create_from_mnemonic(mnemonic, ss58_format=42).ss58_address
    except Exception:  # noqa: BLE001 — never echo the reason, which may quote the input
        refuse("the secret named for this seed does not hold a valid mnemonic")


def _same_account(a: str, b: str) -> bool:
    """By PUBLIC KEY: one key has a different ss58 string under every network prefix."""
    from scalecodec.utils.ss58 import ss58_decode  # noqa: PLC0415
    try:
        return ss58_decode(a) == ss58_decode(b)
    except Exception:  # noqa: BLE001
        return False


#: The variables a custodian run sets. The caller's environment may not carry any of them already: a stale
#: export (an operator's seed, another tenant's inventory) would otherwise sign or write with the wrong one.
CUSTODIAN_ENV_KEYS = ("MNEM_OPERATOR_MNEMONIC", "MNEM_RPC", "MNEM_KEYRING_PATH", "MNEM_INVENTORY_BOOK",
                      "MNEM_INVENTORY_BOOK_UUID", "MNEM_INVENTORY_CHANNEL", "MNEM_INDEX_DB", "MNEM_CLOUD_STORE_REF",
                      "MNEM_INDEX_URL", "MNEM_SHARED_INDEX_URL", "MNEM_STORE_DIR", "MNEM_RELAY_URL",
                      "MNEM_RELAY_TOKEN")

#: Set (to the custodian's address) in every custodian run's environment. Every operator bind and the operator
#: env refuse when it is present: an operator script launched inside a custodian run would otherwise inherit
#: the custodian's seed and keyring and sign as the custodian while naming an operator.
CUSTODIAN_RUN_MARKER = "MNEM_CUSTODIAN_RUN"


def custodian_env(ctx, base_env: dict, *, sudo: bool = False, secret_reader=None) -> dict:
    """The environment a custodian ops script expects (`ops/seed-whoami.py` `build_stack_from_env`,
    `ops/propagate-custodian-config.py`), built from a bound CUSTODIAN identity:

      MNEM_OPERATOR_MNEMONIC     the custodian seed (or, with `sudo=True`, the sudo seed), read in process
      MNEM_RPC                   deployment.json `rpc`
      MNEM_KEYRING_PATH          this identity's own keys/content-keyring.json
      MNEM_INVENTORY_BOOK, MNEM_INVENTORY_BOOK_UUID, MNEM_INVENTORY_CHANNEL   the block's inventory (both names:
                                 the ops scripts read the first, the custodian's tooling the second)
      MNEM_INDEX_DB              this identity's state/index.db
      MNEM_CLOUD_STORE_REF       the block's store_ref, else deployment.json `media`
      MNEM_INDEX_URL             deployment.json `index`
      MNEM_SHARED_INDEX_URL      the block's `shared_index_url`, only when recorded (else no write-through push)
      MNEM_DEPLOYMENT            the vault's deployment folder name: the archive's provisioned name, which
                                 `bootstrap.plan.default_config` reads for the `<name>.local` permalink host
      MNEM_CUSTODIAN_RUN         the custodian's address: the marker every operator bind refuses

    REFUSES, before any secret is read, when the caller's env already carries one of these, when the keyring
    is missing, or when the deployment has no RPC. After reading, the seed must derive to the identity's
    address (or the recorded sudo address): a secret NAME pointing at the wrong key — one deployment's names are
    inverted — is caught here, never at the first wrong signature."""
    try:
        block = ov.custodian_block(ctx.identity_json)
    except ov.VaultError as e:
        refuse(f"the custodian identity's record is not usable: {e}")
    clash = [k for k in CUSTODIAN_ENV_KEYS + (CUSTODIAN_RUN_MARKER,) if base_env.get(k)]
    if clash:
        refuse(f"the environment already sets {', '.join(clash)}; a custodian run builds these from the custodian "
               f"identity and will not mix them with an export. Unset them and re-run.")
    _refuse_chain_name_override(ctx, base_env)
    exported = (base_env.get("MNEM_DEPLOYMENT") or "").strip()
    if exported and exported != ctx.deployment:
        refuse(f"the environment sets MNEM_DEPLOYMENT={exported!r}, but this custodian run is for {ctx.deployment!r} "
               f"(the vault's name for the archive). Unset it, or bind the deployment it names.")
    if not os.path.exists(ctx.keyring_path):
        refuse(f"the custodian identity has no keyring at {ctx.keyring_path} — place the custodian's keyring there "
               f"(the inventory key and the operators' principal-book keys) before running custodian acts")
    dep = ctx.deployment_json or {}
    if not dep.get("rpc"):
        refuse(f"deployment.json for {ctx.deployment!r} records no rpc; a custodian run signs over the node")
    if sudo and not block.get("sudo_seed_secret"):
        refuse("this custodian identity records no sudo seed (the custodian and sudo are one key here)")
    name = block["sudo_seed_secret"] if sudo else block["seed_secret"]
    expect = block["sudo_address"] if sudo else ctx.ss58
    seed = (secret_reader or read_secret)(name, block["secret_project"])
    if not _same_account(_address_of(seed), expect):
        refuse(f"the secret {name!r} does not hold the {'sudo' if sudo else 'custodian'} key {expect} — refusing to "
               f"sign with it. Check which secret holds which key (on some deployments `custodian-key` is the SUDO seed).")
    env = dict(base_env)
    env.update({
        "MNEM_OPERATOR_MNEMONIC": seed,
        "MNEM_RPC": str(dep["rpc"]),
        "MNEM_KEYRING_PATH": ctx.keyring_path,
        "MNEM_INVENTORY_BOOK": block["inventory"]["book_uuid"],
        "MNEM_INVENTORY_BOOK_UUID": block["inventory"]["book_uuid"],
        "MNEM_INVENTORY_CHANNEL": str(block["inventory"]["channel"]),
        "MNEM_INDEX_DB": os.path.join(ov.state_dir(ctx.root, ctx.deployment, ctx.identity), "index.db"),
        "MNEM_DEPLOYMENT": ctx.deployment,
        CUSTODIAN_RUN_MARKER: expect,
    })
    if block.get("shared_index_url"):
        # the master-index write-through (`content.index_sync.pusher_from_env`): off unless the block names it
        env["MNEM_SHARED_INDEX_URL"] = block["shared_index_url"]
    store = block.get("store_ref") or dep.get("media")
    if store:
        env["MNEM_CLOUD_STORE_REF"] = str(store)
    if dep.get("index"):
        env["MNEM_INDEX_URL"] = str(dep["index"])
    return env


def describe(ctx) -> str:
    """One line naming what a script bound to, printed before it acts. An operator must never have to
    guess which seat a command ran as."""
    how = getattr(ctx, "bound_by", "") or ""
    return (f"# vault: {ctx.deployment} / {ctx.identity}"
            + (f" ({ctx.ss58})" if ctx.ss58 else "")
            + (" — the machine's active identity" if how.startswith("active-file:") else "")
            + f"  [{ctx.root}]")


def cursor_path(ctx, name: str = "correspondence-cursor.json") -> str:
    """A `state/` breadcrumb path inside the bound identity — the home for the correspondence cursor."""
    return os.path.join(ov.state_dir(ctx.root, ctx.deployment, ctx.identity), name)
