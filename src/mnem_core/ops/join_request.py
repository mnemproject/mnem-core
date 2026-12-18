#!/usr/bin/env python3
"""Create a JOIN REQUEST package (Packet 1) — run this FIRST when joining an archive someone else runs.

Joining is a TWO-PACKAGE handshake and nothing more: you generate YOUR package here and hand it to the
operator who runs the archive; they grant you access on-chain and send back THEIR package (Packet 2), which
you register (Workflow 1b step 2). This mints your own identity so the host has everything they need in one
shot — a fresh **sr25519 keypair** (your on-chain identity, for actant/listener grants + signing) and an
**X25519 enc_key** (so the host can seal the content key to you) — stores the SECRETS vault-FIRST in the
key vault (`<$MNEM_VAULT|~/mnem>/joiner/<name>/<name>-join-keys.json`, MANDATORY — a vault failure aborts
the mint) plus a working copy in the deployment workspace at 0600, and prints a clean markdown package to
copy to the host.

ONE IDENTITY, SEVERAL ARCHIVES: `--same-key-as <deployment>/<identity>` joins with an identity you already hold
in the operator vault instead of minting (the code releaser, whose one publisher key must be the same on every
chain). Nothing is minted and there is no new backup gate: the source must already be backed up off-system,
its keys are checked to hold together, and they are recorded as a seat on the new archive; the packet then
goes out as usual.

  DEP=~/.mnem-archivist/<name>-releaser ops/join-request.py --intake-url <url> --invite <token> --same-key-as \\
      family/sam--5grwvaef

  # 1. mint the identity — this WITHHOLDS the packet behind a backup gate:
  DEP=~/.mnem-archivist/<name> ops/join-request.py --name <name> \
      [--full-name "…" --email "…" --role "…" --org "…"]
  # 2. back join-keys.json up off-system, THEN release the packet:
  DEP=~/.mnem-archivist/<name> ops/join-request.py --name <name> --confirm-backup "1Password / offline USB"

THE BACKUP GATE: the SECRETS in join-keys.json (your seed signs as you; your enc-private decrypts the content
key) are unrecoverable if lost, so the mint step does NOT print the shareable packet — it withholds it until
you confirm you've backed the file up off-system (`--confirm-backup "<where>"`). The confirmation records a
custody ack next to the keys (WHERE + a non-secret fingerprint, never the secret) and then releases the
packet. This makes "back it up before continuing" literal: you cannot get the thing you hand to the host
until the backup is confirmed.

THE OPERATOR VAULT (vault V2). The minted identity is ALSO recorded in the
operator vault — `<$MNEM_OPERATOR_VAULT|~/.mnem-vault>/deployments/<archive>/identities/<label>--<addr8>/`
— which is where every other ops script then resolves it from. Three homes, three jobs, all three written:
the KEY vault is custody (a flat copy, never operated on), the DEP workspace is this flow's scratch, and the
OPERATOR vault is the identity plane the rest of the tooling binds to. `--identity <label>` names the seat
(default `operator`), so a second identity on the SAME archive is a first-class second dir rather than the
`-variant` suffix hack it used to be. The backup gate is recorded BOTH ways: the workspace ack file
(unchanged) and the vault's `identity.json backed_up[]`, which is what `require_backed_up` gates the packet
release on.

THE PQ SEED (post-quantum design PD1/PD2, build plan N1b). A fresh mint is BORN PQ-NATIVE: beside the account words
it mints a SEPARATE 24-word PQ seed, and the identity's encryption keys (the X25519 `enc_key` and the ML-KEM-1024
key) come from that seed alone (`mnem_core.pq_seed`); the account words keep signing. The PQ words are never printed,
logged or put in argv: like the account words they go to the key-custody copy (`…-pq-words.json` beside
`…-join-keys.json`) and to the operator vault (`keys/pq-words.json`, 0600, `operator_vault.write_pq_words`; a legacy
workspace keeps `<dep>/pq-words.json`), and the identity record gets the born-native marker (`pq_native: {since}`).
The backup gate covers both phrases. Packet 1 then carries the PQ-seed hybrid entry and is signed as join_request
1.2.0 (`joinpackets.join_claim_msg_v2`, which binds the hybrid key's hash). A packet for an identity minted PQ-native
is never sent without that entry (fail closed). An identity minted before this (its enc key from the account words)
still sends a 1.1.0 packet [transition].

Run it with a venv that has the content deps + substrate-interface (any service venv from ops/setup.sh,
e.g. services/bootstrap/.venv/bin/python).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

from mnem_core.ops import vault_cli as vcli  # the ONE door into the operator vault
from mnem_core import operator_vault as ov

PENDING_NAME = ".key-backup-pending.json"   # marker: keys minted, backup NOT yet confirmed (gate closed)
ACKS_NAME = "key-backup-acks.json"          # append-only custody acks (WHERE + fingerprint, never secrets)
RECEIPT_NAME = "intake-receipt.json"        # the deposit receipt {intake_url, deployment, uuid, poll_token}
#: A LEGACY workspace's PQ words (no operator vault sink): `<dep>/pq-words.json` (0600), the same file name the vault
#: uses under `keys/`. Never a field of join-keys.json (operator_vault.PQ_WORDS_NAME's rule).
PQ_WORDS_WORKSPACE_NAME = ov.PQ_WORDS_NAME
#: The `enc_derivation` recorded in join-keys.json for an enc key derived from the PQ seed: the PQ-seed hybrid label
#: (`pq_seed.ENC_DERIVATION_PQ_SEED`), whose X25519 half the enc key is. Literal here so this module imports light;
#: tests pin it equal.
ENC_DERIVATION_PQ = "hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1"
#: The backup kinds of a PQ mint: the account seed, the enc key, and the PQ seed it comes from.
PQ_MINT_KINDS = ["sr25519_seed", "x25519_enc_key", ov.PQ_SEED_BACKUP_KIND]


# ---- the URL-first flow (the custodian's public inbox) --------------------------------------------
# The custodian shares ONE thing out-of-band: their public intake URL. Everything else is discovered:
# GET / on the inbox returns the deployment name + genesis hash + ss58 format, so the joiner's tooling
# readies Packet 1 against the SOURCE (the deployment name lands in the signed claim from discovery, not
# typed — no mismatch rejections; the genesis is the verify-the-chain anchor). After the backup gate, the
# packet is POSTed straight to the inbox and the receipt saved; --poll collects Packet 2 when the
# custodian's pipeline (intake → listener → processor → loop) has answered. The markdown packet remains
# the fallback for deployments without an intake.

def _http_json(method: str, url: str, body: "dict | None" = None) -> dict:
    import urllib.request
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — the operator-provided inbox URL
        return json.loads(resp.read())


def discover(intake_url: str, deployment: "str | None" = None) -> dict:
    """Step 1: the inbox's discovery info. One deployment fronted → that one; several → `deployment`
    picks (error lists the options). Returns {deployment, genesis, ss58_format, …}."""
    info = _http_json("GET", intake_url.rstrip("/") + "/")
    deps = info.get("deployments") or {}
    if not deps:
        raise SystemExit(f"{intake_url} advertises no deployments — is it a mnem intake?")
    if deployment is None:
        if len(deps) > 1:
            raise SystemExit(f"this inbox fronts several archives — pick one with --name: {sorted(deps)}")
        deployment = next(iter(deps))
    if deployment not in deps:
        raise SystemExit(f"{intake_url} does not front {deployment!r} (it fronts: {sorted(deps)})")
    return deps[deployment]


def post_packet(dep: str, intake_url: str, disco: dict, *, invite: "str | None" = None,
                project_uuid: "str | None" = None) -> dict:
    """Build + SELF-SIGN the join_request yObj from the minted identity and POST it to the inbox.
    Saves the receipt (uuid + poll_token) into the workspace for --poll. Gate must already be open.
    `invite` rides as `?invite=<token>` — an invite-only intake 403s a bare deposit."""
    from datetime import datetime, timezone
    from urllib.parse import quote

    from mnem_core.joinpackets import build_join_request, sign_join_request
    from substrateinterface import Keypair

    s = _read_secrets(dep)
    kp = Keypair.create_from_mnemonic(s["sr25519_mnemonic"],
                                      ss58_format=int(disco.get("ss58_format", 42)))
    packet = build_join_request(disco["deployment"], kp.ss58_address, s["enc_public_hex"],
                                created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                profile={k: v for k, v in (s.get("profile") or {}).items() if v},
                                project_uuid=project_uuid, enc_keys=packet_enc_keys(dep, s))
    sign_join_request(packet, lambda m: kp.sign(m).hex())
    url = f"{intake_url.rstrip('/')}/join/{disco['deployment']}"
    if invite:
        url += f"?invite={quote(invite, safe='')}"
    out = _http_json("POST", url, packet)
    receipt = {"intake_url": intake_url.rstrip("/"), "deployment": disco["deployment"],
               "genesis": disco.get("genesis", ""), "uuid": out["uuid"], "poll_token": out["poll_token"]}
    # 0600 + atomic: the receipt's poll_token is what collects the answer — and the answer carries the
    # relay_token and the sealed book keys — so it is not a world-readable file either.
    from mnem_core.keyring import atomic_write_text
    atomic_write_text(os.path.join(os.path.expanduser(dep), RECEIPT_NAME), json.dumps(receipt, indent=2))
    return receipt


def poll_inbox(dep: str) -> int:
    """Collect the custodian's answer using the saved receipt. `accepted` saves Packet 2 to
    join-response.json (register it — Workflow 1b step 2) and cross-checks the genesis against discovery;
    pending just says so (poll again later)."""
    path = os.path.join(os.path.expanduser(dep), RECEIPT_NAME)
    if not os.path.exists(path):
        raise SystemExit("no intake receipt — deposit first (run with --intake-url after the backup gate)")
    with open(path, encoding="utf-8") as f:
        r = json.load(f)
    out = _http_json("GET", f"{r['intake_url']}/join/{r['deployment']}/{r['uuid']}?token={r['poll_token']}")
    status, resp = out.get("status"), out.get("response")
    if status == "pending" or resp is None:
        print(f"# still {status or 'pending'} — the custodian's loop hasn't answered yet; poll again later.")
        return 0
    if resp.get("status") == "accepted" and r.get("genesis") and resp.get("genesis") \
            and resp["genesis"] != r["genesis"]:
        raise SystemExit(f"genesis mismatch: discovery said {r['genesis']} but the response says "
                         f"{resp['genesis']} — do NOT register; contact the custodian out-of-band")
    dest = os.path.join(os.path.expanduser(dep), "join-response.json")
    # 0600 + atomic (content.keyring.atomic_write_text), NOT open(dest, "w"): Packet 2 carries the operator's
    # OWN relay_token (a live bearer) and the sealed book keys, and a plain open() under the usual umask 022
    # left it 0644 — world-readable on any shared box. The vault copy (`write_state` below in
    # main) goes through the same writer.
    from mnem_core.keyring import atomic_write_text
    atomic_write_text(dest, json.dumps(resp, indent=2))
    print(f"# {resp.get('status')} — response saved to {dest}"
          + (" → register it (archivist Workflow 1b step 2: set_principal_channel + seed your principal)."
             if resp.get("status") == "accepted" else f" (reason: {resp.get('reason', '—')})"))
    return 0


def _workspace_pq_path(dep: str) -> str:
    return os.path.join(os.path.expanduser(dep), PQ_WORDS_WORKSPACE_NAME)


def _pq_words_file_of(dep: str) -> "str | None":
    """Where the workspace identity's PQ words are: the vault's `keys/pq-words.json` for a seat, else the legacy
    `<dep>/pq-words.json`; None when there are none."""
    seat = vcli.read_workspace_seat(dep)
    if seat is not None:
        path = os.path.join(ov.keys_dir(seat["vault"], seat["deployment"], seat["identity"]), ov.PQ_WORDS_NAME)
        if os.path.exists(path):
            return path
    legacy = _workspace_pq_path(dep)
    return legacy if os.path.exists(legacy) else None


def read_pq_words(dep: str) -> "str | None":
    """The workspace identity's PQ words (the 24-word phrase), or None. From the vault the seat names, else the
    legacy workspace file. For key derivation in process only: never print, log or return them to a page."""
    seat = vcli.read_workspace_seat(dep)
    rec = None
    if seat is not None:
        rec = ov.read_pq_words(seat["vault"], seat["deployment"], seat["identity"])
    if rec is None and os.path.exists(_workspace_pq_path(dep)):
        with open(_workspace_pq_path(dep), encoding="utf-8") as f:
            rec = json.load(f)
    words = (rec or {}).get("pq_mnemonic")
    return " ".join(str(words).split()) if words else None


def is_pq_minted(secrets: dict) -> bool:
    """True when the join keys record their enc key as derived from the PQ seed (a born-native mint). Read from the
    keys' own `enc_derivation`, never from whether PQ words exist (a bound operator identity has PQ words and an
    account-seed enc key)."""
    return (secrets or {}).get("enc_derivation") == ENC_DERIVATION_PQ


def packet_enc_keys(dep: str, secrets: dict) -> "list | None":
    """Packet 1's `enc_keys` for the workspace identity: the ONE PQ-seed hybrid entry (`pq_seed.pq_seed_enc_key_entry`,
    from its PQ words) for a born-native identity, or None for one minted before N1b [transition: a 1.1.0 packet
    for an identity whose enc key comes from its account words; delete once every identity has migrated, design
    post-quantum.md PD2].

    FAIL CLOSED: an identity whose keys say its enc key comes from the PQ seed never sends a packet without the
    entry. Its PQ words missing, or not giving its enc key, refuses here with a plain message (no word, no key)."""
    if not is_pq_minted(secrets):
        return None
    from mnem_core.pq_seed import derive_pq_identity, pq_seed_enc_key_entry
    from substrateinterface import Keypair
    words = read_pq_words(dep)
    if not words:
        vcli.refuse("this identity's enc key comes from its PQ seed, and its PQ words are not in the vault or the "
                    "workspace; refusing to send a join request without its hybrid key")
    entry = None
    try:
        account_public = bytes(Keypair.create_from_mnemonic(str(secrets["sr25519_mnemonic"])).public_key)
        if derive_pq_identity(words).x25519_public.hex() == str(secrets.get("enc_public_hex") or "").lower():
            entry = pq_seed_enc_key_entry(words, account_public=account_public,
                                          enc_key_hex=str(secrets["enc_public_hex"]).lower())
    except Exception:  # noqa: BLE001 — never echo the reason, which may quote the words
        entry = None
    if entry is None:
        vcli.refuse("this identity's PQ words do not give its enc key (or cannot be read as a PQ seed); refusing to "
                    "send a join request without a hybrid key that matches it")
    return [entry]


def render_join_packet(name: str, sr25519_address: str, enc_public_hex: str,
                       profile: dict | None = None, enc_keys: "list | None" = None) -> str:
    """The PUBLIC join-request package (Packet 1) — pure markdown, no secrets. Hand this to the host
    operator; it is everything they need to fund + grant + key you (their side = Workflow 1b 'Granting a
    SECOND operator')."""
    lines = [
        f"# Join request — `{name}`",
        "",
        "I'd like to join this archive. Below is everything you need to grant me access; please send back",
        "your join package (chain RPC + the sealed content key inline + my grants confirmed).",
        "",
        f"- **sr25519 address** (my on-chain identity — grant actant/listener to this): `{sr25519_address}`",
        f"- **X25519 enc_key** (seal the content key to this): `{enc_public_hex}`",
    ]
    for entry in enc_keys or []:
        lines.append(f"- **PQ-seed hybrid key** (`enc_keys[]` entry, scheme `{entry['scheme']}`, derivation "
                     f"`{entry['derivation']}`; seal v2 to this, never v1): `{entry['key']}`")
    if profile:
        shown = {k: v for k, v in profile.items() if v}
        if shown:
            lines.append("- **principal profile** (who's behind these keys): "
                         + ", ".join(f"{k}={v}" for k, v in shown.items()))
    lines += [
        "",
        "_No node / chainspec needed on my end if you expose a hosted RPC. Nothing else to send — this is the",
        "whole handshake from my side._",
        "",
    ]
    return "\n".join(lines)


def generate_join_request(dep: str, name: str, profile: dict | None = None,
                          identity: str | None = None, *, keys_sink=None) -> dict:
    """Mint the joiner's identity and return the public fields (address + enc public key) for the packet.
    Idempotent-safe: refuses to overwrite an existing identity (so a re-run never silently rotates it).

    WHERE THE SECRETS GO. Always the key-custody copy first. Then:
    - with `keys_sink` (the CLI, identity plan I2): `keys_sink(secrets) -> (vault root, identity dir)` writes them
      into the OPERATOR VAULT, and the workspace gets only `seat.json`, naming that identity. No key lands in
      the workspace.
    - without it (module callers that still read the workspace copy, the Reading Room until I3): the legacy
      `<dep>/join-keys.json` (0600).

    THE PQ SEED (design PD1/PD2, build plan N1b). The mint is born PQ-native: a SEPARATE 24-word PQ seed is minted
    beside the account words, and `enc_key` (with the hybrid `enc_keys[]` entry) comes from it, never from the
    account seed. Its words go where the account words go, never to the screen: the key-custody copy
    (`…-pq-words.json`), then `keys_sink(secrets, pq_words=…)` (the vault's `keys/pq-words.json`, and the
    born-native marker on the identity record), or the legacy `<dep>/pq-words.json` (0600). They are NOT returned:
    a caller that shows them to the person (the Reading Room) reads them from where the mint wrote them, as it reads
    the account words. The return value adds the PUBLIC `enc_keys` and the custody copy's path."""
    from mnem_core.pq_seed import derive_pq_identity, pq_seed_enc_key_entry
    try:
        from substrateinterface import Keypair
    except Exception as e:  # noqa: BLE001
        raise SystemExit(
            "substrate-interface is required to mint your sr25519 identity — run ops/setup.sh (installs the "
            "'live' extra) and re-run with that venv, or generate an sr25519 key with your chain node "
            "(`<node> key generate --words 24`) and assemble the packet by hand.") from e

    # the SAME label rule as the operator vault (`vault_label`): --identity, else the profile's full name, else
    # `operator` — so both trees name this seat `<label>--<addr8>` and one is findable from the other
    prof = profile or {}
    label = identity or prof.get("full_name") or prof.get("full-name") or "operator"
    check_label(label)              # before ANYTHING is written: the workspace, the key vault, the operator vault
    os.makedirs(os.path.expanduser(dep), exist_ok=True)
    keyfile = os.path.join(os.path.expanduser(dep), "join-keys.json")
    seatfile = os.path.join(os.path.expanduser(dep), vcli.SEAT_NAME)
    for existing in (keyfile, seatfile):
        if os.path.exists(existing):
            raise SystemExit(f"{existing} already exists — this workspace already has an identity; refusing to "
                             f"mint over it. Use a new DEP workspace for a second identity.")
    from mnem_core.operator_vault import identity_dirname
    from mnem_core.vault import deposit as _vault_deposit, vault_path as _vault_path
    from mnem_core.seed_words import new_mnemonic

    # MINT FIRST, then place. The vault path carries `<label>--<addr8>`, so it cannot be computed before
    # the address exists — and that discriminator is exactly what lets a SECOND operator join the same
    # archive. Keyed by archive name alone (what this did before), the second mint collided with the first
    # and refused, while the operator vault happily kept both under `identities/<label>--<addr8>/`. The two
    # trees now use the same discriminator, so a person reading one can find the other.
    mnemonic = new_mnemonic()               # 24 words (content.seed_words.MNEMONIC_WORDS)
    kp = Keypair.create_from_mnemonic(mnemonic)
    # THE PQ SEED: a separate 24-word phrase, and the WHOLE encryption identity comes from it (PD1): the enc key
    # is DERIVED from the PQ words (so the two phrases together recover the identity), never from the account
    # seed. `pq_seed_enc_key_entry` refuses a PQ seed that is the account's own (compared by key).
    pq_words = new_mnemonic()
    pq_ident = derive_pq_identity(pq_words)
    enc_priv, enc_pub = pq_ident.x25519_private, pq_ident.x25519_public
    entry = pq_seed_enc_key_entry(pq_words, account_public=bytes(kp.public_key), enc_key_hex=enc_pub.hex())
    del pq_ident

    ident = identity_dirname(label, kp.ss58_address)
    vpath = _vault_path(who="joiner", deployment=name, purpose="join-keys", ext="json", identity=ident)
    pq_vpath = _vault_path(who="joiner", deployment=name, purpose="pq-words", ext="json", identity=ident)
    for existing in (vpath, pq_vpath):
        if os.path.exists(existing):
            raise SystemExit(f"{existing} already exists — this exact identity is already in the key vault. "
                             f"Refusing to overwrite it.")

    secrets = {
        "name": name,
        "sr25519_address": kp.ss58_address,
        "sr25519_mnemonic": mnemonic,
        "enc_public_hex": enc_pub.hex(),
        "enc_private_hex": enc_priv.hex(),
        "enc_derivation": ENC_DERIVATION_PQ,
        "profile": profile or {},
        # the BORN-NATIVE marker, written by this mint and carried with its keys (a public fact, no secret), so the
        # vault record written from them (now, or by a later repair of a legacy workspace) gets it explicitly
        "pq_native": {"since": ov._now_iso()},
    }
    pq_record = {"name": name, "pq_mnemonic": pq_words, "for_address": kp.ss58_address,
                 "derivation": ENC_DERIVATION_PQ}
    # KEY VAULT — FIRST home, MANDATORY (P1, session-identity plan G2: the best-effort deposit left real
    # vaults empty). The identity lands at its structured, self-identifying path
    # (`<$MNEM_VAULT|~/mnem>/joiner/<name>/<name>-join-keys.json`) BEFORE anything else is written, so a
    # vault failure aborts a clean mint (nothing on disk yet — fix MNEM_VAULT/permissions and re-run).
    # The workspace copy below is the runtime working copy; the off-system backup gate still applies.
    new_custody_dirs = missing_dirs(os.path.dirname(vpath))     # what a rollback may remove (if left empty)
    try:
        vpath = _vault_deposit(json.dumps(secrets, indent=2), who="joiner", deployment=name,
                               purpose="join-keys", ext="json", identity=ident)
        # Remember WHERE it landed. `_print_backup_gate` runs again on every re-run while the join is
        # pending, and a recomputed path is exactly how it came to name a file the keys were not in.
        secrets["vault_copy"] = vpath
        # the PQ words' custody copy: its OWN file beside the join keys (never a field of join-keys.json)
        try:
            pq_vpath = _vault_deposit(json.dumps(pq_record, indent=2), who="joiner", deployment=name,
                                      purpose="pq-words", ext="json", identity=ident)
        except BaseException:
            os.remove(vpath)
            raise
        secrets["pq_vault_copy"] = pq_vpath
    except Exception as e:  # noqa: BLE001
        remove_if_empty(new_custody_dirs)
        raise SystemExit(f"could not write the identity to the key vault ({e}) — ABORTING the mint before "
                         f"anything is written. Fix the vault (MNEM_VAULT={os.environ.get('MNEM_VAULT', '~/mnem')},"
                         f" permissions) and re-run.") from e
    old = os.umask(0o077)
    written = [vpath, pq_vpath]
    try:
        if keys_sink is not None:
            root, ident_dir = keys_sink(secrets, pq_words=pq_words)
            keyfile = ov.keys_dir(root, name, ident_dir) + os.sep + ov.JOIN_KEYS_NAME
            written.append(keyfile)
            # FAIL CLOSED: the sink must have kept the PQ words, the only source of this identity's enc key
            kept = (ov.read_pq_words(root, name, ident_dir) or {}).get("pq_mnemonic")
            if not kept or " ".join(str(kept).split()) != " ".join(pq_words.split()):
                raise SystemExit("the operator vault did not keep this identity's PQ words; the mint is rolled back")
            written.append(ov.keys_dir(root, name, ident_dir) + os.sep + ov.PQ_WORDS_NAME)
            vcli.write_workspace_seat(dep, deployment=name, identity=ident_dir, address=kp.ss58_address, root=root)
            written.append(seatfile)
        else:
            with open(keyfile, "w", encoding="utf-8") as f:
                json.dump(secrets, f, indent=2)
            written.append(keyfile)
            pq_file = _workspace_pq_path(dep)
            fd = os.open(pq_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            written.append(pq_file)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(pq_record, f, indent=2)
        # OPEN THE BACKUP GATE: mark the identity as minted-but-not-yet-backed-up. The public packet stays
        # withheld until `confirm_backup` clears this. Fingerprint = the PUBLIC address + enc pub (never secret).
        with open(os.path.join(os.path.expanduser(dep), PENDING_NAME), "w", encoding="utf-8") as f:
            json.dump({"name": name, "keyfile": keyfile, "vault_copy": vpath, "pq_vault_copy": pq_vpath,
                       "kinds": list(PQ_MINT_KINDS),
                       "fingerprint": {"sr25519_address": kp.ss58_address, "enc_public_hex": enc_pub.hex()}},
                      f, indent=2)
    except BaseException:
        # ROLL BACK what THIS mint wrote, so a failed write leaves NOTHING on disk — otherwise an orphaned
        # copy wedges every re-run on the already-vaulted check above with no workspace state to explain why,
        # and a vault identity whose keys exist nowhere makes every later bind ambiguous. Abort = clean state,
        # whichever side failed.
        for p in written:
            try:
                os.remove(p)
            except OSError:
                pass
        undo = getattr(keys_sink, "rollback", None)
        if undo is not None:
            undo()
        remove_if_empty(new_custody_dirs)
        raise
    finally:
        os.umask(old)
    del pq_words, pq_record
    return {"sr25519_address": kp.ss58_address, "enc_public_hex": enc_pub.hex(), "keyfile": keyfile,
            "vault_copy": vpath, "pq_vault_copy": pq_vpath, "enc_keys": [entry],
            "pq_native": dict(secrets["pq_native"])}


# ---- the SAME KEY on a second archive (`--same-key-as <deployment>/<identity>`) -----------------------

def parse_same_key(spec: str) -> "tuple[str, str]":
    """`<deployment>/<identity>` → the pair, each a plain vault name (no path tricks)."""
    dep, sep, ident = str(spec or "").strip().partition("/")
    if not sep or not dep or not ident or "/" in ident:
        vcli.refuse(f"--same-key-as takes <deployment>/<identity>, as the operator vault names them "
                    f"(e.g. family/sam--5grwvaef); got {spec!r}")
    bad = None
    try:
        dep, ident = ov.check_name(dep, what="deployment"), ov.check_name(ident, what="identity")
    except (ValueError, ov.VaultError) as e:
        bad = str(e)            # names only; refused OUTSIDE the except so no exception rides along
    if bad is not None:
        vcli.refuse(f"--same-key-as {spec!r}: {bad}")
    return dep, ident


def source_label(identity: str) -> str:
    """The human half of an identity dir name (`releaser--5abcd123` → `releaser`), so the second archive's
    dir reads the same as the first."""
    label, sep, _ = identity.rpartition("--")
    return label if sep and label else identity


def check_same_keys(secrets: dict, pq_words: "str | None" = None) -> None:
    """Refuse keys that do not hold together, BEFORE they are used anywhere: the mnemonic must give the
    recorded sr25519 address, the X25519 private key must give the recorded public key, and a key recorded
    as DERIVED from the words must still be that derivation. A hand-edited or half-replaced join-keys.json
    would otherwise seat one key on the chain while the archive seals its content keys to another.

    No message quotes a secret, and every refusal is raised OUTSIDE the `except` that caught a library error,
    so no exception text (which may echo its input) rides along as `__context__` to an in-process caller."""
    from mnem_core.keywrap import ENC_DERIVATION, derive_recipient_keypair
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from substrateinterface import Keypair

    missing = [f for f in ov.JOIN_KEYS_FIELDS if f not in secrets]
    if missing:
        vcli.refuse(f"the source identity's join keys are missing {missing}; refusing to reuse them")
    address = str(secrets.get("sr25519_address") or "")
    kp = recorded = got = None
    try:
        kp = Keypair.create_from_mnemonic(str(secrets["sr25519_mnemonic"]))
    except Exception:  # noqa: BLE001 — never echo the reason, which may quote the words
        pass
    if kp is None:
        vcli.refuse("the source identity's mnemonic is not a valid sr25519 mnemonic; refusing to reuse it")
    try:
        recorded = Keypair(ss58_address=address).public_key
    except Exception:  # noqa: BLE001
        pass
    if recorded is None:
        vcli.refuse(f"the source identity's recorded address {address!r} is not an ss58 address")
    if kp.public_key != recorded:
        vcli.refuse(f"the source identity's mnemonic does not give its recorded address {address}; the keys "
                    f"file has been altered or mixed with another identity's — refusing to reuse it")
    priv = pub = None
    try:
        priv = bytes.fromhex(str(secrets["enc_private_hex"]))
        pub = bytes.fromhex(str(secrets["enc_public_hex"]))
        got = X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except Exception:  # noqa: BLE001
        got = None
    if got is None:
        vcli.refuse("the source identity's X25519 keys are malformed; refusing to reuse them")
    if got != pub:
        vcli.refuse("the source identity's X25519 private key does not give its recorded public key; refusing "
                    "to reuse it")
    derivation = secrets.get("enc_derivation")
    if derivation == ENC_DERIVATION_PQ:
        # a born-native identity: its enc key comes from its PQ seed, which must be there and give it
        if not pq_words:
            vcli.refuse("the source identity's enc key is recorded as derived from its PQ seed, and the vault holds "
                        "no PQ words for it; refusing to reuse it")
        from mnem_core.pq_seed import derive_pq_identity
        same = False
        try:
            ident = derive_pq_identity(pq_words)
            same = (ident.x25519_private, ident.x25519_public) == (priv, pub)
        except Exception:  # noqa: BLE001 — never echo the reason, which may quote the words
            same = False
        if not same:
            vcli.refuse("the source identity's enc key is recorded as derived from its PQ seed, and it is not; "
                        "refusing to reuse it")
    elif derivation:
        if derivation != ENC_DERIVATION:
            vcli.refuse(f"the source identity's enc key names a derivation this tool does not know "
                        f"({derivation!r}); refusing to reuse it")
        if derive_recipient_keypair(bytes(kp.seed_hex)) != (priv, pub):
            vcli.refuse("the source identity's enc key is recorded as derived from its words, and it is not; "
                        "refusing to reuse it")


def _matching_backup(src: dict, address: str, enc_public_hex: str) -> "dict | None":
    """The source's backup ack that covers BOTH key kinds, says where, and fingerprints THESE keys. An ack for
    some other key (a rotated enc key, a hand edit) is not a backup of this one, and pointing the new seat's
    ack at it would forge exactly the assurance the backup gate exists to give."""
    for ack in src.get("backed_up") or []:
        kinds = {str(k) for k in (ack.get("kinds") or ())}
        fp = ack.get("fingerprint") or {}
        if not set(ov.required_backup_kinds(src)).issubset(kinds) or not ov._ack_where(ack).strip():
            continue
        if str(fp.get("sr25519_address") or "") != address:
            continue
        if str(fp.get("enc_public_hex") or "") != enc_public_hex:
            continue
        return ack
    return None


class SameKeySource:
    """Everything `--same-key-as` needs from the SOURCE, checked before anything is written anywhere (the
    URL-first block writes the workspace's intake memo, so this runs before it)."""

    def __init__(self, args):
        self.sdep, self.sident = parse_same_key(args.same_key_as)
        # READ-only resolution: a mistyped --vault must not be created on the way to "no identity" (the write
        # step's VaultSink runs vault_preflight, with its synced-location refusal, when there is a join to record)
        self.root = vcli.resolve_root(args)
        if not os.path.isdir(os.path.join(self.root, "deployments")):
            vcli.refuse(f"no operator vault at {self.root} (no deployments/); check --vault / $MNEM_OPERATOR_VAULT")
        src = ov.read_identity(self.root, self.sdep, self.sident)
        if src is None:
            vcli.refuse(f"no identity {self.sdep}/{self.sident} in the operator vault at {self.root}")
        try:
            ov.require_portable(src, f"--same-key-as {self.sdep}/{self.sident} is refused")
        except ov.MachineKeyRefused as e:      # checked FIRST: before any key is read, a machine key never moves
            vcli.refuse(str(e))
        if not ov.is_active(src):
            vcli.refuse(f"{self.sdep}/{self.sident} is {src.get('status')!r}, not active; refusing to put a "
                        f"retired key on another archive")
        secrets = ov.read_join_keys(self.root, self.sdep, self.sident)
        if not secrets:
            vcli.refuse(f"the operator vault holds no keys for {self.sdep}/{self.sident}")
        pq_rec = ov.read_pq_words(self.root, self.sdep, self.sident) if is_pq_minted(secrets) else None
        self.pq_words = (pq_rec or {}).get("pq_mnemonic") or None
        check_same_keys(secrets, self.pq_words)
        self.address = str(secrets["sr25519_address"])
        self.enc_public_hex = str(secrets["enc_public_hex"])
        if str(src.get("ss58") or "") != self.address:
            vcli.refuse(f"{self.sdep}/{self.sident}'s identity.json records {src.get('ss58')!r}, but its keys "
                        f"are {self.address}; refusing to guess which is the identity")
        if src.get("enc_public_hex") and str(src["enc_public_hex"]) != self.enc_public_hex:
            vcli.refuse(f"{self.sdep}/{self.sident}'s identity.json records another enc key than its keys "
                        f"hold; refusing to guess which is the identity")
        if not ov.is_backed_up(src):
            vcli.refuse(f"{self.sdep}/{self.sident} has no off-system backup recorded. Reusing an unbacked key "
                        f"on a second archive doubles what is lost with it. Back its keys up, record where "
                        f"with `record_backup(root, {self.sdep!r}, {self.sident!r}, where='<...>')` (or confirm "
                        f"the backup through the join flow that minted it), then re-run.")
        self.ack = _matching_backup(src, self.address, self.enc_public_hex)
        if self.ack is None:
            vcli.refuse(f"{self.sdep}/{self.sident}'s recorded backups are for other keys than the ones it holds "
                        f"now; back up the CURRENT keys and record that before reusing them")
        self.secrets = secrets

    def check_target(self, args) -> "str | None":
        """Refuse the target archive this source cannot join from THIS workspace, before anything is written.
        Returns the target's existing identity dir for this key when this very workspace already joined it
        (the caller releases again), else None (a fresh join)."""
        if self.sdep == args.name:
            vcli.refuse(f"--same-key-as names {self.sdep}/{self.sident}, which is already a seat on "
                        f"{args.name!r}: there is nothing to join (one key is one seat per archive)")
        existing = None
        if args.name in ov.list_deployments(self.root):
            try:
                existing = ov.identity_for_address(self.root, args.name, self.address)
            except ov.UnknownChoice:
                existing = None
            except ov.AmbiguousChoice as e:
                vcli.refuse(f"{args.name!r} already records {self.address} more than once ({e}); repair the "
                            f"vault before joining it again")
        seat = vcli.read_workspace_seat(args.dep)
        if _workspace_minted(args.dep):
            if not (seat and seat.get("deployment") == args.name and seat.get("address") == self.address
                    and existing and seat.get("identity") == existing):
                vcli.refuse(f"the workspace {args.dep} already has an identity, and it is not "
                            f"{self.sdep}/{self.sident}'s key on {args.name!r}; use a new DEP workspace for a "
                            f"second identity")
            return existing
        if existing is not None:
            # NEVER write over it: an existing seat for this address may hold another enc key (minted before
            # this flag), and replacing it would orphan every content key already sealed to it on that chain.
            vcli.refuse(f"{args.name!r} already has a seat for {self.address} ({args.name}/{existing}); re-run "
                        f"from the workspace that joined it, or retire that seat first. Nothing was written.")
        return None


def join_with_same_key(args, profile: dict, source: "SameKeySource") -> dict:
    """Record `source`'s identity, with its OWN keys, as a seat on the archive `args.name`.

    One identity, several archives: the code releaser is the case (the same publisher key on every chain).
    Nothing is minted. The keys were read in process and checked
    (`SameKeySource`); they are recorded under the new archive the way a mint records them, and the workspace
    gets only its seat. No second key-custody copy is made: the source's custody copy and off-system backup ARE
    this identity's, so the new seat's backup ack points at that backup (matched by fingerprint) instead of
    opening a second gate for the same words. The PROFILE is not carried over: name, email and org go to the
    new custodian only when passed here (--full-name, --email, …).

    Returns the public fields for the packet. Leaves nothing behind on a refusal or a failed write, and the
    source is never written to."""
    sdep, sident, address = source.sdep, source.sident, source.address
    secrets = source.secrets
    new = {k: v for k, v in secrets.items() if k not in ("vault_copy", "same_key_as", "profile")}
    new["name"] = args.name
    new["profile"] = dict(profile or {})
    if secrets.get("vault_copy"):
        new["vault_copy"] = secrets["vault_copy"]       # the ONE custody copy: the source's
    new["same_key_as"] = f"{sdep}/{sident}"

    if getattr(args, "identity", None) is None:
        args.identity = source_label(sident)
    check_label(args.identity)
    target_dir = ov.identity_dir(source.root, args.name, ov.identity_dirname(args.identity, address))
    if os.path.exists(target_dir):
        # never let the sink merge into (and write keys over) a dir that is already there
        vcli.refuse(f"{target_dir} already exists; refusing to write over it. Nothing was written.")
    sink = VaultSink(args, args.name)
    dep_dir = os.path.expanduser(args.dep)
    new_ws_dirs = missing_dirs(dep_dir)
    seatfile = os.path.join(dep_dir, vcli.SEAT_NAME)
    wrote_seat = False
    try:
        # a born-native source brings its PQ words (the only source of its enc key) and its marker (in `new`)
        vroot, ident = sink(new, pq_words=source.pq_words)
        os.makedirs(dep_dir, exist_ok=True)
        vcli.write_workspace_seat(args.dep, deployment=args.name, identity=ident, address=address, root=vroot)
        wrote_seat = True
        rec = ov.read_identity(vroot, args.name, ident) or {}
        rec["same_key_as"] = f"{sdep}/{sident}"
        ov.write_identity(vroot, args.name, ident, rec)
        ov.record_backup(vroot, args.name, ident, where=f"same key as {sdep}/{sident}: {ov._ack_where(source.ack)}",
                         fingerprint={"sr25519_address": address, "enc_public_hex": source.enc_public_hex})
    except BaseException:
        if wrote_seat:
            try:
                os.remove(seatfile)
            except OSError:
                pass
        sink.rollback()
        remove_if_empty(new_ws_dirs)
        raise
    args.identity = ident            # bind the release to THIS dir, never by label (two `releaser--…` may exist)
    print(f"# operator vault: {sdep}/{sident}'s key recorded as {args.name}/{ident} (same address, same enc "
          f"key; backed up where the source is) — the workspace holds only its seat", file=sys.stderr)
    return {"sr25519_address": address, "enc_public_hex": source.enc_public_hex}


def _pending_path(dep: str) -> str:
    return os.path.join(os.path.expanduser(dep), PENDING_NAME)


def is_backup_pending(dep: str) -> bool:
    """True while the identity is minted but its backup is NOT yet confirmed — the gate is closed and the
    shareable packet is withheld."""
    return os.path.exists(_pending_path(dep))


def confirm_backup(dep: str, location: str) -> dict:
    """Pass the backup gate: the operator asserts they've backed join-keys.json up off-system at `location`.
    Records an append-only custody ack (the kinds + a NON-secret fingerprint + WHERE, never the secret bytes),
    clears the pending marker, and returns the recorded ack. Raises if there's nothing pending (no un-backed
    mint) or no location given. Idempotent-safe: a second confirm after the gate is open is a no-op error, so
    a stray re-run can't silently double-record."""
    if not location or not location.strip():
        raise SystemExit("--confirm-backup needs a location note, e.g. --confirm-backup \"offline USB in safe\"")
    pend = _pending_path(dep)
    if not os.path.exists(pend):
        raise SystemExit("nothing pending backup — either the identity isn't minted yet, or its backup is "
                         "already confirmed. Mint first (run without --confirm-backup).")
    with open(pend, encoding="utf-8") as f:
        marker = json.load(f)
    ack = {"name": marker["name"], "kinds": marker["kinds"], "fingerprint": marker["fingerprint"],
           "backed_up_at": location.strip()}
    acks_path = os.path.join(os.path.expanduser(dep), ACKS_NAME)
    acks = []
    if os.path.exists(acks_path):
        with open(acks_path, encoding="utf-8") as f:
            acks = json.load(f)
    acks.append(ack)
    old = os.umask(0o077)
    try:
        with open(acks_path, "w", encoding="utf-8") as f:
            json.dump(acks, f, indent=2)
    finally:
        os.umask(old)
    os.remove(pend)   # gate opens — the packet is now releasable
    return ack


# ---- the operator vault (the identity plane every other ops script binds to) ----------------------

def vault_bind(args, deployment: str, *, required: bool = False):
    """The bound (deployment, identity) for `deployment` in the operator vault, or None when the deployment
    isn't in the tree yet (every run before the first mint). Refusals — an ambiguous identity above all —
    exit 2 through the shared resolver, never a guess.

    THE WORKSPACE NAMES THE SEAT. Every act here (the release, the backup gate, `--poll`'s Packet 2) belongs
    to the identity whose keys are in `<dep>/join-keys.json`, so the binding is that address — never the
    machine's active identity, which would land one seat's packet in another seat's state."""
    root = vcli.resolve_root(args)
    vcli.check_seat_vault(getattr(args, "dep", None), root)
    if deployment not in ov.list_deployments(root):
        if required:
            vcli.refuse(f"no deployment {deployment!r} in the operator vault at {root} — mint the identity "
                        f"first (run without --confirm-backup).")
        return None
    dep = getattr(args, "dep", None)
    seat = vcli.seat_of_keyfile(dep)
    if seat and getattr(args, "identity", None) is None:
        try:
            ov.identity_for_address(root, deployment, seat)
        except ov.UnknownChoice:
            return None     # this workspace's seat is not in the vault (yet): nothing of the vault to bind
        except ov.AmbiguousChoice:
            pass            # bind() refuses it, naming both dirs
    return vcli.bind(argparse.Namespace(vault=root, deployment=deployment,
                                        identity=getattr(args, "identity", None)),
                     seat=seat, seat_source=f"the workspace {dep}", follow_active=False)


class VaultSink:
    """The CLI mint's `keys_sink`: record the identity and its keys in the operator vault, and undo EXACTLY that
    on a failed mint. An identity dir this mint created is removed (a fresh address cannot have one before);
    one that already existed is left alone. So are its parents: `deployments/<dep>/` and its `identities/`, when
    THIS mint created them, go too if nothing else landed in them meanwhile — a failed first mint leaves no
    empty deployment behind for `list_deployments` to offer."""

    def __init__(self, args, deployment: str, kind: "str | None" = None):
        self.args, self.deployment, self.created, self.parents = args, deployment, None, []
        self.kind = kind          # `ov.MACHINE` for a machine identity (the room's machine mint); None = operator

    def __call__(self, secrets: dict, pq_words: "str | None" = None):
        root = vault_preflight(self.args)
        d = ov.identity_dir(root, self.deployment,
                            ov.identity_dirname(vault_label(self.args, secrets), secrets["sr25519_address"]))
        existed = os.path.exists(d)
        parents = missing_dirs(os.path.dirname(d))
        try:
            out = vault_record_mint(self.args, self.deployment, secrets, kind=self.kind, pq_words=pq_words)
        except BaseException:
            if not existed:
                shutil.rmtree(d, ignore_errors=True)
            remove_if_empty(parents)
            raise
        if not existed:
            self.created, self.parents = d, parents
        return out

    def rollback(self) -> None:
        if self.created:
            shutil.rmtree(self.created, ignore_errors=True)
            remove_if_empty(self.parents)
            self.created, self.parents = None, []


def missing_dirs(path: str) -> "list[str]":
    """`path` and each ancestor of it that does not exist yet, deepest first — the dirs a write under `path`
    is about to create, so a rollback can remove exactly those and nothing that was there before."""
    out, p = [], os.path.abspath(os.path.expanduser(path))
    while p and not os.path.exists(p):
        out.append(p)
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    return out


def remove_if_empty(dirs) -> None:
    """`rmdir` each of `dirs` (deepest first) that is empty. A dir holding anything stays — another seat, or a
    concurrent mint, may have written into it since — and so does every dir above it."""
    for d in dirs:
        try:
            os.rmdir(d)
        except FileNotFoundError:
            continue        # the write failed before creating it; its parents may still be new
        except OSError:
            return


def check_label(label: str) -> None:
    """Refuse a label that slugs to nothing (`--full-name "🙂"` with no `--identity`): it cannot name an
    identity dir, and finding that out after the mint left a traceback and half-written keys."""
    try:
        ov.identity_dirname(label, "x" * 8)
    except ValueError:
        vcli.refuse(f"the label {label!r} cannot name an identity (it has no letters or digits) — pass "
                    f"--identity <name> with letters or digits")


def vault_label(args, secrets: dict) -> str:
    """The human half of the identity dir name: `--identity` if given, else the profile's full name, else
    `operator`. The `--<addr8>` half is what keeps two same-labelled seats apart."""
    prof = secrets.get("profile") or {}
    return (getattr(args, "identity", None) or prof.get("full_name") or prof.get("full-name")   # older memos
            or "operator")


def vault_preflight(args) -> str:
    """Resolve AND create the vault root — called BEFORE the mint's point of no return.

    `init_vault` refuses a cloud-synced root (`SyncedLocationRefused`) and can fail on permissions. Running
    it AFTER the key-vault deposit + the join-keys write + the pending marker meant that refusal surfaced
    as a traceback INSTEAD of the backup-gate message: the operator never saw the new address or where the
    unrecoverable secrets landed, and reasonably concluded the mint had failed — while the keys sat on
    disk. Checked here, the refusal costs nothing and is an exit-2 message with the fix in it."""
    root = vcli.resolve_root(args)
    try:
        return ov.init_vault(root)
    except ov.SyncedLocationRefused as e:
        vcli.refuse(f"{e}\n  (set $MNEM_OPERATOR_VAULT or --vault to a non-synced path and re-run.)")
    except OSError as e:
        vcli.refuse(f"cannot create the operator vault at {root}: {e}")


def vault_record_mint(args, deployment: str, secrets: dict, kind: "str | None" = None,
                      pq_words: "str | None" = None) -> "tuple[str, str]":
    """Record a minted identity in the operator vault — the identity dir, `identity.json` (`backed_up`
    EMPTY: the gate is shut until confirmed) and `keys/join-keys.json` (0600 under a 0700 `keys/`).
    Returns `(root, identity_dir_name)`.

    IDEMPOTENT, because it is also the REPAIR path: a re-run short-circuits at the existing keyfile and
    returns before the mint, so if the vault write ever failed the identity would otherwise be absent from
    the tree forever (V4's importer does not exist yet) and every vault gate downstream would silently
    degrade to a no-op. `init_identity` merges rather than rebuilds, so calling this on every run is safe.

    A born-native mint (N1b): the keys carry the marker the mint wrote (`pq_native: {since}`), which goes to the NEW
    identity record (`init_identity(pq_native_since=…)`, never added to an existing one), and `pq_words` go to
    `keys/pq-words.json` (0600). Identical words already there are left alone (the repair re-run); different ones
    refuse."""
    root = vault_preflight(args)
    since = (secrets.get("pq_native") or {}).get("since") if isinstance(secrets.get("pq_native"), dict) else None
    extra = {"kind": kind} if kind else {}
    if since:
        extra["pq_native_since"] = since
    name = vcli.ensure_identity(root, deployment, label=vault_label(args, secrets),
                                ss58=secrets["sr25519_address"],
                                enc_public_hex=secrets.get("enc_public_hex"),
                                profile=secrets.get("profile") or {}, **extra)
    ov.write_join_keys(root, deployment, name, secrets)
    if pq_words:
        _record_pq_words(root, deployment, name, pq_words, secrets["sr25519_address"])
    return root, name


def _record_pq_words(root: str, deployment: str, identity: str, pq_words: str, address: str) -> None:
    """`operator_vault.write_pq_words`, idempotent for the SAME words (a repair re-run); other words refuse (a key
    may be bound from the ones there). No message quotes a word."""
    words = " ".join(str(pq_words).split())
    have = (ov.read_pq_words(root, deployment, identity) or {}).get("pq_mnemonic")
    if have:
        if " ".join(str(have).split()) != words:
            vcli.refuse(f"{deployment}/{identity} already holds other PQ words; refusing to replace them")
        return
    ov.write_pq_words(root, deployment, identity, words, for_address=address)


def vault_record_or_warn(args, deployment: str) -> None:
    """`vault_record_mint` from the workspace's on-disk secrets, DOWNGRADED TO A WARNING.

    Used on the paths where the keys already exist: the caller's next act is printing the backup gate or
    releasing the packet, and neither may be suppressed by a vault failure — the gate message is how the
    operator learns what to back up and where it lives. The warning names the repair (re-run the same
    command), which works because this is idempotent."""
    if vcli.read_workspace_seat(args.dep) is not None:
        return                  # the keys were written INTO the vault by the mint; there is nothing to repair
    try:
        legacy_pq = _workspace_pq_path(args.dep)
        pq_words = None
        if os.path.exists(legacy_pq):
            with open(legacy_pq, encoding="utf-8") as f:
                pq_words = (json.load(f) or {}).get("pq_mnemonic")
        root, ident = vault_record_mint(args, deployment, _read_secrets(args.dep), pq_words=pq_words)
        print(f"# operator vault: recorded as {deployment}/{ident} under {root}", file=sys.stderr)
    except (Exception, SystemExit) as e:   # noqa: BLE001 — including vcli.refuse's SystemExit
        print(f"# ! the operator vault was NOT updated ({type(e).__name__}: {e}).\n"
              f"#   Your keys are safe in the workspace and the key vault; the vault-bound tooling "
              f"(register-join, file-request-kilai, collect-keys) will not see this identity until it is "
              f"recorded. Fix the vault and re-run this same command — the record is idempotent.",
              file=sys.stderr)


def read_pending(dep: str) -> "dict | None":
    """The pending marker (`{name, kinds, fingerprint, …}`) while the gate is shut, else None. Read
    SEPARATELY from `confirm_backup` so the vault-side checks can run BEFORE the marker is consumed."""
    p = _pending_path(dep)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def last_workspace_ack(dep: str) -> "dict | None":
    """The most recent ack in `key-backup-acks.json`, or None. The RECOVERY source when the marker is
    already consumed: the operator did confirm, the workspace recorded it, and only the vault side is
    missing — without this, `--confirm-backup` answers "nothing pending" forever and the vault gate can
    never be passed again."""
    p = os.path.join(os.path.expanduser(dep), ACKS_NAME)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        acks = json.load(f) or []
    return acks[-1] if acks else None


def check_backup_identity(vctx, marker: dict) -> None:
    """`record_backup_for`'s refusal, run BEFORE `confirm_backup` consumes the pending marker.

    Order is the whole point: the workspace ack is appended and the marker DELETED first, so a refusal
    raised afterwards left no way back in — `--confirm-backup` then answers "nothing pending" and the vault
    ack becomes unrecordable, a loop with no exit."""
    try:
        ov.require_portable(vctx.identity_json, "a backup cannot be confirmed")
    except ov.MachineKeyRefused as e:
        vcli.refuse(f"{e}. Nothing has been consumed.")
    acked = str((marker.get("fingerprint") or {}).get("sr25519_address") or "").strip()
    bound = str(vctx.ss58 or "").strip()
    if acked and bound and acked != bound:
        vcli.refuse(
            f"REFUSING to confirm this backup: the pending mint in {vctx.deployment!r}'s workspace is "
            f"{acked}, but {vctx.deployment}/{vctx.identity} is {bound}. Nothing has been consumed — "
            f"re-run from the workspace that identity was minted in, or name the right seat with "
            f"--identity.")


def record_backup_for(vctx, ack: dict, where: str) -> dict:
    """Record the WORKSPACE ack into the vault against the identity it actually fingerprints.

    THE ACK AND THE TARGET MUST BE THE SAME SEAT. `confirm_backup` reads the pending marker out of the DEP
    WORKSPACE — it fingerprints whichever identity was minted there — while the vault target comes from
    `--name`/`--identity`. Nothing tied the two together, and `record_backup` SYNTHESISES a fingerprint
    from the target's own identity.json when none is passed, so confirming carol's backup while bound to
    bob wrote bob a perfectly well-formed ack for keys nobody ever backed up: bob's gate opens, bob's seed
    is unrecoverable, and the forged ack is indistinguishable from a real one afterwards. The backup gate
    is the ONLY thing between an operator and an unrecoverable seed, so the mismatch is a refusal and the
    ack's OWN fingerprint is what gets stored — never a synthesised one."""
    fingerprint = dict(ack.get("fingerprint") or {})
    acked = str(fingerprint.get("sr25519_address") or "").strip()
    bound = str(vctx.ss58 or "").strip()
    if acked and bound and acked != bound:
        vcli.refuse(
            f"REFUSING to record this backup ack: the workspace marker fingerprints {acked}, but "
            f"{vctx.deployment}/{vctx.identity} is {bound}. An ack recorded against the wrong identity "
            f"opens that identity's gate for keys nobody backed up — and reads as genuine forever after. "
            f"Confirm from the workspace the identity was minted in, or name the right seat with "
            f"--identity.")
    return ov.record_backup(vctx.root, vctx.deployment, vctx.identity, where=where,
                            kinds=ack.get("kinds") or ov.REQUIRED_BACKUP_KINDS,
                            fingerprint=fingerprint or None)


def _read_secrets(dep: str) -> dict:
    """The workspace identity's join keys: the legacy `<dep>/join-keys.json`, or the vault copy its seat names."""
    keys = vcli.workspace_join_keys(dep)
    if keys is None:
        raise SystemExit(f"no identity minted in the workspace {dep}")
    return keys


def _keyfile_of(dep: str) -> str:
    """Where the workspace identity's secrets actually are, for the backup-gate message."""
    seat = vcli.read_workspace_seat(dep)
    if seat is not None and not os.path.exists(os.path.join(os.path.expanduser(dep), "join-keys.json")):
        return os.path.join(ov.keys_dir(seat["vault"], seat["deployment"], seat["identity"]), ov.JOIN_KEYS_NAME)
    return os.path.join(os.path.expanduser(dep), "join-keys.json")


def _workspace_minted(dep: str) -> bool:
    d = os.path.expanduser(dep)
    return os.path.exists(os.path.join(d, "join-keys.json")) or os.path.exists(os.path.join(d, vcli.SEAT_NAME))


def _load_public(dep: str) -> dict:
    """The PUBLIC fields (address, enc pub, profile) of the workspace identity — enough to render the packet
    without handing any secret onward."""
    s = _read_secrets(dep)
    return {"sr25519_address": s["sr25519_address"], "enc_public_hex": s["enc_public_hex"],
            "profile": s.get("profile") or {}, "vault_copy": s.get("vault_copy"), "keyfile": _keyfile_of(dep),
            "pq_vault_copy": s.get("pq_vault_copy"), "pq_words_file": _pq_words_file_of(dep),
            "pq_native": is_pq_minted(s)}


def _print_backup_gate(dep: str, pub: dict, name: str) -> None:
    """The BLOCKING demand shown after a mint (and on any re-run while still pending): what to back up, WHERE
    the secret sits, and the exact command to release the packet. The packet is deliberately NOT printed."""
    print(f"# ⛔ BACKUP GATE — the join packet is WITHHELD until you confirm the backup.\n", file=sys.stderr)
    print(f"  Identity minted for `{name}`:", file=sys.stderr)
    print(f"    sr25519 address : {pub['sr25519_address']}", file=sys.stderr)
    print(f"    X25519 enc_key  : {pub['enc_public_hex']}", file=sys.stderr)
    print(f"  SECRETS (seed + enc-private) live at: {pub.get('keyfile') or _keyfile_of(dep)} (0600)",
          file=sys.stderr)
    # The path the deposit ACTUALLY returned — never a recomputed one. This line told the operator to back
    # up `<vault>/joiner/<archive>/<archive>-join-keys.json` while the keys had been written under
    # `.../<label>--<addr8>/`, because the print recomputed the path WITHOUT the identity. Telling someone
    # to back up the wrong file is worse than telling them nothing: they do it, and believe they are safe.
    vault_copy = pub.get("vault_copy")
    if vault_copy:
        print(f"  Vault copy (canonical, self-identifying): {vault_copy}", file=sys.stderr)
    pq_file = pub.get("pq_words_file") or (_pq_words_file_of(dep) if pub.get("pq_native") else None)
    if pub.get("pq_native") or pq_file:
        # WHERE the PQ words are, never the words themselves
        print(f"  PQ WORDS (your SEPARATE 24-word PQ seed — your enc key comes from it) live at: "
              f"{pq_file or '(not found)'} (0600)", file=sys.stderr)
        if pub.get("pq_vault_copy"):
            print(f"  PQ words vault copy: {pub['pq_vault_copy']}", file=sys.stderr)
    print("  These are UNRECOVERABLE if lost — the seed signs as you, the enc-private decrypts the content "
          "key.", file=sys.stderr)
    if pub.get("pq_native"):
        print("  The PQ words are the ONLY key to the books shared with you from today: if you lose them, nothing "
              "can recover them and you would need a new identity. Keep both phrases.", file=sys.stderr)
    print("\n  1. Back those files up off-system NOW (password manager, offline USB, printed paper wallet…).",
          file=sys.stderr)
    print("  2. Then release the packet:", file=sys.stderr)
    print(f'       DEP={dep} {os.path.basename(sys.argv[0]) or "join-request.py"} --name "{name}" '
          f'--confirm-backup "<where you stored it>"', file=sys.stderr)


def _emit_packet(name: str, pub: dict, enc_keys: "list | None" = None) -> None:
    print("=" * 78, file=sys.stderr)
    print(render_join_packet(name, pub["sr25519_address"], pub["enc_public_hex"], pub.get("profile"),
                             enc_keys=enc_keys))
    print("=" * 78, file=sys.stderr)
    print("\n↑ copy the block between the rules and send it to the operator who runs the archive.",
          file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Create a join-request package (Packet 1) for an existing archive.")
    ap.add_argument("--name", default=None,
                    help="the archive's name. Optional with --intake-url (discovered from the inbox; "
                         "required only when the inbox fronts several archives).")
    ap.add_argument("--dep", default=os.environ.get("DEP"),
                    help="deployment workspace (or set DEP), e.g. ~/.mnem-archivist/<name>")
    ap.add_argument("--intake-url", default=None, metavar="URL",
                    help="the custodian's PUBLIC inbox URL — the ONE thing they share. Discovers the "
                         "deployment info (name, genesis, ss58) and, once the backup gate is passed, "
                         "POSTs the signed packet there instead of printing markdown to copy.")
    ap.add_argument("--invite", default=None, metavar="TOKEN",
                    help="the custodian's invite token (an invite-only intake refuses a bare deposit with "
                         "403). Carried on the deposit as ?invite=<token> and remembered in the DEP dir "
                         "(intake.json) so a URL-less --confirm-backup follow-up still deposits with it. "
                         "Paste either the bare token or the full /join/<dep>?invite=… link.")
    ap.add_argument("--project-uuid", default=None, metavar="UUID",
                    help="OPTIONAL — the project you'd like to join (advisory; the custodian decides at "
                         "seat, or gives you a personal default project when omitted).")
    ap.add_argument("--poll", action="store_true",
                    help="collect the custodian's answer for a deposited packet (uses the saved receipt); "
                         "on accepted, saves Packet 2 to join-response.json to register.")
    ap.add_argument("--confirm-backup", default=None, metavar="WHERE",
                    help="confirm you've backed up join-keys.json off-system (records the custody ack + "
                         "releases the packet). Pass where you stored it, e.g. \"1Password / offline USB\".")
    ap.add_argument("--same-key-as", default=None, metavar="DEPLOYMENT/IDENTITY",
                    help="join with an identity you ALREADY hold in the operator vault (e.g. "
                         "family/sam--5grwvaef) instead of minting a new one: the same sr25519 address "
                         "and X25519 enc key, recorded as a seat on this archive. The source must already be "
                         "backed up off-system; nothing new is minted, so there is no new backup gate. The "
                         "source's profile is NOT sent: pass --full-name/--email/… for what this custodian "
                         "should see. Every run re-checks the source: once it is retired or loses its backup, a "
                         "re-run from the joining workspace refuses too.")
    for f in ("full-name", "email", "role", "org", "contact", "timezone"):
        ap.add_argument(f"--{f}", default=None)
    vcli.add_vault_args(ap)
    args = ap.parse_args(argv)
    if not args.dep:
        ap.error("set --dep or the DEP env var to the deployment workspace")
    if args.same_key_as is not None:
        if args.confirm_backup is not None or args.poll:
            ap.error("--same-key-as joins in one step: it takes neither --confirm-backup (the source's backup "
                     "covers the key) nor --poll (poll afterwards without it)")
        if getattr(args, "identity", None) is None:
            args.identity = source_label(parse_same_key(args.same_key_as)[1])
    # the SOURCE is checked before anything is written (the URL-first block below writes the intake memo)
    same_source = SameKeySource(args) if args.same_key_as is not None else None
    if same_source is not None and args.name and args.name == same_source.sdep:
        same_source.check_target(args)          # refuses: the same archive
    if not args.name and args.deployment:
        args.name = args.deployment          # the vault's deployment name IS the archive name

    # --- poll: collect the answer for an already-deposited packet ---
    if args.poll:
        # EVERY REFUSAL THE BINDING CAN MAKE RUNS BEFORE THE POLL: `poll_inbox` writes Packet 2 into the
        # workspace, and a workspace from another vault (or an ambiguous seat) refused only after that file was
        # already on disk. With the archive name known, bind now; without it the deployment comes from Packet 2,
        # so only the vault check can run first.
        vcli.check_seat_vault(args.dep, vcli.resolve_root(args))
        if args.name:
            vault_bind(args, args.name)
        rc = poll_inbox(args.dep)
        # Packet 2 belongs in the vault too — `state/join-response.json`, with the relay token split out to
        # `keys/relay.token` on the way in (write_state does the relocation). register-join reads it there.
        resp_path = os.path.join(os.path.expanduser(args.dep), "join-response.json")
        if rc == 0 and os.path.exists(resp_path):
            with open(resp_path, encoding="utf-8") as f:
                resp = json.load(f)
            ctx = vault_bind(args, args.name or resp.get("deployment") or "")
            if ctx is not None:
                try:
                    ov.write_state(ctx.root, ctx.deployment, ctx.identity, "join-response.json", resp)
                except ov.SecretConflict as e:
                    # The packet carries a relay_token that differs from `keys/relay.token`, so the vault
                    # refuses to guess which is live. Left as a traceback this wedged the whole onboarding
                    # path: the poll had already PRINTED success, the packet never landed in the vault,
                    # and register-join then refused with "collect Packet 2 first" — a loop with no exit
                    # on the one path (a rotated token) where it fires.
                    vcli.refuse(f"{e}\n  This is a token ROTATION: the custodian issued a new bearer. "
                                f"Adopt it deliberately with "
                                f"operator_vault.write_relay_token(root, {ctx.deployment!r}, "
                                f"{ctx.identity!r}, <token>), then re-run --poll.")
                print(f"# also recorded in the vault: {ctx.deployment}/{ctx.identity}/"
                      f"state/join-response.json", file=sys.stderr)
        return rc

    # --- a FRESH MINT's label is checked before anything is fetched or written: the URL-first block below calls
    # the inbox and writes `<dep>/intake.json`, and a label that cannot name an identity refuses the mint anyway.
    if args.confirm_backup is None and not _workspace_minted(args.dep):
        check_label(getattr(args, "identity", None) or args.full_name or "operator")

    # --- URL-first: discover the deployment from the inbox (name/genesis from the SOURCE) ---
    # The discovered intake PERSISTS in the DEP dir (intake.json) so a later invocation WITHOUT
    # --intake-url — the natural `--confirm-backup "<where>"` follow-up — still DEPOSITS instead of
    # silently falling back to the markdown packet (a real flow gap: confirm-backup released
    # the packet but never deposited, and nothing said to re-run with the URL).
    intake_state = os.path.join(os.path.expanduser(args.dep), "intake.json")
    # a pasted FULL invite link ("…/join/<dep>?invite=<token>") normalizes: token → --invite,
    # base → --intake-url (when not separately given)
    if args.invite and "?invite=" in args.invite:
        link, _, token = args.invite.partition("?invite=")
        args.invite = token
        if not args.intake_url and "/join/" in link:
            args.intake_url = link.split("/join/")[0]
    # read the memo UNCONDITIONALLY as the fallback for whatever wasn't passed — so re-passing
    # --intake-url on a follow-up (without --invite) still recovers the remembered invite instead of
    # depositing bare and 403ing.
    memo_prev = {}
    if os.path.exists(intake_state):
        try:
            with open(intake_state, encoding="utf-8") as f:
                memo_prev = json.load(f) or {}
        except Exception:  # noqa: BLE001 — an unreadable memo never blocks the offline path
            memo_prev = {}
    if not args.intake_url and memo_prev.get("intake_url"):
        args.intake_url = memo_prev["intake_url"]
        print(f"# using the intake remembered at mint time: {args.intake_url}", file=sys.stderr)
    if not args.invite and memo_prev.get("invite"):
        args.invite = memo_prev["invite"]
    disco = None
    if args.intake_url:
        disco = discover(args.intake_url, args.name)
        args.name = disco["deployment"]
        print(f"# discovered `{disco['deployment']}` at {args.intake_url} "
              f"(genesis {disco.get('genesis', '?')[:18]}…, ss58 {disco.get('ss58_format', 42)})",
              file=sys.stderr)
        if same_source is not None:
            # --same-key-as: the TARGET checks need the discovered name, and they refuse before anything is
            # written — so a refused join leaves no workspace dir and no memo carrying the invite token
            same_source.check_target(args)
        try:                                     # remember the intake (+ invite) for URL-less follow-ups
            os.makedirs(os.path.expanduser(args.dep), exist_ok=True)
            memo = {"intake_url": args.intake_url.rstrip("/"), "deployment": disco["deployment"]}
            invite = args.invite or memo_prev.get("invite")   # never DROP a remembered invite
            if invite:
                memo["invite"] = invite
            # 0600: the memo now carries the invite token (a semi-secret — it permits SUBMITTING a
            # request), so it must not be world-readable like the plain intake_url once was.
            old_umask = os.umask(0o077)
            try:
                with open(intake_state, "w", encoding="utf-8") as f:
                    json.dump(memo, f, indent=2)
                os.chmod(intake_state, 0o600)
            finally:
                os.umask(old_umask)
        except Exception:  # noqa: BLE001 — a best-effort memo; the explicit flag always works
            pass
    elif not args.name:
        ap.error("--name is required without --intake-url (nothing to discover it from)")

    # only the fields actually GIVEN — an unpassed flag is absent, not a null. (The packet already dropped
    # empties at render time; carrying them meant a minted identity.json read `full-name: null, email:
    # null, …`, six fields of noise in the artifact an operator scans to identify a seat.)
    # STORED UNDER THE PRINCIPAL'S OWN FIELD NAMES (`content.principal.PROFILE_FIELDS`), not the CLI flag
    # spellings: a packet carrying `full-name`/`org` filed a principal whose `display_name` fallback
    # (`profile.full_name`) and `ops/operator-status.py` (`prof.get("full_name")`) both missed it, and the
    # directory's registration-at-seat read a nameless record. The flags keep their hyphens; the record does not.
    _profile_keys = {"full-name": "full_name", "org": "organization"}
    profile = {_profile_keys.get(k, k): v
               for k, v in ((k, getattr(args, k.replace("-", "_"))) for k in
                            ("full-name", "email", "role", "org", "contact", "timezone")) if v}
    def _release() -> int:
        """Gate is open: deposit to the inbox (URL-first) or print the markdown packet (fallback).

        THE VAULT IS THE GATE when the identity is in it: `require_backed_up` must find an ack covering the
        seed AND the enc key before the packet leaves this machine. The workspace pending-marker still runs
        (unchanged); this is the same refusal expressed where the identity actually lives, so a workspace
        wiped between mint and release cannot launder an un-acked identity through the gate.

        A DISPOSABLE AGENT passes with no ack: `require_backed_up` reads that from the identity's own record
        (`init_agent_identity`), never from this command's arguments or the environment, and this flow cannot
        mint one. Every other identity meets the same gate and the same refusal as before."""
        vctx = vault_bind(args, args.name or "")
        if vctx is not None:
            try:
                ov.require_backed_up(vctx)
            except ov.NotBackedUp as e:
                vcli.refuse(f"{e}\n  Record it with: {os.path.basename(sys.argv[0])} --name {args.name} "
                            f"--dep {args.dep} --confirm-backup \"<where you stored it>\"")
        if disco is not None:
            receipt = post_packet(args.dep, args.intake_url, disco, invite=args.invite,
                                   project_uuid=args.project_uuid)
            if vctx is not None:
                ov.write_state(vctx.root, vctx.deployment, vctx.identity, "intake-receipt.json", receipt)
            print(f"# deposited — uuid {receipt['uuid']}. The custodian's pipeline will answer; collect "
                  f"Packet 2 with:\n#   DEP={args.dep} {os.path.basename(sys.argv[0])} --poll",
                  file=sys.stderr)
            return 0
        _emit_packet(args.name, _load_public(args.dep), packet_enc_keys(args.dep, _read_secrets(args.dep)))
        print(f"# (packet PRINTED, not deposited — no intake known. To deposit at an intake, re-run "
              f"with --intake-url <url>.)", file=sys.stderr)
        return 0

    # --- confirm-backup: pass the gate, then release ---
    if args.confirm_backup is not None:
        # EVERYTHING THAT CAN REFUSE RUNS BEFORE THE MARKER IS CONSUMED. `confirm_backup` appends the
        # workspace ack and DELETES the pending marker, so a vault-side refusal after it left no way back
        # in: `--confirm-backup` answers "nothing pending" from then on and the vault ack is unrecordable.
        # The vault record itself is repaired first too — if the mint's write failed, this is the run that
        # would otherwise record the ack nowhere.
        vault_record_or_warn(args, args.name)
        vctx = vault_bind(args, args.name or "")
        pending = read_pending(args.dep)
        if vctx is not None and pending is not None:
            check_backup_identity(vctx, pending)
        if pending is None and vctx is not None and not ov.is_backed_up(vctx.identity_json or {}):
            # the marker is already gone but the vault has no ack: the workspace confirmed and only the
            # vault side is missing. Re-record from the workspace's own ack rather than dead-ending.
            prior = last_workspace_ack(args.dep)
            if prior is not None:
                record_backup_for(vctx, prior, args.confirm_backup)
                print(f"# the workspace ack was already recorded; re-recorded it in the vault: "
                      f"{vctx.deployment}/{vctx.identity} — gate open, releasing.\n", file=sys.stderr)
                return _release()
        ack = confirm_backup(args.dep, args.confirm_backup)
        # …and in the vault, where `require_backed_up` reads it. `record_backup` normalises the legacy ack
        # shape (`backed_up_at` = the LOCATION note) into `{where, backed_up_at: <ISO>}`.
        if vctx is not None:
            record_backup_for(vctx, ack, args.confirm_backup)
            print(f"# custody ack recorded in the vault: {vctx.deployment}/{vctx.identity}", file=sys.stderr)
        print(f"# backup confirmed for `{args.name}` → {ack['backed_up_at']} — gate open, releasing.\n",
              file=sys.stderr)
        return _release()

    # --- the same key on this archive: nothing minted, no new gate (the source's backup covers it) ---
    if same_source is not None:
        existing = same_source.check_target(args)      # every refusal BEFORE a write
        if existing is not None:
            args.identity = existing
            print(f"# `{args.name}` already holds {same_source.sdep}/{same_source.sident}'s key — releasing "
                  f"again.\n", file=sys.stderr)
            return _release()
        join_with_same_key(args, profile, same_source)
        return _release()

    # --- already minted? re-print the demand (gate still closed) or release again (gate already open) ---
    if _workspace_minted(args.dep):
        pub = _load_public(args.dep)
        vault_record_or_warn(args, args.name)     # REPAIR: a mint whose vault write failed lands here
        if is_backup_pending(args.dep):
            _print_backup_gate(args.dep, pub, args.name)
            return 0
        print(f"# `{args.name}` already minted + backup confirmed — releasing again.\n", file=sys.stderr)
        return _release()

    # --- fresh mint: keys land, gate CLOSES, packet withheld ---
    # PRE-FLIGHT the vault first: a refusable root (cloud-synced, unwritable) must fail BEFORE any key
    # material exists, not as a traceback that replaces the backup-gate message afterwards. (The label was
    # checked before the URL-first block, since the preflight already creates the vault skeleton.)
    vault_preflight(args)
    # THE KEYS GO INTO THE VAULT, and the workspace gets only its seat (identity plan I2). A vault that cannot
    # record them fails the mint before anything is kept (the custody copy is rolled back), so no identity
    # exists anywhere the vault-bound tooling cannot see.
    pub = generate_join_request(args.dep, args.name, profile, identity=getattr(args, "identity", None),
                                keys_sink=VaultSink(args, args.name))
    print(f"# operator vault: recorded as {args.name}/{vcli.read_workspace_seat(args.dep)['identity']} — the "
          f"workspace holds only its seat ({vcli.SEAT_NAME})", file=sys.stderr)
    _print_backup_gate(args.dep, pub, args.name)   # ALWAYS
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
