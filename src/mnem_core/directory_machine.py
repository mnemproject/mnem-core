"""A person's MACHINES and the named AGENTS on them, in the directory (organization build plan B1, O2–O6, O9).

A person sits on books (the chain's seats); their agents sit under one of their machines, and the person is responsible for each
agent (O2). ROOT and MACHINE identities (O16, decided 2026-12-07): the person is keyed by their ROOT address, made
from their recovery words; it approves new machines (O6) and is NEVER one of a machine's addresses. A MACHINE
identity is minted on one machine and retired with it. A person has 1..N machines and a machine has 1..N addresses:
the machine record lists them in `addresses[]` (each `{address, status, added_at}`), and an optional
`holds_root: true` says the root was entered on that machine (the root is recorded only so). A 1.0.0 record's single
`machine_address` is read as a one-item list (`machine_address_entries`); a 1.0.0 record whose `machine_address` IS
the person's root (the B1 first-machine wall) is read as `holds_root` with no address of its own. Writers write the
1.1.0 shape only. Its record keeps a spec drawn from a CLOSED list of fields (`SPEC_FIELDS`, the fields the room
reads in plan B2), each one typed, and refuses any string value shaped like an identifier (a UUID, a MAC
address, a long hex or base32 run, anything containing "serial") (O3). That is a shape check: it keeps the
common hardware identifiers out, it cannot prove a free-text value names no machine. The `fingerprint` is the
room's salted hash, accepted only as 64 lowercase hex. Machine names are unique per person (O4). Availability
is the person's MAIN machine plus whichever machine is online now (O5); presence goes to the relay and never to
chain, so the availability record names `main` and nothing else. The availability record is optional: with none,
the person's PRIMARY machine is their first ACTIVE machine (`primary_machine`). The ROOT alone approves a person's
FIRST machine; after that the root or an active machine address of the person approves; an agent never does (O6)
— `may_register_machine` is that rule as a pure check. Adding an address to an existing machine is its own act
(`add_machine_address`, `may_add_machine_address`, the address bundle).

ADDRESS OWNERSHIP. An address belongs to ONE slot in the directory: one person's machine, or one agent, or a
person themself (their root, which is never a machine's). `check_address_unclaimed` is that wall, over the claims it
is handed: every machine and agent record, every 1.x actant leaf (`/actants/<aa>/<address>.yobj`: its `address`
and `addresses`), and the 2.0 address entries (`/<a>/<b>/<c>/<d>/<address>.yobj`) of the addresses in
question — which is what `directory_records(book, addresses=...)` returns. A caller that hands it one person's
records checks nothing across people; a 2.0 address entry it was not handed is not seen. Addresses are compared
by PUBLIC KEY (`address_key`), so one key under two ss58 prefixes is one address; and this module accepts only
prefix-42 addresses with a valid checksum. A retired machine or agent keeps its name and addresses and is NEVER
filed as active again (the never-reinstate rule rotated operator seats follow): a new machine needs a new name
and new addresses.

`register_machine` is POINTER-ONLY, as `update_whoami` is: the request book is public, so the person files the
machine's BUNDLE (`build_machine_bundle`) in their OWN principal book at `bundle_path(machine)`, and the request
carries only the machine name, that path and `bundle_sha256`. The bundle carries PROOF OF POSSESSION: each of the
machine's addresses signs, and each agent, over `bundle_signing_message(person, address, machine, nonce, role)`
(domain `mnem/register_machine/v2`; a v1 bundle, with its single `machine_address`, is refused: none was ever filed
live). The toolbox's `register_machine` reads the bundle there, checks the digest with `check_bundle_digest`, and
calls `read_machine_bundle` with an sr25519 verifier (`content.reqauth.sr25519_verifier()`) and
`directory_records(book, addresses=[person, *machine addresses, *agent addresses])`. `add_machine_address` is the
same pattern for ONE new address on an existing machine: its bundle (`build_address_bundle`, at
`address_bundle_path(machine)`) carries the new address's own signature over `address_signing_message`.

THE TWO PATH FAMILIES (docs/actants-and-invites-design.md §3, PR A). The records below sit under `/actants/` today.
From the rename on, a person's machine, agent and availability records may also sit under
`/people/<6 shards of the handle>/…` (`PEOPLE_FOLDER`). From PR B (machine 1.3.0) a machine whose `owner` is
`{handle}` is filed at BOTH paths by `file_machine`, the same record in one batch: the old path keyed by `person` (the
first address ever bound to the person, fixed for life; a person has no root) and `/people/…/<handle>/machines/`.
A handle-owned record makes no root claim, and the person's own 2.0 address entry does not count against it
(`check_address_unclaimed(handle=...)`): in the actants model every address of a person is one of their machines.
`kind_of` reads an absent kind as `workstation` (records filed before) and an unknown one as `unclassified`;
`is_interactive` is the one test for "a person sits at this machine". EVERY reader here
reads both: `directory_records` walks both folders and merges a record found in both (`merge_record_copies`): the
STRICTER status, the stricter kind (`unclassified` or headless over `workstation`), an address only one copy lists
read as retired, and an owner the two copies disagree on is NO owner (the ownership walls then refuse). Each
disagreement is reported to the caller's `findings` list.

The four writers (`file_machine`, `file_machine_address`, `file_agent_identity`, `file_availability`) take the
caller's ANCHOR: `anchor=None` anchors once, unpinned, as before; a callable is called once instead (the caller's
pinned anchor, so a dual-write of one machine is one batch); `False` stages the write and leaves the anchor to the
caller (several records, one batch). A staged write returns `STAGED`; an unchanged one still returns None.

Layout (beside the person's 1.x actant leaf `/actants/<aa>/<address>.yobj`, `aa` = address[1:3]):

    /.ytypes/{machine,agent_identity,availability}.ytype
    /actants/<aa>/<person>/machines/<machine>/machine.yobj               machine
    /actants/<aa>/<person>/machines/<machine>/identities/<agent>.yobj    agent_identity
    /actants/<aa>/<person>/availability.yobj                             availability

The three types are BOOK-LOCAL (no YIP). `machine` here is a person's machine as a member of the archive, not
an inventory item: the fleet's `/ytypes/machine/` records (servers, in the inventory book) are another thing, and
a book-local type resolves local-first inside the directory book, which holds no inventory records.

SUPERVISION (organization build plan B1, decided 2026-12-07). An agent record may carry `reports_to`: the address
of another agent of the SAME person (on any of that person's machines), or the person. Absent means the person.
Following `reports_to` upward must end at the person: a cycle, a chain longer than `MAX_REPORT_DEPTH` agents, a
supervisor the directory does not list as that person's agent, a retired supervisor (or one on a retired
machine) and a supervisor of ANOTHER person are all refused (`resolve_chain`, `check_new_agent`). Accountability
stays FLAT: every agent still names the person in `responsible`, and `identities_of` (the seat fan-out) does not
follow the chain, so revoking the person or retiring a machine reaches every agent exactly as before.
Supervision bounds SEATS only (`physical.agent_supervision.seat_refusal`: an agent is seated only where its person
and supervisors already sit). Reports travel as ordinary post-office messages signed by the sending actant; the directory records who
answers to whom, nothing more.

THE DIRECTORY IS ATTRIBUTION, NEVER PERMISSION (content.directory_actant's wall). A machine or agent record
seats nobody: a seat is the chain's answer, filed by the custodian's toolbox when it fulfils a
`register_machine` request. `identities_of` lists the addresses a fan-out WOULD seat; it grants nothing, and it
is only as sound as the records it reads — which must have been filed through these walls, after the
possession check.

Builders are pure and raise ValueError; writers take a Databook-like `book` (`define_type`, `file_record`,
`has_path`, `read_record`, `list_records`, `anchor`), re-run every wall on the record they are handed, and
anchor once per call, or not at all when nothing changed.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import math
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterable, Optional
from uuid import UUID, uuid5

from .addresses import is_ss58
from .directory_common import ACTANT_YTYPE, ACTANTS_FOLDER, _envelope, _s, _shard_ss58, check_namespace_path

#: The 2.0 directory's address entry (content.directory_identity.ADDRESS_YTYPE), kept as a literal so this
#: module does not import the identity module.
ADDRESS_YTYPE = "/ytypes/address/"
MACHINE_YTYPE = "/ytypes/machine/"
AGENT_IDENTITY_YTYPE = "/ytypes/agent_identity/"
AVAILABILITY_YTYPE = "/ytypes/availability/"
MACHINE_SESSION_YTYPE = "/ytypes/machine_session/"

#: The `/people/` family's folder (no leading slash, as `list_records` takes it) and what a staged write returns.
PEOPLE_FOLDER = "people"
STAGED = "staged"
MACHINE_STATUSES = ("active", "retired")
#: What a machine is: a person's `workstation` (an interactive machine with a person at it), a cloud VM or a Cloud
#: Run service/job (headless), or (1.3.0) `unclassified`: what a join writes for every machine no custodian has
#: ticked yet, READ AS HEADLESS (docs/actants-and-invites-design.md §7.7). Absent (a record filed before 1.3.0)
#: reads as `workstation` (§7.7 item 2); a value this build does not know reads as `unclassified` (`kind_of`).
MACHINE_KINDS = ("workstation", "cloud_vm", "cloud_run", "unclassified")
DEFAULT_MACHINE_KIND = "workstation"
UNCLASSIFIED_KIND = "unclassified"
HEADLESS_KINDS = ("cloud_vm", "cloud_run")
#: Where a DEPARTMENT's machines are kept (1.2.0): `/departments/<department key>/machines/<machine>/machine.yobj`.
DEPARTMENTS_FOLDER = "departments"
#: The status of one address on a machine. A retired machine's addresses are all retired.
MACHINE_ADDRESS_STATUSES = ("active", "retired")
#: The exact keys of one entry of a machine's `addresses[]`.
MACHINE_ADDRESS_KEYS = ("address", "status", "added_at")
AGENT_STATUSES = ("active", "retired")
ENVIRONMENTS = ("claude-code", "claude-app", "cloud-routine", "other")

#: A machine or agent name: lowercase `[a-z0-9-]`, 1–40 characters, starting with a letter or digit. It is a
#: path segment, so nothing else is allowed in it.
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}\Z")

#: The longest chain of agents `reports_to` may form, the asking agent included: a person's agents answer to one
#: another at most this deep before the chain ends at the person. A small constant on purpose (a loop of the
#: directory's own, never a place to hide a cycle).
MAX_REPORT_DEPTH = 8

#: An identity handle (content.directory_identity): 8 characters of a lowercase base32-like alphabet.
_HANDLE_RE = re.compile(r"^[0-9a-hjkmnp-tv-z]{8}\Z")

#: The CLOSED list of spec fields, and each one's type: exactly what the room reads (plan B2). A field the room
#: starts reading is added here by a PR; any other key is refused. Lists the room reads (Claude environments,
#: capabilities) are one comma-separated string.
SPEC_FIELDS: dict = {
    "os": str, "os_version": str, "model": str, "chip": str, "room_version": str,
    "claude_environments": str, "capabilities": str,
    "cores": int, "memory_gb": float, "disk_total_gb": float, "disk_free_gb": float,
}
SPEC_VALUE_CHARS = 200
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}\Z")
_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f  ]")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z")

# identifier-shaped values (O3): refused in every spec string
_UUID_RE = re.compile(r"[0-9A-Fa-f]{8}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{12}")
_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}")
_HEX_RUN_RE = re.compile(r"[0-9A-Fa-f]{12,}")
_UPPER_RUN_RE = re.compile(r"[A-Z0-9]{10,}")       # base32 / serial-like: counts when it mixes letters and digits
_LOWER_RUN_RE = re.compile(r"[a-z0-9]{16,}")

_MACHINE_UUID_NAMESPACE = UUID("3e6b1f0a-58c2-4d97-9a1e-6f2c8b4d7e15")
_AGENT_UUID_NAMESPACE = UUID("9d4a7c2e-1b85-4f36-8e0d-2a7f5c9b1e48")
_AVAILABILITY_UUID_NAMESPACE = UUID("c5e28f14-7a3d-4b69-9f02-8d1e6a4c3b57")


# ---- the book-local type documents ------------------------------------------------------------------------

def _local_type(name: str, label: str, description: str, properties: dict, required: list,
                singleton: bool = False, version: str = "1.0.0") -> dict:
    return {
        "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
        "$version": version,
        "$role": "type-definition",
        "name": name,
        "label": label,
        "description": description,
        "kind": "concrete",
        "final": False,
        "singleton": singleton,
        "inherits_from": ["/ytypes/base/"],
        "definition": {"predicateGroups": {}},
        "schema": {"type": "object", "properties": properties, "required": required},
    }


_JSON_TYPE = {str: "string", int: "integer", float: "number"}

MACHINE_LOCAL_TYPE: dict = _local_type(
    "machine", "Machine",
    "A machine a person has joined to the archive, with its own chain address(es). Its spec is drawn from a closed "
    "list of typed fields the person ticked; identifier-shaped values are refused. Unique by name per person. "
    "A directory, never a permission. Book-local to the directory. "
    "1.0.0 -> 1.1.0 (O16): `addresses` (the machine's own addresses, each {address, status, added_at}; never the "
    "person's root) replaces the single `machine_address`, which is kept only so a 1.0.0 record still reads (as a "
    "one-item list) and is never written from 1.1.0; optional `holds_root` (the root was entered on this machine). "
    "1.1.0 -> 1.2.0 (department machines): optional `owner` ({person} or {department}, never both) and `kind` "
    "(workstation | cloud_vm | cloud_run; absent reads as workstation). A DEPARTMENT machine carries `owner` "
    "{department: path} and no `person` (so `person` is no longer required): it holds only its own addresses, "
    "is never a person's, and is never an actant of the department's channel. A record with no `owner` is its "
    "`person`'s machine. "
    "1.2.0 -> 1.3.0 (actants, PR B): `owner` may be {handle} (the person's opaque directory handle; a person has no "
    "root address), and then `person` is only the record's OLD-PATH KEY (the first address ever bound to the "
    "person, fixed for life) and `kind` is required; `kind` gains `unclassified` (written at join until the "
    "custodian ticks the machine, and read as headless); `fingerprint` is optional for a handle-owned record. "
    "A handle-owned record is filed at BOTH /actants/<aa>/<person>/machines/<m>/ and "
    "/people/<6 shards>/<handle>/machines/<m>/, the same record, in one batch.",
    {
        "person": _s("a canonical ss58 address: the person's ROOT address on a record filed before 1.3.0; on a "
                     "handle-owned (1.3.0) record only the OLD-PATH KEY (the first address ever bound to the person, "
                     "fixed for life), never an owner"),
        "machine": {"type": "string", "pattern": NAME_RE.pattern.replace("\\Z", "$"),
                    "description": "the machine's name, unique per person"},
        "addresses": {"type": "array", "minItems": 0,
                      "items": {"type": "object",
                                "properties": {
                                    "address": _s("an ss58 minted on this machine; never the person's root, "
                                                  "never an agent's"),
                                    "status": {"type": "string", "enum": list(MACHINE_ADDRESS_STATUSES),
                                               "description": "active or retired"},
                                    "added_at": _s("ISO 8601"),
                                },
                                "required": list(MACHINE_ADDRESS_KEYS),
                                "additionalProperties": False},
                      "description": "the machine's own non-agent addresses, in the order they were added; the "
                                     "one source of which address is on which machine. At least one, except a "
                                     "retired machine that holds_root (a retired 1.0.0 record on the root)"},
        "holds_root": {"type": "boolean",
                       "description": "true when the person's root (recovery words) was entered on this machine; "
                                      "the root is never one of its addresses. A display flag, backed only by the "
                                      "requester's signature over the bundle digest; it grants nothing"},
        "machine_address": _s("1.0.0 only: the single address the room on this machine joined with. Read as a "
                              "one-item `addresses`; never written from 1.1.0"),
        "owner": {"type": "object",
                  "properties": {"person": _s("the owning person, as `person` names them"),
                                 "department": _s("the owning department's namespace path (/finance/accounts)"),
                                 "handle": _s("1.3.0: the owning person's directory handle (8 characters)")},
                  "additionalProperties": False,
                  "description": "exactly one of person, handle or department. Absent means the record's "
                                 "`person`"},
        "kind": {"type": "string", "enum": list(MACHINE_KINDS),
                 "description": "workstation, cloud_vm, cloud_run or (1.3.0) unclassified, which reads as "
                                "headless; absent reads as workstation"},
        "spec": {"type": "object",
                 "properties": {k: {"type": _JSON_TYPE[t]} for k, t in SPEC_FIELDS.items()},
                 "additionalProperties": False,
                 "description": "the ticked fields from a closed list; never an identifier"},
        "fingerprint": {"type": "string", "pattern": FINGERPRINT_RE.pattern.replace("\\Z", "$"),
                        "description": "the room's salted hash, 64 lowercase hex; never computed by the archive"},
        "status": {"type": "string", "enum": list(MACHINE_STATUSES), "description": "active or retired"},
        "joined_at": _s("ISO 8601"),
        "retired_at": _s("ISO 8601"),
    },
    ["machine", "spec", "status", "joined_at"],
    version="1.3.0")

AGENT_IDENTITY_LOCAL_TYPE: dict = _local_type(
    "agent_identity", "Agent identity",
    "A named agent on one of a person's machines, with its own chain address. The person is responsible for "
    "it. It may report to another agent of the same person (on any of their machines) or to the person; the "
    "chain must end at the person. A directory, never a permission. Book-local to the directory. "
    "1.0.0 -> 1.1.0: optional `reports_to`.",
    {
        "person": _s("the person's canonical ss58"),
        "machine": _s("the machine the agent runs on"),
        "agent": {"type": "string", "pattern": NAME_RE.pattern.replace("\\Z", "$"),
                  "description": "the agent's name, unique per machine"},
        "address": _s("the agent's ss58"),
        "environment": {"type": "string", "enum": list(ENVIRONMENTS),
                        "description": "where the agent runs"},
        "responsible": _s("the ss58 of the person responsible for the agent — always the person"),
        "reports_to": _s("optional: the ss58 of the agent this one answers to (an agent of the same person, on "
                         "any of their machines) or of the person; absent means the person"),
        "status": {"type": "string", "enum": list(AGENT_STATUSES), "description": "active or retired"},
        "created_at": _s("ISO 8601"),
        "retired_at": _s("ISO 8601"),
    },
    ["person", "machine", "agent", "address", "environment", "responsible", "status", "created_at"],
    version="1.1.0")

AVAILABILITY_LOCAL_TYPE: dict = _local_type(
    "availability", "Availability",
    "A person's MAIN machine. Who is online now is presence, which goes to the relay and never to chain, so "
    "this record has no hours and no online state. Book-local to the directory.",
    {
        "person": _s("the person's canonical ss58"),
        "main": _s("the name of the person's main machine"),
        "updated_at": _s("ISO 8601"),
    },
    ["person", "main", "updated_at"])

CONNECT_MODES = ("operate", "view")

MACHINE_SESSION_LOCAL_TYPE: dict = _local_type(
    "machine_session", "Machine session",
    "One entry in a DEPARTMENT machine's append-only session log: a person (their handle) connected from one of "
    "their own machine addresses at a time, in `operate` (actant of the department's channel) or `view` "
    "(listener) mode, after the connect check passed and the machine's gate accepted a challenge that address "
    "signed. Never rewritten or removed: one entry per connect, named by its nonce. It records who connected; it "
    "grants nothing. Book-local to the directory.",
    {
        "department": _s("the owning department's namespace path"),
        "machine": _s("the department machine's name"),
        "person": _s("the connecting person's handle"),
        "address": _s("the person's own machine address the challenge was signed from"),
        "at": _s("ISO 8601, when the challenge was accepted"),
        "mode": {"type": "string", "enum": list(CONNECT_MODES),
                 "description": "operate (actant of the department channel) or view (listener)"},
        "nonce": _s("the challenge's nonce, 32-64 lowercase hex; one entry per nonce"),
    },
    ["department", "machine", "person", "address", "at", "mode", "nonce"])

LOCAL_TYPES: tuple = (MACHINE_LOCAL_TYPE, AGENT_IDENTITY_LOCAL_TYPE, AVAILABILITY_LOCAL_TYPE,
                      MACHINE_SESSION_LOCAL_TYPE)


# ---- addresses: prefix-42 ss58, compared by public key -----------------------------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SS58_PREFIX = 42
#: No ss58 address with a 32-byte key is longer than this; anything longer is refused BEFORE the (quadratic)
#: base58 decode runs.
SS58_MAX_CHARS = 60


def _ss58_parts(address: Any) -> Optional[tuple]:
    """`(prefix, public_key)` of an ss58 address whose checksum holds, else None. Pure Python (no scalecodec),
    so the content venv canonicalises too. A two-byte prefix is reported as -1: never 42."""
    if not isinstance(address, str) or not address or len(address) > SS58_MAX_CHARS:
        return None
    n = 0
    for c in address:
        i = _B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    pad = len(address) - len(address.lstrip("1"))
    raw = b"\0" * pad + (n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b"")
    if not raw:
        return None
    if raw[0] < 64:
        plen, prefix = 1, raw[0]
    elif raw[0] < 128:
        plen, prefix = 2, -1
    else:
        return None
    if len(raw) != plen + 32 + 2:
        return None
    body, check = raw[:-2], raw[-2:]
    if hashlib.blake2b(b"SS58PRE" + body, digest_size=64).digest()[:2] != check:
        return None
    return prefix, body[plen:]


_HEX_KEY_RE = re.compile(r"^0x[0-9a-fA-F]{64}\Z")


def address_key(address: Any) -> str:
    """The comparison key of an address: its public key (hex) when it decodes with a valid checksum — or when it
    IS a public key written as `0x` + 64 hex, which the chain accepts as an AccountId too — else the string itself.
    So one key spelled under two ss58 prefixes, or as hex, compares EQUAL (B1d: an agent's key written as hex is
    still that agent)."""
    if isinstance(address, str) and _HEX_KEY_RE.match(address):
        return address[2:].lower()
    parts = _ss58_parts(address)
    return parts[1].hex() if parts else f"raw:{address}"


def is_key_address(value: Any) -> bool:
    """True only for an address spelled EXACTLY as a key: an ss58 string with a valid checksum (any prefix), or `0x` +
    64 hex. Nothing else — not a padded spelling: the chain's encoder strips trailing whitespace, so `"<agent> "` is
    the agent's account on chain while `address_key` gives it a `raw:` key that matches no directory record (B1d,
    review 2)."""
    return isinstance(value, str) and (bool(_HEX_KEY_RE.match(value)) or _ss58_parts(value) is not None)


def is_canonical_address(value: Any) -> bool:
    """True only for a chain address in its ONE canonical spelling: prefix 42 with a valid checksum (`_address`'s
    rule, as a predicate). One sr25519 key has many ss58 spellings (one per prefix); an inbox (plan D3) admits a
    sender only in this one, so a key cannot appear as several senders."""
    try:
        _address(value, "address")
    except ValueError:
        return False
    return True


def same_address(a: Any, b: Any) -> bool:
    return address_key(a) == address_key(b)


# ---- paths ------------------------------------------------------------------------------------------------

def check_name(name: Any, what: str = "machine") -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ValueError(f"a {what} name is lowercase [a-z0-9-], 1-40 characters, starting with a letter or "
                         f"digit; got {name!r}")
    return name


def person_root(person: str) -> str:
    return f"/{ACTANTS_FOLDER}/{_shard_ss58(person)}/{person}"


def machines_folder(person: str) -> str:
    """The folder (no leading slash, as `list_records` takes it) holding every machine and agent record."""
    return f"{person_root(person)}/machines"[1:]


def machine_path(person: str, machine: str) -> str:
    return f"{person_root(person)}/machines/{check_name(machine)}/machine.yobj"


def agent_path(person: str, machine: str, agent: str) -> str:
    return f"{person_root(person)}/machines/{check_name(machine)}/identities/{check_name(agent, 'agent')}.yobj"


def check_department(path: Any) -> str:
    """`path` when it is a well-formed department (namespace) path, else ValueError. An address is never one."""
    return check_namespace_path(path)                   # the ONE rule for namespace paths (the leaf)


def department_key(department: str) -> str:
    """A department path as one folder name: `/finance/accounts` -> `finance.accounts` (segments are
    `[a-z0-9-]`, so `.` never collides)."""
    return check_department(department)[1:].replace("/", ".")


def department_machines_folder(department: str) -> str:
    """The folder (no leading slash) holding one department's machine records."""
    return f"{DEPARTMENTS_FOLDER}/{department_key(department)}/machines"


def department_machine_path(department: str, machine: str) -> str:
    return f"/{department_machines_folder(department)}/{check_name(machine)}/machine.yobj"


def machine_path_of(record: dict) -> str:
    """Where a machine record lives: under its department, or under its person (for a handle-owned 1.3.0 record,
    the OLD path, keyed by `person`; `machine_paths_of` gives both)."""
    dept = (record.get("owner") or {}).get("department") if isinstance(record.get("owner"), dict) else None
    if dept:
        return department_machine_path(dept, record["machine"])
    return machine_path(record["person"], record["machine"])


def machine_paths_of(record: dict) -> list:
    """Every path a machine record is filed at: for a handle-owned (1.3.0) record the old path AND the `/people/`
    path, in that order (the old copy first, so a tightening reaches old readers first; design §3); else one."""
    h = handle_of_machine(record)
    out = [machine_path_of(record)]
    if h is not None:
        out.append(people_machine_path(h, record["machine"]))
    return out


def availability_path(person: str) -> str:
    return f"{person_root(person)}/availability.yobj"


# ---- walls ------------------------------------------------------------------------------------------------

def _address(value: Any, what: str) -> str:
    ok = isinstance(value, str) and len(value) <= SS58_MAX_CHARS and is_ss58(value)   # the cheap checks FIRST
    parts = _ss58_parts(value) if ok else None
    if not ok or parts is None or parts[0] != SS58_PREFIX:
        raise ValueError(f"{what} must be a prefix-42 ss58 address with a valid checksum, got {value!r}")
    return value


def _when(value: Any, what: str) -> str:
    """A REAL ISO 8601 date-time: the shape, and then a parse (so 2026-13-45T99:99:99Z is refused)."""
    if not isinstance(value, str) or not _ISO_RE.match(value):
        raise ValueError(f"{what} must be an ISO 8601 time (YYYY-MM-DDThh:mm:ssZ), got {value!r}")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        raise ValueError(f"{what} is not a real date and time: {value!r}") from None
    return value


def identifier_shape(value: str) -> Optional[str]:
    """What identifier `value` looks like, or None. A SHAPE check (O3): UUIDs, MAC addresses, runs of 12+ hex
    characters (IMEIs, raw ids), serial-like runs that mix letters and digits (10+ upper, 16+ lower), and any
    text containing "serial"."""
    if "serial" in value.lower():
        return "a serial number"
    if _UUID_RE.search(value):
        return "a UUID"
    if _MAC_RE.search(value):
        return "a MAC address"
    if _HEX_RUN_RE.search(value):
        return "a long hex run"
    for rx in (_UPPER_RUN_RE, _LOWER_RUN_RE):
        for m in rx.finditer(value):
            run = m.group(0)
            if any(c.isdigit() for c in run) and any(c.isalpha() for c in run):
                return "a serial-like run"
    return None


def check_spec(spec: Any) -> dict:
    """The ticked spec fields, checked: keys from the CLOSED `SPEC_FIELDS` list (anything else is refused, so
    no reader can slip in an identifier under a new name), each of its type — integer `cores`, finite
    non-negative numbers for the sizes, one-line strings of at most SPEC_VALUE_CHARS for the rest — and no
    string shaped like an identifier (`identifier_shape`)."""
    if not isinstance(spec, dict):
        raise ValueError("spec is an object of the fields the person ticked")
    unknown = sorted(str(k) for k in spec if k not in SPEC_FIELDS)
    if unknown:
        raise ValueError(f"spec may record only {sorted(SPEC_FIELDS)}; refused {unknown}")
    out = {}
    for k, v in spec.items():
        t = SPEC_FIELDS[k]
        if t is str:
            if not isinstance(v, str) or len(v) > SPEC_VALUE_CHARS or _CONTROL_RE.search(v):
                raise ValueError(f"spec.{k} is one line of at most {SPEC_VALUE_CHARS} characters")
            shape = identifier_shape(v)
            if shape:
                raise ValueError(f"spec.{k} looks like {shape}: identifiers are never recorded")
        elif t is int:
            if type(v) is not int or v < 0:
                raise ValueError(f"spec.{k} is a non-negative integer")
        else:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
                raise ValueError(f"spec.{k} is a non-negative number")
        out[k] = v
    return out


def _fingerprint(value: Any) -> str:
    if not isinstance(value, str) or not FINGERPRINT_RE.match(value):
        raise ValueError("fingerprint is the room's salted hash: exactly 64 lowercase hex characters")
    return value


def _status(status: Any, retired_at: Optional[str], allowed: tuple) -> Optional[str]:
    if status not in allowed:
        raise ValueError(f"status must be one of {allowed}, got {status!r}")
    if status == "retired":
        return _when(retired_at, "retired_at")
    if retired_at is not None:
        raise ValueError("an active record carries no retired_at")
    return None


# ---- builders (pure) --------------------------------------------------------------------------------------

def _machine_address_entries(person: Optional[str], addresses: Any, joined_at: str, status: str,
                             holds_root: bool = False) -> list:
    """`addresses` checked and normalised to `[{address, status, added_at}]`. A bare string is an ACTIVE address
    added at `joined_at`. Walls: at least one — except a RETIRED machine that `holds_root`, which may list none (a
    retired 1.0.0 record whose only address was the root: a retirement is never refused); each a prefix-42 address that is NOT the person's root (O16: the root
    is recorded only as `holds_root`); none twice (by public key); exactly the three keys; a real `added_at`; and a
    retired machine has no active address."""
    if isinstance(addresses, (str, bytes, dict)) or not isinstance(addresses, (list, tuple)):
        raise ValueError("addresses is a non-empty list of the machine's own addresses")
    if not addresses and not (status == "retired" and holds_root is True):
        raise ValueError("addresses is a non-empty list of the machine's own addresses (only a retired machine "
                         "that holds_root may list none)")
    out, keys = [], set()
    for i, a in enumerate(addresses):
        if isinstance(a, str):
            a = {"address": a, "status": "active", "added_at": joined_at}
        if not isinstance(a, dict) or set(a) != set(MACHINE_ADDRESS_KEYS):
            raise ValueError(f"addresses[{i}] is exactly {list(MACHINE_ADDRESS_KEYS)}")
        _address(a["address"], f"addresses[{i}].address")
        if person is not None and same_address(a["address"], person):
            raise ValueError(f"addresses[{i}] is the person's root address ({person}): the root is never a "
                             f"machine's address; record it as holds_root")
        if address_key(a["address"]) in keys:
            raise ValueError(f"addresses[{i}] ({a['address']}) is listed twice")
        keys.add(address_key(a["address"]))
        if a["status"] not in MACHINE_ADDRESS_STATUSES:
            raise ValueError(f"addresses[{i}].status must be one of {MACHINE_ADDRESS_STATUSES}, got {a['status']!r}")
        if status == "retired" and a["status"] != "retired":
            raise ValueError("a retired machine has no active address")
        _when(a["added_at"], f"addresses[{i}].added_at")
        out.append({"address": a["address"], "status": a["status"], "added_at": a["added_at"]})
    return out


def _owner(person: Optional[str], owner: Any) -> tuple:
    """`(person | None, department | None, handle | None)` from the record's `person` and optional `owner`: exactly
    one owner. `owner` is `{person: <the record's person>}`, `{handle: h}` (1.3.0) or `{department: path}`; a
    person machine may omit it (absent means `person`). An address-shaped department is refused (a department is a
    path, never a key). A handle-owned record still names `person`: its old-path key, never a root."""
    if owner is None:
        if person is None:
            raise ValueError("a machine has an owner: a person, or a department (owner {department: path})")
        return person, None, None
    if not isinstance(owner, dict) or len(owner) != 1 or set(owner) - {"person", "department", "handle"}:
        raise ValueError("owner is exactly one of {person: ...}, {handle: ...} or {department: path}")
    if "department" in owner:
        if person is not None:
            raise ValueError("a machine is owned by a person or by a department, never both: a department "
                             "machine carries no person")
        return None, check_department(owner["department"]), None
    if "handle" in owner:
        h = owner["handle"]
        if not isinstance(h, str) or not _HANDLE_RE.match(h):
            raise ValueError("owner.handle is a directory handle (8 lowercase characters)")
        if person is None:
            raise ValueError("a handle-owned machine still names `person`: its old-path key, the first address "
                             "ever bound to the person (design §3)")
        return person, None, h
    if person is None or owner["person"] != person:
        raise ValueError("owner.person is the machine's own person")
    return person, None, None


def build_machine(person: Optional[str], machine: str, *, addresses: Any, spec: dict, fingerprint: str,
                 joined_at: str, status: str = "active", retired_at: Optional[str] = None,
                 holds_root: bool = False, owner: Any = None, kind: Optional[str] = None) -> dict:
    """A `/ytypes/machine/` yObj, 1.1.0 (the directory's book-local type). `uuid` is uuid5 of (person, machine), so
    a re-file of the same machine supersedes in place. `addresses` is the machine's own addresses (strings, or
    `{address, status, added_at}` entries; `_machine_address_entries` walls them); never the person's root, which is
    recorded only as `holds_root: true` (written only when true).

    `holds_root` is a DISPLAY flag: it says the root was entered on this machine, as the person's room reported it in
    the bundle, backed only by the requester's signature over the bundle digest. Nothing proves it, and nothing may
    rest on it (it grants nothing and seats nothing).

    1.2.0: `owner` ({department: path}, with `person` None) makes a DEPARTMENT machine: no `person` is written, the
    department path is the owner, and `holds_root` is refused (a department has no root). `kind` is one of
    `MACHINE_KINDS`; both are written only when given (a record without them reads as its person's workstation).

    1.3.0: `owner={"handle": h}` makes a HANDLE-OWNED machine (a person has no root): `person` is then only the
    old-path key (the first address ever bound to the person), which may be one of the machine's own addresses;
    `kind` is required (`unclassified` until the custodian ticks it); `holds_root` is refused; `fingerprint` may be
    None (the intake's header is a hint and may be absent). `uuid` is still uuid5 of (person, machine), so the
    copy at the old path and the copy under `/people/` are one machine (`merge_record_copies`)."""
    person, department, handle = _owner(person, owner)
    if person is not None:
        _address(person, "person")
    if kind is not None and kind not in MACHINE_KINDS:
        raise ValueError(f"kind must be one of {MACHINE_KINDS}, got {kind!r}")
    if handle is not None and kind is None:
        raise ValueError("a handle-owned machine carries its kind (unclassified until the custodian ticks it)")
    if department is not None and holds_root:
        raise ValueError("a department machine holds no root")
    if handle is not None and holds_root:
        raise ValueError("a handle-owned machine holds no root: the person has none")
    check_name(machine)
    _when(joined_at, "joined_at")
    if type(holds_root) is not bool:
        raise ValueError("holds_root must be a bool")
    entries = _machine_address_entries(person if handle is None else None, addresses, joined_at, status, holds_root)
    ticked = check_spec(spec)
    fp = None if (handle is not None and fingerprint is None) else _fingerprint(fingerprint)
    retired = _status(status, retired_at, MACHINE_STATUSES)
    who = person if department is None else department
    yobj = _envelope(MACHINE_YTYPE, "Machine", f"machine-{machine}", machine,
                     f"{machine}, a machine of {handle or who}",
                     str(uuid5(_MACHINE_UUID_NAMESPACE, f"{who}:{machine}")))
    yobj.update({"machine": machine, "addresses": entries, "spec": ticked, "status": status, "joined_at": joined_at})
    if fp is not None:
        yobj["fingerprint"] = fp
    if person is not None:
        yobj["person"] = person
    if owner is not None:
        yobj["owner"] = ({"department": department} if department is not None
                         else {"handle": handle} if handle is not None else {"person": person})
    if kind is not None:
        yobj["kind"] = kind
    if holds_root:
        yobj["holds_root"] = True
    if retired:
        yobj["retired_at"] = retired
    return yobj


def is_legacy_machine(record: Any) -> bool:
    """True for a 1.0.0 machine record: a single `machine_address`, no `addresses`."""
    return isinstance(record, dict) and record.get("ytype") == MACHINE_YTYPE and "addresses" not in record \
        and "machine_address" in record


def owner_of(record: Any) -> Optional[tuple]:
    """`("person", person)`, `("handle", h)` (1.3.0) or `("department", path)` as READ: the record's `owner` when it has one, else its
    `person` (every record filed before 1.2.0). None for anything that is not a machine record. Never raises."""
    if not isinstance(record, dict) or record.get("ytype") != MACHINE_YTYPE:
        return None
    o = record.get("owner")
    if isinstance(o, dict):
        if isinstance(o.get("department"), str):
            return ("department", o["department"])
        if isinstance(o.get("handle"), str):
            return ("handle", o["handle"])
        if isinstance(o.get("person"), str):
            return ("person", o["person"])
    if isinstance(record.get("person"), str):
        return ("person", record["person"])
    return None


def kind_of(record: Any) -> str:
    """The machine's `kind` as READ: absent reads as `workstation` on a record filed before 1.3.0 (design §7.7 item
    2), but as `unclassified` on a HANDLE-OWNED record (one exists only from 1.3.0, whose builder requires the kind:
    one without is hand-filed or a bad copy, and fails closed); a value this build does not know reads as
    `unclassified`, the strictest (never as a workstation)."""
    if not isinstance(record, dict):
        return DEFAULT_MACHINE_KIND
    if record.get("kind") is None:
        return UNCLASSIFIED_KIND if handle_of_machine(record) is not None else DEFAULT_MACHINE_KIND
    k = record.get("kind")
    return k if k in MACHINE_KINDS else UNCLASSIFIED_KIND


def handle_of_machine(record: Any) -> Optional[str]:
    """The owning handle of a 1.3.0 handle-owned machine record, else None. Never raises."""
    o = owner_of(record)
    return o[1] if o is not None and o[0] == "handle" else None


def is_interactive(record: Any) -> bool:
    """True only for an ACTIVE machine record whose kind READS as `workstation` and whose owner the two path copies
    agree on. An `unclassified` (unticked), headless, retired or disputed machine is never interactive."""
    return (isinstance(record, dict) and record.get("ytype") == MACHINE_YTYPE and record.get("status") == "active"
            and not record.get("owner_disagrees") and kind_of(record) == DEFAULT_MACHINE_KIND)


def is_department_machine(record: Any) -> bool:
    o = owner_of(record)
    return o is not None and o[0] == "department"


def machine_address_entries(record: Any) -> list:
    """The `[{address, status, added_at}]` of a machine record, as READ. A 1.1.0 record's `addresses` (entries that
    are not objects are dropped); a 1.0.0 record's single `machine_address` as a one-item list, with the machine's
    status and `joined_at` — EXCEPT when that address is the person's own root (B1's first-machine wall): the root is
    never a machine's address, so it reads as no address (and `holds_root`). Never raises."""
    if not isinstance(record, dict) or record.get("ytype") != MACHINE_YTYPE:
        return []
    if "addresses" in record:
        lst = record.get("addresses")
        return [a for a in lst if isinstance(a, dict)] if isinstance(lst, list) else []
    addr = record.get("machine_address")
    if not isinstance(addr, str) or not addr or same_address(addr, record.get("person")):
        return []
    st = "active" if record.get("status") == "active" else "retired"
    return [{"address": addr, "status": st, "added_at": record.get("joined_at")}]


def machine_holds_root(record: Any) -> bool:
    """`holds_root` as READ: the 1.1.0 flag, or a 1.0.0 record whose `machine_address` is the person's root."""
    if not isinstance(record, dict) or record.get("ytype") != MACHINE_YTYPE:
        return False
    if is_legacy_machine(record):
        addr = record.get("machine_address")
        return isinstance(addr, str) and same_address(addr, record.get("person"))
    return record.get("holds_root") is True


def machine_addresses_of(record: Any, *, active_only: bool = False) -> list:
    """The addresses (strings) on a machine record, as READ (`machine_address_entries`). With `active_only`, only
    the exact status "active" — and none at all unless the MACHINE is exactly "active"."""
    if active_only and (not isinstance(record, dict) or record.get("status") != "active"):
        return []
    return [a.get("address") for a in machine_address_entries(record)
            if isinstance(a.get("address"), str) and (not active_only or a.get("status") == "active")]


def upgrade_machine(record: dict) -> dict:
    """A 1.0.0 machine record rewritten as the 1.1.0 record its builder makes (`addresses` from the single
    `machine_address`, `holds_root` when that address was the person's root); a 1.1.0 record is returned as is.
    Raises ValueError when the old record breaks a wall the builder runs. A 1.0.0 record whose only address was the
    root has no machine address left and cannot be written as an ACTIVE 1.1.0 record (ValueError); `retire_machine`
    writes it back retired, with no address and `holds_root`."""
    if not is_legacy_machine(record):
        return record
    entries = machine_address_entries(record)
    return build_machine(record["person"], record["machine"], addresses=entries, spec=record["spec"],
                         fingerprint=record["fingerprint"], joined_at=record["joined_at"],
                         status=record["status"], retired_at=record.get("retired_at"),
                         holds_root=machine_holds_root(record))


def build_agent_identity(person: str, machine: str, agent: str, *, address: str, environment: str,
                         responsible: str, created_at: str, status: str = "active",
                         retired_at: Optional[str] = None, reports_to: Optional[str] = None) -> dict:
    """A `/ytypes/agent_identity/` yObj. `responsible` must BE the person (O2): an agent under a person's
    machine is that person's to answer for, and no one else's. An agent never has the person's own address.
    `reports_to`, when given, is a prefix-42 address that is not the agent's own; WHICH agent (or the person) it
    may name is a question about the directory, answered by `check_new_agent` / `resolve_chain`, not here."""
    _address(person, "person")
    check_name(machine)
    check_name(agent, "agent")
    _address(address, "address")
    if same_address(address, person):
        raise ValueError(f"an agent's address is its own, never the person's ({person})")
    if environment not in ENVIRONMENTS:
        raise ValueError(f"environment must be one of {ENVIRONMENTS}, got {environment!r}")
    if responsible != person:
        raise ValueError(f"the person responsible for an agent under {person}'s machine is {person}, "
                         f"not {responsible!r}")
    if reports_to is not None:
        _address(reports_to, "reports_to")
        if same_address(reports_to, address):
            raise ValueError("an agent cannot report to itself")
    _when(created_at, "created_at")
    retired = _status(status, retired_at, AGENT_STATUSES)
    yobj = _envelope(AGENT_IDENTITY_YTYPE, "Agent identity", f"agent-{machine}-{agent}", agent,
                     f"{agent} on {machine}, responsible {person}",
                     str(uuid5(_AGENT_UUID_NAMESPACE, f"{person}:{machine}:{agent}")))
    yobj.update({"person": person, "machine": machine, "agent": agent, "address": address,
                 "environment": environment, "responsible": responsible, "status": status,
                 "created_at": created_at})
    if reports_to is not None:
        yobj["reports_to"] = reports_to
    if retired:
        yobj["retired_at"] = retired
    return yobj


def machine_session_path(department: str, machine: str, nonce: str) -> str:
    """Where one session entry lives: under its department machine, named by its nonce (so a nonce is used once)."""
    return f"/{department_machines_folder(department)}/{check_name(machine)}/sessions/{_nonce(nonce)}.yobj"


def build_machine_session(department: str, machine: str, *, person: str, address: str, at: str, mode: str,
                          nonce: str) -> dict:
    """A `/ytypes/machine_session/` yObj (pure). `person` is the connecting person's HANDLE (8 characters of the
    identity directory's alphabet; never an address), `address` the machine address they signed from. uuid5 of
    (department, machine, nonce)."""
    check_department(department)
    check_name(machine)
    if not isinstance(person, str) or not _HANDLE_RE.match(person):
        raise ValueError(f"person is the connecting person's handle, got {person!r}")
    _address(address, "address")
    _when(at, "at")
    if mode not in CONNECT_MODES:
        raise ValueError(f"mode must be one of {CONNECT_MODES}, got {mode!r}")
    _nonce(nonce)
    yobj = _envelope(MACHINE_SESSION_YTYPE, "Machine session", f"session-{nonce[:12]}", f"{person} on {machine}",
                     f"{person} connected to {department}'s machine {machine}",
                     str(uuid5(_MACHINE_UUID_NAMESPACE, f"session:{department}:{machine}:{nonce}")))
    yobj.update({"department": department, "machine": machine, "person": person, "address": address, "at": at,
                 "mode": mode, "nonce": nonce})
    return yobj


def build_availability(person: str, *, main: str, updated_at: str) -> dict:
    """A `/ytypes/availability/` yObj: the person's main machine. No hours, no online state (O5)."""
    _address(person, "person")
    check_name(main)
    _when(updated_at, "updated_at")
    yobj = _envelope(AVAILABILITY_YTYPE, "Availability", "availability", f"{person}'s main machine",
                     f"{person}'s main machine is {main}",
                     str(uuid5(_AVAILABILITY_UUID_NAMESPACE, person)))
    yobj.update({"person": person, "main": main, "updated_at": updated_at})
    return yobj


def _strip(r: dict) -> dict:
    return {k: v for k, v in r.items() if k != "ytype_version"}


def _same(a: dict, b: dict) -> bool:
    return _strip(a) == _strip(b)


def _rebuilt(record: Any) -> dict:
    """The record its builder makes from `record`'s fields — so EVERY wall runs again (addresses, names,
    spec, fingerprint, times, status vs retired_at) — refused unless it is exactly that record."""
    if not isinstance(record, dict):
        raise ValueError("a record is an object")
    try:
        if record.get("ytype") == MACHINE_YTYPE:
            if "machine_address" in record:
                raise ValueError("a 1.0.0 machine record (machine_address) is read, never written: write the "
                                 "1.1.0 shape (addresses[]; upgrade_machine)")
            out = build_machine(record.get("person"), record["machine"], addresses=record["addresses"],
                               spec=record["spec"], fingerprint=record.get("fingerprint"),
                               joined_at=record["joined_at"], status=record["status"],
                               retired_at=record.get("retired_at"), holds_root=record.get("holds_root", False),
                               owner=record.get("owner"), kind=record.get("kind"))
        elif record.get("ytype") == AGENT_IDENTITY_YTYPE:
            out = build_agent_identity(record["person"], record["machine"], record["agent"],
                                       address=record["address"], environment=record["environment"],
                                       responsible=record["responsible"], created_at=record["created_at"],
                                       status=record["status"], retired_at=record.get("retired_at"),
                                       reports_to=record.get("reports_to"))
        elif record.get("ytype") == AVAILABILITY_YTYPE:
            out = build_availability(record["person"], main=record["main"], updated_at=record["updated_at"])
        elif record.get("ytype") == MACHINE_SESSION_YTYPE:
            out = build_machine_session(record["department"], record["machine"], person=record["person"],
                                        address=record["address"], at=record["at"], mode=record["mode"],
                                        nonce=record["nonce"])
        else:
            raise ValueError(f"not a machine, agent_identity or availability record: {record.get('ytype')!r}")
    except (KeyError, TypeError) as e:
        raise ValueError(f"the record is missing or mistypes a field ({e})") from None
    if not _same(out, record):
        diff = sorted(k for k in set(_strip(out)) | set(_strip(record)) if out.get(k) != record.get(k))
        raise ValueError(f"the record is not one the builder makes (fields {diff})")
    return out


# ---- supervision: agents answering to agents of the same person -----------------------------------------------

class ChainError(ValueError):
    """An agent's `reports_to` chain that does not end at its person. The message says where and why."""


@dataclass(frozen=True)
class Chain:
    """A resolved chain: `agents` are the agent records from the asking agent UP to the last agent, whose
    `reports_to` is the person (or absent). `person` is that person. Nothing here is a permission."""
    person: str
    agents: tuple

    @property
    def addresses(self) -> tuple:
        return tuple(a["address"] for a in self.agents)

    @property
    def supervisors(self) -> tuple:
        """The agents ABOVE the asking agent (empty when it reports to the person)."""
        return self.agents[1:]

    @property
    def depth(self) -> int:
        return len(self.agents)


def _agents_at(agents: list, address: Any) -> list:
    return [a for a in agents if isinstance(a.get("address"), str) and same_address(a["address"], address)]


def resolve_chain(records: Iterable[dict], address: Any, *, max_depth: int = MAX_REPORT_DEPTH) -> Chain:
    """Follow `reports_to` from the agent at `address` up to its person, over the directory `records` (every
    machine and agent record; `directory_records(book, addresses=[...])`). FAIL-CLOSED: returns a `Chain` only
    when EVERY link is exactly one agent record that is `active`, on exactly one `active` machine of the same
    person, naming that person in `responsible`, and the walk ends at the person (`reports_to` absent, or the
    person's own address) within `max_depth` agents. Otherwise raises `ChainError`: a cycle (an agent met twice,
    itself included), a chain deeper than `max_depth` (never above `MAX_REPORT_DEPTH`), a supervisor the
    directory does not list as an agent (dangling; a machine's address is not a supervisor), listed twice, an
    agent of ANOTHER person, retired, or on a machine that is not active. PURE."""
    if type(max_depth) is not int or not 1 <= max_depth <= MAX_REPORT_DEPTH:
        raise ChainError(f"max_depth is an integer from 1 to {MAX_REPORT_DEPTH}")
    try:
        recs = [r for r in records if isinstance(r, dict)]
    except TypeError:
        raise ChainError("the directory records could not be read") from None
    agents = _agents(recs)
    machines = _machines(recs)
    found = _agents_at(agents, address)
    if len(found) != 1:
        raise ChainError(f"{address!r} is " + ("listed more than once as an agent" if found
                                                 else "not an agent the directory lists"))
    cur = found[0]
    person = cur.get("person")
    if not isinstance(person, str) or not person:
        raise ChainError(f"agent {address!r} names no person")
    chain: list = []
    seen: set = set()
    while True:
        who = cur.get("address")
        key = address_key(who)
        if key in seen:
            raise ChainError(f"a cycle: {who} answers, through its supervisors, to itself")
        seen.add(key)
        chain.append(cur)
        if len(chain) > max_depth:
            raise ChainError(f"the chain is deeper than {max_depth} agents (at {who})")
        if cur.get("status") != "active":
            raise ChainError(f"agent {who} is {cur.get('status')!r}, not active")
        if cur.get("person") != person or cur.get("responsible") != person:
            raise ChainError(f"agent {who} is not {person}'s (person {cur.get('person')!r}, responsible "
                             f"{cur.get('responsible')!r})")
        homes = [m for m in machines if m.get("person") == person and m.get("machine") == cur.get("machine")]
        if len(homes) != 1:
            raise ChainError(f"agent {who} is on a machine the directory does not list exactly once "
                             f"({cur.get('machine')!r})")
        if homes[0].get("status") != "active":
            raise ChainError(f"agent {who} is on a machine that is {homes[0].get('status')!r}")
        up = cur.get("reports_to")
        if up is None or (isinstance(up, str) and same_address(up, person)):
            return Chain(person=person, agents=tuple(chain))
        above = _agents_at(agents, up)
        if not above:
            raise ChainError(f"agent {who} reports to {up!r}, which is neither {person} nor an agent the "
                             f"directory lists (dangling)")
        if len(above) > 1:
            raise ChainError(f"agent {who}'s supervisor {up!r} is listed more than once")
        if above[0].get("person") != person:
            raise ChainError(f"agent {who} reports to an agent of another person ({above[0].get('person')!r}); "
                             f"supervision stays inside one person")
        cur = above[0]


def chain_refusal(records: Iterable[dict], address: Any, *, max_depth: int = MAX_REPORT_DEPTH) -> Optional[str]:
    """None when `resolve_chain` resolves, else its reason. Never raises."""
    try:
        resolve_chain(records, address, max_depth=max_depth)
    except ChainError as e:
        return str(e)
    except Exception as e:  # noqa: BLE001 — a chain that cannot be read is refused
        return f"the chain could not be read ({type(e).__name__})"
    return None


def broken_chains(records: Iterable[dict], person: str) -> list:
    """`[(address, reason)]` for every ACTIVE agent of `person` whose chain does not resolve — for example one
    whose supervisor's machine was retired. Retiring a machine is never blocked by this; such an agent is seated on
    nothing new (`physical.agent_supervision.seat_refusal`) until its record is re-filed with a live
    `reports_to`."""
    recs = list(records or ())
    out = []
    for a in _agents(recs, person):
        if a.get("status") == "active":
            why = chain_refusal(recs, a.get("address"))
            if why:
                out.append((a.get("address"), why))
    return out


def filing_order(agent_records: Iterable[dict]) -> list:
    """`agent_records` ordered so an agent comes AFTER the supervisor it reports to when that supervisor is also in
    the list (stable otherwise). A bundle's agents are filed one by one, each walled against the directory, so a
    supervisor must be filed first. A cycle among them is a ValueError."""
    pending = [r for r in agent_records if isinstance(r, dict)]
    keys = {address_key(r.get("address")) for r in pending}
    out: list = []
    done: set = set()
    while pending:
        ready = [r for r in pending if r.get("reports_to") is None
                 or address_key(r["reports_to"]) not in keys or address_key(r["reports_to"]) in done]
        if not ready:
            raise ValueError("a cycle among the agents' reports_to")
        for r in ready:
            out.append(r)
            done.add(address_key(r.get("address")))
        pending = [r for r in pending if r not in ready]
    return out


def _longest_below(agents: list, key: str, seen: frozenset) -> int:
    best = 0
    for a in agents:
        up = a.get("reports_to")
        k = address_key(a.get("address"))
        if a.get("status") == "active" and up is not None and address_key(up) == key and k not in seen:
            best = max(best, 1 + _longest_below(agents, k, seen | {k}))
    return best


def _check_supervision(records: list, record: dict, extra: Iterable[dict] = ()) -> None:
    """The walls on an ACTIVE agent `record` that names a supervisor, against `records` as the directory would
    be once `record` (and `extra`, the other records filed in the same step, e.g. a bundle's machine and agents)
    are in it: the chain must resolve (`resolve_chain`), and the agents already reporting to `record` must not be
    pushed past `MAX_REPORT_DEPTH` by it. An agent with no `reports_to`, or reporting to the person, passes
    without a lookup. Raises ValueError."""
    up = record.get("reports_to")
    if up is None or same_address(up, record.get("person")):
        return
    new = [record, *[r for r in extra if isinstance(r, dict)]]
    slots = {(r.get("ytype"), r.get("person"), r.get("machine"), r.get("agent")) for r in new}
    rest = [r for r in records if (r.get("ytype"), r.get("person"), r.get("machine"), r.get("agent")) not in slots]
    spliced = rest + new
    chain = resolve_chain(spliced, record.get("address"))
    below = _longest_below(_agents(spliced, record.get("person")), address_key(record.get("address")),
                           frozenset({address_key(record.get("address"))}))
    if chain.depth + below > MAX_REPORT_DEPTH:
        raise ChainError(f"reports_to {up} would make a chain of {chain.depth + below} agents (the most is "
                         f"{MAX_REPORT_DEPTH}), counting the agents already below {record.get('address')}")


# ---- checks over existing records (pure) -------------------------------------------------------------------

def _machines(records: Iterable[dict], person: Optional[str] = None) -> list:
    return [r for r in records or () if isinstance(r, dict) and r.get("ytype") == MACHINE_YTYPE
            and (person is None or r.get("person") == person)]


def _machines_of_department(records: Iterable[dict], department: str) -> list:
    return [r for r in records or () if owner_of(r) == ("department", department)]


def _agents(records: Iterable[dict], person: Optional[str] = None) -> list:
    return [r for r in records or () if isinstance(r, dict) and r.get("ytype") == AGENT_IDENTITY_YTYPE
            and (person is None or r.get("person") == person)]


def _claims(r: dict) -> list:
    """`[(address, owner)]` a record claims. Owners: ("machine", person, machine) for EVERY address on a machine
    (any status: a retired address stays claimed), ("agent", person, machine, agent), ("person", address) and
    ("identity", actant-path) for a 2.0 address entry. A 1.0.0 machine record whose address was the root claims it
    only as the person's (`machine_address_entries`)."""
    y = r.get("ytype")
    if y == MACHINE_YTYPE:
        o = owner_of(r)
        if o is not None and o[0] == "department":          # a department machine claims only its own addresses
            return [(a, ("machine", o[1], r.get("machine"))) for a in machine_addresses_of(r)]
        if o is not None and o[0] == "handle":              # 1.3.0: no root; `person` is only the old-path key
            return [(a, ("machine", r.get("person"), r.get("machine"))) for a in machine_addresses_of(r)]
        return [(a, ("machine", r.get("person"), r.get("machine"))) for a in machine_addresses_of(r)] + \
            [(r.get("person"), ("person", r.get("person")))]
    if y == AGENT_IDENTITY_YTYPE:
        return [(r.get("address"), ("agent", r.get("person"), r.get("machine"), r.get("agent"))),
                (r.get("person"), ("person", r.get("person")))]
    if y == ACTANT_YTYPE and isinstance(r.get("address"), str):          # a 1.x actant leaf (2.0 ones are handles)
        others = r.get("addresses") if isinstance(r.get("addresses"), list) else []
        return [(a, ("person", r["address"])) for a in [r["address"]] + others]
    if y == ADDRESS_YTYPE and r.get("actant"):                           # a 2.0 address entry
        return [(r.get("address"), ("identity", r.get("actant")))]
    return []


def _handle_of_entry_path(path: Any) -> Optional[str]:
    """The handle a 2.0 address entry's `actant` (or 2.3.0 `person`) pointer path names: its last segment."""
    if not isinstance(path, str) or not path.endswith(".yobj"):
        return None
    h = path.rsplit("/", 1)[-1][: -len(".yobj")]
    return h if _HANDLE_RE.match(h) else None


def check_address_unclaimed(all_records: Iterable[dict], address: str, *, person: Optional[str], machine: str,
                            agent: Optional[str] = None, department: Optional[str] = None,
                            handle: Optional[str] = None) -> None:
    """Refuse `address` for the slot (person, machine[, agent]) when it is the person's own ROOT (O16: the root is
    never a machine's or an agent's address), or when any claim in `all_records` already holds it — a machine
    (active or retired, any of its addresses), an agent, a person's 1.x actant leaf (its `address` and
    `addresses`), or a 2.0 address entry — except the slot itself (a re-file). Compared by public key
    (`address_key`). There is NO exception for the person's own addresses any more (M1): an address already listed
    as the person's in the identity directory is not a fresh machine address.

    `all_records` MUST be `directory_records(book, addresses=[person, address, ...])`: every machine, agent and
    1.x actant record, plus the 2.0 address entries of the addresses in question. A person known ONLY by a 2.0
    entry that is not in `all_records` is not seen — this wall answers for the claims it is handed."""
    key = address_key(address)
    if department is not None:                  # a department machine: no person, so no root to refuse
        slot = ("machine", department, machine)
    elif handle is not None:                    # 1.3.0: the person has no root; `person` is the old-path key
        slot = ("machine", person, machine)
    else:
        if key == address_key(person):
            raise ValueError(f"{address} is {person}'s root address: the root is never a machine's or an agent's")
        slot = ("agent", person, machine, agent) if agent else ("machine", person, machine)
    for r in all_records or ():
        if not isinstance(r, dict):
            continue
        for addr, owner in _claims(r):
            if address_key(addr) != key or owner == slot:
                continue
            if handle is not None and owner[0] == "identity" and (
                    _handle_of_entry_path(owner[1]) == handle
                    or _handle_of_entry_path(r.get("person")) == handle):
                continue                        # the person's own address entry: a machine of theirs (1.3.0)
            raise ValueError(f"{address} is already claimed in the directory ({owner[0]} of {owner[1]})")


def check_new_machine(directory_records: Iterable[dict], record: dict) -> None:
    """Refuse `record` when its name is another of the person's machines (O4: a name is held even after the
    machine retires), or any of its addresses is claimed anywhere in the directory (`check_address_unclaimed`).
    `directory_records` MUST be every machine and agent record in the directory. A re-file of the SAME machine
    passes when it keeps every address the machine already lists (it may add addresses, and retire them, never
    drop one or make a retired one active again); a retired machine is never filed active again."""
    records = list(directory_records or ())
    person, machine = record.get("person"), record.get("machine")
    department = owner_of(record)[1] if is_department_machine(record) else None
    handle = handle_of_machine(record)
    new = machine_address_entries(record)
    held = _machines_of_department(records, department) if department else _machines(records, person)
    if person is not None and _is_agent_address(records, person):
        raise ValueError(f"{person} is an agent's address: an agent is never an owner")
    who = department or person
    for d in held:
        if d.get("machine") != machine:
            continue
        old = machine_address_entries(d)
        for o in old:
            match = [n for n in new if same_address(n.get("address"), o.get("address"))]
            if not match:
                raise ValueError(f"{who} already has a machine named {machine!r}")
            if o.get("status") == "retired" and match[0].get("status") != "retired":
                raise ValueError(f"{o.get('address')} on {who}'s machine {machine!r} is retired and can never "
                                 f"be reinstated")
        if d.get("status") == "retired" and record.get("status") != "retired":
            raise ValueError(f"{who}'s machine {machine!r} is retired and can never be reinstated — a new "
                             f"machine needs a new name and a new address")
    for n in new:
        check_address_unclaimed(records, n.get("address"), person=person, machine=machine, department=department,
                                handle=handle)


def check_new_agent(directory_records: Iterable[dict], record: dict) -> None:
    """Refuse `record` when its name on that machine is another agent's, its address is claimed anywhere in the
    directory, or — for an ACTIVE agent naming a supervisor in `reports_to` — the chain does not end at the person
    (`_check_supervision`: a cycle, too deep, dangling, retired, another person's). `directory_records` MUST be
    every machine and agent record in the directory (the machine records are how a supervisor's machine is known
    to be active)."""
    records = list(directory_records or ())
    person, machine, agent, addr = (record.get("person"), record.get("machine"), record.get("agent"),
                                    record.get("address"))
    for a in _agents(records, person):
        if a.get("machine") != machine or a.get("agent") != agent:
            continue
        if not same_address(a.get("address"), addr):
            raise ValueError(f"{person}'s machine {machine!r} already has an agent named {agent!r}")
        if a.get("status") == "retired" and record.get("status") != "retired":
            raise ValueError(f"{person}'s agent {agent!r} on {machine!r} is retired and can never be reinstated — "
                             f"a new agent needs a new name and a new address")
    check_address_unclaimed(records, addr, person=person, machine=machine, agent=agent)
    if record.get("status") == "active":
        _check_supervision(records, record)


def active_machine_addresses(records: Iterable[dict], person: Any) -> list:
    """Every ACTIVE address on every ACTIVE machine of `person` (compared by public key), in record order, without
    repeats. NEVER the root (it is never a machine's address) and NEVER an agent's: what "the person holds" means
    for B1d's `seat_refusal` (M1)."""
    out: list = []
    for m in records or ():
        if not (isinstance(m, dict) and m.get("ytype") == MACHINE_YTYPE and isinstance(m.get("person"), str)
                and same_address(m.get("person"), person)):
            continue
        for a in machine_addresses_of(m, active_only=True):
            if not same_address(a, person) and not any(same_address(a, b) for b in out):
                out.append(a)
    return out


def identities_of(person_records: Iterable[dict]) -> list:
    """Every ACTIVE address of every ACTIVE machine and every ACTIVE agent address on an active machine, in record
    order, without repeats (compared by public key) — the addresses a person's machines and agents act with. Only the exact status "active"
    counts. Never the root (it is never a machine's address). FLAT on purpose: `reports_to` is not followed, so a
    revocation reaches every agent of the person exactly as it did before supervision existed.
    Attribution, never permission: sound only over records filed through this module's walls, after the
    fulfilment checked each address's signature (`read_machine_bundle`)."""
    records = list(person_records or ())
    active_machines = {(d.get("person"), d.get("machine")) for d in _machines(records)
                       if d.get("status") == "active"}
    out: list = []
    for r in records:
        if not isinstance(r, dict) or r.get("status") != "active":
            continue
        if r.get("ytype") == MACHINE_YTYPE:
            addrs = machine_addresses_of(r, active_only=True)
        elif r.get("ytype") == AGENT_IDENTITY_YTYPE and (r.get("person"), r.get("machine")) in active_machines:
            addrs = [r.get("address")]
        else:
            continue
        for addr in addrs:
            if addr and not any(same_address(addr, b) for b in out):
                out.append(addr)
    return out


def _is_agent_address(records: list, address: Any) -> bool:
    return any(same_address(a.get("address"), address) for a in _agents(records))


def _may_approve_for(records: list, requester: Any, person: str) -> bool:
    """The root, or an ACTIVE address of an ACTIVE machine of `person`; never an agent."""
    if _is_agent_address(records, requester):
        return False
    if same_address(requester, person):
        return True
    return any(same_address(a, requester) for a in active_machine_addresses(records, person))


def may_register_machine(person_records: Iterable[dict], requester: str, person: str) -> bool:
    """O6 under O16: WHO may approve a new machine for `person`. The person's FIRST machine (no machine record of
    any status yet) is approved by the ROOT ONLY (`requester` is the person's own address). After that, the root or
    an ACTIVE address of one of the person's ACTIVE machines approves. An agent never registers a machine. A person
    whose machines are all retired still has their root. The new machine's addresses are never the root
    (`build_machine`); their possession is the bundle's signatures (`read_machine_bundle`) — this answers only WHO
    may ask."""
    if not isinstance(requester, str) or not requester or not isinstance(person, str) or not person:
        return False
    records = [r for r in person_records or () if isinstance(r, dict)]
    if _is_agent_address(records, requester):
        return False
    if not _machines(records, person):
        return same_address(requester, person)
    return _may_approve_for(records, requester, person)


def may_add_machine_address(person_records: Iterable[dict], requester: str, person: str) -> bool:
    """O6 under O16: WHO may add an address to one of `person`'s machines — the root, or an ACTIVE address of one of
    the person's ACTIVE machines; never an agent. Possession of the NEW address is the address bundle's signature
    (`read_address_bundle`)."""
    if not isinstance(requester, str) or not requester or not isinstance(person, str) or not person:
        return False
    return _may_approve_for([r for r in person_records or () if isinstance(r, dict)], requester, person)


def primary_of(records: Iterable[dict], person: Any) -> tuple:
    """`(machine, source, note)`: the person's PRIMARY machine (O16). The `availability` record's `main` when the
    person filed one and it names an ACTIVE machine of theirs (`source` "availability"); with no availability
    record, the person's first ACTIVE machine by `joined_at` then name (`"first_machine"`); else `(None, None,
    note)`. An availability record naming a machine that is retired or not the person's names NO primary (never a
    guess), with a note saying why. PURE; `records` are the directory records (machines, and the availability
    record when there is one)."""
    recs = [r for r in records or () if isinstance(r, dict) and isinstance(r.get("person"), str)
            and same_address(r.get("person"), person)]
    machines = sorted(_machines(recs), key=lambda r: (str(r.get("joined_at") or ""), str(r.get("machine") or "")))
    avail = [r for r in recs if r.get("ytype") == AVAILABILITY_YTYPE]
    if avail:
        main = avail[0].get("main")
        named = next((m for m in machines if m.get("machine") == main), None)
        if named is not None and named.get("status") == "active":
            return main, "availability", None
        if named is not None:
            return None, None, (f"the availability record names {main!r}, which is {named.get('status')!r}, not "
                                f"active: no primary is shown")
        return None, None, (f"the availability record names {main!r}, which is not one of this person's "
                            f"machines: no primary is shown")
    active = [m for m in machines if m.get("status") == "active"]
    if active:                      # a retired machine is never anyone's default primary
        return active[0].get("machine"), "first_machine", None
    return None, None, None


def primary_machine(records: Iterable[dict], person: Any) -> Optional[str]:
    """The name of `person`'s primary machine (`primary_of`), or None. `availability.main` when filed, else the
    first ACTIVE machine."""
    return primary_of(records, person)[0]


# ---- the machine bundle (register_machine is POINTER-ONLY, the update_whoami pattern) ------------------------

#: Where the person files a machine's bundle, in THEIR OWN principal book. The `register_machine` request in the
#: (PUBLIC) request book carries only the machine name, this path and the bundle's sha256.
BUNDLE_FOLDER = "/machines/pending"
#: v2 (M1, O16): `addresses` (each `{address, signature}`) replaces v1's `machine_address` + `machine_signature`, and
#: `holds_root` joins. A v1 bundle (none was ever filed live) is refused: its keys are not these.
BUNDLE_KEYS = {"person", "machine", "addresses", "holds_root", "spec", "fingerprint", "main", "agents", "nonce"}
BUNDLE_ADDRESS_KEYS = {"address", "signature"}
BUNDLE_AGENT_KEYS = {"agent", "address", "environment", "signature"}
BUNDLE_AGENT_OPTIONAL_KEYS = {"reports_to"}
#: v2: the signed body gained `role` ("machine" | "agent"), so a machine address's signature is never an agent's.
SIGNING_DOMAIN = b"mnem/register_machine/v2\n"
SIGNING_ROLES = ("machine", "agent")
_NONCE_RE = re.compile(r"^[0-9a-f]{32,64}\Z")
_SIGNATURE_RE = re.compile(r"^(?:0x)?[0-9a-f]{128}\Z")
_BUNDLE_PATH_RE = re.compile(r"^/machines/pending/([a-z0-9][a-z0-9-]{0,39})\.json\Z")
#: `(ss58_address, message, signature_hex) -> bool` — `content.reqauth.sr25519_verifier()` in production.
Verifier = Callable[[str, bytes, str], bool]


def bundle_path(machine: str) -> str:
    return f"{BUNDLE_FOLDER}/{check_name(machine)}.json"


def machine_of_bundle_path(path: Any) -> Optional[str]:
    """The machine a bundle path names, or None when `path` is not exactly a bundle path."""
    m = _BUNDLE_PATH_RE.match(path) if isinstance(path, str) else None
    return m.group(1) if m else None


def new_bundle_nonce() -> str:
    """128 random bits as lowercase hex: the room mints it BEFORE the machine and agents sign."""
    return secrets.token_hex(16)


def _nonce(nonce: Any) -> str:
    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
        raise ValueError("nonce must be at least 128 random bits, as lowercase hex")
    return nonce


def bundle_signing_message(person: str, address: str, machine: str, nonce: str, role: str = "machine") -> bytes:
    """What each of the machine's addresses (`role` "machine") and each agent (`role` "agent") signs to prove it
    holds its key: the v2 domain, then canonical JSON of the person, the signer's own address, the machine, the
    bundle's nonce and the role. Naming the person and the machine is what stops a signature being replayed for
    another person or another machine; the nonce stops it being replayed into another bundle; the role stops an
    agent's signature standing for a machine address (or the reverse)."""
    _address(person, "person")
    _address(address, "address")
    check_name(machine)
    _nonce(nonce)
    if role not in SIGNING_ROLES:
        raise ValueError(f"role is one of {SIGNING_ROLES}, got {role!r}")
    body = {"person": person, "address": address, "machine": machine, "nonce": nonce, "role": role}
    return SIGNING_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _signature(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _SIGNATURE_RE.match(value):
        raise ValueError(f"{what} is an sr25519 signature (128 lowercase hex, 0x optional)")
    return value


def build_machine_bundle(person: str, *, machine: str, addresses: Iterable[dict], spec: dict, fingerprint: str,
                        nonce: str, holds_root: bool = False, main: bool = False, agents: Iterable[dict] = (),
                        directory_records: Optional[Iterable[dict]] = None,
                        at: str = "1970-01-01T00:00:00Z") -> dict:
    """The bundle a person files at `bundle_path(machine)` in their own principal book, walled by the same
    builders that file the directory records: slugs, prefix-42 addresses, the spec allow-list and value
    shapes, the fingerprint shape, environments, responsible = `person`, no machine address the person's root,
    an agent's address never the person's or one of the machine's, and no name or address listed twice.
    `addresses` is the machine's own addresses, each exactly `{address, signature}` (at least one). An agent entry
    may carry `reports_to` (an address; never its own): its SHAPE is checked here, and with `directory_records` the
    whole chain too (`_check_supervision`, over the directory plus this machine and the bundle's agents, so an agent
    may report to another agent of the same bundle or to one of the person's agents on another machine). File the
    agents in `filing_order`. Signatures are checked for SHAPE here; whether they verify is
    `verify_bundle_signatures`.

    `directory_records`, when given (the fulfilment ALWAYS gives `directory_records(book, addresses=[person,
    *machine addresses, *agent addresses])`), also runs `check_address_unclaimed` for every machine address and each
    agent. The room, which has no directory, omits it. `nonce` comes from `new_bundle_nonce()` before anything
    signs; it also keeps the PUBLIC digest from being a guessing oracle. `at` only feeds the builders' time walls."""
    _nonce(nonce)
    if type(main) is not bool:
        raise ValueError("main must be a bool")
    if type(holds_root) is not bool:
        raise ValueError("holds_root must be a bool")
    if isinstance(addresses, (str, bytes, dict)) or not isinstance(addresses, (list, tuple)) or not addresses:
        raise ValueError("addresses is a non-empty list of {address, signature}")
    out_addresses = []
    for i, e in enumerate(addresses):
        if not isinstance(e, dict) or set(e) != BUNDLE_ADDRESS_KEYS:
            raise ValueError(f"each of the machine's addresses is exactly {sorted(BUNDLE_ADDRESS_KEYS)}")
        _signature(e["signature"], f"addresses[{i}].signature")
        out_addresses.append({"address": e["address"], "signature": e["signature"]})
    machine_addrs = [e["address"] for e in out_addresses]
    new_machine = build_machine(person, machine, addresses=machine_addrs, spec=spec, fingerprint=fingerprint,
                                joined_at=at, holds_root=holds_root)
    if isinstance(agents, (str, bytes, dict)) or agents is None:
        raise ValueError("agents is a list of {agent, address, environment, signature[, reports_to]}")
    records = list(directory_records) if directory_records is not None else None
    if records is not None:
        for addr in machine_addrs:
            check_address_unclaimed(records, addr, person=person, machine=machine)
    out_agents, names, keys, candidates = [], set(), {address_key(m) for m in machine_addrs}, []
    for a in agents:
        if not isinstance(a, dict) or not BUNDLE_AGENT_KEYS <= set(a) <= BUNDLE_AGENT_KEYS | BUNDLE_AGENT_OPTIONAL_KEYS:
            raise ValueError(f"each agent is exactly {sorted(BUNDLE_AGENT_KEYS)}, plus optionally "
                             f"{sorted(BUNDLE_AGENT_OPTIONAL_KEYS)}")
        candidates.append(build_agent_identity(person, machine, a["agent"], address=a["address"],
                                               environment=a["environment"], responsible=person, created_at=at,
                                               reports_to=a.get("reports_to")))
        _signature(a["signature"], f"agent {a['agent']}'s signature")
        if a["agent"] in names:
            raise ValueError(f"agent {a['agent']!r} is listed twice")
        if address_key(a["address"]) in keys:
            raise ValueError(f"agent {a['agent']!r}'s address is one of the machine's or another agent's")
        names.add(a["agent"])
        keys.add(address_key(a["address"]))
        if records is not None:
            check_address_unclaimed(records, a["address"], person=person, machine=machine, agent=a["agent"])
        out_agents.append({k: a[k] for k in sorted(set(a)) if not (k == "reports_to" and a[k] is None)})
    if records is not None:
        for c in candidates:
            _check_supervision(records, c, extra=[new_machine, *[o for o in candidates if o is not c]])
    by_address = {address_key(c["address"]): o for c, o in zip(candidates, out_agents)}
    out_agents = [by_address[address_key(c["address"])] for c in filing_order(candidates)]   # supervisors first
    return {"person": person, "machine": machine, "addresses": out_addresses, "holds_root": holds_root,
            "spec": dict(spec), "fingerprint": fingerprint, "main": main, "agents": out_agents, "nonce": nonce}


def verify_bundle_signatures(bundle: dict, verify: Verifier) -> bool:
    """True when every machine address's signature (role "machine") and every agent's (role "agent") verify, each
    by its OWN address over its own `bundle_signing_message`. Any exception from the verifier is a failure."""
    try:
        person, machine, nonce = bundle["person"], bundle["machine"], bundle["nonce"]
        signers = [(e["address"], e["signature"], "machine") for e in bundle["addresses"]] + \
            [(a["address"], a["signature"], "agent") for a in bundle["agents"]]
        if not signers or not bundle["addresses"]:
            return False
        return all(verify(addr, bundle_signing_message(person, addr, machine, nonce, role), sig) is True
                   for addr, sig, role in signers)
    except Exception:  # noqa: BLE001 — a verifier that raises has not verified
        return False


def bundle_bytes(bundle: dict) -> bytes:
    """The canonical bytes the room files at the bundle path (sorted keys, no spaces, UTF-8)."""
    return json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def bundle_sha256(raw: Any) -> str:
    """The sha256 the request carries: over the filed BYTES (as `directory_identity.proposal_digest`), or over
    `bundle_bytes(raw)` when handed the bundle itself."""
    return hashlib.sha256(bundle_bytes(raw) if isinstance(raw, dict) else raw).hexdigest()


def check_bundle_digest(raw: Any, sha256: Any) -> bool:
    """True when the bytes AS FILED hash to the request's `bundle_sha256` — never re-canonicalised first, so
    what the custodian approved is exactly those bytes."""
    if not isinstance(raw, (bytes, bytearray)) or not isinstance(sha256, str) or not re.match(r"^[0-9a-f]{64}\Z",
                                                                                             sha256):
        return False
    return hmac.compare_digest(hashlib.sha256(bytes(raw)).hexdigest(), sha256)


def read_machine_bundle(raw: bytes, *, person: str, machine: str, verify: Optional[Verifier],
                       directory_records: Iterable[dict]) -> Optional[dict]:
    """The bundle in `raw` when it is a well-formed v2 bundle OF `person` FOR `machine`, every wall passes again
    (including `check_address_unclaimed` over `directory_records`, which MUST be `directory_records(book,
    addresses=[person, *machine addresses, *agent addresses])`), and every signature verifies with `verify`; else
    None. A v1 bundle (`machine_address`) is None. A missing verifier is a refusal (ValueError), never a skipped
    check."""
    if verify is None or not callable(verify):
        raise ValueError("read_machine_bundle needs a signature verifier (content.reqauth.sr25519_verifier())")
    records = list(directory_records)
    try:
        doc = json.loads(raw)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict) or set(doc) != BUNDLE_KEYS or doc.get("person") != person \
            or doc.get("machine") != machine:
        return None
    try:
        bundle = build_machine_bundle(doc["person"], machine=doc["machine"], addresses=doc["addresses"],
                                     holds_root=doc["holds_root"], spec=doc["spec"],
                                     fingerprint=doc["fingerprint"], nonce=doc["nonce"], main=doc["main"],
                                     agents=doc["agents"], directory_records=records)
    except (TypeError, ValueError, KeyError):
        return None
    return bundle if verify_bundle_signatures(bundle, verify) else None


def bundle_addresses(doc: Any) -> list:
    """Every address a (possibly malformed) bundle names — its machine addresses, then its agents' — for the
    point lookups `directory_records` needs. Never raises."""
    out: list = []
    if not isinstance(doc, dict):
        return out
    for key in ("addresses", "agents"):
        lst = doc.get(key)
        for e in lst if isinstance(lst, list) else ():
            if isinstance(e, dict) and isinstance(e.get("address"), str):
                out.append(e["address"])
    return out


# ---- the address bundle (add_machine_address: one new address on an existing machine, POINTER-ONLY) ------------

#: Where the person files an address bundle, in THEIR OWN principal book. The `add_machine_address` request carries
#: only the machine name, this path and the bundle's sha256.
ADDRESS_BUNDLE_FOLDER = "/machines/pending/add-address"
ADDRESS_BUNDLE_KEYS = {"person", "machine", "address", "signature", "nonce"}
ADDRESS_SIGNING_DOMAIN = b"mnem/add_machine_address/v1\n"
_ADDRESS_BUNDLE_PATH_RE = re.compile(r"^/machines/pending/add-address/([a-z0-9][a-z0-9-]{0,39})\.json\Z")


def address_bundle_path(machine: str) -> str:
    return f"{ADDRESS_BUNDLE_FOLDER}/{check_name(machine)}.json"


def machine_of_address_bundle_path(path: Any) -> Optional[str]:
    """The machine an address-bundle path names, or None when `path` is not exactly one."""
    m = _ADDRESS_BUNDLE_PATH_RE.match(path) if isinstance(path, str) else None
    return m.group(1) if m else None


def address_signing_message(person: str, address: str, machine: str, nonce: str) -> bytes:
    """What the NEW address signs to prove it holds its key: its own domain (never a `register_machine` signature),
    then canonical JSON of the person, the new address, the machine and the nonce."""
    _address(person, "person")
    _address(address, "address")
    check_name(machine)
    _nonce(nonce)
    body = {"person": person, "address": address, "machine": machine, "nonce": nonce}
    return ADDRESS_SIGNING_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_address_bundle(person: str, *, machine: str, address: str, signature: str, nonce: str,
                         directory_records: Optional[Iterable[dict]] = None) -> dict:
    """The bundle a person files at `address_bundle_path(machine)` to add `address` to their EXISTING machine:
    prefix-42 addresses, a slug, the nonce, the signature's shape, and the new address never the person's root. With
    `directory_records` (the fulfilment always gives `directory_records(book, addresses=[person, address])`), the
    machine must be an ACTIVE machine of the person and the address unclaimed anywhere in the directory."""
    _address(person, "person")
    check_name(machine)
    _address(address, "address")
    _nonce(nonce)
    _signature(signature, "signature")
    if same_address(address, person):
        raise ValueError(f"{address} is {person}'s root address: the root is never a machine's address")
    if directory_records is not None:
        records = list(directory_records)
        homes = [m for m in _machines(records, person) if m.get("machine") == machine]
        if len(homes) != 1 or homes[0].get("status") != "active":
            raise ValueError(f"{person} has no active machine named {machine!r}")
        check_address_unclaimed(records, address, person=person, machine=machine)
    return {"person": person, "machine": machine, "address": address, "signature": signature, "nonce": nonce}


def read_address_bundle(raw: bytes, *, person: str, machine: str, verify: Optional[Verifier],
                        directory_records: Iterable[dict]) -> Optional[dict]:
    """The address bundle in `raw` when it is well-formed, OF `person` FOR `machine`, every wall passes over
    `directory_records` (`build_address_bundle`), and the NEW address's own signature verifies over
    `address_signing_message`; else None. A missing verifier is a refusal (ValueError)."""
    if verify is None or not callable(verify):
        raise ValueError("read_address_bundle needs a signature verifier (content.reqauth.sr25519_verifier())")
    records = list(directory_records)
    try:
        doc = json.loads(raw)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict) or set(doc) != ADDRESS_BUNDLE_KEYS or doc.get("person") != person \
            or doc.get("machine") != machine:
        return None
    try:
        bundle = build_address_bundle(person, machine=machine, address=doc["address"], signature=doc["signature"],
                                      nonce=doc["nonce"], directory_records=records)
        ok = verify(bundle["address"], address_signing_message(person, bundle["address"], machine,
                                                               bundle["nonce"]), bundle["signature"]) is True
    except Exception:  # noqa: BLE001 — a wall that refuses, or a verifier that raises, has not verified
        return None
    return bundle if ok else None


# ---- writers over a Databook-like book --------------------------------------------------------------------

def _read(book: Any, path: str) -> Optional[dict]:
    return book.read_record(path) if book.has_path(path) else None


def _define(book: Any, signer: Any) -> None:
    for t in LOCAL_TYPES:
        book.define_type(t, signer=signer, if_absent=True)


def people_root(handle: str) -> str:
    """`/people/<6 shards>/<handle>`: where the `/people/` family keeps one person's records (the legacy family
    is keyed by the root address, `person_root`)."""
    if not isinstance(handle, str) or not _HANDLE_RE.match(handle):
        raise ValueError(f"not a directory handle: {handle!r}")
    return f"/{PEOPLE_FOLDER}/" + "/".join(handle[:6]) + f"/{handle}"


def people_machines_folder(handle: str) -> str:
    """The folder (no leading slash) for one person's machine and agent records, `/people/` family."""
    return f"{people_root(handle)}/machines"[1:]


def people_machine_path(handle: str, machine: str) -> str:
    return f"{people_root(handle)}/machines/{check_name(machine)}/machine.yobj"


def people_availability_path(handle: str) -> str:
    return f"{people_root(handle)}/availability.yobj"


def people_agent_path(handle: str, machine: str, agent: str) -> str:
    return f"{people_root(handle)}/machines/{check_name(machine)}/identities/{check_name(agent, 'agent')}.yobj"


def _host_handle(book: Any, person: str, machine: str) -> Optional[str]:
    """The handle that owns `person`'s machine `machine` (read at the old path), when it is handle-owned (1.3.0)."""
    return handle_of_machine(_read(book, machine_path(person, machine)))


def agent_paths_of(book: Any, record: dict) -> list:
    """Every path an agent record is filed at: the old path, and the `/people/` path when its host machine is
    handle-owned (design §3: the agent follows its machine), old path first."""
    out = [agent_path(record["person"], record["machine"], record["agent"])]
    h = _host_handle(book, record["person"], record["machine"])
    if h is not None:
        out.append(people_agent_path(h, record["machine"], record["agent"]))
    return out


def availability_paths_of(book: Any, record: dict) -> list:
    """Every path an availability record is filed at: the old path, and the `/people/` path when the main machine
    it names is handle-owned, old path first."""
    out = [availability_path(record["person"])]
    h = _host_handle(book, record["person"], record["main"])
    if h is not None:
        out.append(people_availability_path(h))
    return out


def person_records(book: Any, person: str, *, handle: Optional[str] = None) -> list:
    """Every machine and agent record under `person` (the root address). With the person's `handle`, the
    `/people/` family's records too, a machine found in both merged (`merge_record_copies`)."""
    out = book.list_records(machines_folder(person))
    if handle is not None:
        out = merge_record_copies(out + book.list_records(people_machines_folder(handle)))
    return out


def _address_entry_path(address: str) -> str:
    """Where the 2.0 directory keeps `address`'s entry (content.directory_identity.address_path)."""
    return "/" + "/".join(address[:4]) + f"/{address}.yobj"


def _kind_rank(record: Any) -> int:
    """Higher is stricter: a workstation 0, a headless or unticked (`unclassified`, 1.3.0) machine 1."""
    return 0 if kind_of(record) == DEFAULT_MACHINE_KIND else 1


def _merge_machine_pair(a: dict, b: dict, findings: Optional[list]) -> dict:
    """One machine record found under both path families: the most restrictive reading (module docstring)."""
    def note(what: str) -> None:
        if findings is not None:
            findings.append({"kind": what, "machine": a.get("machine") or b.get("machine")})

    out = dict(a)
    if a.get("status") != b.get("status"):
        note("machine_status_differs")
        if "retired" in (a.get("status"), b.get("status")):
            out["status"] = "retired"
    if _kind_rank(b) > _kind_rank(a):
        note("machine_kind_differs")
        out["kind"] = b.get("kind")
    elif _kind_rank(a) != _kind_rank(b):
        note("machine_kind_differs")
    if owner_of(a) != owner_of(b):
        note("machine_owner_differs")
        for k in ("person", "owner"):
            out.pop(k, None)                    # a disagreement is no owner: the ownership walls refuse
        out["owner_disagrees"] = True
    mine, theirs = machine_address_entries(a), machine_address_entries(b)
    seen = {e.get("address"): e for e in theirs}
    entries = []
    for e in mine:
        o = seen.pop(e.get("address"), None)
        if o is None or o.get("status") != e.get("status"):
            note("machine_address_differs")
            entries.append(dict(e, status="retired") if (o is None or "retired" in (e.get("status"), o.get("status")))
                           else e)
        else:
            entries.append(e)
    for e in seen.values():                     # listed by the other copy only: claimed, never active
        note("machine_address_differs")
        entries.append(dict(e, status="retired"))
    if "addresses" in out or entries != machine_address_entries(a):
        out["addresses"] = entries
        out.pop("machine_address", None)
    return out


def merge_record_copies(records: Iterable[dict], findings: Optional[list] = None) -> list:
    """`records` with the machine records that appear under BOTH path families merged into one (matched by
    `uuid`; the first copy, the legacy one, is the base). Any other record passes through. Order is kept."""
    out: list = []
    where: dict = {}
    for r in records:
        if isinstance(r, dict) and r.get("ytype") in (MACHINE_YTYPE, AGENT_IDENTITY_YTYPE) \
                and isinstance(r.get("uuid"), str):
            if r["uuid"] in where:
                i = where[r["uuid"]]
                if out[i] != r:
                    out[i] = (_merge_machine_pair(out[i], r, findings) if r["ytype"] == MACHINE_YTYPE
                              else _merge_agent_pair(out[i], r, findings))
                continue
            where[r["uuid"]] = len(out)
        out.append(r)
    return out


def _merge_agent_pair(a: dict, b: dict, findings: Optional[list]) -> dict:
    """One agent record found under both path families: the legacy copy is the base; `retired` wins; any other
    difference is recorded (a finding) and the base is kept."""
    out = dict(a)
    if findings is not None:
        findings.append({"kind": "agent_differs", "agent": a.get("agent"), "machine": a.get("machine")})
    if "retired" in (a.get("status"), b.get("status")):
        out["status"] = "retired"
        out["retired_at"] = a.get("retired_at") or b.get("retired_at")
    return out


def directory_records(book: Any, addresses: Iterable[str] = (), *, findings: Optional[list] = None) -> list:
    """What the ownership walls need: every machine, agent and 1.x actant record under /actants/ AND every machine
    and agent record under /people/, across all people, plus the 2.0 address entries of `addresses` (point
    lookups; pass the person and every address being filed). The 2.0 entries of other addresses are not walked.
    A machine found under both families is ONE record (`merge_record_copies`); `findings`, when given, collects
    each disagreement."""
    out = book.list_records(ACTANTS_FOLDER, where=lambda r: r.get("ytype") in (MACHINE_YTYPE, AGENT_IDENTITY_YTYPE)
                            or (r.get("ytype") == ACTANT_YTYPE and isinstance(r.get("address"), str)))
    out += book.list_records(PEOPLE_FOLDER, where=lambda r: r.get("ytype") in (MACHINE_YTYPE, AGENT_IDENTITY_YTYPE))
    out += book.list_records(DEPARTMENTS_FOLDER, where=is_department_machine)   # department machines only
    out = merge_record_copies(out, findings)
    for a in dict.fromkeys(addresses):
        if isinstance(a, str) and is_ss58(a):
            path = _address_entry_path(a)
            if book.has_path(path):
                rec = book.read_record(path)
                if isinstance(rec, dict) and rec.get("ytype") == ADDRESS_YTYPE and rec.get("address") == a:
                    out.append(rec)
    return out


def _finish(book: Any, anchor: Any, signer: Any, committed_at: str) -> Optional[str]:
    """Anchor as the caller asked: `None` once and unpinned (as before), a callable instead, `False` not at all
    (the caller's batch anchors)."""
    if anchor is False:
        return STAGED
    if anchor is None:
        return book.anchor(signer=signer, committed_at=committed_at)
    if callable(anchor):
        return anchor() or STAGED
    raise ValueError("anchor is None, False or a callable")


def file_machine(book: Any, record: dict, *, signer: Any, committed_at: str,
                 anchor: Any = None) -> Optional[str]:
    """File a machine record (1.1.0) and anchor. Every wall runs again on `record` (`_rebuilt`), then the name and
    address checks run over every machine and agent record in the directory (`check_new_machine`). A person's first
    machine is NOT their root (O16): its addresses are its own, and the root is never one of them. WHO approved the
    machine is the fulfilment's question (`may_register_machine`). An unchanged re-file files and anchors nothing and
    returns None. A handle-owned (1.3.0) record is filed at both of its paths (`machine_paths_of`) in this one call:
    the dual-write of design §3, one batch under the caller's anchor."""
    if not isinstance(record, dict) or record.get("ytype") != MACHINE_YTYPE:
        raise ValueError(f"not a machine record (ytype {MACHINE_YTYPE})")
    record = _rebuilt(record)                       # file what the builder made, never the caller's dict
    person = record.get("person")
    paths = machine_paths_of(record)                # a handle-owned record: the old path AND /people/ (1.3.0)
    stale = [p for p in paths if not ((c := _read(book, p)) is not None and _same(c, record))]
    if not stale:
        return None
    everyone = directory_records(book, addresses=[a for a in (person, *machine_addresses_of(record)) if a])
    check_new_machine(everyone, record)
    _define(book, signer)
    for path in stale:                              # in path order: the old copy first (design §3, write order)
        book.file_record(record, path, ytype=MACHINE_YTYPE, signer=signer, anchor=False, committed_at=committed_at)
    return _finish(book, anchor, signer, committed_at)


def file_machine_address(book: Any, person: str, machine: str, address: str, *, added_at: str, signer: Any,
                         committed_at: str, anchor: Any = None) -> Optional[str]:
    """Add `address` (ACTIVE, `added_at`) to `person`'s ACTIVE `machine` and anchor once: the machine record is
    re-filed with the address appended (a 1.0.0 record is upgraded to 1.1.0 on the way). Every wall runs: the root is
    refused, the address must be unclaimed anywhere in the directory, a retired machine takes no address. None when
    the machine already lists it (an idempotent re-run). WHO asked is the fulfilment's question
    (`may_add_machine_address`); possession is the address bundle's signature (`read_address_bundle`)."""
    _address(person, "person")
    check_name(machine)
    _address(address, "address")
    _when(added_at, "added_at")
    path = machine_path(person, machine)
    current = _read(book, path)
    if current is None or current.get("ytype") != MACHINE_YTYPE or current.get("status") != "active":
        raise ValueError(f"{person} has no active machine named {machine!r}")
    if any(same_address(a, address) for a in machine_addresses_of(current)):
        return None
    base = upgrade_machine(current)
    entries = machine_address_entries(base) + [{"address": address, "status": "active", "added_at": added_at}]
    record = _rebuilt(dict(base, addresses=entries))
    everyone = directory_records(book, addresses=[person, address])
    check_new_machine(everyone, record)
    _define(book, signer)
    for p in machine_paths_of(record):              # a handle-owned record: both copies, in this one batch (1.3.0)
        book.file_record(record, p, ytype=MACHINE_YTYPE, signer=signer, anchor=False, committed_at=committed_at)
    return _finish(book, anchor, signer, committed_at)


def list_machine_sessions(book: Any, department: str, machine: str) -> list:
    """Every session entry of a department machine, oldest first (by `at`, then nonce)."""
    folder = f"{department_machines_folder(department)}/{check_name(machine)}/sessions"
    return sorted(book.list_records(folder, where=lambda r: r.get("ytype") == MACHINE_SESSION_YTYPE),
                  key=lambda r: (str(r.get("at")), str(r.get("nonce"))))


_BOOK_LOCKS: dict = {}
_BOOK_LOCKS_GUARD = threading.Lock()


def _book_lock(book: Any) -> "threading.RLock":
    """The one lock every directory write to `book` takes in this process, keyed by the book's identity (its uuid
    when it has one, else the object). The hosted toolbox also runs tool calls under one lock; this makes the
    check-and-append safe for any caller that does not."""
    key = getattr(book, "book_uuid", None) or id(book)
    with _BOOK_LOCKS_GUARD:
        return _BOOK_LOCKS.setdefault(key, threading.RLock())


def file_machine_session(book: Any, record: dict, *, signer: Any, committed_at: str) -> Optional[str]:
    """APPEND one session entry to a department machine's log and anchor. Append-only: a path is written once, so
    a nonce already used is REFUSED (a replayed challenge), never overwritten, and nothing here removes an entry.
    The machine must be an ACTIVE department machine of that department. WHO may connect is the toolbox's
    question (`content.department_machine.connect_decision`); this writes only what that check passed."""
    if not isinstance(record, dict) or record.get("ytype") != MACHINE_SESSION_YTYPE:
        raise ValueError(f"not a machine_session record (ytype {MACHINE_SESSION_YTYPE})")
    record = _rebuilt(record)
    mrec = _read(book, department_machine_path(record["department"], record["machine"]))
    if mrec is None or not is_department_machine(mrec) or mrec.get("status") != "active":
        raise ValueError(f"{record['department']} has no active machine named {record['machine']!r}")
    path = machine_session_path(record["department"], record["machine"], record["nonce"])
    # ATOMIC check-and-append (O18 gap 2). Within this process the per-book lock (`_book_lock`) makes
    # "already used?" + file + anchor one step, so two concurrent connects with one nonce cannot both pass. ACROSS
    # processes the chain's compare-and-swap on the anchor is the serialiser (the hosted toolbox also runs tool
    # calls under one lock); the entry is read back after the anchor so a lost race is an error, not a success.
    with _book_lock(book):
        # Judge "already used?" on the CHAIN's root, not on a tree this process loaded earlier: re-read the anchored
        # root (a no-op when it has not moved), then pin the anchor's compare-and-swap to it. A writer in another
        # process that landed first moves the root, so our anchor halts instead of clobbering it.
        refresh = getattr(book, "refresh", None)
        if callable(refresh):
            refresh()
        mb = getattr(getattr(book, "archiver", None), "mnembook", None)
        read_root = getattr(mb, "channel_custodian_metadata", None)
        base = (read_root(book.channel_id) or "") if callable(read_root) else None
        if book.has_path(path):
            raise ValueError("that challenge was already used: the session log is append-only and a nonce is "
                             "accepted once")
        _define(book, signer)
        book.file_record(record, path, ytype=MACHINE_SESSION_YTYPE, signer=signer, anchor=False,
                         committed_at=committed_at)
        try:
            return book.anchor(signer=signer, committed_at=committed_at,
                               **({"from_root": base} if base is not None else {}))
        except Exception as exc:  # noqa: BLE001 — the CAS halted: another writer moved the root first
            raise ValueError(f"that session was not recorded: another writer landed first "
                             f"({type(exc).__name__}); connect again") from None


def file_agent_identity(book: Any, record: dict, *, signer: Any, committed_at: str,
                        anchor: Any = None) -> Optional[str]:
    """File an agent record under an ACTIVE machine of the person and anchor; None when unchanged. Every wall
    runs again on `record`; the name and address checks run over the whole directory."""
    if not isinstance(record, dict) or record.get("ytype") != AGENT_IDENTITY_YTYPE:
        raise ValueError(f"not an agent_identity record (ytype {AGENT_IDENTITY_YTYPE})")
    record = _rebuilt(record)                       # file what the builder made, never the caller's dict
    person, machine = record["person"], record["machine"]
    paths = agent_paths_of(book, record)            # both families when the host machine is handle-owned (1.3.0)
    stale = [p for p in paths if not ((c := _read(book, p)) is not None and _same(c, record))]
    if not stale:
        return None
    mrec = _read(book, machine_path(person, machine))
    if mrec is None or mrec.get("status") != "active":
        raise ValueError(f"{person} has no active machine named {machine!r}")
    if any(same_address(record["address"], a) for a in machine_addresses_of(mrec)):
        raise ValueError(f"an agent's address is never one of its machine's ({record['address']})")
    check_new_agent(directory_records(book, addresses=[person, record["address"]]), record)
    _define(book, signer)
    for path in stale:                              # the old copy first (design §3, write order)
        book.file_record(record, path, ytype=AGENT_IDENTITY_YTYPE, signer=signer, anchor=False,
                         committed_at=committed_at)
    return _finish(book, anchor, signer, committed_at)


def file_availability(book: Any, record: dict, *, signer: Any, committed_at: str,
                      anchor: Any = None) -> Optional[str]:
    """File the person's availability (their main machine, which must be an ACTIVE machine of theirs) and
    anchor; None when the main machine is unchanged (`updated_at` alone does not move it). Every wall runs
    again on `record`."""
    if not isinstance(record, dict) or record.get("ytype") != AVAILABILITY_YTYPE:
        raise ValueError(f"not an availability record (ytype {AVAILABILITY_YTYPE})")
    record = _rebuilt(record)                       # file what the builder made, never the caller's dict
    person = record["person"]
    paths = availability_paths_of(book, record)     # both families when the main machine is handle-owned (1.3.0)
    stale = [p for p in paths if not ((c := _read(book, p)) is not None and c.get("main") == record.get("main"))]
    if not stale:
        return None
    mrec = _read(book, machine_path(person, record["main"]))
    if mrec is None or mrec.get("status") != "active":
        raise ValueError(f"{person} has no active machine named {record['main']!r} to make their main one")
    _define(book, signer)
    for path in stale:                              # the old copy first
        book.file_record(record, path, ytype=AVAILABILITY_YTYPE, signer=signer, anchor=False,
                         committed_at=committed_at)
    return _finish(book, anchor, signer, committed_at)


def retire_department_machine(book: Any, department: str, machine: str, *, retired_at: str, signer: Any,
                              committed_at: str) -> Optional[str]:
    """Retire a DEPARTMENT machine and every address on it in ONE anchor; None when it is already retired. The
    session log is left alone (it is append-only). A department machine has no agents and no root."""
    check_department(department)
    check_name(machine)
    _when(retired_at, "retired_at")
    path = department_machine_path(department, machine)
    mrec = _read(book, path)
    if mrec is None or not is_department_machine(mrec):
        raise ValueError(f"{department} has no machine named {machine!r}")
    if mrec.get("status") == "retired" and all(a.get("status") == "retired" for a in machine_address_entries(mrec)):
        return None
    entries = [dict(a, status="retired") for a in machine_address_entries(mrec)]
    rec = _rebuilt(dict(mrec, status="retired", retired_at=mrec.get("retired_at") or retired_at, addresses=entries))
    _define(book, signer)
    book.file_record(rec, path, ytype=MACHINE_YTYPE, signer=signer, anchor=False, committed_at=committed_at)
    return book.anchor(signer=signer, committed_at=committed_at)


def retire_machine(book: Any, person: str, machine: str, *, retired_at: str, signer: Any,
                  committed_at: str) -> Optional[str]:
    """Retire a machine, EVERY address on it, AND every agent on it, in ONE anchor. None when there is nothing left
    to retire. Each retired record is rebuilt by its builder (every wall runs); a 1.0.0 machine record is written
    back as 1.1.0 (`upgrade_machine`) — one whose only address was the root as a retired record with no address and
    `holds_root`, so a retirement is never refused. The availability record is left alone: with a retired main machine the person
    has no primary until they name another (`primary_of`). The root is never retired here: it is never a machine's
    address (O16)."""
    _address(person, "person")
    check_name(machine)
    _when(retired_at, "retired_at")
    path = machine_path(person, machine)
    mrec = _read(book, path)
    if mrec is None:
        raise ValueError(f"{person} has no machine named {machine!r}")
    writes = []
    if is_legacy_machine(mrec) and not machine_address_entries(mrec):
        # a 1.0.0 record whose only address was the root: written back as a retired 1.1.0 record with no address and
        # holds_root — a retirement is never refused. The root itself is never retired (the words recreate it).
        writes.append((build_machine(person, machine, addresses=[], spec=mrec["spec"],
                                     fingerprint=mrec["fingerprint"], joined_at=mrec["joined_at"], status="retired",
                                     retired_at=mrec.get("retired_at") or retired_at, holds_root=True),
                       path, MACHINE_YTYPE))
    else:
        base = upgrade_machine(mrec)
        entries = [dict(a, status="retired") for a in machine_address_entries(base)]
        rec = _rebuilt(dict(base, status="retired", retired_at=base.get("retired_at") or retired_at,
                            addresses=entries))
        # EVERY copy (a handle-owned record: the old path, then /people/), each one that is not already retired: a
        # copy left active would disagree for good with the other (design §3, "a revoke rewrites both")
        for p in machine_paths_of(rec):
            c = _read(book, p)
            if c is None or c.get("status") != "retired" or any(a.get("status") != "retired"
                                                                for a in machine_address_entries(c)):
                writes.append((rec, p, MACHINE_YTYPE))
    h = handle_of_machine(mrec)
    for a in _agents(person_records(book, person, handle=h), person):
        if a.get("machine") == machine:
            arec = _rebuilt(dict(a, status="retired", retired_at=a.get("retired_at") or retired_at))
            paths = [agent_path(person, machine, a["agent"])] + (
                [people_agent_path(h, machine, a["agent"])] if h is not None else [])
            for p in paths:
                c = _read(book, p)
                if (c is None and p == paths[0]) or (c is not None and c.get("status") != "retired"):
                    writes.append((arec, p, AGENT_IDENTITY_YTYPE))
    if not writes:
        return None
    _define(book, signer)
    for rec, p, ytype in writes:
        book.file_record(rec, p, ytype=ytype, signer=signer, anchor=False, committed_at=committed_at)
    return book.anchor(signer=signer, committed_at=committed_at)
