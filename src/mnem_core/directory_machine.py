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
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv6Address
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
MACHINE_CAPACITY_YTYPE = "/ytypes/machine_capacity/"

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

# agent_identity 1.2.0 (machine-agents design, PT1): what the CUSTODIAN records about a commissioned agent. The
# agent edits its own principal book, so anything that limits it lives here, never there. Closed lists, in code.
AGENT_ROLES = ("machine_agent", "duet")
AUTHOR_CAPABILITIES = ("work_codebook", "open_pr")
REVIEWER_CAPABILITIES = ("review_pr", "land_pr")
MACHINE_AGENT_CAPABILITIES = ("work_codebook", "open_pr", "post_report", "message_agents", "review_pr", "land_pr")
DUET_CAPABILITIES = ("read_inbox", "draft_assignment", "draft_rule")
#: Every capability there is. None of them spends money, deploys, makes a namespace, changes a seat or signs sudo.
AGENT_CAPABILITIES = MACHINE_AGENT_CAPABILITIES + DUET_CAPABILITIES
ROLE_CAPABILITIES = {"machine_agent": MACHINE_AGENT_CAPABILITIES, "duet": DUET_CAPABILITIES}
AGENT_COMMISSION_KEYS = ("role", "purpose", "scope", "capabilities", "commissioned_by")
PURPOSE_CHARS = 280
SCOPE_LIST_MAX = 32
#: A machine's free-form DESCRIPTION (machine 1.4.0, MC1): what it is good at, in the person's own words. At most this
#: many characters (code points); never specs (`description_refusal`).
DESCRIPTION_CHARS = 280
#: The keys a machine's `machine_capacity` record carries (MC1): the person's typed token budgets, never a plan's.
MACHINE_CAPACITY_KEYS = ("budget_5h_tokens", "budget_week_tokens", "buffer_percent", "set_by", "approved_at")
BUFFER_PERCENT_MAX = 50
BUDGET_TOKENS_MAX = 10 ** 12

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
_BOOK_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}")
_HEX_RUN_RE = re.compile(r"[0-9A-Fa-f]{12,}")
_UPPER_RUN_RE = re.compile(r"[A-Z0-9]{10,}")       # base32 / serial-like: counts when it mixes letters and digits
_LOWER_RUN_RE = re.compile(r"[a-z0-9]{16,}")

_MACHINE_UUID_NAMESPACE = UUID("3e6b1f0a-58c2-4d97-9a1e-6f2c8b4d7e15")
_AGENT_UUID_NAMESPACE = UUID("9d4a7c2e-1b85-4f36-8e0d-2a7f5c9b1e48")
_AVAILABILITY_UUID_NAMESPACE = UUID("c5e28f14-7a3d-4b69-9f02-8d1e6a4c3b57")
_CAPACITY_UUID_NAMESPACE = UUID("a7d3c915-2e6b-4f08-b194-5c0e8a7d2f63")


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
    "/people/<6 shards>/<handle>/machines/<m>/, the same record, in one batch. "
    "1.3.0 -> 1.4.0 (machine agents, MC1): one OPTIONAL `good_at` (at most 280 characters), the machine's "
    "free-form description: what it is good at, in the person's own words. Free-form prose, never specs: text that looks like a spec (a number with "
    "a unit, an IP address, a host name, a serial, an operating system, a chip or model) is refused by the builder. "
    "The person's claim, not a measurement; display and guidance only.",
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
        "good_at": {"type": "string", "minLength": 1, "maxLength": DESCRIPTION_CHARS,
                    "description": "1.4.0, optional: the machine's free-form description, what it is good at in the "
                                   "person's own words; prose, never specs, hostnames, IPs or serials. Not named "
                                   "`description`: every yObj's envelope already carries that key"},
    },
    ["machine", "spec", "status", "joined_at"],
    version="1.4.0")

AGENT_IDENTITY_LOCAL_TYPE: dict = _local_type(
    "agent_identity", "Agent identity",
    "A named agent on one of a person's machines, with its own chain address. The person is responsible for "
    "it. It may report to another agent of the same person (on any of their machines) or to the person; the "
    "chain must end at the person. A directory, never a permission. Book-local to the directory. "
    "1.0.0 -> 1.1.0: optional `reports_to`. 1.1.0 -> 1.2.0: optional commission fields, written by the custodian "
    "and never by the agent (`role`, `purpose`, `scope`, `capabilities[]`, `commissioned_by`): all five or none. "
    "They are display and guidance for the person, the console and the agent's prompt; the chain's seats are the "
    "gate.",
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
        "role": {"type": "string", "enum": list(AGENT_ROLES),
                 "description": "optional (with the four below): what the agent is for"},
        "purpose": {"type": "string", "maxLength": PURPOSE_CHARS,
                    "description": "optional: one sentence on why the agent exists"},
        "scope": {"type": "object",
                  "properties": {"namespaces": {"type": "array", "items": {"type": "string"},
                                                "maxItems": SCOPE_LIST_MAX},
                                 "books": {"type": "array", "items": {"type": "string"},
                                           "maxItems": SCOPE_LIST_MAX}},
                  "additionalProperties": False,
                  "description": "optional: the namespaces and books (uuids) it may be seated on; a plan, not a seat"},
        "capabilities": {"type": "array", "items": {"type": "string", "enum": list(AGENT_CAPABILITIES)},
                         "description": "optional: a CLOSED list; an author (work_codebook, open_pr) never also a "
                                        "reviewer (review_pr, land_pr); a role may hold only its own"},
        "commissioned_by": _s("optional: the handle of the person who commissioned the agent"),
    },
    ["person", "machine", "agent", "address", "environment", "responsible", "status", "created_at"],
    version="1.2.0")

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

MACHINE_CAPACITY_LOCAL_TYPE: dict = _local_type(
    "machine_capacity", "Machine capacity",
    "How much agent work a machine may take: the PERSON's own typed token budgets for a rolling 5-hour and a "
    "rolling 7-day window, and a buffer. One record per machine, filed beside the machine's record "
    "(`.../machines/<m>/capacity.yobj`) and overwritten by a re-file; changing a budget is a new approval. "
    "No plan's numbers are ever written by code: the person types the budgets and approves them. They are a cap "
    "the machine holds itself to, never a measurement and never a grant. Book-local to the directory.",
    {
        "person": _s("the person's canonical ss58 (the machine record's `person` key)"),
        "machine": {"type": "string", "pattern": NAME_RE.pattern.replace("\\Z", "$"),
                    "description": "the machine's name; the machine must exist and be active when this is filed"},
        "budget_5h_tokens": {"type": "integer", "minimum": 1, "maximum": BUDGET_TOKENS_MAX,
                             "description": "tokens the machine may use in a rolling 5-hour window"},
        "budget_week_tokens": {"type": "integer", "minimum": 1, "maximum": BUDGET_TOKENS_MAX,
                               "description": "tokens the machine may use in a rolling 7-day window; at least "
                                              "the 5-hour budget"},
        "buffer_percent": {"type": "integer", "minimum": 0, "maximum": BUFFER_PERCENT_MAX,
                           "description": "percent of both budgets held back, 0 to 50"},
        "set_by": _s("who typed the budgets: the machine's owner, the person's ss58 or the owning directory handle"),
        "approved_at": _s("ISO 8601, when the person approved these numbers"),
    },
    ["person", "machine", "budget_5h_tokens", "budget_week_tokens", "buffer_percent", "set_by", "approved_at"])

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
                      MACHINE_SESSION_LOCAL_TYPE, MACHINE_CAPACITY_LOCAL_TYPE)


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
    return _identifier_run_shape(value)


def _identifier_run_shape(value: str) -> Optional[str]:
    """`identifier_shape` without the word "serial": the shapes of a UUID, a MAC address, a long hex run and a
    serial-like run (a description of prose may say "serialization")."""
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


# ---- a machine's free-form description: prose, never specs (machine 1.4.0, MC1) ---------------------------------
#
# The O16 promise stands: no OS, model or other specs about a machine are ever sent. The person says what the machine
# is GOOD AT in their own words ("good at testing and front end work; always on"). `description_refusal` is the pure
# check that keeps specs out: it refuses text that LOOKS like one and says why, so the person rewrites it in words.
# It is a BEST-EFFORT GUARD RAIL, not a proof: the person reads and approves the exact text before anything is sent,
# and that approval is the real check. Spelled-out numbers beyond the lists below, homoglyphs, a hyphenated host name
# or an odd spelling can pass, as with `identifier_shape`. What it does NOT allow is hidden text: the stored string
# is exactly what the person saw, so invisible and direction-changing characters are refused outright.

_NUMBER_WORDS = (r"one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|"
                 r"seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|"
                 r"thousand|million|dual|quad|hexa|octa|deca|twin")
_HARDWARE_NOUNS = (r"(?:kilo|mega|giga|tera|peta)bytes?|gigs?|megs?|[kmgtp]b|cores?|threads?|v?cpus?|gpus?|rams?|"
                   r"memory|sockets?|processors?|(?:mega|giga)hertz|hertz|ghz|mhz")
# digits with a unit: sizes, frequencies, counts of hardware, power, display, throughput ("16 GB", "3.2GHz", "8-core").
# kHz and fps are left to prose ("48 kHz audio", "60 fps games"); a bare "16G" counts as a size.
_UNIT_WORDS = (
    r"[kmgtp]i?b(?:ytes?)?|kilobytes?|megabytes?|gigabytes?|terabytes?|petabytes?|gigs?|megs?"
    r"|[mgt]hz|hz|[mgt]?hertz|[kmg]bps|[kmg]bit(?:s|/s)?|[kmg]b/s|bits?"
    r"|cores?|threads?|v?cpus?|gpus?|sockets?|tflops?|gflops?|tops|mah|wh|watts?|[km]?w|rpm|ppi|dpi|mp|nm"
    r"|inch(?:es)?|ghz|mhz|rams?|vram|memory|ssd|hdd|storage|disk|g(?![A-Za-z])")
_NUM_UNIT_RE = re.compile(r"(?<![0-9.,])\d[\d,_]*(?:\.\d+)?[\s\-]*(?:" + _UNIT_WORDS + r")(?![A-Za-z])",
                          re.IGNORECASE)
_WORD_COUNT_RE = re.compile(r"\b(?:" + _NUMBER_WORDS + r")[\s\-]*(?:" + _HARDWARE_NOUNS + r")(?![A-Za-z])",
                            re.IGNORECASE)
_HW_THEN_NUM_RE = re.compile(r"\b(?:ram|vram|memory|storage|disk|ssd|hdd|cores?|threads?)\W{0,3}(?:of\s+)?\d",
                             re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w])")
_IPV6_CANDIDATE_RE = re.compile(r"[\[\(]?[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.%a-z0-9]*[\]\)]?")
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://|\bwww\.", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[^\s@]+@[^\s@]+\.[A-Za-z]{2,}")
#: host-name endings: private-network names and the common public ones. A bare `Node.js` or `e.g.` is prose.
_HOST_TLDS = (
    "local|lan|internal|intranet|home|corp|localdomain|localhost|private|arpa|test|invalid|"
    "com|net|org|io|dev|app|sg|co|edu|gov|ai|cloud|xyz|info|biz|me|us|uk|de|fr|in|jp|cn|ru|au|ca")
_HOST_RE = re.compile(r"(?<![\w.\-])(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+(?:" + _HOST_TLDS
                      + r")(?![\w\-])|\blocalhost\b", re.IGNORECASE)
_HOST_DEEP_RE = re.compile(r"(?<![\w.\-])(?:[A-Za-z][A-Za-z0-9\-]+\.){2,}[A-Za-z][A-Za-z0-9\-]+(?![\w\-])")
_SERIAL_WORD_RE = re.compile(r"\bserials?\b|\bs/n\b|\bsn\s*[:#]|\bimei\b|\bservice tag\b|\basset tag\b", re.IGNORECASE)
_SECRET_RE = re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_\-]{16,}|\b(?:ghp|gho|ghs|ghu|xox[abprs])[-_][A-Za-z0-9_\-]{12,}"
                        r"|\bAKIA[0-9A-Z]{12,}|\bBearer\s+\S{8,}|-----BEGIN", re.IGNORECASE)
_BASE58_RUN_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{40,}")
_MIXED_RUN_RE = re.compile(r"[A-Za-z0-9]{20,}")        # a mixed-case or letter-and-digit run this long is a key/id
# OS names. Words that are also prose ("windows", "arch") only count capitalised.
_OS_CASE_FREE_RE = re.compile(
    r"\b(?:macos|mac os x?|os x|ipados|tvos|watchos|linux|ubuntu|debian|fedora|centos|rhel|android|chromeos|freebsd|"
    r"openbsd|netbsd|nixos|raspbian|gentoo|manjaro|opensuse|solaris|proxmox|esxi|wsl2?|big sur|monterey|catalina|"
    r"mojave|sonoma|sequoia|ventura|tahoe|pop!_os|windows\s*\d+|win(?:10|11))\b", re.IGNORECASE)
_OS_CAPITAL_RE = re.compile(r"\b(?:Windows|WINDOWS|iOS|Arch)\b")
# chips, GPUs and machine models; device and maker words that name hardware
_CHIP_WORDS_RE = re.compile(
    r"\b(?:ryzen|threadripper|epyc|xeon|celeron|pentium|core\s+ultra|snapdragon|exynos|tegra|apple\s+silicon|"
    r"intel|amd|nvidia|geforce|rtx|gtx|radeon|quadro|jetson|dgx|arm64|aarch64|x86(?:[-_]64)?|x64|amd64|risc-?v|"
    r"macbook|imac|mac\s*(?:mini|studio|pro)|thinkpad|optiplex|raspberry\s*pi|surface\s+(?:pro|laptop|book)|"
    r"m-?series|iphone|ipad|vision\s+pro|qualcomm|graviton|tpus?|ddr\d|lpddr\d?x?|nvme|pcie|thunderbolt|"
    r"tesla\s+[a-z]\d+)\b", re.IGNORECASE)
_DEVICE_CAPITAL_RE = re.compile(r"\bPixel\s*(?:\d|Pro|Fold|Watch)|\bGalaxy\s*(?:S|Z|Note|Tab|A)\w*")
_APPLE_M_RE = re.compile(r"\bM[1-9]\d?(?:\s*(?:Pro|Max|Ultra))?\b|\bm[1-9]\d?\s*(?:chip|pro|max|ultra)\b",
                         re.IGNORECASE)                                    # "M4", "M3 Max", "m4 chip"
_APPLE_M_CAPITAL_ONLY_RE = re.compile(r"\bM[1-9]\d?\b")
_MAC_MODEL_RE = re.compile(r"\b(?:MacBook|iMac|Macmini|MacPro|Mac)\w*\d+,\d+\b")   # "MacBookPro18,3"
_CORE_I_RE = re.compile(r"\bi[3579](?:-?\d{3,5}[A-Za-z]{0,2})?\b")            # "i7", "i9-13900K"
_MODEL_NO_RE = re.compile(r"\b[A-Za-z]{1,4}-?\d{3,5}[A-Za-z]{0,3}\b")          # "A100", "H100", "RTX4090"
_GPU_COUNT_RE = re.compile(r"\b[A-Z]\d{1,2}\s*(?:GPU|CPU)s?\b")                # "L4 GPU"
#: shapes like a model number that are codecs and standards in prose
_MODEL_NO_PROSE_RE = re.compile(r"^(?:x26[45]|h26[1-5]|iso\d{4,5}|rfc\d{3,5})$", re.IGNORECASE)
_SINGLES_RUN_RE = re.compile(r"(?<![^\W_])[^\W_](?:[\s.\-_]+[^\W_])+(?![^\W_])")    # "1 6 G B" -> one token
#: characters that show nothing or change what is shown: refused outright (the stored text is what was approved)
_INVISIBLE = frozenset(map(chr, (0x034F, 0x115F, 0x1160, 0x16FE4, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F,
                                 0x1D159, 0x2800, 0x3164, 0xFFA0)))
_ZWNJ, _ZWJ = chr(0x200C), chr(0x200D)
_JOINERS = _ZWNJ + _ZWJ
_VS16 = chr(0xFE0F)
_KEYCAP = chr(0x20E3)
#: ONE cap on the invisible joiners and U+FE0F selectors a text may carry, all together. A real text needs a handful
#: (a family emoji has three joiners); every one past this is a place to hide a bit, so it is refused.
_INVISIBLE_MAX = 12
#: Unicode data (Unicode 17, generated from the Emoji_Presentation and Emoji properties; flattened sorted start,end
#: pairs). `_EMOJI_PRESENTATION`: characters that already show as emoji (a face, a skin tone, a regional indicator).
#: `_EMOJI_TEXT_DEFAULT`: Emoji=Yes and Emoji_Presentation=No: they show as text until U+FE0F asks for the emoji look
#: (a heart, a sun, a copyright sign, an arrow). Digits, # and * (keycap bases) are handled apart. Code points this
#: Python's `unicodedata` does not know yet are category Cn and are refused before these tables are read.
_EMOJI_PRESENTATION_PAIRS = (
    0x231A, 0x231B, 0x23E9, 0x23EC, 0x23F0, 0x23F0, 0x23F3, 0x23F3, 0x25FD, 0x25FE, 0x2614, 0x2615, 0x2648, 0x2653,
    0x267F, 0x267F, 0x2693, 0x2693, 0x26A1, 0x26A1, 0x26AA, 0x26AB, 0x26BD, 0x26BE, 0x26C4, 0x26C5, 0x26CE, 0x26CE,
    0x26D4, 0x26D4, 0x26EA, 0x26EA, 0x26F2, 0x26F3, 0x26F5, 0x26F5, 0x26FA, 0x26FA, 0x26FD, 0x26FD, 0x2705, 0x2705,
    0x270A, 0x270B, 0x2728, 0x2728, 0x274C, 0x274C, 0x274E, 0x274E, 0x2753, 0x2755, 0x2757, 0x2757, 0x2795, 0x2797,
    0x27B0, 0x27B0, 0x27BF, 0x27BF, 0x2B1B, 0x2B1C, 0x2B50, 0x2B50, 0x2B55, 0x2B55, 0x1F004, 0x1F004, 0x1F0CF,
    0x1F0CF, 0x1F18E, 0x1F18E, 0x1F191, 0x1F19A, 0x1F1E6, 0x1F1FF, 0x1F201, 0x1F201, 0x1F21A, 0x1F21A, 0x1F22F,
    0x1F22F, 0x1F232, 0x1F236, 0x1F238, 0x1F23A, 0x1F250, 0x1F251, 0x1F300, 0x1F320, 0x1F32D, 0x1F335, 0x1F337,
    0x1F37C, 0x1F37E, 0x1F393, 0x1F3A0, 0x1F3CA, 0x1F3CF, 0x1F3D3, 0x1F3E0, 0x1F3F0, 0x1F3F4, 0x1F3F4, 0x1F3F8,
    0x1F43E, 0x1F440, 0x1F440, 0x1F442, 0x1F4FC, 0x1F4FF, 0x1F53D, 0x1F54B, 0x1F54E, 0x1F550, 0x1F567, 0x1F57A,
    0x1F57A, 0x1F595, 0x1F596, 0x1F5A4, 0x1F5A4, 0x1F5FB, 0x1F64F, 0x1F680, 0x1F6C5, 0x1F6CC, 0x1F6CC, 0x1F6D0,
    0x1F6D2, 0x1F6D5, 0x1F6D8, 0x1F6DC, 0x1F6DF, 0x1F6EB, 0x1F6EC, 0x1F6F4, 0x1F6FC, 0x1F7E0, 0x1F7EB, 0x1F7F0,
    0x1F7F0, 0x1F90C, 0x1F93A, 0x1F93C, 0x1F945, 0x1F947, 0x1F9FF, 0x1FA70, 0x1FA7C, 0x1FA80, 0x1FA8A, 0x1FA8E,
    0x1FAC6, 0x1FAC8, 0x1FAC8, 0x1FACD, 0x1FADC, 0x1FADF, 0x1FAEA, 0x1FAEF, 0x1FAF8,
)
_EMOJI_TEXT_DEFAULT_PAIRS = (
    0xA9, 0xA9, 0xAE, 0xAE, 0x203C, 0x203C, 0x2049, 0x2049, 0x2122, 0x2122, 0x2139, 0x2139, 0x2194, 0x2199, 0x21A9,
    0x21AA, 0x2328, 0x2328, 0x23CF, 0x23CF, 0x23ED, 0x23EF, 0x23F1, 0x23F2, 0x23F8, 0x23FA, 0x24C2, 0x24C2, 0x25AA,
    0x25AB, 0x25B6, 0x25B6, 0x25C0, 0x25C0, 0x25FB, 0x25FC, 0x2600, 0x2604, 0x260E, 0x260E, 0x2611, 0x2611, 0x2618,
    0x2618, 0x261D, 0x261D, 0x2620, 0x2620, 0x2622, 0x2623, 0x2626, 0x2626, 0x262A, 0x262A, 0x262E, 0x262F, 0x2638,
    0x263A, 0x2640, 0x2640, 0x2642, 0x2642, 0x265F, 0x2660, 0x2663, 0x2663, 0x2665, 0x2666, 0x2668, 0x2668, 0x267B,
    0x267B, 0x267E, 0x267E, 0x2692, 0x2692, 0x2694, 0x2697, 0x2699, 0x2699, 0x269B, 0x269C, 0x26A0, 0x26A0, 0x26A7,
    0x26A7, 0x26B0, 0x26B1, 0x26C8, 0x26C8, 0x26CF, 0x26CF, 0x26D1, 0x26D1, 0x26D3, 0x26D3, 0x26E9, 0x26E9, 0x26F0,
    0x26F1, 0x26F4, 0x26F4, 0x26F7, 0x26F9, 0x2702, 0x2702, 0x2708, 0x2709, 0x270C, 0x270D, 0x270F, 0x270F, 0x2712,
    0x2712, 0x2714, 0x2714, 0x2716, 0x2716, 0x271D, 0x271D, 0x2721, 0x2721, 0x2733, 0x2734, 0x2744, 0x2744, 0x2747,
    0x2747, 0x2763, 0x2764, 0x27A1, 0x27A1, 0x2934, 0x2935, 0x2B05, 0x2B07, 0x3030, 0x3030, 0x303D, 0x303D, 0x3297,
    0x3297, 0x3299, 0x3299, 0x1F170, 0x1F171, 0x1F17E, 0x1F17F, 0x1F202, 0x1F202, 0x1F237, 0x1F237, 0x1F321,
    0x1F321, 0x1F324, 0x1F32C, 0x1F336, 0x1F336, 0x1F37D, 0x1F37D, 0x1F396, 0x1F397, 0x1F399, 0x1F39B, 0x1F39E,
    0x1F39F, 0x1F3CB, 0x1F3CE, 0x1F3D4, 0x1F3DF, 0x1F3F3, 0x1F3F3, 0x1F3F5, 0x1F3F5, 0x1F3F7, 0x1F3F7, 0x1F43F,
    0x1F43F, 0x1F441, 0x1F441, 0x1F4FD, 0x1F4FD, 0x1F549, 0x1F54A, 0x1F56F, 0x1F570, 0x1F573, 0x1F579, 0x1F587,
    0x1F587, 0x1F58A, 0x1F58D, 0x1F590, 0x1F590, 0x1F5A5, 0x1F5A5, 0x1F5A8, 0x1F5A8, 0x1F5B1, 0x1F5B2, 0x1F5BC,
    0x1F5BC, 0x1F5C2, 0x1F5C4, 0x1F5D1, 0x1F5D3, 0x1F5DC, 0x1F5DE, 0x1F5E1, 0x1F5E1, 0x1F5E3, 0x1F5E3, 0x1F5E8,
    0x1F5E8, 0x1F5EF, 0x1F5EF, 0x1F5F3, 0x1F5F3, 0x1F5FA, 0x1F5FA, 0x1F6CB, 0x1F6CB, 0x1F6CD, 0x1F6CF, 0x1F6E0,
    0x1F6E5, 0x1F6E9, 0x1F6E9, 0x1F6F0, 0x1F6F0, 0x1F6F3, 0x1F6F3,
)


#: `_VS16_BASE_PAIRS`: the bases of the standard emoji variation sequences (emoji-variation-sequences.txt, Unicode 17,
#: ASCII keycap bases left out): U+FE0F after one of these asks for the emoji look and changes what is shown. It holds the
#: text-default emoji and the ones that already default to emoji and still have a text form (a star, a lightning bolt,
#: a football, hot beverage, hourglass: the iPhone keyboard types these with U+FE0F).
_VS16_BASE_PAIRS = (
    0xA9, 0xA9, 0xAE, 0xAE, 0x203C, 0x203C, 0x2049, 0x2049, 0x2122, 0x2122, 0x2139, 0x2139, 0x2194, 0x2199, 0x21A9,
    0x21AA, 0x231A, 0x231B, 0x2328, 0x2328, 0x23CF, 0x23CF, 0x23E9, 0x23F3, 0x23F8, 0x23FA, 0x24C2, 0x24C2, 0x25AA,
    0x25AB, 0x25B6, 0x25B6, 0x25C0, 0x25C0, 0x25FB, 0x25FE, 0x2600, 0x2604, 0x260E, 0x260E, 0x2611, 0x2611, 0x2614,
    0x2615, 0x2618, 0x2618, 0x261D, 0x261D, 0x2620, 0x2620, 0x2622, 0x2623, 0x2626, 0x2626, 0x262A, 0x262A, 0x262E,
    0x262F, 0x2638, 0x263A, 0x2640, 0x2640, 0x2642, 0x2642, 0x2648, 0x2653, 0x265F, 0x2660, 0x2663, 0x2663, 0x2665,
    0x2666, 0x2668, 0x2668, 0x267B, 0x267B, 0x267E, 0x267F, 0x2692, 0x2697, 0x2699, 0x2699, 0x269B, 0x269C, 0x26A0,
    0x26A1, 0x26A7, 0x26A7, 0x26AA, 0x26AB, 0x26B0, 0x26B1, 0x26BD, 0x26BE, 0x26C4, 0x26C5, 0x26C8, 0x26C8, 0x26CE,
    0x26CF, 0x26D1, 0x26D1, 0x26D3, 0x26D4, 0x26E9, 0x26EA, 0x26F0, 0x26F5, 0x26F7, 0x26FA, 0x26FD, 0x26FD, 0x2702,
    0x2702, 0x2705, 0x2705, 0x2708, 0x270D, 0x270F, 0x270F, 0x2712, 0x2712, 0x2714, 0x2714, 0x2716, 0x2716, 0x271D,
    0x271D, 0x2721, 0x2721, 0x2728, 0x2728, 0x2733, 0x2734, 0x2744, 0x2744, 0x2747, 0x2747, 0x274C, 0x274C, 0x274E,
    0x274E, 0x2753, 0x2755, 0x2757, 0x2757, 0x2763, 0x2764, 0x2795, 0x2797, 0x27A1, 0x27A1, 0x27B0, 0x27B0, 0x27BF,
    0x27BF, 0x2934, 0x2935, 0x2B05, 0x2B07, 0x2B1B, 0x2B1C, 0x2B50, 0x2B50, 0x2B55, 0x2B55, 0x3030, 0x3030, 0x303D,
    0x303D, 0x3297, 0x3297, 0x3299, 0x3299, 0x1F004, 0x1F004, 0x1F170, 0x1F171, 0x1F17E, 0x1F17F, 0x1F202, 0x1F202,
    0x1F21A, 0x1F21A, 0x1F22F, 0x1F22F, 0x1F237, 0x1F237, 0x1F30D, 0x1F30F, 0x1F315, 0x1F315, 0x1F31C, 0x1F31C,
    0x1F321, 0x1F321, 0x1F324, 0x1F32C, 0x1F336, 0x1F336, 0x1F378, 0x1F378, 0x1F37D, 0x1F37D, 0x1F393, 0x1F393,
    0x1F396, 0x1F397, 0x1F399, 0x1F39B, 0x1F39E, 0x1F39F, 0x1F3A7, 0x1F3A7, 0x1F3AC, 0x1F3AE, 0x1F3C2, 0x1F3C2,
    0x1F3C4, 0x1F3C4, 0x1F3C6, 0x1F3C6, 0x1F3CA, 0x1F3CE, 0x1F3D4, 0x1F3E0, 0x1F3ED, 0x1F3ED, 0x1F3F3, 0x1F3F3,
    0x1F3F5, 0x1F3F5, 0x1F3F7, 0x1F3F7, 0x1F408, 0x1F408, 0x1F415, 0x1F415, 0x1F41F, 0x1F41F, 0x1F426, 0x1F426,
    0x1F43F, 0x1F43F, 0x1F441, 0x1F442, 0x1F446, 0x1F449, 0x1F44D, 0x1F44E, 0x1F453, 0x1F453, 0x1F46A, 0x1F46A,
    0x1F47D, 0x1F47D, 0x1F4A3, 0x1F4A3, 0x1F4B0, 0x1F4B0, 0x1F4B3, 0x1F4B3, 0x1F4BB, 0x1F4BB, 0x1F4BF, 0x1F4BF,
    0x1F4CB, 0x1F4CB, 0x1F4DA, 0x1F4DA, 0x1F4DF, 0x1F4DF, 0x1F4E4, 0x1F4E6, 0x1F4EA, 0x1F4ED, 0x1F4F7, 0x1F4F7,
    0x1F4F9, 0x1F4FB, 0x1F4FD, 0x1F4FD, 0x1F508, 0x1F508, 0x1F50D, 0x1F50D, 0x1F512, 0x1F513, 0x1F549, 0x1F54A,
    0x1F550, 0x1F567, 0x1F56F, 0x1F570, 0x1F573, 0x1F579, 0x1F587, 0x1F587, 0x1F58A, 0x1F58D, 0x1F590, 0x1F590,
    0x1F5A5, 0x1F5A5, 0x1F5A8, 0x1F5A8, 0x1F5B1, 0x1F5B2, 0x1F5BC, 0x1F5BC, 0x1F5C2, 0x1F5C4, 0x1F5D1, 0x1F5D3,
    0x1F5DC, 0x1F5DE, 0x1F5E1, 0x1F5E1, 0x1F5E3, 0x1F5E3, 0x1F5E8, 0x1F5E8, 0x1F5EF, 0x1F5EF, 0x1F5F3, 0x1F5F3,
    0x1F5FA, 0x1F5FA, 0x1F610, 0x1F610, 0x1F687, 0x1F687, 0x1F68D, 0x1F68D, 0x1F691, 0x1F691, 0x1F694, 0x1F694,
    0x1F698, 0x1F698, 0x1F6AD, 0x1F6AD, 0x1F6B2, 0x1F6B2, 0x1F6B9, 0x1F6BA, 0x1F6BC, 0x1F6BC, 0x1F6CB, 0x1F6CB,
    0x1F6CD, 0x1F6CF, 0x1F6E0, 0x1F6E5, 0x1F6E9, 0x1F6E9, 0x1F6F0, 0x1F6F0, 0x1F6F3, 0x1F6F3,
)


def _in_pairs(pairs: tuple, cp: int) -> bool:
    lo, hi = 0, len(pairs) // 2 - 1
    while lo <= hi:                                  # the pairs are sorted: a binary search
        mid = (lo + hi) // 2
        if cp < pairs[2 * mid]:
            hi = mid - 1
        elif cp > pairs[2 * mid + 1]:
            lo = mid + 1
        else:
            return True
    return False


def _shows_as_emoji(c: str) -> bool:
    return _in_pairs(_EMOJI_PRESENTATION_PAIRS, ord(c))


def _emoji_text_default(c: str) -> bool:
    return _in_pairs(_EMOJI_TEXT_DEFAULT_PAIRS, ord(c))


#: scripts whose spelling needs a joiner after a virama (conjuncts: Indic, Sinhala, Myanmar, Khmer). The Arabic script
#: (Persian and others: ZWNJ between letters) is handled apart. Never Latin, Greek, Cyrillic, CJK, kana or Hangul.
_VIRAMA_SCRIPTS = frozenset({"DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL", "TELUGU", "KANNADA",
                             "MALAYALAM", "SINHALA", "MYANMAR", "KHMER"})
#: Arabic-script letters that join only to the letter BEFORE them: a ZWNJ after one changes nothing, so it is refused
_ARABIC_RIGHT_JOINING = frozenset(map(chr, (0x0621, 0x0622, 0x0623, 0x0624, 0x0625, 0x0627, 0x0629, 0x062F, 0x0630,
                                            0x0631, 0x0632, 0x0648, 0x0671, 0x0672, 0x0673, 0x0675, 0x0676, 0x0677,
                                            *range(0x0688, 0x069A), 0x06C0, *range(0x06C3, 0x06CC), 0x06D2, 0x06D3,
                                            0x06D5, 0x06EE, 0x06EF)))


def _ipv6_in(text: str) -> bool:
    for m in _IPV6_CANDIDATE_RE.finditer(text):
        tok = m.group(0).strip("[]()").rstrip(".:,;")
        if tok.count(":") < 2:
            continue
        tok = tok.split("%", 1)[0]
        try:
            IPv6Address(tok)
        except ValueError:
            continue
        return True
    return False


def _script_of(ch: str) -> str:
    try:
        return unicodedata.name(ch).split(" ", 1)[0]
    except ValueError:
        return ""


def _base_script(text: str, i: int) -> str:
    """The script of the character at `i`, looking back over combining marks (a vowel sign or virama belongs to its
    consonant)."""
    while i >= 0 and unicodedata.category(text[i]) in ("Mn", "Mc"):
        i -= 1
    return _script_of(text[i]) if i >= 0 else ""


def _is_letter_of(ch: str, script: str) -> bool:
    return ch.isalpha() and _script_of(ch) == script


#: The ZWJ sequences this check accepts: first emoji (past skin tones and U+FE0F) -> the emoji that may follow a ZWJ.
#: A STRUCTURAL table of the standard (RGI) families, couples, professions, objects, hair, handshakes, gendered
#: people, flags, animals and "face" sequences; not every RGI sequence is listed (a rare one is refused: a false
#: refusal, never a hidden bit), and a pair here is a pair of the standard, though the full sequence is not checked
#: further. Anything else joined by a ZWJ (two faces, a pizza and a burger) is refused.
_PERSON_BASES = (0x1F468, 0x1F469, 0x1F9D1)
_ZWJ_AFTER_PERSON = (0x1F468, 0x1F469, 0x1F9D1, 0x1F467, 0x1F466, 0x1F9D2, 0x1F4BB, 0x1F3EB, 0x1F3ED, 0x1F4BC,
                     0x1F52C, 0x1F3A8, 0x1F680, 0x1F692, 0x1F33E, 0x1F373, 0x1F3A4, 0x1F393, 0x1F527, 0x1F9AF,
                     0x1F9BC, 0x1F9BD, 0x1F9B0, 0x1F9B1, 0x1F9B2, 0x1F9B3, 0x1F37C, 0x2764, 0x1F48B, 0x1F91D,
                     0x2695, 0x2696, 0x2708, 0x1F384)
_GENDERABLE = (0x1F3C3, 0x1F3C4, 0x1F3CA, 0x1F3CB, 0x1F3CC, 0x1F46E, 0x1F46F, 0x1F471, 0x1F473, 0x1F477, 0x1F481,
               0x1F482, 0x1F486, 0x1F487, 0x1F575, 0x1F645, 0x1F646, 0x1F647, 0x1F64B, 0x1F64D, 0x1F64E, 0x1F6A3,
               0x1F6B4, 0x1F6B5, 0x1F6B6, 0x1F926, 0x1F935, 0x1F937, 0x1F938, 0x1F939, 0x1F93C, 0x1F93D, 0x1F93E,
               0x1F9B8, 0x1F9B9, 0x1F9CD, 0x1F9CE, 0x1F9CF, 0x1F9D4, 0x1F9D6, 0x1F9D7, 0x1F9D8, 0x1F9D9, 0x1F9DA,
               0x1F9DB, 0x1F9DC, 0x1F9DD, 0x1F9DE, 0x1F9DF, 0x26F9, 0x1F470)
_EMOJI_ZWJ_PAIRS = {
    **{p: frozenset(_ZWJ_AFTER_PERSON) for p in _PERSON_BASES},
    **{g: frozenset((0x2640, 0x2642)) for g in _GENDERABLE},
    # Unicode 15.1 direction sequences: walking, running, kneeling (alone or after the gender sign) and the aids
    **{d: frozenset((0x2640, 0x2642, 0x27A1)) for d in (0x1F3C3, 0x1F6B6, 0x1F9CE)},
    0x2640: frozenset((0x27A1,)), 0x2642: frozenset((0x27A1,)),
    0x1F9AF: frozenset((0x27A1,)), 0x1F9BC: frozenset((0x27A1,)), 0x1F9BD: frozenset((0x27A1,)),
    0x1F642: frozenset((0x2194, 0x2195)), 0x1F9D2: frozenset((0x1F9D2,)),
    0x2764: frozenset((0x1F525, 0x1FA79, 0x1F48B, 0x1F468, 0x1F469, 0x1F9D1)),
    0x1F467: frozenset((0x1F467, 0x1F466)), 0x1F466: frozenset((0x1F466,)),
    0x1F48B: frozenset(_PERSON_BASES), 0x1F91D: frozenset(_PERSON_BASES),
    0x1F3F3: frozenset((0x1F308, 0x26A7)), 0x1F3F4: frozenset((0x2620,)), 0x1F43B: frozenset((0x2744,)),
    0x1F408: frozenset((0x2B1B,)), 0x1F415: frozenset((0x1F9BA,)), 0x1F426: frozenset((0x2B1B, 0x1F525)),
    0x1F34B: frozenset((0x1F7E9,)), 0x1F344: frozenset((0x1F7EB,)), 0x26D3: frozenset((0x1F4A5,)),
    0x1F62E: frozenset((0x1F4A8,)), 0x1F635: frozenset((0x1F4AB,)), 0x1F636: frozenset((0x1F32B,)),
    0x1F441: frozenset((0x1F5E8,)), 0x1FAF1: frozenset((0x1FAF2,)),
}
_SKIN_TONES = range(0x1F3FB, 0x1F400)
#: a character that ends a word in old Malayalam spelling with a chillu (ZWJ after a virama)
_CHILLU_END = " .,;:!?)]}\"'"
#: the Tamil ligatures a ZWJ after the virama visibly forms: KA+virama+SSA and SA+virama+RA
_TAMIL_ZWJ_LIGATURES = ((0x0B95, 0x0BB7), (0x0BB8, 0x0BB0))
_SINHALA_YA_RA = (0x0DBA, 0x0DBB)


def _emoji_zwj_ok(text: str, i: int) -> bool:
    """A ZWJ at `i` that joins a standard pair of `_EMOJI_ZWJ_PAIRS` (and, when the second is a text-default emoji,
    that U+FE0F follows it)."""
    j = i - 1
    while j >= 0 and (text[j] == _VS16 or ord(text[j]) in _SKIN_TONES):
        j -= 1
    nxt = text[i + 1:i + 2]
    if j < 0 or not nxt or ord(nxt) not in _EMOJI_ZWJ_PAIRS.get(ord(text[j]), ()):
        return False
    return _shows_as_emoji(nxt) or text[i + 2:i + 3] == _VS16


def _joiner_kind(text: str, i: int) -> Optional[str]:
    """What the ZWNJ or ZWJ at `i` is: None when it changes nothing (refused: it could only carry a hidden bit), "visible"
    when it visibly changes how the text is drawn in a way the language needs (not counted toward the cap), "counted"
    when it is a legitimate choice a writer may make (counted: `_INVISIBLE_MAX` for the whole text).
    - Emoji (ZWJ only): a standard pair of `_EMOJI_ZWJ_PAIRS` -> "counted".
    - Tamil, after a virama: ZWJ only, only in the KA+SSA and SA+RA ligatures -> "visible"; any other: None.
    - Sinhala, after a virama: ZWNJ never; ZWJ before ya or ra (the touching forms) -> "visible"; ZWJ before another
      Sinhala letter -> "counted".
    - Malayalam: ZWJ after a virama before a space, the end or closing punctuation (old chillu) -> "visible".
    - Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Telugu, Kannada, Myanmar, Khmer: after a virama, a letter of the
      same script follows -> "counted".
    - Arabic script: ZWNJ (never ZWJ) after a letter that joins forward and before an Arabic letter that can join
      backwards -> "visible" (it breaks a join the text would otherwise show; Persian uses it all the time).
    A waw (U+0648) is a right-joining letter: nothing joins after it, so a ZWNJ there changes nothing: refused."""
    prev, nxt, ch = (text[i - 1] if i else ""), text[i + 1:i + 2], text[i]
    if not prev:
        return None
    if ch == _ZWJ and nxt and (_shows_as_emoji(prev) or prev == _VS16 or ord(prev) in _SKIN_TONES) \
            and _emoji_zwj_ok(text, i):
        return "counted"
    if ch == _ZWJ and nxt == chr(0x09CD) and text[i + 2:i + 3] == chr(0x09AF) and _is_letter_of(prev, "BENGALI"):
        return "visible"                                  # র‍্য: the ya-phala after ra
    if unicodedata.combining(prev) == 9:
        script = _base_script(text, i - 1)
        if script not in _VIRAMA_SCRIPTS or _script_of(prev) != script:
            return None
        if not nxt or nxt in _CHILLU_END:
            if script != "MALAYALAM":
                return None
            return "visible" if ch == _ZWJ else "counted"
        if not _is_letter_of(nxt, script):
            return None
        base = ord(text[i - 2]) if i >= 2 else 0
        if script == "TAMIL":
            return "visible" if ch == _ZWJ and (base, ord(nxt)) in _TAMIL_ZWJ_LIGATURES else None
        if script == "SINHALA":
            if ch == _ZWNJ:
                return None
            return "visible" if ord(nxt) in _SINHALA_YA_RA else "counted"
        return "counted"
    j = i - 1
    while j >= 0 and unicodedata.category(text[j]) == "Mn":
        j -= 1
    if ch == _ZWNJ and j >= 0 and nxt and _is_letter_of(text[j], "ARABIC") and text[j] not in _ARABIC_RIGHT_JOINING \
            and _is_letter_of(nxt, "ARABIC") and nxt != chr(0x0621):
        return "visible"
    return None


def _hidden_text_refusal(text: str) -> Optional[str]:
    """Why `text` hides something, or None. Format characters (category Cf: zero-width, bidi overrides, soft hyphen,
    BOM, the Unicode tag block that can spell a whole sentence invisibly) are refused outright; only ZWNJ and ZWJ
    stay, and only where `_joiner_kind` says a script or a standard emoji sequence needs them. U+FE0F is accepted
    only where it changes what is shown: after a text-default emoji (a heart, a sun) or a keycap base; after something
    that already shows as emoji, or after a symbol, it shows nothing and is refused. The joiners and selectors that are
    a writer's choice ("counted") share ONE cap, `_INVISIBLE_MAX`; those that visibly change the text in a way the
    language needs (Persian ZWNJ between joining letters, the Sinhala touching forms, the Tamil ligatures, the old
    Malayalam chillu) are not counted, so ordinary Persian and Sinhala are never refused for length. Other variation
    selectors, the combining grapheme joiner, the Hangul, Khmer and Khitan fillers, Mongolian selectors and the blank
    braille cell are refused; so are unassigned code points that are not emoji of the table (the table, not this
    Python's Unicode data, decides emoji), control and private-use characters, surrogates, line breaks and any space
    but U+0020. (Flag emoji built from tag characters are refused too.)"""
    invisible = 0
    for i, ch in enumerate(text):
        cat = unicodedata.category(ch)
        if ch in _JOINERS:
            kind = _joiner_kind(text, i)
            if kind is None:
                return ("it has an invisible joining character (ZWNJ or ZWJ) that changes nothing on screen, so it is "
                        "refused: remove it (for example a ZWNJ in Persian after a letter that does not join forward, "
                        "such as ا د ذ ر ز ژ و, or one between letters of a script that needs none)")
            if kind == "counted":
                invisible += 1
                if invisible > _INVISIBLE_MAX:
                    return "it has too many invisible joining characters"
        elif cat == "Cf" or ch in _INVISIBLE or 0xFE00 <= ord(ch) <= 0xFE0E or 0xE0100 <= ord(ch) <= 0xE01EF:
            return ("it has hidden or direction-changing characters (zero-width, tag or bidi controls); the text "
                    "must show exactly what it says")
        elif ch == _VS16:
            invisible += 1
            prev = text[i - 1] if i else ""
            nxt = text[i + 1:i + 2]
            if invisible > _INVISIBLE_MAX or not prev or not (
                    _in_pairs(_VS16_BASE_PAIRS, ord(prev)) or (prev in "#*0123456789" and nxt == _KEYCAP)):
                return "it has a variation selector that is not on an emoji"
        elif cat == "Cn":
            if not (_shows_as_emoji(ch) or _emoji_text_default(ch)):
                return ("it has a character this check does not recognise (unassigned, or newer than the Unicode "
                        "data of this Python)")
        elif cat == "Zs" and ch != " ":
            return "use a normal space (U+0020), not a no-break, ideographic or other special space"
        elif cat in ("Cc", "Cs", "Co", "Zl", "Zp"):
            return "the description is one line of plain text (no line breaks, tabs or control characters)"
    return None


#: Scripts that may share a word with Latin, Greek or Cyrillic letters (and digits): Han, kana, Hangul and Thai. Any other
#: mix in one word (Latin with Canadian syllabics, Georgian, Tifinagh, Runic, Ethiopic, Armenian, Cherokee ...) is refused, as
#: is a mix of two scripts outside this list (Latin with Greek or Cyrillic, Greek with Cyrillic).
_FREE_SCRIPTS = frozenset({"CJK", "HIRAGANA", "KATAKANA", "KATAKANA-HIRAGANA", "HANGUL", "THAI", "IDEOGRAPHIC", "KHMER",
                           "LAO", "MYANMAR"})
#: Scripts a writer attaches to the END of an English word as a suffix (Facebookൽ, Pythonல், YouTubeपर, YouTubeზე): exactly one
#: boundary, the Latin run first. An Arabic or Hebrew word may START with a short prefix run before the Latin run (the
#: article, a one-letter preposition): `_ARABIC_PREFIX_RE`, `_HEBREW_PREFIX_RE`.
_SUFFIX_SCRIPTS = frozenset({"DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL", "TELUGU", "KANNADA",
                             "MALAYALAM", "SINHALA", "GEORGIAN", "ETHIOPIC"})
_ARABIC_PREFIX_RE = re.compile("^(?:[\u0648\u0641\u0628\u0643\u0644]{0,2}\u0627\u0644|\u0644\u0644|[\u0621-\u064a]{1,4}\u0640|[\u0648\u0641\u0628\u0643\u0644]{1,2})$")
_ETHIOPIC_PREFIX_RE = re.compile("^[\u1260\u1208\u12a8\u12e8]$")        # Amharic prepositions: be, le, ke, ye
_HEBREW_PREFIX_RE = re.compile("^[\u05d1\u05dc\u05d4\u05d5\u05de\u05db\u05e9]{1,2}$")
#: letters of an attached script that draw like a Latin letter: refused when they touch a Latin letter (Myanmar wa, Lao wo,
#: Georgian qar, Ethiopic pharyngeal a)
_CONFUSABLE_NEXT_TO_LATIN = frozenset(map(chr, (0x101D, 0x0EA7, 0x10E7, 0x12D0)))
#: letters and digits that NFKC changes and that real text uses: Thai and Lao sara am, Lao ho-no and ho-mo, Armenian ew, the
#: ordinal signs, the digit superscripts and subscripts, full-width digits, the trade mark sign and the vulgar fractions
#: (they look nothing like "TM" or "1/2"). NOT the micro sign (it draws exactly like the Greek mu), not enclosed digits,
#: not the degree-Celsius sign. The Hangul compatibility jamo are exempt apart.
_NFKC_ALLOWED = frozenset(map(chr, (0x0E33, 0x0EB3, 0x0EDC, 0x0EDD, 0x0587, 0x2116, 0x00AA, 0x00BA, 0x00B2, 0x00B3, 0x00B9,
                                    0x2070, 0x2122, 0x00BC, 0x00BD, 0x00BE, *range(0x2074, 0x207A),
                                    *range(0x2080, 0x208A), *range(0xFF10, 0xFF1A))))
#: characters that draw like an ordinary letter, quote, colon, dash or mark but are not NFKC-changed: Latin small capitals,
#: IPA look-alikes, clicks, modifier quotes (U+02B9, 02BA, 02CB, 02EE), the modifier colon, primes, the horizontal bar,
#: the hyphen bullet, the tilde operator, modifier arrows, the sof pasuq and a Latin iota
_DENIED_LOOKALIKES = frozenset(map(chr, (*range(0x1D00, 0x1D2C), 0xA730, 0xA731, 0x0261, 0x0262, 0x026A, 0x0274, 0x0280,
                                         0x028F, 0x0299, 0x029C, 0x029F, *range(0x01C0, 0x01C4), 0x02B9, 0x02BA, 0x02CB,
                                         0x02EE, 0xA789, 0x2032, 0x2033, 0x2015, 0x2043, 0x223C, 0x02C2, 0x02C3, 0x05C3,
                                         0x0196)))
_HYPHEN_VARIANTS = frozenset(map(chr, (0x2010, 0x2011, 0x2012)))
_NOT_A_SCRIPT = frozenset(map(chr, (0x00AA, 0x00BA)))               # ordinal indicators: no script of their own
_LATIN_VOWELS = frozenset("aeiouAEIOU\u0101\u0113\u012b\u014d\u016b\u0100\u0112\u012a\u014c\u016a")
_ASCII_NEXT_TO_OTHER_RE = re.compile(r"(?<=[A-Za-z0-9])(?=[^\x00-\x7f])|(?<=[^\x00-\x7f])(?=[A-Za-z0-9])")
_SARA_AM_RE = re.compile("\u0e4d[\u0e48-\u0e4b]*\u0e32|\u0ecd[\u0ec8-\u0ecb]*\u0eb2")
_USE_ORDINARY = "it has a character that draws exactly like an ordinary one (a quote, colon, dash or letter): use the ordinary character"


def _is_script(ch: str, name: str) -> bool:
    return ch.isalpha() and _script_of(ch) == name


def _modifier_refusal(text: str, i: int) -> Optional[str]:
    """U+02BC (modifier apostrophe) draws like a typographic apostrophe, U+02BB (okina) like an opening quote: so U+02BC is
    accepted only between Cyrillic letters (Ukrainian), and U+02BB only between Latin letters or at the start of a word
    before a vowel (Hawaiian, Uzbek). A writer's choice between them and the ordinary quote stays an inherent limit."""
    ch = text[i]
    prev, nxt = (text[i - 1] if i else ""), text[i + 1:i + 2]
    if ch == chr(0x02BC) and _is_script(prev, "CYRILLIC") and _is_script(nxt, "CYRILLIC"):
        return None
    if ch == chr(0x02BB) and (_is_script(prev, "LATIN") and _is_script(nxt, "LATIN")
                              or (not prev.isalpha() and nxt in _LATIN_VOWELS and nxt)):
        return None
    return ("it has a modifier apostrophe where an ordinary apostrophe belongs (U+02BC is for Ukrainian between Cyrillic "
            "letters, U+02BB for Hawaiian or Uzbek between Latin letters): use the ordinary apostrophe")


def _form_refusal(text: str) -> Optional[str]:
    """Look-alike and encoding tricks. The text must be in normal composed form (NFC). No character may be one that
    compatibility normalisation (NFKC) changes into something that holds a letter or digit (ligatures, full-width and
    mathematical letters, Roman numerals, Kangxi radicals, enclosed letters, the micro sign), whatever its category,
    except the allowed few (`_NFKC_ALLOWED`, the Hangul compatibility jamo, a character followed by U+FE0F, a character
    that already shows as emoji). `_DENIED_LOOKALIKES` and the hyphen variants U+2010 to U+2012 are refused by name; the
    two modifier apostrophes only where `_modifier_refusal` allows; Thai and Lao sara am may not be spelled as nikhahit
    plus a (the composed form draws identically). And a word may hold Latin, Greek or Cyrillic letters of ONE of them,
    plus only Han, kana, Hangul and Thai letters and digits."""
    if unicodedata.normalize("NFC", text) != text:
        return ("the text is not in normal composed form (NFC): type or paste it again as plain text, or normalise it to "
                "NFC (typical causes: a decomposed accent or Hangul, a Hindi nukta letter or Bengali \u09DF typed in one "
                "piece, a Tamil two-part vowel typed as one)")
    if _SARA_AM_RE.search(text):
        return "the Thai or Lao sara am is spelled in two pieces: write the single composed letter"
    for i, ch in enumerate(text):
        if ch in _HYPHEN_VARIANTS:
            return "it has a hyphen look-alike (U+2010 to U+2012): write a plain hyphen (-)"
        if ch in _DENIED_LOOKALIKES:
            return _USE_ORDINARY
        if ch in (chr(0x02BB), chr(0x02BC)):
            why = _modifier_refusal(text, i)
            if why:
                return why
            continue
        if ch == chr(0x00B5):
            return "the micro sign draws like the Greek mu: use the Greek letter mu or write micro"
        if ch in _NFKC_ALLOWED or 0x3130 <= ord(ch) <= 0x318F or text[i + 1:i + 2] == _VS16 or _shows_as_emoji(ch):
            continue
        folded = unicodedata.normalize("NFKC", ch)
        if folded != ch and any(c.isalnum() for c in folded):
            if ch in (chr(0x2103), chr(0x2109)):
                return "write the temperature as a degree sign and a letter (\u00b0C), not the one-character form"
            if folded.isdigit():
                return "write the plain digit (1, 2 ...) instead of the circled, parenthesised or other special digit"
            return ("it has a character that is a special form of letters or digits (a ligature, a full-width or "
                    "mathematical letter, a Roman numeral, a Kangxi radical): write it plainly")
    for i, ch in enumerate(text):
        near = (text[i - 1] if i else "") + text[i + 1:i + 2]
        if (ch in _CONFUSABLE_NEXT_TO_LATIN or (unicodedata.category(ch) == "Nd" and not ch.isascii()
                                                and not 0xFF10 <= ord(ch) <= 0xFF19)) \
                and any(_is_script(c, "LATIN") for c in near):
            return ("it has a letter or digit of another script that draws like a Latin one, touching a Latin letter: "
                    "put a space or hyphen between the English word and the rest, and write digits as 0-9")
    runs: list = []
    for ch in text + " ":
        if ch.isalpha() or unicodedata.category(ch) in ("Mn", "Mc") or ch in _JOINERS:
            if ch.isalpha() and ch not in _NOT_A_SCRIPT and ch not in (chr(0x02BB), chr(0x02BC)):
                script = _script_of(ch)
                if script not in _FREE_SCRIPTS:
                    if runs and runs[-1][0] == script:
                        runs[-1][1] += ch
                    else:
                        runs.append([script, ch])
            continue
        if not _word_runs_ok(runs):
            return ("a word mixes scripts without a break: put a space or hyphen between the English word and the rest "
                    "(Han, kana, Hangul, Thai, Khmer, Lao and Burmese may sit beside Latin letters; an Indic, Georgian "
                    "or Ethiopic suffix, or an Arabic or Hebrew prefix, may touch one)")
        runs = []
    return None


def _word_runs_ok(runs: list) -> bool:
    """The non-free letters of one word, as runs of one script each: one run is fine; two are fine only as a Latin word
    with a suffix of an attached script, or a short Arabic or Hebrew prefix before a Latin word."""
    if len(runs) <= 1:
        return True
    if len(runs) == 2:
        (a, x), (b, y) = runs
        if a == "LATIN" and b in _SUFFIX_SCRIPTS:
            return True
        if b == "LATIN" and ((a == "ARABIC" and _ARABIC_PREFIX_RE.match(x)) or (a == "HEBREW" and _HEBREW_PREFIX_RE.match(x))
                         or (a == "ETHIOPIC" and _ETHIOPIC_PREFIX_RE.match(x))):
            return True
    return False


def description_refusal(text: Any) -> Optional[str]:
    """Why `text` may NOT be a machine's description, in words the person can act on, or None when it may.

    A PURE, BEST-EFFORT shape check (no I/O, no state): a guard rail, not a proof. The person reads and approves the
    exact text, which is the real check; this keeps the common spec shapes out and the text honest. The text must be
    a string of at most `DESCRIPTION_CHARS` code points with a letter in it, no leading or trailing space, no line
    breaks and NO hidden characters (`_hidden_text_refusal`: the stored string is exactly what the person saw). It is
    refused when it LOOKS like a spec: digits with a unit (16 GB, 16G, 3.2 GHz, 8 cores, 14-inch, 64-bit), a spelled-out
    count of hardware (sixteen gigabytes, dual-core, two GPUs), RAM or memory next to a digit, an IPv4 or IPv6 address, a
    URL, e-mail or host name (`.local`, `.lan`, `localhost`, `.com` ...), a serial, UUID, MAC address, long hex or
    mixed letter-digit run, a key-looking token, an operating system, a chip, GPU, memory standard or machine model (M4,
    Ryzen, RTX, i7, A100, MacBook, DDR5, NVMe ...). The word checks run on a copy in NFKD form with accents and joiners
    dropped, also with runs of single characters joined ("16 G B"), so full-width digits do not slip past. Plain prose
    passes ("good at testing and front end work; a fast graphics card; always on"). Also refused: text not in NFC
    (decomposed Korean or Vietnamese, the Kelvin and Ohm signs, reordered accents), any character NFKC changes into
    something with a letter or digit (ligatures, full-width and mathematical letters, Roman numerals, Kangxi radicals;
    allowed: Thai and Lao sara am, Lao ho-no and ho-mo, Armenian ew, ordinals, digit super and subscripts, full-width
    digits, the trade mark sign, the vulgar fractions, anything that shows as emoji; the micro sign is refused), Thai or
    Lao sara am spelled in two pieces, Latin small capitals, IPA look-alikes, click signs, hyphen variants U+2010 to
    U+2012, modifier quotes and colons, primes, the horizontal bar and a few more by name, a modifier apostrophe outside
    its language (U+02BC only between Cyrillic letters, U+02BB only between Latin letters or before a vowel at a word
    start), a word that mixes scripts (Latin, Greek and Cyrillic with each other or with anything but Han, kana, Hangul,
    Thai, Khmer, Lao and Burmese, except one Indic, Georgian or Ethiopic suffix after a Latin word, or a short Arabic, Hebrew or
    one-letter Amharic prefix before one), and a double space. A THIRD copy of the text, with every character NFKC changes turned
    into a space and a break wherever ASCII touches another script, runs the spec checks too, so a trade mark sign, a
    fraction, a squared emoji or a CJK particle cannot glue onto a spec word (cost: a device word followed by a particle
    without a space is refused, like the English rule). Refused on purpose: Burmese wa and Lao wo touching Latin, a
    Persian plural glued to a Latin word, Hebrew prefix chains of three letters, a ZWNJ between a Latin word and an Indic
    suffix.
    RESIDUAL, stated plainly: this is a best-effort guard rail, because the person reads and approves the exact text.
    What can still pass: a spelled-out number outside the lists, a hyphenated host name, a word written ENTIRELY in
    look-alike letters of one script (about 5 to 12 bits of choice), the Persian choice between the two forms of yeh and
    of kaf in a word (about 20 to 30 bits, inherent to the language), a choice among standard emoji look-alike forms (a
    few bits), and the positions of the counted joiners and selectors in an emoji run (up to the cap of 12). The
    reviewer's total estimate was about 50 to 60 bits, about 30 once visible Persian and Sinhala joiners stop counting.
    Also accepted and uncounted by design: an okina U+02BB between Latin letters AND at a word start before a vowel (it draws pixel-identical to
    an opening quote in Helvetica and Arial, so an English 'always' in curly quotes can carry a bit per quote; Hawaiian and
    Uzbek need it: an inherent limit like the Persian yeh), kana and Han look-alikes (ト and 卜, カ and 力, ー and 一, へ and ヘ), which no
    rule can tell apart without banning Japanese. Pixel-identical channels found by rendering (Roman numerals, small
    capitals, the script g, Kangxi radicals, math digits, hyphen variants) were closed; the person's approval is the
    real check.
    Double spaces are refused rather than relying on how the approval sheet shows spaces."""
    if not isinstance(text, str):
        return "the description is text"
    if not text.strip():
        return "the description is empty: write a sentence on what the machine is good at, or leave it out"
    if len(text) > DESCRIPTION_CHARS:
        return f"the description is {len(text)} characters: at most {DESCRIPTION_CHARS}"
    if text != text.strip():
        return "the description has a space at its start or end"
    if "  " in text:
        return "use one space between words"
    form = _form_refusal(text)
    if form:
        return form
    hidden = _hidden_text_refusal(text)
    if hidden:
        return hidden
    def stripped(raw: str) -> str:
        return "".join(ch for ch in unicodedata.normalize("NFKD", raw)
                       if unicodedata.category(ch) != "Mn" and ch not in _JOINERS and ch != _VS16)

    plain = stripped(text)
    if not any(ch.isalpha() for ch in plain):
        return "the description is words: it has no letters"
    why = "write what the machine is good at in words, not a spec"
    joined = _SINGLES_RUN_RE.sub(lambda m: re.sub(r"[\s.\-_]+", "", m.group(0)), plain)
    # a THIRD copy: every character NFKC changes (a trade mark sign, a fraction, a squared emoji, an ordinal) becomes a space,
    # so it cannot glue onto a spec word and break its word boundary ("Ryzen\u2122 box"); and a word boundary is put
    # wherever ASCII letters or digits touch other scripts ("M4\u82af\u7247", "Windows\u3067"), like the English rule
    bare = stripped("".join(" " if unicodedata.normalize("NFKC", ch) != ch else ch for ch in text))
    bare = _ASCII_NEXT_TO_OTHER_RE.sub(" ", bare)
    for seen in dict.fromkeys((plain, joined, bare)):
        if _NUM_UNIT_RE.search(seen) or _WORD_COUNT_RE.search(seen) or _HW_THEN_NUM_RE.search(seen):
            return f"it has a number with a unit or a count of hardware (like 16 GB, 3 GHz, dual-core): {why}"
        if _IPV4_RE.search(seen) or _ipv6_in(seen):
            return f"it looks like an IP address: {why}"
        if _URL_RE.search(seen) or _EMAIL_RE.search(seen):
            return f"it looks like a web address or an e-mail address: {why}"
        if _HOST_RE.search(seen) or _HOST_DEEP_RE.search(seen):
            return f"it looks like a host name: {why}"
        if _SERIAL_WORD_RE.search(seen):
            return f"it names a serial number or device tag: {why}"
        if _SECRET_RE.search(seen) or _BASE58_RUN_RE.search(seen):
            return "it looks like a key, token or address: never write a secret here"
        for m in _MIXED_RUN_RE.finditer(seen):
            run = m.group(0)
            if any(c.isdigit() for c in run) and any(c.isalpha() for c in run) \
                    or (any(c.isupper() for c in run) and any(c.islower() for c in run)):
                return f"it looks like a key or an id: {why}"
        shape = _identifier_run_shape(seen)
        if shape:
            return f"it looks like {shape}: {why}"
        if _OS_CASE_FREE_RE.search(seen) or _OS_CAPITAL_RE.search(seen):
            return ("it names an operating system or platform: say what the work is instead (for example "
                    "'phone app builds' or 'web front end'), not the system")
        if _CHIP_WORDS_RE.search(seen) or _DEVICE_CAPITAL_RE.search(seen) or _MAC_MODEL_RE.search(seen) \
                or _GPU_COUNT_RE.search(seen) or _CORE_I_RE.search(seen) or _APPLE_M_RE.search(seen) \
                or any(not _MODEL_NO_PROSE_RE.match(m.group(0)) for m in _MODEL_NO_RE.finditer(seen)):
            return f"it names a chip, graphics card, memory type or machine model: {why}"
    return None


def check_description(text: Any) -> str:
    """`text` itself when `description_refusal` accepts it, else ValueError carrying the reason. Never changes the
    text: what the person approved on the sheet is exactly what is sent and stored."""
    why = description_refusal(text)
    if why:
        raise ValueError(f"machine description: {why}")
    return text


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
                 holds_root: bool = False, owner: Any = None, kind: Optional[str] = None,
                 good_at: Optional[str] = None) -> dict:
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
    copy at the old path and the copy under `/people/` are one machine (`merge_record_copies`).

    1.4.0 (MC1): `good_at`, optional: the machine's free-form description, what it is good at, in the person's own
    words. Stored as `good_at` because every yObj's envelope already has a `description` (generated: "<m>, a machine
    of <who>"). Checked by `check_description` (prose only, at most `DESCRIPTION_CHARS`, never a spec) and written only
    when given, so a record without one is byte for byte a 1.3.0 record."""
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
    if good_at is not None:
        yobj["good_at"] = check_description(good_at)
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
                         retired_at: Optional[str] = None, reports_to: Optional[str] = None,
                         role: Optional[str] = None, purpose: Optional[str] = None, scope: Optional[dict] = None,
                         capabilities: Optional[list] = None, commissioned_by: Optional[str] = None) -> dict:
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
    yobj.update(_commission(role, purpose, scope, capabilities, commissioned_by))
    return yobj


def _commission(role: Any, purpose: Any, scope: Any, capabilities: Any, commissioned_by: Any) -> dict:
    """The five commission fields (1.2.0), all or none, each checked against its closed list; ValueError otherwise.
    The role fixes which capabilities are possible, an author never also reviews, and a scope is a plan, never a
    seat: nothing here grants anything (a directory, never a permission)."""
    given = {k: v for k, v in zip(AGENT_COMMISSION_KEYS, (role, purpose, scope, capabilities, commissioned_by))
             if v is not None}
    if not given:
        return {}
    missing = [k for k in AGENT_COMMISSION_KEYS if k not in given]
    if missing:
        raise ValueError(f"an agent's commission is all of {list(AGENT_COMMISSION_KEYS)} or none; missing {missing}")
    if role not in AGENT_ROLES:
        raise ValueError(f"role must be one of {AGENT_ROLES}, got {role!r}")
    if not isinstance(purpose, str) or not purpose.strip() or purpose != purpose.strip():
        raise ValueError("purpose is one sentence of text")
    if len(purpose) > PURPOSE_CHARS or _CONTROL_RE.search(purpose):
        raise ValueError(f"purpose is at most {PURPOSE_CHARS} characters and has no control characters")
    if (not isinstance(capabilities, list) or not capabilities
            or not all(isinstance(c, str) for c in capabilities) or len(set(capabilities)) != len(capabilities)):
        raise ValueError("capabilities is a non-empty list without repeats")
    for cap in capabilities:
        if cap not in AGENT_CAPABILITIES:
            raise ValueError(f"capability {cap!r} is not on the closed list {AGENT_CAPABILITIES}")
        if cap not in ROLE_CAPABILITIES[role]:
            raise ValueError(f"capability {cap!r} is not one a {role!r} may hold ({ROLE_CAPABILITIES[role]})")
    if set(capabilities) & set(AUTHOR_CAPABILITIES) and set(capabilities) & set(REVIEWER_CAPABILITIES):
        raise ValueError("an agent that works a codebook (work_codebook, open_pr) never also reviews or lands "
                         "(review_pr, land_pr): author and approver are different identities")
    if not isinstance(commissioned_by, str) or not _HANDLE_RE.match(commissioned_by):
        raise ValueError("commissioned_by is the commissioning person's handle")
    return {"role": role, "purpose": purpose, "scope": _scope(scope),
            "capabilities": list(capabilities), "commissioned_by": commissioned_by}


def _scope(scope: Any) -> dict:
    """An agent's scope: namespaces (well-formed paths) and books (uuids) it MAY be seated on. An empty scope is
    fine (it names no seat). Unknown keys, repeats, more than `SCOPE_LIST_MAX` entries or a malformed entry are
    refused."""
    if not isinstance(scope, dict) or set(scope) - {"namespaces", "books"}:
        raise ValueError("scope is {namespaces?, books?} and nothing else")
    out: dict = {}
    for key in ("namespaces", "books"):
        if key not in scope:
            continue
        items = scope[key]
        if not isinstance(items, list) or len(items) > SCOPE_LIST_MAX or len(set(map(str, items))) != len(items):
            raise ValueError(f"scope.{key} is a list of at most {SCOPE_LIST_MAX} different entries")
        for item in items:
            if key == "namespaces":
                check_namespace_path(item)                     # the one rule for namespace paths
            elif not isinstance(item, str) or not _BOOK_UUID_RE.match(item):
                raise ValueError(f"scope.books entry {item!r} is not a book uuid")
        out[key] = list(items)
    return out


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


def build_machine_capacity(person: str, machine: str, *, budget_5h_tokens: Any, budget_week_tokens: Any,
                           buffer_percent: Any, set_by: str, approved_at: str) -> dict:
    """A `/ytypes/machine_capacity/` yObj (MC1): the PERSON's typed token budgets for a machine, one record per
    machine. Nothing here is a default or a plan's number: the caller passes what the person typed and approved.
    Budgets are whole tokens (`int`, never a bool, a float or a string), at least 1 and at most `BUDGET_TOKENS_MAX`;
    the week's budget is at least the 5-hour budget (a week holds 33 windows, so a smaller one is a typo);
    `buffer_percent` is a whole number from 0 to `BUFFER_PERCENT_MAX`; `set_by` is an ss58 or a directory handle
    (filing further requires it to be the machine's owner); `approved_at` an ISO time.
    `uuid` is uuid5 of (person, machine), so a re-file supersedes in place. A cap the machine holds itself to: it grants nothing."""
    _address(person, "person")
    check_name(machine)
    for what, v in (("budget_5h_tokens", budget_5h_tokens), ("budget_week_tokens", budget_week_tokens)):
        if type(v) is not int or not 1 <= v <= BUDGET_TOKENS_MAX:
            raise ValueError(f"{what} is a whole number of tokens from 1 to {BUDGET_TOKENS_MAX}, got {v!r}")
    if budget_week_tokens < budget_5h_tokens:
        raise ValueError("budget_week_tokens is at least budget_5h_tokens: a week holds many 5-hour windows")
    if type(buffer_percent) is not int or not 0 <= buffer_percent <= BUFFER_PERCENT_MAX:
        raise ValueError(f"buffer_percent is a whole number from 0 to {BUFFER_PERCENT_MAX}, got {buffer_percent!r}")
    if not isinstance(set_by, str) or not (_HANDLE_RE.match(set_by) or (len(set_by) <= SS58_MAX_CHARS
                                                                        and _ss58_parts(set_by) is not None
                                                                        and is_ss58(set_by))):
        raise ValueError(f"set_by is the person's ss58 address or directory handle, got {set_by!r}")
    _when(approved_at, "approved_at")
    yobj = _envelope(MACHINE_CAPACITY_YTYPE, "Machine capacity", f"capacity-{machine}", machine,
                     f"token budgets of {machine}", str(uuid5(_CAPACITY_UUID_NAMESPACE, f"{person}:{machine}")))
    yobj.update({"person": person, "machine": machine, "budget_5h_tokens": budget_5h_tokens,
                 "budget_week_tokens": budget_week_tokens, "buffer_percent": buffer_percent, "set_by": set_by,
                 "approved_at": approved_at})
    return yobj


def machine_capacity_path(person: str, machine: str) -> str:
    """Beside the machine's record: `.../<person>/machines/<m>/capacity.yobj` (the machine's own folder)."""
    return f"{person_root(person)}/machines/{check_name(machine)}/capacity.yobj"


def people_machine_capacity_path(handle: str, machine: str) -> str:
    return f"{people_root(handle)}/machines/{check_name(machine)}/capacity.yobj"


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
                               owner=record.get("owner"), kind=record.get("kind"),
                               good_at=record.get("good_at"))
        elif record.get("ytype") == AGENT_IDENTITY_YTYPE:
            out = build_agent_identity(record["person"], record["machine"], record["agent"],
                                       address=record["address"], environment=record["environment"],
                                       responsible=record["responsible"], created_at=record["created_at"],
                                       status=record["status"], retired_at=record.get("retired_at"),
                                       reports_to=record.get("reports_to"),
                                       **{k: record.get(k) for k in AGENT_COMMISSION_KEYS})
        elif record.get("ytype") == AVAILABILITY_YTYPE:
            out = build_availability(record["person"], main=record["main"], updated_at=record["updated_at"])
        elif record.get("ytype") == MACHINE_CAPACITY_YTYPE:
            out = build_machine_capacity(record["person"], record["machine"],
                                         budget_5h_tokens=record["budget_5h_tokens"],
                                         budget_week_tokens=record["budget_week_tokens"],
                                         buffer_percent=record["buffer_percent"], set_by=record["set_by"],
                                         approved_at=record["approved_at"])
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
#: MC1: the person's free-form description of the machine (`good_at`, as on the record), present only when they wrote
#: one. A bundle without it is byte for byte the bundle it always was (so an older reader, and its `bundle_sha256`, are
#: unchanged); a bundle WITH it is refused by a reader older than MC1 (it checks the key set exactly), so the
#: archivist moves its pin first.
BUNDLE_OPTIONAL_KEYS = {"good_at"}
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
                        at: str = "1970-01-01T00:00:00Z", good_at: Optional[str] = None) -> dict:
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
    signs; it also keeps the PUBLIC digest from being a guessing oracle. `at` only feeds the builders' time walls.

    `good_at` (MC1), when given, is the person's free-form description of what the machine is good at, checked by
    `check_description` (prose only) and carried as the bundle's one optional key; it is NOT among the signed fields,
    its integrity is `bundle_sha256` over the filed bytes, which the person approves on the sheet. The bundle still
    carries no OS, model, CPU, memory or disk field: `spec` is what the room sends (`{}`)."""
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
                                joined_at=at, holds_root=holds_root, good_at=good_at)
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
    out = {"person": person, "machine": machine, "addresses": out_addresses, "holds_root": holds_root,
           "spec": dict(spec), "fingerprint": fingerprint, "main": main, "agents": out_agents, "nonce": nonce}
    if good_at is not None:
        out["good_at"] = good_at
    return out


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
    if not isinstance(doc, dict) or not BUNDLE_KEYS <= set(doc) <= BUNDLE_KEYS | BUNDLE_OPTIONAL_KEYS \
            or doc.get("person") != person or doc.get("machine") != machine:
        return None
    if "good_at" in doc and not isinstance(doc["good_at"], str):     # a null is not "none": refuse
        return None
    try:
        bundle = build_machine_bundle(doc["person"], machine=doc["machine"], addresses=doc["addresses"],
                                     holds_root=doc["holds_root"], spec=doc["spec"],
                                     fingerprint=doc["fingerprint"], nonce=doc["nonce"], main=doc["main"],
                                     agents=doc["agents"], directory_records=records,
                                     good_at=doc.get("good_at"))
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
    if a.get("good_at") != b.get("good_at"):
        note("machine_description_differs")      # display text: with no agreement there is nothing to show
        out.pop("good_at", None)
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


def machine_capacity_paths_of(book: Any, record: dict) -> list:
    """Every path a capacity record is filed at: beside the machine's record, so the old path, and the `/people/`
    path too when the machine is handle-owned (1.3.0), old path first."""
    out = [machine_capacity_path(record["person"], record["machine"])]
    h = _host_handle(book, record["person"], record["machine"])
    if h is not None:
        out.append(people_machine_capacity_path(h, record["machine"]))
    return out


def file_machine_capacity(book: Any, record: dict, *, signer: Any, committed_at: str,
                          anchor: Any = None) -> Optional[str]:
    """File a machine's capacity (the person's typed, approved budgets) beside the machine's record and anchor; None
    when unchanged. The machine must be ACTIVE in the directory; every wall runs again on `record`. A refile with
    other numbers supersedes the record in place: that IS the new approval. WHO may set it is the caller's question
    (the custodian's toolbox, on the person's approval; the machine itself never writes the directory). `set_by` must
    be the machine's owner: the person's address or the machine's owning handle."""
    if not isinstance(record, dict) or record.get("ytype") != MACHINE_CAPACITY_YTYPE:
        raise ValueError(f"not a machine_capacity record (ytype {MACHINE_CAPACITY_YTYPE})")
    record = _rebuilt(record)                       # file what the builder made, never the caller's dict
    person, machine = record["person"], record["machine"]
    mrec = _read(book, machine_path(person, machine))
    if mrec is None or mrec.get("ytype") != MACHINE_YTYPE or mrec.get("status") != "active":
        raise ValueError(f"{person} has no active machine named {machine!r}")
    if record["set_by"] not in (person, handle_of_machine(mrec)):
        raise ValueError(f"set_by is the person who owns the machine ({person} or their handle), "
                         f"not {record['set_by']!r}")
    paths = machine_capacity_paths_of(book, record)
    stale = [p for p in paths if not ((c := _read(book, p)) is not None and _same(c, record))]
    if not stale:
        return None
    _define(book, signer)
    for path in stale:                              # the old copy first
        book.file_record(record, path, ytype=MACHINE_CAPACITY_YTYPE, signer=signer, anchor=False,
                         committed_at=committed_at)
    return _finish(book, anchor, signer, committed_at)


def read_machine_capacity(book: Any, person: str, machine: str) -> Optional[dict]:
    """The machine's capacity record, or None when there is none or what is filed cannot be trusted: a record that
    is not exactly what the builder makes, or two copies (old path and `/people/`) that disagree, read as NO capacity,
    so a machine with doubtful budgets claims no work (fail closed). A leaf whose own person and machine are not the
    ones asked for, and any machine that is not an ACTIVE machine of the directory, read as none. Read-only."""
    mrec = _read(book, machine_path(person, machine))
    if mrec is None or mrec.get("ytype") != MACHINE_YTYPE or mrec.get("status") != "active":
        return None                                 # budgets of a machine that is not active are not read
    paths = [machine_capacity_path(person, machine)]
    h = handle_of_machine(mrec)
    if h is not None:
        paths.append(people_machine_capacity_path(h, machine))
    found = []
    for p in paths:
        c = _read(book, p)
        if c is None:
            continue
        try:
            c = _rebuilt(c)
        except ValueError:
            return None
        if c["person"] != person or c["machine"] != machine:      # another machine's record filed at this path
            return None
        if c["set_by"] not in (person, h):                        # a stranger's set_by is not the person's approval
            return None
        found.append(c)
    if not found or any(not _same(found[0], c) for c in found[1:]) or len(found) != len(paths):
        return None
    return found[0]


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
