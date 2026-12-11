"""DEPARTMENT MACHINES: the rules, as pure checks (organization build plan O18; draft §4 of the directory plan).

A machine's owner is a person or a department, never both (`directory_machine.owner_of`). A department machine
is a cloud VM, a Cloud Run service, or a shared workstation that belongs to a department (a namespace path):

* **Keys.** It holds only its own addresses. No person's key is ever on it, and none of its addresses may be a
  person's (`directory_machine.check_address_unclaimed`), an agent's, or another machine's.
* **Seats.** It gets BOOK seats, just in time. It is NEVER an actant of a namespace channel (an actant of a
  namespace governs the whole subtree): `seat_refusal` refuses it when seating, and `findings` flags one that got
  there anyway. A listener seat on the channel is allowed.
* **Who may connect** is read from the chain, and nowhere else: a person with an ACTIVE machine address (never the
  root, never an agent's) seated as actant (`operate`) or listener (`view`) on the department's channel. There is no
  access list, so nothing drifts: `connect_decision`.
* **Proof** is a challenge (`connect_challenge`) signed from one of the person's active machine addresses; the
  machine's gate checks the signature (`verify_connect`), then the toolbox asks `connect_decision`, and only then
  appends a session entry (`directory_machine.file_machine_session`).
* **Attribution.** The machine's address signs its records; each record it makes carries the acting person's handle
  (`acting`, `acting_person`). An agent hosted on a department machine signs with its own address and carries its
  RESPONSIBLE person's handle, unchanged: hosting moves nobody's accountability.
* **Leaving.** Removing the person's seat ends the right to connect at once (the next `connect_decision` reads the
  chain). Retiring the machine removes its own addresses' seats.

Everything here is PURE: the directory records, the seat lists and the handle lookup are INJECTED, and anything
unreadable is a refusal, never a pass. The directory is attribution, never permission: only the chain's seats open
anything."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional

from . import directory_machine as dm
from .directory_machine import (Verifier, address_key, check_department, check_name, machine_addresses_of, owner_of,
                                same_address)

#: A connect challenge is accepted for this long after it is issued, and never from the future (beyond a minute).
CHALLENGE_WINDOW_SECONDS = 300
CHALLENGE_SKEW_SECONDS = 60
CONNECT_SIGNING_DOMAIN = b"mnem/machine_connect/v1\n"
CONNECT_ROLE = "connect"


# ---- the machine and its seats -----------------------------------------------------------------------------------

def department_machine(records: Iterable[dict], department: str, machine: str) -> Optional[dict]:
    """The department's machine record named `machine`, or None."""
    for r in records or ():
        if owner_of(r) == ("department", department) and r.get("machine") == machine:
            return r
    return None


def department_machines(records: Iterable[dict], department: Optional[str] = None) -> list:
    """Every department machine record (of one department when named), any status."""
    return [r for r in records or () if dm.is_department_machine(r)
            and (department is None or owner_of(r) == ("department", department))]


def machine_of_address(records: Iterable[dict], address: Any) -> Optional[dict]:
    """The department machine that lists `address` (any status), or None. Compared by public key."""
    try:
        want = address_key(address)
        for r in department_machines(records):
            if any(address_key(a) == want for a in machine_addresses_of(r)):
                return r
    except Exception:  # noqa: BLE001 — an address that cannot be compared is no machine's
        return None
    return None


def seat_refusal(records: Iterable[dict], address: Any, tier: str, *, namespace: bool) -> Optional[str]:
    """None when seating `address` at `tier` ("reader" | "writer") is within the department-machine rules, else why
    not. Only an address a department machine LISTS is this rule's:

    * an ACTANT (writer) seat on a NAMESPACE channel is refused: a namespace actant governs the whole subtree, and
      a machine never governs;
    * any seat for an address of a RETIRED machine is refused: a retired machine is never reinstated.

    A book seat (`namespace=False`) and a namespace listener seat pass. PURE."""
    if tier not in ("reader", "writer"):
        return f"tier must be reader or writer, not {tier!r}"
    rec = machine_of_address(records, address)
    if rec is None:
        return None
    dept = owner_of(rec)[1]
    if rec.get("status") != "active":
        return (f"{address} belongs to {dept}'s machine {rec.get('machine')!r}, which is retired: a retired machine "
                f"is never seated again")
    if namespace and tier == "writer":
        return (f"{address} belongs to {dept}'s machine {rec.get('machine')!r}: a department machine is never an "
                f"actant of a namespace channel (an actant there governs everything below it); give it book seats, "
                f"just in time, or a listener seat on the channel")
    return None


def findings(records: Iterable[dict], seats: dict) -> list:
    """The reconcile. `seats` is `{department path: {"actants": [...], "listeners": [...]}}` for every namespace
    (what `list_namespace_seats` reads off the chain). Returns one finding per breach, each
    `{"problem", "department", "machine", "address", "on", "reason"}`:

    * `namespace_actant`: an address of a department machine (any status) is an ACTANT of any namespace channel;
    * `retired_still_seated`: an address of a RETIRED department machine still holds any namespace seat.

    Book seats are not read here (they are just-in-time and the chain's). PURE."""
    out: list = []
    for rec in department_machines(records):
        dept, name = owner_of(rec)[1], rec.get("machine")
        for a in machine_addresses_of(rec):
            for path, held in sorted((seats or {}).items()):
                actants = list((held or {}).get("actants") or [])
                listeners = list((held or {}).get("listeners") or [])
                if any(same_address(a, x) for x in actants):
                    out.append({"problem": "namespace_actant", "department": dept, "machine": name, "address": a,
                                "on": path, "reason": f"{a} (machine {name!r} of {dept}) is an actant of {path}: a "
                                                      f"department machine is never a namespace actant"})
                elif rec.get("status") != "active" and any(same_address(a, x) for x in listeners):
                    out.append({"problem": "retired_still_seated", "department": dept, "machine": name,
                                "address": a, "on": path,
                                "reason": f"{a} (retired machine {name!r} of {dept}) still listens on {path}"})
    return out


# ---- registering a department machine ----------------------------------------------------------------------------

def person_addresses_of(records: Iterable[dict], address: Any) -> list:
    """The addresses that act as the PERSON `address` belongs to: the address itself, plus — when it is a person's
    root or an ACTIVE address of one of their ACTIVE machines — that root and every active machine address of
    theirs. A department machine's or an agent's address is nobody's person: just itself."""
    recs = [r for r in records or () if isinstance(r, dict)]
    if dm._is_agent_address(recs, address) or machine_of_address(recs, address) is not None:
        return [address]
    people = {r.get("person") for r in dm._machines(recs) if isinstance(r.get("person"), str)}
    for p in sorted(people):
        mine = dm.active_machine_addresses(recs, p)
        if same_address(address, p) or any(same_address(address, a) for a in mine):
            return [p, *mine]
    return [address]


def registration_refusal(records: Iterable[dict], requester: Any, department: str, *, actants: Iterable[str],
                         custodians: Iterable[str] = ()) -> Optional[str]:
    """None when `requester` may ask for a machine of `department`, else why not. The CUSTODIAN may; so may an
    ACTANT of the department's channel — the requester's own address, or any active address of the person the
    requester is (a person acts through their machines) — read from the chain by the caller (`actants`). A person
    with no seat in the department, a LISTENER, an agent and a department machine may not. PURE."""
    if not isinstance(requester, str) or not requester:
        return "the request names no requester"
    recs = [r for r in records or () if isinstance(r, dict)]
    if dm._is_agent_address(recs, requester):
        return f"{requester} is an agent: an agent never registers a machine"
    retired = [r for r in dm._machines(recs) if r.get("status") != "active"
               and any(same_address(requester, a) for a in machine_addresses_of(r))]
    if retired and not any(same_address(requester, a) for p in {m.get("person") for m in dm._machines(recs)}
                           for a in dm.active_machine_addresses(recs, p)):
        return f"{requester} belongs to a retired machine: it asks for nothing"
    if machine_of_address(recs, requester) is not None:
        return f"{requester} is a department machine's address: a machine never registers a machine"
    if any(same_address(requester, c) for c in custodians or ()):
        return None
    seated = list(actants or ())
    if any(same_address(a, s) for a in person_addresses_of(recs, requester) for s in seated):
        return None
    return (f"{requester} holds no actant seat on {department}'s channel: only the custodian, or an actant of the "
            f"department, may register a machine for it")


# ---- the department machine's bundle (register_machine, department form; POINTER-ONLY like the person's) ---------

DEPARTMENT_BUNDLE_KEYS = {"department", "machine", "addresses", "kind", "spec", "fingerprint", "nonce"}
DEPARTMENT_SIGNING_DOMAIN = b"mnem/register_department_machine/v1\n"


def department_signing_message(department: str, address: str, machine: str, nonce: str) -> bytes:
    """What each of a department machine's addresses signs to prove it holds its key. Naming the department and the
    machine stops a replay for another; the domain stops it standing for a person's machine bundle."""
    check_department(department)
    dm._address(address, "address")
    check_name(machine)
    dm._nonce(nonce)
    body = {"department": department, "address": address, "machine": machine, "nonce": nonce, "role": "machine"}
    return DEPARTMENT_SIGNING_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_department_bundle(department: str, *, machine: str, addresses: Iterable[dict], spec: dict,
                            fingerprint: str, nonce: str, kind: str = "cloud_vm",
                            directory_records: Optional[Iterable[dict]] = None,
                            at: str = "1970-01-01T00:00:00Z") -> dict:
    """The bundle the requester files at `dm.bundle_path(machine)` in THEIR OWN principal book, walled by the same
    builder that files the record (`build_machine` with owner {department}): slug, prefix-42 addresses, spec
    allow-list, fingerprint, kind. Each address is exactly `{address, signature}`. A department machine carries NO
    agents and NO root. With `directory_records` (the fulfilment always gives them) no address may be claimed by
    anything in the directory: a person's, an agent's, another machine's."""
    dm._nonce(nonce)
    if isinstance(addresses, (str, bytes, dict)) or not isinstance(addresses, (list, tuple)) or not addresses:
        raise ValueError("addresses is a non-empty list of {address, signature}")
    out = []
    for i, e in enumerate(addresses):
        if not isinstance(e, dict) or set(e) != dm.BUNDLE_ADDRESS_KEYS:
            raise ValueError(f"each of the machine's addresses is exactly {sorted(dm.BUNDLE_ADDRESS_KEYS)}")
        dm._signature(e["signature"], f"addresses[{i}].signature")
        out.append({"address": e["address"], "signature": e["signature"]})
    rec = dm.build_machine(None, machine, addresses=[e["address"] for e in out], spec=spec, fingerprint=fingerprint,
                           joined_at=at, owner={"department": department}, kind=kind)
    if directory_records is not None:
        recs = list(directory_records)
        dm.check_new_machine(recs, rec)
    return {"department": department, "machine": machine, "addresses": out, "kind": kind, "spec": dict(spec),
            "fingerprint": fingerprint, "nonce": nonce}


def read_department_bundle(raw: bytes, *, department: str, machine: str, verify: Optional[Verifier],
                           directory_records: Iterable[dict]) -> Optional[dict]:
    """The bundle in `raw` when it is a well-formed department bundle OF `department` FOR `machine`, every wall
    passes again over `directory_records` (`directory_records(book, addresses=[*the bundle's addresses])`), and
    EVERY address's signature verifies; else None. A missing verifier is a refusal (ValueError)."""
    if verify is None or not callable(verify):
        raise ValueError("read_department_bundle needs a signature verifier (content.reqauth.sr25519_verifier())")
    try:
        doc = json.loads(raw)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict) or set(doc) != DEPARTMENT_BUNDLE_KEYS or doc.get("department") != department \
            or doc.get("machine") != machine:
        return None
    try:
        bundle = build_department_bundle(department, machine=machine, addresses=doc["addresses"], spec=doc["spec"],
                                         fingerprint=doc["fingerprint"], nonce=doc["nonce"], kind=doc["kind"],
                                         directory_records=list(directory_records))
        ok = all(verify(e["address"], department_signing_message(department, e["address"], machine,
                                                                 bundle["nonce"]), e["signature"]) is True
                 for e in bundle["addresses"])
    except Exception:  # noqa: BLE001 — a wall that refuses, or a verifier that raises, has not verified
        return None
    return bundle if ok else None


# ---- who may connect ---------------------------------------------------------------------------------------------

def connect_decision(machine: Optional[dict], person_addresses: Iterable[str], actants: Iterable[str],
                     listeners: Iterable[str], *, person_status: str = "active") -> dict:
    """`{"allowed", "mode", "address", "reason"}`: may this person connect to this department machine?

    `person_addresses` are the person's ACTIVE MACHINE addresses (never the root, never an agent's: `person_
    addresses_for`); `actants` and `listeners` are the department channel's seats, read from the chain. Allowed when
    any of those addresses is an ACTANT (`operate`) or, failing that, a LISTENER (`view`). Refused, with the reason,
    when the record is not an ACTIVE department machine, the person is not active, or no address of theirs holds a
    seat. Nothing is cached: removing the seat ends the right the next time this is asked. PURE."""
    def no(reason: str) -> dict:
        return {"allowed": False, "mode": None, "address": None, "reason": reason}

    if machine is None:
        return no("there is no such machine in the directory")
    if not dm.is_department_machine(machine):
        return no("that machine belongs to a person: only a department machine is connected to through its "
                  "department's seats")
    dept, name = owner_of(machine)[1], machine.get("machine")
    if machine.get("status") != "active":
        return no(f"{dept}'s machine {name!r} is retired")
    if person_status != "active":
        return no(f"the person is {person_status}, not active")
    mine = [a for a in person_addresses or () if isinstance(a, str) and a]
    if not mine:
        return no("the person has no active machine address (the root and agents never count), so no seat of "
                  "theirs can be read")
    own = machine_addresses_of(machine)
    mine = [a for a in mine if not any(same_address(a, o) for o in own)]
    seated, heard = list(actants or ()), list(listeners or ())
    for a in mine:
        if any(same_address(a, s) for s in seated):
            return {"allowed": True, "mode": "operate", "address": a,
                    "reason": f"{a} is an actant of {dept}'s channel"}
    for a in mine:
        if any(same_address(a, s) for s in heard):
            return {"allowed": True, "mode": "view", "address": a,
                    "reason": f"{a} is a listener of {dept}'s channel"}
    return no(f"no active machine address of the person holds a seat on {dept}'s channel")


def person_addresses_for(identity_addresses: Iterable[dict], records: Iterable[dict]) -> list:
    """The person's ACTIVE machine addresses, from the identity directory's address rows (`[{address, status}]` of
    one handle) and the directory's machine records: every active address of every ACTIVE machine of a person whose
    ROOT is one of those rows, kept only when its identity row (if it has one) is not revoked. Never the root, never
    an agent's, never a department machine's."""
    rows = [r for r in identity_addresses or () if isinstance(r, dict) and isinstance(r.get("address"), str)]
    roots = [r["address"] for r in rows if r.get("status") in (None, "active")]
    revoked = [r["address"] for r in rows if r.get("status") not in (None, "active")]
    out: list = []
    for p in dict.fromkeys(m.get("person") for m in dm._machines(records) if isinstance(m.get("person"), str)):
        if not any(same_address(p, x) for x in roots):
            continue
        for a in dm.active_machine_addresses(records, p):
            if not any(same_address(a, x) for x in revoked) and not any(same_address(a, o) for o in out):
                out.append(a)
    return out


# ---- the challenge ------------------------------------------------------------------------------------------------

def connect_challenge(department: str, machine: str, handle: str, address: str, nonce: str, at: str) -> bytes:
    """What the person signs, from one of their own machine addresses, to connect: the domain, then canonical JSON
    of the department, machine, handle, the signing address, the nonce and the time. Naming each is what stops it
    standing for another machine, person or address; the nonce is accepted once (the session log's path) and
    `at` bounds how long it lives."""
    check_department(department)
    check_name(machine)
    dm._address(address, "address")
    dm._nonce(nonce)
    dm._when(at, "at")
    if not isinstance(handle, str) or not dm._HANDLE_RE.match(handle):
        raise ValueError(f"handle is the person's identity handle, got {handle!r}")
    body = {"department": department, "machine": machine, "handle": handle, "address": address, "nonce": nonce,
            "at": at, "role": CONNECT_ROLE}
    return CONNECT_SIGNING_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse(at: str) -> datetime:
    return datetime.fromisoformat(at.replace("Z", "+00:00")).astimezone(timezone.utc)


def challenge_fresh(at: str, now: str) -> Optional[str]:
    """None when a challenge issued at `at` is within the window at `now`, else why not."""
    try:
        age = (_parse(now) - _parse(at)).total_seconds()
    except Exception:  # noqa: BLE001
        return "the challenge's time could not be read"
    if age < -CHALLENGE_SKEW_SECONDS:
        return "the challenge is dated in the future"
    if age > CHALLENGE_WINDOW_SECONDS:
        return f"the challenge is older than {CHALLENGE_WINDOW_SECONDS} seconds"
    return None


def verify_connect(verify: Verifier, department: str, machine: str, handle: str, address: str, nonce: str,
                   at: str, signature: str) -> bool:
    """The machine's gate: True only when `address` signed exactly this challenge. A verifier that raises has not
    verified."""
    try:
        return verify(address, connect_challenge(department, machine, handle, address, nonce, at), signature) is True
    except Exception:  # noqa: BLE001
        return False


# ---- attribution --------------------------------------------------------------------------------------------------

def acting_person(records: Iterable[dict], signer: Any, *, claimed: Optional[str],
                  handle_of: Callable[[str], Optional[str]], sessions: Iterable[dict] = (),
                  connect_ok: Optional[bool] = None) -> str:
    """The handle a record signed by `signer` carries as `acting`, or ValueError. PURE but for `handle_of`
    (root address -> handle, injected).

    * `signer` is a LISTED AGENT (on any machine, a department machine included): the acting person is its
      RESPONSIBLE person, unchanged by where it runs. A `claimed` handle that differs is refused.
    * `signer` is a DEPARTMENT MACHINE's active address: `claimed` must name a person who has a session entry on
      that machine (`sessions`) and, when `connect_ok` is given, still passes the connect check now.
    * anything else is not this rule's: ValueError."""
    recs = [r for r in records or () if isinstance(r, dict)]
    agents = [a for a in recs if a.get("ytype") == dm.AGENT_IDENTITY_YTYPE and same_address(a.get("address"), signer)]
    if agents:
        who = handle_of(agents[0]["responsible"])
        if not who:
            raise ValueError(f"the agent's responsible person {agents[0]['responsible']} has no handle")
        if claimed is not None and claimed != who:
            raise ValueError(f"an agent acts for its responsible person ({who}), not {claimed}: hosting an agent on "
                             f"a machine moves nobody's accountability")
        return who
    rec = machine_of_address(recs, signer)
    if rec is None:
        raise ValueError(f"{signer} is neither a listed agent nor a department machine's address")
    if rec.get("status") != "active" or not any(same_address(signer, a)
                                                for a in machine_addresses_of(rec, active_only=True)):
        raise ValueError(f"{signer} is not an active address of an active department machine")
    if not claimed:
        raise ValueError("a department machine's record names the person acting through it")
    mine = [s for s in sessions or () if s.get("person") == claimed and s.get("machine") == rec.get("machine")
            and s.get("department") == owner_of(rec)[1]]
    if not mine:
        raise ValueError(f"{claimed} has no session on {owner_of(rec)[1]}'s machine {rec.get('machine')!r}")
    if connect_ok is not True:
        raise ValueError(f"{claimed} must still pass the connect check now (connect_ok) to act through this machine")
    return claimed


def acting(record: dict, handle: str) -> dict:
    """`record` with the acting person's handle stamped as `acting` (a copy). The handle is shape-checked; a record
    that already says someone else is acting is refused, never overwritten."""
    if not isinstance(handle, str) or not dm._HANDLE_RE.match(handle):
        raise ValueError(f"acting is a person's handle, got {handle!r}")
    if record.get("acting") not in (None, handle):
        raise ValueError(f"the record already names {record['acting']!r} as acting")
    return {**record, "acting": handle}



# ---- the guards the session installs (gap 1 and gap 3) ------------------------------------------------------------

class RecordGuard:
    """The process-wide acting guard (`content.acting.install_guard`). All reads are INJECTED:

    * `directory() -> (records, sessions)`: the directory's machine/agent records and the session log entries of
      the machine this process serves; raising is a refusal, never a pass;
    * `connected() -> (handle, connect_ok)`: the person connected through this session (their handle) and whether
      they pass the connect check NOW (`connect_ok` must be exactly True);
    * `handle_of(root address) -> handle` (agents only, as `acting_person`).

    `covers(address)`: is it an address of a department machine (any status). `acting_for(address)`: None when it
    is not (a person's address, a person's machine, an agent, the custodian: nothing is stamped); else the verified
    acting handle, or ValueError when nobody is verified (the write is refused)."""

    def __init__(self, directory: Callable[[], tuple], connected: Callable[[], tuple],
                 handle_of: Callable[[str], Optional[str]] = lambda _a: None) -> None:
        self._directory, self._connected, self._handle_of = directory, connected, handle_of

    def covers(self, address: Any) -> bool:
        records, _sessions = self._directory()
        return machine_of_address(records, address) is not None

    def acting_for(self, address: Any) -> Optional[str]:
        records, sessions = self._directory()
        if machine_of_address(records, address) is None:
            return None
        try:
            claimed, ok = self._connected()
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"nobody is verified as acting through {address} ({type(exc).__name__})") from None
        return acting_person(records, address, claimed=claimed, handle_of=self._handle_of, sessions=sessions,
                             connect_ok=ok is True)


def actant_seat_guard(is_namespace: Callable[[int], bool], read_records: Callable[[str], Iterable[dict]]
                      ) -> Callable[[int, str], Optional[str]]:
    """The check `MnembookClient.actant_guard` runs before ANY actant seat is added, whichever path asked
    (`join_flow`, `Stack.grant_on_book`, `Stack.add_actant`, app install, the toolbox): `guard(channel_id, address)`
    returns None to pass or why not (the client raises `SeatRefused`). `read_records(address)` is the directory
    (machine and agent records); raising is a refusal. Whether the channel is a namespace is read from the chain;
    unreadable counts as one (fail closed). An unreadable DIRECTORY refuses only a namespace seat (a book seat
    passes; the reconcile is the net). Only an address a department machine LISTS is this rule's:
    `seat_refusal(..., "writer", namespace=...)` — a namespace actant seat is refused, a book seat passes, and a
    retired machine's address is refused anywhere."""
    def guard(channel_id: int, address: str) -> Optional[str]:
        try:
            namespace = bool(is_namespace(int(channel_id)))
        except Exception:  # noqa: BLE001
            namespace = True
        try:
            records = list(read_records(address))
        except Exception as exc:  # noqa: BLE001
            if not namespace:                  # a book seat is never a namespace actant; the reconcile is the net
                return None
            return (f"the directory could not be read ({type(exc).__name__}) to tell whether {address} is a "
                    f"department machine's address: refusing the namespace seat")
        return seat_refusal(records, address, "writer", namespace=namespace)
    return guard
