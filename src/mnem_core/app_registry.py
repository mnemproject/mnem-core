"""Project registry — every mnembook belongs to a PROJECT (renamed from `application`).

The rule: a book is never a free-floating channel; it is owned by a project, recorded at creation. This
is the book-side twin of the infra ledger (`physical.infra`, where every service carries `commissioned_by`):
together a project owns BOTH its books and its infra, so the custodian can always answer "what does this
project consist of, and what is it costing me?" — and there are no orphans (duplicate, ownerless channels
come precisely from an unscoped `create_book` with no owning project).

A **project** is the general unit of directed work toward an outcome: a
software application is ONE outcome species, not the whole category. So the record carries an **outcome =
mode × genre** (closed modes: how the outcome reaches its consumer — install|deploy|acquire|fork; open
genre metadata) and a promoted **state** lifecycle (forming→active→complete→preserved, lifted from
`content.project.PROJECT_MODES`).

Two records, both book-local in the custodian's book:
  • `project`          — the bootstrap REGISTRATION: a project_id → stable `project_uuid` + display/kind/
                         status (+ outcome + state). This exists BEFORE any of the project's books (you
                         register the project, then create books under it). Deterministic uuid on
                         project_id, so re-registering supersedes.
  • `book_registration`— a book's ownership: `{book_uuid, channel_id, project_id, project_uuid, purpose}`.
                         Filed when a book is created. Deterministic uuid on book_uuid (one owner per book;
                         re-filing re-attributes — e.g. a transfer).

⚠ **SEED CONTINUITY**: the derived-uuid seed was `"application:{id}"`
before the rename; it is `"project:{id}"` for NEW records. Changing the seed changes every derived uuid,
so **legacy records keep the legacy seed and readers accept BOTH** — `project_uuid()` uses the new seed,
`app_uuid()` (kept) the legacy one, `project_uuid_candidates()` returns both for id→uuid resolution, and
`list_projects()` reads legacy `application` records alongside native `project` records.

**Migration discipline** (additive; Phase 4 drains the legacy vocab): the legacy `application`
record type + `build_application()` + `app_uuid()` are KEPT working unchanged so live filed records
(an early tenant's books, a testnet tenant) keep resolving. New book_registrations carry the new
`project_id`/`project_uuid` AND mirror the legacy `app_id`/`app_uuid` so existing ledger joins (app_fleet)
keep working during migration.

Even the custodian's OWN infra books belong to system projects: the operator's workspace books (principal,
inventory) → the `operator` project; the custodian devops books (request book, policy/custody) → the
`arann` project. SYSTEM_APPS seeds these so nothing — not even ch1..ch4 — is unattributed.

Enforcement lives at the create/request layer (like `channel_config` / infra attribution); putting the
owning-project uuid on-chain as a channel field so the pallet itself enforces it is a clean follow-up YIP."""
from __future__ import annotations

import re
from typing import Any, Optional
from uuid import UUID, uuid5

# --- legacy `application` vocabulary (kept working; Phase 4 drains it) ----------------------------------
APPLICATION_YTYPE = "/ytypes/application/"
APPLICATION_FOLDER = "applications"
# --- current `project` vocabulary -------------------------------------
PROJECT_YTYPE = "/ytypes/project/"
PROJECT_FOLDER = "projects"

BOOK_REGISTRATION_YTYPE = "/ytypes/book_registration/"
BOOK_REGISTRATION_FOLDER = "book_registrations"

# --- namespaces (docs/namespaces-and-channel-pool-plan.md §2, §3, §12) ---------------------------------
# A namespace is a channel with purpose `namespace`; the custodian's ledger records each one it holds as a
# `namespace_registration`. The ROOT namespace `/` is the custodian itself and has NO record.
NAMESPACE_REGISTRATION_YTYPE = "/ytypes/namespace_registration/"
NAMESPACE_REGISTRATION_FOLDER = "namespaces"

# --- the namespace BOOK's own records (plan D1, §A.1 step 4; NS2b) ----------------------------------------
# A project is a MANIFEST in its parent namespace's book (`/manifests/<project_id>.yobj`): it names the
# project's repo and volume, the owner and the request. Every book placed in a namespace also gets a
# `children/<channel>.yobj` entry there, so the namespace book alone can list what sits under it. Both are
# book-local types (they live only in a namespace book; nothing outside the custodian reads them yet).
MANIFEST_YTYPE = "/ytypes/manifest/"
MANIFEST_FOLDER = "manifests"
NAMESPACE_CHILD_YTYPE = "/ytypes/namespace_child/"
NAMESPACE_CHILD_FOLDER = "children"
# A namespace's OWN archive state, in its OWN book (O17 R3b): `/lifecycle.yobj`. Its own book holds no record about
# itself yet (`/namespace.yobj`, the namespaces plan §3.1, is deferred until its yType goes through a YIP), so this
# is a small record of its own rather than an early, partial `namespace.yobj`.
NAMESPACE_LIFECYCLE_YTYPE = "/ytypes/namespace_lifecycle/"
NAMESPACE_LIFECYCLE_PATH = "/lifecycle.yobj"

# The derivation namespace is UNCHANGED across the rename — only the seed STRING changes (legacy
# "application:{id}" → new "project:{id}"). Keeping the namespace stable means nothing but the seed
# distinguishes the two, and readers can recompute either.
_APP_NS = UUID("d3f1a8c2-6b4e-4d90-9a1f-2c7e5b8a4f60")
_REG_NS = UUID("e4a2b9d3-7c5f-4ea1-8b20-3d6f7c9b5a71")

# `kind` is a coarse classifier kept across the rename (a project's outcome axis is the new `outcome.mode`).
# This is the `project` vocabulary — the kinds a `project` record's `kind` field may take. `project` is the
# GENERIC / ungraduated kind — the unit of work a `create_project` files; the others are graduation species
# (an application published to the store, a skill, a service, …). A project may later graduate to one of
# those, but starts as `project`.
PROJECT_KINDS = ("project", "skill", "service", "application", "platform", "system")
APP_KINDS = PROJECT_KINDS   # DEPRECATED alias (Phase 4 drains it) — legacy name kept for external readers
STATUSES = ("active", "retired")
# A BOOK registration's statuses. `pooled` (plan §7/§12) is a channel released into the custodian's channel
# pool: it still exists on chain, but no project or namespace uses it. Books only — a project is never
# pooled, so projects keep `STATUSES`.
BOOK_STATUSES = ("active", "retired", "pooled")
# The role a book plays inside its namespace (plan §2): a code book is a `repo`, a data book a `volume`,
# a namespace's own book is `namespace`, a team book `team`.
BOOK_ROLES = ("repo", "volume", "namespace", "team")
NAMESPACE_STATUSES = ("active", "retired")
# A project's lifecycle (plan O10, C1): `active` | `archived`. A manifest with NO `status` is active, so every
# manifest written before 1.1.0 keeps meaning what it meant. Archiving changes the status and the visibility, never a seat
# (2026-12-07).
PROJECT_STATUSES = ("active", "archived")
# A BOOK's or a NAMESPACE's lifecycle (O17 R3; O10 as amended, O11): `active` | `archived`, carried on its
# registration as `lifecycle` (absent = active) with a `history` of each change. It is a SEPARATE field from the
# registration's `status` on purpose: `status` is the REGISTRATION's own state (active | retired | pooled), which
# every ledger read filters on (`status == "active"`), and an archived book must stay an active registration —
# found by its channel, its origin request, the pool and the seat tools exactly as before. Archiving changes ONLY
# the lifecycle and the visibility; no seat, nothing deleted.
LIFECYCLES = ("active", "archived")
# A namespace path: `/seg[/seg…]`, 1..8 segments (runtime 108's MAX_NAMESPACE_DEPTH), each lowercase
# `[a-z0-9][a-z0-9-]*` and never all digits — a numeric segment is a CHANNEL in a metarium:// link, so a
# namespace named `42` would be ambiguous with ch42. No dots or underscores (plan §11 Q4's proposal; widening
# later is free, narrowing after N2 has filed paths would be a migration).
NAMESPACE_MAX_DEPTH = 8
_NAMESPACE_SEGMENT = re.compile(r"[a-z0-9][a-z0-9-]*")

# outcome = MODE × GENRE. The classifier is HOW the outcome reaches its
# consumer — a small CLOSED set of consumption modes — while genre stays OPEN metadata. Closed vocab is
# re-checked here at build time (the x:enum-is-unenforced discipline).
PROJECT_OUTCOME_MODES = ("install", "deploy", "acquire", "fork")

# lifecycle promoted from content.project's project_state state machine. Redefined here (physical
# must not import content) — KEEP IN SYNC with content.project.PROJECT_MODES.
PROJECT_STATES = ("forming", "active", "complete", "preserved")


def app_uuid(app_id: str) -> str:
    """The LEGACY derived uuid (seed `"application:{id}"`) — kept for reading + referencing records filed
    before the project rename. New projects use `project_uuid()`. Deterministic."""
    if not app_id:
        raise ValueError("app_id is required")
    return str(uuid5(_APP_NS, f"application:{app_id}"))


def project_uuid(project_id: str) -> str:
    """The canonical, stable project UUID for a project_id — the identity every one of the project's books +
    services references, using the NEW seed (`"project:{id}"`). Deterministic. ⚠ Distinct from the legacy
    `app_uuid()` seed: a reader resolving a project by id must try BOTH (see `project_uuid_candidates`)."""
    if not project_id:
        raise ValueError("project_id is required")
    return str(uuid5(_APP_NS, f"project:{project_id}"))


def project_uuid_candidates(project_id: str) -> tuple:
    """Both derived uuids for a project_id — the NEW seed first, the LEGACY seed second. A reader resolving
    a project/registration by its derived uuid tries both so pre-rename records still resolve."""
    return (project_uuid(project_id), app_uuid(project_id))


# The built-in SYSTEM projects every custodian has, so its own infra books are owned, not orphaned.
#   operator — the operator's workspace: their principal + inventory books (e.g. ch1, ch3).
#   arann    — the custodian devops project: the request book + policy/custody books (e.g. ch2, ch4).
SYSTEM_APPS = {
    "operator": {"app_id": "operator", "display_name": "Operator workspace", "kind": "system",
                 "purpose": "the operator's own principal + inventory books"},
    "arann": {"app_id": "arann", "display_name": "arann (custodian devOps)", "kind": "system",  # app_id, NOT the skill name — app_uuid() is a uuid5 OVER app_id, so renaming it re-keys the store
              "purpose": "the custodian's request book + policy/custody books"},
}


def _validate_outcome(outcome: Optional[dict]) -> Optional[dict]:
    """A project's outcome is `{mode, genre?}` — mode CLOSED (install|deploy|acquire|fork), genre OPEN.
    Returns a normalized copy, or None. Raises ValueError on a bad mode."""
    if outcome is None:
        return None
    if not isinstance(outcome, dict):
        raise ValueError("outcome must be a {mode, genre} object")
    mode = outcome.get("mode")
    if mode not in PROJECT_OUTCOME_MODES:
        raise ValueError(f"outcome.mode={mode!r} not in {PROJECT_OUTCOME_MODES}")
    out: dict = {"mode": mode}
    genre = outcome.get("genre")
    if genre is not None:
        if not isinstance(genre, str):
            raise ValueError("outcome.genre must be a string (open metadata)")
        out["genre"] = genre
    return out


def build_project(project_id: str, display_name: str, *, kind: str = "project",
                  status: str = "active", owner: Optional[str] = None,
                  outcome: Optional[dict] = None, state: Optional[str] = None,
                  name: Optional[str] = None, label: Optional[str] = None,
                  description: Optional[str] = None,
                  namespace_channel: Optional[int] = None) -> dict:
    """A schema-valid `project` record — the bootstrap registration. `uuid`
    is deterministic on project_id (== `project_uuid(project_id)`, the NEW seed), so registering the same
    project again supersedes its record. `outcome` is `{mode, genre?}` (mode closed); `state` is one of the
    promoted lifecycle modes (forming→active→complete→preserved).

    `kind` defaults to `"project"` — the GENERIC / ungraduated kind. The graduation species (`application`,
    `skill`, `service`, `platform`, `system`) are always set EXPLICITLY by the caller that graduates the
    project; a bare `build_project()` must never file a record claiming to be a published application.

    `namespace_channel` (optional) is the channel of the namespace this project became (plan §12: a
    project is a leaf namespace, then a manifest)."""
    if kind not in PROJECT_KINDS:
        raise ValueError(f"kind={kind!r} not in {PROJECT_KINDS}")
    if status not in STATUSES:
        raise ValueError(f"status={status!r} not in {STATUSES}")
    outcome = _validate_outcome(outcome)
    if state is not None and state not in PROJECT_STATES:
        raise ValueError(f"state={state!r} not in {PROJECT_STATES}")
    _check_channel("namespace_channel", namespace_channel)
    yobj: dict = {
        "ytype": PROJECT_YTYPE, "ytype_label": "Project",
        "name": name or project_id, "label": label or name or display_name,
        "description": description or f"project {project_id} ({display_name}) [{kind}/{status}]",
        "uuid": project_uuid(project_id), "graph": [],
        "project_id": project_id, "display_name": display_name, "kind": kind, "status": status,
    }
    if owner is not None:
        yobj["owner"] = owner
    if outcome is not None:
        yobj["outcome"] = outcome
    if state is not None:
        yobj["state"] = state
    if namespace_channel is not None:
        yobj["namespace_channel"] = int(namespace_channel)
    return yobj


def build_application(app_id: str, display_name: str, *, kind: str = "application",
                      status: str = "active", owner: Optional[str] = None,
                      name: Optional[str] = None, label: Optional[str] = None,
                      description: Optional[str] = None) -> dict:
    """DEPRECATED — the LEGACY `application` registration record (`/ytypes/application/`, legacy
    uuid seed). Kept working unchanged so pre-rename callers + tests + live records keep resolving; new code
    should call `build_project()`. `uuid` is deterministic on app_id (== `app_uuid(app_id)`)."""
    if kind not in PROJECT_KINDS:
        raise ValueError(f"kind={kind!r} not in {PROJECT_KINDS}")
    if status not in STATUSES:
        raise ValueError(f"status={status!r} not in {STATUSES}")
    yobj: dict = {
        "ytype": APPLICATION_YTYPE, "ytype_label": "Application",
        "name": name or app_id, "label": label or name or display_name,
        "description": description or f"application {app_id} ({display_name}) [{kind}/{status}]",
        "uuid": app_uuid(app_id), "graph": [],
        "app_id": app_id, "display_name": display_name, "kind": kind, "status": status,
    }
    if owner is not None:
        yobj["owner"] = owner
    return yobj


def namespace_books_group(namespace_channel: int) -> str:
    """The GROUP key a book with a namespace and NO project is filed under in the ledger
    (`book_registrations/<aa>/<bb>/<group>/<book_uuid>.yobj`) — the per-project group's twin, keyed on the
    namespace channel, so a namespace's projectless books list from one folder as a project's books do. It is
    deterministic and lives in the same uuid space as `project_uuid`, under its own seed, so it never collides
    with a project's group (NS2b)."""
    _check_channel("namespace_channel", namespace_channel)
    if namespace_channel is None:
        raise ValueError("a projectless book's group needs its namespace_channel")
    return str(uuid5(_REG_NS, f"namespace_books:{int(namespace_channel)}"))


def build_book_registration(book_uuid: str, channel_id: int, project_id: Optional[str] = None, *,
                            purpose: str = "", status: str = "active", name: Optional[str] = None,
                            label: Optional[str] = None, description: Optional[str] = None,
                            app_id: Optional[str] = None, origin_request: Optional[str] = None,
                            origin_requester: Optional[str] = None,
                            namespace_channel: Optional[int] = None,
                            role: Optional[str] = None,
                            namespace_pending: Optional[str] = None,
                            lifecycle: Optional[str] = None,
                            history: Optional[list] = None) -> dict:
    """A schema-valid `book_registration` — a book's ownership by a project. `uuid` is deterministic on
    book_uuid (ONE owning project per book; re-filing re-attributes). Carries the canonical `project_id` +
    derived `project_uuid` AND — for migration compat — mirrors the legacy `app_id`/`app_uuid`
    so existing ledger joins keep working (Phase 4 drops the mirror). The owning id may be passed
    positionally as `project_id` or by the legacy `app_id` keyword; one is required.

    `origin_request` (optional) records the uuid of the governance REQUEST this book fulfilled — the
    dedup key a `create_book` fulfilment resolves before provisioning, so an at-least-once re-drive of
    the same approved request ADOPTS this book instead of minting a second one (a request's uuid is the
    only identity stable across drives: a project legitimately owns many books of the same purpose).

    `origin_requester` (optional, stamped alongside `origin_request`) records WHOM the request created the
    book for. The dedup read matches on `origin_request` alone and used to prove only that the artifact
    exists, so adoption entitlement had to be inferred from project OWNERSHIP — which broke the moment
    non-owner members could pass `create_book`'s gate (a member's own re-drive would be refused, or every
    member would be entitled to every member's book). With the requester on the record, adoption is exactly
    "the same request, re-driven": entitlement is `origin_requester == requester`, nothing wider.

    `namespace_channel` (optional) is the channel of the namespace the book sits in, and `role` (optional,
    one of `BOOK_ROLES`) what it is there: a `repo`, a `volume`, the namespace's own book, or a team book
    (plan §2, §12). `status` may also be `pooled`: a channel released to the channel pool (`BOOK_STATUSES`).
    All three are additive; a caller that passes none of them files exactly the record it always did.

    A book IN a namespace may belong to NO project (D7, NS2b): pass no project and a `namespace_channel`, and the
    record carries no `project_id`/`project_uuid` (nor the `app_*` mirror) — the namespace is its home. Without a
    namespace a project is still required: every book has a namespace (D7) or, until NS1b, a project.

    `namespace_pending` (NS6, 1.5.0) marks a book the system made for itself that belongs in a namespace the chain
    did not have yet (`physical.system_namespaces`): the namespace path it belongs in, or `unnamed`. Such a book was
    provisioned unparented, so it carries no `namespace_channel`; NS5's sweep finds it by this field.

    `lifecycle` / `history` (O17 R3, 1.6.0): the book's archive state (`LIFECYCLES`; absent = active) and each
    archive/activate entry `{status, at, by, reason, request?}`. Only `physical.archive_lifecycle.transition` makes
    them; a re-file passes them through so a re-file never un-archives a book."""
    pid = project_id if project_id is not None else app_id
    if not book_uuid:
        raise ValueError("a book_registration needs a book_uuid")
    if not isinstance(channel_id, int):
        raise ValueError("a book_registration needs an integer channel_id")
    if not pid and namespace_channel is None:
        raise ValueError("a book_registration needs a project_id or a namespace_channel — a book must belong "
                         "to a project or sit in a namespace")
    if status not in BOOK_STATUSES:
        raise ValueError(f"status={status!r} not in {BOOK_STATUSES}")
    if role is not None and role not in BOOK_ROLES:
        raise ValueError(f"role={role!r} not in {BOOK_ROLES}")
    _check_channel("namespace_channel", namespace_channel)
    owner = pid if pid else f"ns{int(namespace_channel)}"
    reg = {
        "ytype": BOOK_REGISTRATION_YTYPE, "ytype_label": "Book Registration",
        "name": name or book_uuid, "label": label or f"{owner}:{book_uuid[:8]}",
        "description": description or (f"book {book_uuid} (ch{channel_id}) belongs to project {pid}" if pid else
                                       f"book {book_uuid} (ch{channel_id}) sits in namespace "
                                       f"ch{int(namespace_channel)}, in no project"),
        "uuid": str(uuid5(_REG_NS, f"book_registration:{book_uuid}")), "graph": [],
        "book_uuid": book_uuid, "channel_id": int(channel_id),
        "purpose": purpose, "status": status,
    }
    if pid:
        reg.update(project_id=pid, project_uuid=project_uuid(pid),
                   app_id=pid, app_uuid=app_uuid(pid))  # compat mirror (Phase 4 drops)
    if origin_request:
        reg["origin_request"] = origin_request
    if origin_requester:
        reg["origin_requester"] = origin_requester
    if namespace_channel is not None:
        reg["namespace_channel"] = int(namespace_channel)
    if role is not None:
        reg["role"] = role
    if namespace_pending:
        if namespace_channel is not None:
            raise ValueError("a book_registration is either placed (namespace_channel) or pending, never both")
        reg["namespace_pending"] = str(namespace_pending)
    _put_lifecycle(reg, lifecycle, history)
    return reg


def _put_lifecycle(reg: dict, lifecycle: Optional[str], history: Optional[list]) -> None:
    """Carry an archive `lifecycle` (`LIFECYCLES`) and its `history` onto a registration being (re)built."""
    if lifecycle is not None:
        if lifecycle not in LIFECYCLES:
            raise ValueError(f"lifecycle={lifecycle!r} not in {LIFECYCLES}")
        reg["lifecycle"] = lifecycle
    if history:
        if not isinstance(history, list) or not all(isinstance(h, dict) for h in history):
            raise ValueError("history must be a list of entries")
        reg["history"] = [dict(h) for h in history]


def _check_channel(name: str, value: Any) -> None:
    """An optional channel reference must be a real channel: a positive int (never a bool, never 0, the
    unset sentinel). None passes — the field is optional."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name}={value!r} must be a positive integer channel id")


def validate_namespace_path(path: Any) -> str:
    """Return `path` if it is a well-formed namespace path, else raise ValueError naming what is wrong.

    `/a`, `/a/b-c`, `/acme/garden` pass. Refused: no leading `/`; the root `/` itself (the
    custodian, which has no record); more than `NAMESPACE_MAX_DEPTH` segments; an empty segment (`//`, a
    trailing `/`); `..`; any uppercase, dot, underscore or other character outside `[a-z0-9-]`, or a segment
    not starting with `[a-z0-9]`; an all-digit segment (it reads as a channel in a metarium:// link). `fullmatch`, so a
    trailing newline never passes."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError(f"namespace path {path!r} must be a string starting with '/'")
    if path == "/":
        raise ValueError("the root namespace '/' is the custodian itself and has no registration")
    segments = path[1:].split("/")
    if len(segments) > NAMESPACE_MAX_DEPTH:
        raise ValueError(f"namespace path {path!r} has {len(segments)} segments; at most "
                         f"{NAMESPACE_MAX_DEPTH} are allowed")
    for seg in segments:
        if seg == "..":
            raise ValueError(f"namespace path {path!r} contains '..'")
        if not _NAMESPACE_SEGMENT.fullmatch(seg):
            raise ValueError(f"namespace path {path!r}: segment {seg!r} must match [a-z0-9][a-z0-9-]* "
                             f"(lowercase, no empty segments)")
        if seg.isdigit():
            raise ValueError(f"namespace path {path!r}: segment {seg!r} is all digits, which reads as a "
                             f"channel in a metarium:// link")
    return path


def namespace_registration_uuid(channel_id: int) -> str:
    """The deterministic uuid of a namespace's registration — one per namespace channel, so re-filing the
    same channel supersedes its record."""
    return str(uuid5(_REG_NS, f"namespace_registration:{int(channel_id)}"))


def build_namespace_registration(channel_id: int, book_uuid: str, path: str, *,
                                 parent_channel: Optional[int] = None, sealed: bool = False,
                                 status: str = "active", origin_request: Optional[str] = None,
                                 created_at: Optional[str] = None, display: Optional[str] = None,
                                 origin_requester: Optional[str] = None, lifecycle: Optional[str] = None,
                                 history: Optional[list] = None) -> dict:
    """A schema-valid `namespace_registration` — the custodian's ledger fact that channel `channel_id` is a
    namespace (plan §12). `book_uuid` is the namespace's own book (§3.1); `path` its full path
    (`/acme/parann`); `parent_channel` the parent namespace's channel (None = directly under the root,
    i.e. the custodian); `sealed` hides its counts from its parent's members; `origin_request` the
    governance request that made it. `display` (optional) is its human name, and `origin_requester` (optional)
    whom the `create_namespace` request made it for (NS2b).

    The ledger records what the custodian did; the CHAIN (runtime 108's `ChannelParent`) is the truth for
    parents, and N2's check reports any disagreement. `uuid` is deterministic on `channel_id`."""
    if isinstance(channel_id, bool) or not isinstance(channel_id, int) or channel_id <= 0:
        raise ValueError(f"a namespace_registration needs a positive integer channel_id (got {channel_id!r})")
    if not book_uuid or not isinstance(book_uuid, str):
        raise ValueError("a namespace_registration needs a book_uuid (the namespace's own book)")
    validate_namespace_path(path)
    _check_channel("parent_channel", parent_channel)
    if parent_channel is not None and parent_channel == channel_id:
        raise ValueError(f"a namespace cannot be its own parent (channel {channel_id})")
    if not isinstance(sealed, bool):
        raise ValueError(f"sealed={sealed!r} must be a bool")
    if status not in NAMESPACE_STATUSES:
        raise ValueError(f"status={status!r} not in {NAMESPACE_STATUSES}")
    if display is not None and (not isinstance(display, str) or not display.strip()):
        raise ValueError(f"display={display!r} must be a non-empty string")
    reg: dict = {
        "ytype": NAMESPACE_REGISTRATION_YTYPE, "ytype_label": "Namespace Registration",
        "name": path, "label": display or path,
        "description": f"namespace {path} (ch{channel_id}) [{status}]",
        "uuid": namespace_registration_uuid(channel_id), "graph": [],
        "channel_id": int(channel_id), "book_uuid": book_uuid, "path": path,
        "sealed": sealed, "status": status,
    }
    if parent_channel is not None:
        reg["parent_channel"] = int(parent_channel)
    if origin_request:
        reg["origin_request"] = origin_request
    if created_at:
        reg["created_at"] = created_at
    if display is not None:
        reg["display"] = display
    if origin_requester:
        reg["origin_requester"] = origin_requester
    _put_lifecycle(reg, lifecycle, history)
    return reg


def _check_books(books: Any) -> list:
    out = []
    for b in books or ():
        if not isinstance(b, dict):
            raise ValueError(f"a manifest book must be an object (got {b!r})")
        _check_channel("books[].channel_id", b.get("channel_id"))
        if b.get("channel_id") is None or not b.get("book_uuid"):
            raise ValueError("a manifest book needs a channel_id and a book_uuid")
        if b.get("role") not in BOOK_ROLES:
            raise ValueError(f"a manifest book's role={b.get('role')!r} must be one of {BOOK_ROLES}")
        out.append({k: b[k] for k in ("channel_id", "book_uuid", "role", "purpose", "mount") if b.get(k) is not None})
    return out


def build_manifest(project_id: str, display_name: str, *, namespace: str, namespace_channel: int,
                   books: Any, owner: Optional[str] = None, origin_request: Optional[str] = None,
                   created_at: Optional[str] = None) -> dict:
    """A schema-valid `manifest` — a PROJECT as it is written into its parent namespace's book (plan D1, §A.1
    step 4): `/manifests/<project_id>.yobj`. It names the project's books (each `{channel_id, book_uuid, role,
    purpose, mount}`: the repo, the volume and its mount path), the owner and the request that made it. `uuid`
    is deterministic on the project id, so re-writing the same project supersedes it."""
    if not project_id or not isinstance(project_id, str):
        raise ValueError("a manifest needs a project_id")
    validate_namespace_path(namespace)
    _check_channel("namespace_channel", namespace_channel)
    if namespace_channel is None:
        raise ValueError("a manifest needs its namespace_channel")
    yobj: dict = {
        "ytype": MANIFEST_YTYPE, "ytype_label": "Manifest",
        "name": project_id, "label": display_name or project_id,
        "description": f"project {project_id} in {namespace} (ch{int(namespace_channel)})",
        "uuid": str(uuid5(_REG_NS, f"manifest:{project_id}")), "graph": [],
        "project_id": project_id, "project_uuid": project_uuid(project_id),
        "display_name": display_name or project_id, "namespace": namespace,
        "namespace_channel": int(namespace_channel), "books": _check_books(books),
    }
    if owner:
        yobj["owner"] = owner
    if origin_request:
        yobj["origin_request"] = origin_request
    if created_at:
        yobj["created_at"] = created_at
    return yobj


def build_namespace_child(channel_id: int, book_uuid: str, role: str, *, namespace_channel: int,
                          project_id: Optional[str] = None, purpose: Optional[str] = None,
                          origin_request: Optional[str] = None, lifecycle: Optional[str] = None,
                          lifecycle_change: Optional[dict] = None) -> dict:
    """A schema-valid `namespace_child` — one book placed in a namespace, as the namespace's OWN book records
    it (`children/<channel>.yobj`, plan §3.1 of the namespaces plan). `uuid` is deterministic on the channel.

    `lifecycle` / `lifecycle_change` (O17 R3b, 1.1.0): the child's archive state as the LEDGER holds it on its
    registration — `lifecycle` (`LIFECYCLES`; absent = active) and the registration's LATEST history entry as
    `{status, at, reason}` (never `by`: no children entry carries an address). The `reason` is MEMBER-READABLE:
    everyone seated on the namespace book reads it. The ledger is the source; this
    copy is what the namespace's members can read (`physical.archive_lifecycle.child_state`)."""
    _check_channel("channel_id", channel_id)
    _check_channel("namespace_channel", namespace_channel)
    if channel_id is None or namespace_channel is None or not book_uuid:
        raise ValueError("a namespace_child needs channel_id, book_uuid and namespace_channel")
    if role not in BOOK_ROLES:
        raise ValueError(f"role={role!r} not in {BOOK_ROLES}")
    yobj: dict = {
        "ytype": NAMESPACE_CHILD_YTYPE, "ytype_label": "Namespace Child",
        "name": f"ch{int(channel_id)}", "label": f"ch{int(channel_id)} ({role})",
        "description": f"book {book_uuid} (ch{int(channel_id)}) is a {role} in namespace ch{int(namespace_channel)}",
        "uuid": str(uuid5(_REG_NS, f"namespace_child:{int(channel_id)}")), "graph": [],
        "channel_id": int(channel_id), "book_uuid": book_uuid, "role": role,
        "namespace_channel": int(namespace_channel),
    }
    if project_id:
        yobj["project_id"] = project_id
    if purpose:
        yobj["purpose"] = purpose
    if origin_request:
        yobj["origin_request"] = origin_request
    _put_child_state(yobj, lifecycle, lifecycle_change)
    return yobj


def _put_child_state(yobj: dict, lifecycle: Optional[str], change: Optional[dict]) -> None:
    """Carry an archive state onto a `namespace_child`: `lifecycle` and its latest change `{status, at, reason}`."""
    if lifecycle is not None:
        if lifecycle not in LIFECYCLES:
            raise ValueError(f"lifecycle={lifecycle!r} not in {LIFECYCLES}")
        yobj["lifecycle"] = lifecycle
    if change is not None:
        if not isinstance(change, dict) or change.get("status") not in LIFECYCLES or not change.get("at"):
            raise ValueError("lifecycle_change must be {status, at[, reason]} with status in "
                             f"{LIFECYCLES} (got {change!r})")
        extra = set(change) - set(CHILD_CHANGE_FIELDS)
        if extra:
            raise ValueError(f"lifecycle_change carries only {CHILD_CHANGE_FIELDS} (got {sorted(extra)})")
        yobj["lifecycle_change"] = {k: change[k] for k in CHILD_CHANGE_FIELDS if change.get(k) is not None}


def build_namespace_lifecycle(channel_id: int, path: str, *, lifecycle: str,
                              lifecycle_change: Optional[dict] = None, parent_channel: Optional[int] = None) -> dict:
    """A schema-valid `namespace_lifecycle` — a namespace's archive state as its OWN book records it
    (`/lifecycle.yobj`, O17 R3b): its channel, its path, its parent (when it has one), `lifecycle` and the latest
    change `{status, at, reason}` (never `by`; the `reason` is member-readable). The ledger registration is the
    source; this is the copy the
    namespace's members can read, a top-level namespace's included (it has no parent book to list it). `uuid` is
    deterministic on the channel."""
    _check_channel("channel_id", channel_id)
    _check_channel("parent_channel", parent_channel)
    if channel_id is None:
        raise ValueError("a namespace_lifecycle needs channel_id")
    validate_namespace_path(path)
    if lifecycle is None:
        raise ValueError("a namespace_lifecycle needs a lifecycle")
    yobj: dict = {
        "ytype": NAMESPACE_LIFECYCLE_YTYPE, "ytype_label": "Namespace Lifecycle",
        "name": "lifecycle", "label": f"{path} lifecycle",
        "description": f"the archive state of namespace {path} (ch{int(channel_id)})",
        "uuid": str(uuid5(_REG_NS, f"namespace_lifecycle:{int(channel_id)}")), "graph": [],
        "channel_id": int(channel_id), "path": path,
    }
    if parent_channel is not None:
        yobj["parent_channel"] = int(parent_channel)
    _put_child_state(yobj, lifecycle, lifecycle_change)
    return yobj


def find_registration_by_origin_request(inv: Any, project_id: str, origin_request: str) -> Optional[dict]:
    """The ACTIVE `book_registration` under `project_id` that records `origin_request` as the request it
    fulfilled — THE at-least-once dedup read, and the only reason `origin_request` is written (above).
    None when nothing recorded that request (including every older registration: they carry no
    `origin_request`, so they can never be adopted by accident).

    Registrations are scanned under BOTH derived project uuids (`project_uuid_candidates`: the new
    `project:` seed and the legacy `application:` seed) and deduped by book_uuid, so a pre-rename ledger
    still resolves.

    Lives HERE, beside `build_book_registration`, because the read and the write must agree on the match
    and there is now more than one adopter: the custodian's `create_book` tooling and
    `bootstrap.share_folder`. `inv` is anything with `list_book_registrations(project_uuid)` — the
    duck-type both call sites already fake in tests.

    A MATCH PROVES THE ARTIFACT EXISTS, NEVER THAT THE CALLER OWNS IT. A request uuid is not a secret
    (an operator seated on the request book can read other principals' fulfilled uuids), so a caller that
    hands out coordinates or a content key on the strength of this must run its own entitlement gate
    first — `governance._entitled_to_adopt`, review finding F2.

    `project_id=None` is a book with NO project (NS2b): every registration is scanned, since such a book is
    grouped under its namespace (`namespace_books_group`), or — filed by NS2a before the schema allowed it —
    under the system project."""
    if project_id is None:
        for r in inv.list_book_registrations():
            if r.get("origin_request") == origin_request and r.get("status", "active") == "active":
                return r
        return None
    seen: set = set()
    for pu in project_uuid_candidates(project_id):
        for r in inv.list_book_registrations(pu):
            bu = r.get("book_uuid")
            if not bu or bu in seen:
                continue
            seen.add(bu)
            if r.get("origin_request") == origin_request and r.get("status", "active") == "active":
                return r
    return None


PROJECT_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.0",
    "$role": "type-definition", "name": "project", "label": "Project",
    "description": "A project registered on a custodian — the owning entity for books + infra, and the "
                   "general unit of directed work toward an outcome (an application is one outcome species). "
                   "Carries outcome = mode (closed: install|deploy|acquire|fork) × genre (open) and a "
                   "promoted state lifecycle (forming→active→complete→preserved). 1.1.0 adds "
                   "namespace_channel — the channel of the namespace the project became.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {"type": "object",
               "properties": {"project_id": {"type": "string"}, "display_name": {"type": "string"},
                              "kind": {"type": "string"}, "status": {"type": "string"},
                              "owner": {"type": "string"},
                              "outcome": {"type": "object",
                                          "properties": {"mode": {"type": "string",
                                                                  "x:enum": list(PROJECT_OUTCOME_MODES)},
                                                         "genre": {"type": "string"}},
                                          "required": ["mode"]},
                              "state": {"type": "string", "x:enum": list(PROJECT_STATES)},
                              "namespace_channel": {"type": "integer"}},
               "required": ["project_id", "display_name", "kind", "status"]},
}

APPLICATION_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.0.0",
    "$role": "type-definition", "name": "application", "label": "Application",
    "description": "DEPRECATED — the legacy application registration; superseded by `project`. "
                   "Kept so pre-rename records still resolve.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {"type": "object",
               "properties": {"app_id": {"type": "string"}, "display_name": {"type": "string"},
                              "kind": {"type": "string"}, "status": {"type": "string"},
                              "owner": {"type": "string"}},
               "required": ["app_id", "display_name", "kind", "status"]},
}

# One archive/activate of a book or a namespace (O17 R3), as its registration's `history` keeps it.
_LIFECYCLE_HISTORY = {"type": "object",
                      "properties": {"status": {"type": "string", "x:enum": list(LIFECYCLES)},
                                     "at": {"type": "string"}, "by": {"type": "string"},
                                     "reason": {"type": "string"}, "request": {"type": "string"}},
                      "required": ["status", "at", "by", "reason"]}

# `$version` 1.1.0 adds `origin_request`; 1.2.0 adds `origin_requester`; 1.3.0 adds `namespace_channel` +
# `role` and the `pooled` status (namespaces, plan §12); 1.4.0 lets a namespaced book have no project; 1.5.0 adds
# `namespace_pending` (NS6: a system book provisioned before its namespace existed); 1.6.0 adds `lifecycle` +
# `history` (O17 R3: archive/activate a book). THE BUMP IS LOAD-BEARING, not
# decoration: a ledger provisioned by an older build holds the older doc in its OWN `/.ytypes/`, and
# `Databook.file_record` validates strict (`additionalProperties: False`) against THAT copy — so without the
# bump the first registration carrying the new property is REJECTED on every existing custodian ledger
# (exactly how `origin_request` broke). `Inventory.ensure_book_registration_type` (via
# `book_local_types.local_type_state`) compares versions and upgrades the book's copy in place. Bump
# the MINOR on every added property; never remove one without a MAJOR + a migration.
BOOK_REGISTRATION_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.6.0",
    "$role": "type-definition", "name": "book_registration", "label": "Book Registration",
    "description": "Records which project a mnembook belongs to — every book has an owning project. Carries "
                   "project_id/project_uuid (canonical) and mirrors app_id/app_uuid (compat, Phase 4 drops). "
                   "1.1.0 adds origin_request — the governance request uuid this book fulfilled; 1.2.0 adds "
                   "origin_requester — whom that request created the book for (the adoption entitlement); "
                   "1.3.0 adds namespace_channel — the namespace the book sits in — and role "
                   "(repo|volume|namespace|team), and status may be pooled (released to the channel pool); "
                   "1.4.0 lets a book IN a namespace belong to no project (no project_id/project_uuid); "
                   "1.5.0 adds namespace_pending — the namespace a book the system made belongs in, when it was "
                   "provisioned before that namespace existed (a path, or unnamed); 1.6.0 adds lifecycle "
                   "(active|archived; absent = active) and history (each archive/activate with its reason): "
                   "the book's visibility, separate from the registration's own status.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {"type": "object",
               "properties": {"book_uuid": {"type": "string"}, "channel_id": {"type": "integer"},
                              "project_id": {"type": "string"}, "project_uuid": {"type": "string"},
                              "app_id": {"type": "string"}, "app_uuid": {"type": "string"},
                              "purpose": {"type": "string"}, "status": {"type": "string"},
                              "origin_request": {"type": "string"},
                              "origin_requester": {"type": "string"},
                              "namespace_channel": {"type": "integer"},
                              "role": {"type": "string", "x:enum": list(BOOK_ROLES)},
                              "namespace_pending": {"type": "string"},
                              "lifecycle": {"type": "string", "x:enum": list(LIFECYCLES)},
                              "history": {"type": "array", "items": _LIFECYCLE_HISTORY}},
               "required": ["book_uuid", "channel_id", "status"]},
}

# The custodian's ledger record for a namespace channel (plan §12). Born at 1.0.0; 1.1.0 adds `display` +
# `origin_requester`; 1.2.0 adds `lifecycle` + `history` (O17 R3: archive/activate a namespace). Bump the MINOR on
# every added property (see the BOOK_REGISTRATION_LOCAL_TYPE note above for why the bump is load-bearing).
NAMESPACE_REGISTRATION_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.2.0",
    "$role": "type-definition", "name": "namespace_registration", "label": "Namespace Registration",
    "description": "Records that a channel is a NAMESPACE the custodian holds: its own book, its path "
                   "(/a/b, segments [a-z0-9][a-z0-9-]*, 1-8 of them, none all digits), its parent namespace's channel (absent "
                   "= directly under the root, the custodian), whether it is sealed, and its status "
                   "(active|retired). The root '/' has no record. The chain is the truth for parents; this "
                   "records what the custodian did. 1.1.0 adds display (a human name) and origin_requester "
                   "(whom a create_namespace request made it for). 1.2.0 adds lifecycle (active|archived; "
                   "absent = active) and history (each archive/activate with its reason): the namespace's "
                   "visibility, separate from the registration's own status.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {"type": "object",
               "properties": {"channel_id": {"type": "integer"}, "book_uuid": {"type": "string"},
                              "path": {"type": "string"}, "parent_channel": {"type": "integer"},
                              "sealed": {"type": "boolean"},
                              "status": {"type": "string", "x:enum": list(NAMESPACE_STATUSES)},
                              "origin_request": {"type": "string"}, "created_at": {"type": "string"},
                              "display": {"type": "string"}, "origin_requester": {"type": "string"},
                              "lifecycle": {"type": "string", "x:enum": list(LIFECYCLES)},
                              "history": {"type": "array", "items": _LIFECYCLE_HISTORY}},
               "required": ["channel_id", "book_uuid", "path", "status"]},
}

_MANIFEST_BOOK = {"type": "object",
                  "properties": {"channel_id": {"type": "integer"}, "book_uuid": {"type": "string"},
                                 "role": {"type": "string", "x:enum": list(BOOK_ROLES)},
                                 "purpose": {"type": "string"}, "mount": {"type": "string"}},
                  "required": ["channel_id", "book_uuid", "role"]}

_SEATS_ON_CHANNEL = {"type": "object",
                     "properties": {"channel_id": {"type": "integer"},
                                    "addresses": {"type": "array", "items": {"type": "string"}}},
                     "required": ["channel_id", "addresses"]}
# LEGACY (C1's first build): a recorded writer an activate did NOT re-seat, and why. Nothing writes this now —
# archive and activate change no seat (2026-12-07) — but the schema keeps allowing it so a history entry
# written by that build still validates.
_NOT_RESTORED = {"type": "object",
                 "properties": {"channel_id": {"type": "integer"}, "address": {"type": "string"},
                                "reason": {"type": "string"}},
                 "required": ["channel_id", "address", "reason"]}
_MANIFEST_HISTORY = {"type": "object",
                     "properties": {"status": {"type": "string", "x:enum": list(PROJECT_STATUSES)},
                                    "at": {"type": "string"}, "by": {"type": "string"},
                                    "reason": {"type": "string"}, "request": {"type": "string"},
                                    "writers": {"type": "array", "items": _SEATS_ON_CHANNEL},
                                    "listeners_added": {"type": "array", "items": _SEATS_ON_CHANNEL},
                                    "not_restored": {"type": "array", "items": _NOT_RESTORED},
                                    "skipped_channels": {"type": "array", "items": {"type": "integer"}},
                                    "manifest_missing": {"type": "array", "items": {"type": "integer"}}},
                     "required": ["status", "at", "by", "reason"]}

# A namespace book's project manifest (plan D1, §A.1 step 4; NS2b). Born at 1.0.0.
# 1.0.0 -> 1.1.0 (C1, plan O10): ADDITIVE — `status` (active|archived; absent = active, so every 1.0.0 manifest
# stays valid) and `history` (one entry per archive/activate: status, at, by, reason, request). The entry's
# `writers`, `listeners_added`, `not_restored`, `skipped_channels` and `manifest_missing` belong to C1's first
# build, which changed seats; archive/activate no longer change any (2026-12-07), nothing writes those
# fields now, and the schema keeps allowing them so an entry written then still validates.
# `write_records` registers this
# with `define_type(if_absent=True)`, which UPGRADES an older copy in place (`Databook.define_type`), so a
# namespace book holding the 1.0.0 copy takes an archived manifest on its next write.
MANIFEST_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.0",
    "$role": "type-definition", "name": "manifest", "label": "Manifest",
    "description": "A project as its parent namespace's book records it (/manifests/<project_id>.yobj): its "
                   "books (repo, volume and their mount paths), its owner, and the request that made it. A "
                   "project gets no channel of its own; this record is what it is in the tree. 1.1.0 adds "
                   "status (active|archived; absent = active) and history (each archive/activate with its "
                   "reason, and the writers an archive removed).",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {"type": "object",
               "properties": {"project_id": {"type": "string"}, "project_uuid": {"type": "string"},
                              "display_name": {"type": "string"}, "namespace": {"type": "string"},
                              "namespace_channel": {"type": "integer"},
                              "books": {"type": "array", "items": _MANIFEST_BOOK},
                              "owner": {"type": "string"}, "origin_request": {"type": "string"},
                              "created_at": {"type": "string"},
                              "status": {"type": "string", "x:enum": list(PROJECT_STATUSES)},
                              "history": {"type": "array", "items": _MANIFEST_HISTORY}},
               "required": ["project_id", "project_uuid", "namespace", "namespace_channel", "books"]},
}

# One book placed in a namespace, as the namespace's own book records it (children/<channel>.yobj). Born 1.0.0.
# 1.0.0 -> 1.1.0 (O17 R3b): ADDITIVE — `lifecycle` (active|archived; absent = active, so every 1.0.0 entry stays
# valid) and `lifecycle_change` (the registration's latest history entry: status, at, reason — no `by`, since no
# children entry carries an address). The ledger registration is the source; this copy is where the namespace's
# members (and the Reading Room) can read it. `write_records` registers this with `define_type(if_absent=True)`,
# which upgrades a namespace book's 1.0.0 copy in place on its next write.
CHILD_CHANGE_FIELDS = ("status", "at", "reason")
_CHILD_CHANGE = {"type": "object",
                 "properties": {"status": {"type": "string", "x:enum": list(LIFECYCLES)},
                                "at": {"type": "string"}, "reason": {"type": "string"}},
                 "required": ["status", "at"]}
NAMESPACE_CHILD_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.1.0",
    "$role": "type-definition", "name": "namespace_child", "label": "Namespace Child",
    "description": "A book placed in this namespace (children/<channel>.yobj): its channel, its book, the role "
                   "it plays here (repo|volume|namespace|team) and, when it has one, its project. 1.1.0 adds "
                   "its archive state: lifecycle (active|archived; absent = active) and lifecycle_change (the "
                   "latest archive/activate: status, at, reason), copied from its ledger registration.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {"type": "object",
               "properties": {"channel_id": {"type": "integer"}, "book_uuid": {"type": "string"},
                              "role": {"type": "string", "x:enum": list(BOOK_ROLES)},
                              "namespace_channel": {"type": "integer"}, "project_id": {"type": "string"},
                              "purpose": {"type": "string"}, "origin_request": {"type": "string"},
                              "lifecycle": {"type": "string", "x:enum": list(LIFECYCLES)},
                              "lifecycle_change": _CHILD_CHANGE},
               "required": ["channel_id", "book_uuid", "role", "namespace_channel"]},
}


# A namespace's own archive state in its own book (/lifecycle.yobj, O17 R3b). Born 1.0.0.
NAMESPACE_LIFECYCLE_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.0.0",
    "$role": "type-definition", "name": "namespace_lifecycle", "label": "Namespace Lifecycle",
    "description": "This namespace's archive state, as its own book records it (/lifecycle.yobj): lifecycle "
                   "(active|archived) and lifecycle_change (the latest archive/activate: status, at, reason), "
                   "copied from its ledger registration.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "definition": {},
    "schema": {"type": "object",
               "properties": {"channel_id": {"type": "integer"}, "path": {"type": "string"},
                              "parent_channel": {"type": "integer"},
                              "lifecycle": {"type": "string", "x:enum": list(LIFECYCLES)},
                              "lifecycle_change": _CHILD_CHANGE},
               "required": ["channel_id", "path", "lifecycle"]},
}


def project_id_of(record: Any) -> Optional[str]:
    """The owning project id of a `project`/`application` record OR a `book_registration` — compat reader
    that accepts the new `project_id` or the legacy `app_id`."""
    return record.get("project_id") or record.get("app_id")


def normalize_project(record: dict) -> dict:
    """Read a legacy `application` record AS a `project` — surface `project_id`/`project_uuid` from the
    legacy `app_id`/`uuid`. Idempotent on a native `project` record (returns a shallow copy)."""
    out = dict(record)
    if "project_id" not in out and record.get("app_id") is not None:
        out["project_id"] = record["app_id"]
    if "project_uuid" not in out:
        out["project_uuid"] = record.get("app_uuid") or record.get("uuid")
    return out


def books_by_app(registrations: Any) -> dict:
    """Roll `book_registration` records into `{project_id: [registration, …]}` — the "what books does each
    project own" view. Keyed by the compat project id (new `project_id` or legacy `app_id`). Retired
    registrations are included (filter on status if you want only live)."""
    out: dict = {}
    for r in registrations:
        out.setdefault(project_id_of(r), []).append(r)
    return out


def unattributed_books(all_channels: Any, registrations: Any) -> list:
    """Books that EXIST (on-chain channels) but have NO active registration — the orphans to close. `all_channels`
    is an iterable of `(channel_id, book_uuid)`; a book is attributed iff some active registration names it."""
    # Tolerant of a malformed registration (`.get`, skip when it names no book) — the orphan audit must
    # not crash mid-scan on one incomplete record; `books_by_app` is equally tolerant.
    owned = {r.get("book_uuid") for r in registrations
             if r.get("status", "active") == "active" and r.get("book_uuid")}
    return [{"channel_id": c, "book_uuid": b} for c, b in all_channels if b not in owned]
