"""The app session-write pattern, W1/W2/W5: 18-second
group-commit sessions for DATABOOKS — the §6 action-log made multi-author.

The shape: user requests append validated, fully-pinned action records into the CURRENT time window's
session (`sessions/s<w>/<id>.action`, each its own create-only object — zero contention); the window
closing fires ONE committer that replays everything in it as one anchor. Nothing app-specific runs
when nothing is happening — the "loop" emerges from activity (a named delayed task per window) and
stops with it.

This module is the PURE half — no chain, and until `CloudTasksClient` landed, no GCP either:
window arithmetic (`window_id` — identity is
DERIVED, never looked up, so get-or-create is atomic by construction), the session record
(`build_session_action` — one `content.action_log.Action` + its author, validated at record time
with every nondeterministic field pinned), the request path (`record_and_schedule` — the ACK RULE:
ack only after the action is durable AND the window's commit task exists; never one without the
other), the collect step (`collect_actions` — deterministic order by pinned `(recorded_at, id)`),
the sentinels, and the overlay read (`overlay` — anchored truth + the open window's pending actions,
so batching is invisible to users). The committer that drives the anchor lives with the Stack
(`bootstrap.session_commit.commit_window`); the task queue and the store are injected Protocols
(fakes in tests; Cloud Tasks / GCS adapters in the runtime).

**ONE ADAPTER NOW LIVES HERE, AND THE EXCEPTION IS NARROW ON PURPOSE.** `CloudTasksClient` is the
only `google.*` anything this module has ever contained. It is here because a second copy of the
named-task get-or-create contract is a second place for it to drift, and this is where the contract
and its two other implementations already live — the alternative was the same class inside every
app that needs a durable trigger. Note `ObjectSessionStore` does NOT break the rule: it takes an
injected `ObjectStoreClient` and imports nothing from Google.

The import is LAZY, inside the method, and must stay that way: the content venv does not install
`google`, so 2531 tests import this module google-free, and hoisting it to the top would make an
optional cloud dependency mandatory for every reader of a book. **That is the line — an adapter
whose SDK import is deferred, not permission to add chain or GCP code to this module.**

Load-bearing constraints, inherited: validate BEFORE ack (replay must never be the first
place an action can fail); append-only per-actor records (merge-safety by disjoint leaves); pin all
nondeterminism at record time; the sessions/ prefix is BORN-EPHEMERAL (the one place GCS lifecycle
age rules are allowed — TTL ≥ the full task-retry horizon, one number shared with the GC grace).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
import uuid
from typing import Any, Callable, Iterable, Optional, Protocol, runtime_checkable

from .action_log import Action, ActionLog

WINDOW_SECONDS = 18          # ≈ 3 block-times — the doc's fixed v1 cadence
_SESSIONS = "sessions"


def window_id(epoch_seconds: float, *, cadence: int = WINDOW_SECONDS) -> int:
    """`floor(epoch/cadence)` — every instance computes the same id with no coordination."""
    return int(epoch_seconds // cadence)


def session_name(window: int) -> str:
    return f"s{int(window)}"


def window_close_at(window: int, *, cadence: int = WINDOW_SECONDS) -> float:
    """The epoch second this window closes — the commit task fires here (+ a small grace)."""
    return float((int(window) + 1) * cadence)


def action_key(window: int, action_id: str) -> str:
    return f"{_SESSIONS}/{session_name(window)}/{action_id}.action"


def claim_key(window: int, path: str) -> str:
    """The create-only CLAIM on one path inside one window — the atomic half of a compare-and-swap.

    `KilaiWindow._base_against_window` reads the window and then records, with nothing between, so
    two genuinely concurrent conditioned writers both pass the read and one write is discarded.
    The guard is advisory; this key is what makes it a decision. Every
    `SessionStore.put_new` is create-only and treats IDENTICAL bytes as an idempotent no-op — GCS by
    `if_generation_match=0` plus a crc32c compare, the file store by `O_CREAT|O_EXCL` plus a read-back
    — so a claim whose value identifies its claimant lets a caller's own retry through and refuses a
    rival, in one round trip, with no lock to leak.

    The path is hashed rather than embedded: a lookup path may hold characters a key may not, and the
    digest is only ever compared with itself."""
    from .cascade import normalize_path  # noqa: PLC0415 — lazy, keeping this module import-light

    digest = hashlib.blake2s(normalize_path(path).encode("utf-8"), digest_size=8).hexdigest()
    return f"{_SESSIONS}/{session_name(window)}/.claim-{digest}"


def claim_token(author: str, data: bytes, base_kuri: str, *, ytype: str = "",
                derivative_kuris: "Optional[list]" = None, derivative_bytes: int = 0) -> str:
    """The VALUE a claim carries — what decides whether a second put is this caller again or a rival.

    **IT MUST BE STABLE ACROSS A RETRY AND DIFFERENT BETWEEN WRITES, and the obvious candidate is
    neither.** The first version passed the action's sealed `leaf_kuri`. Sealing is nondeterministic,
    so the same caller re-filing the same write computed a DIFFERENT token and was refused — told
    "another writer holds this path and got there first", about itself, with the remedy it was given
    ("re-read the record and file against what is there now") unable to help because the record had
    not moved. Two ordinary paths hit it: a transient store error between claiming and recording, and
    a burst whose fourth leaf is refused after the first three have already claimed. Neither is a
    dead instance; both are one live caller on its own error path, refused for up to a window.

    So the token is derived from what the CALLER meant rather than from what the sealing produced:
    the author, the cleartext bytes, and the base the write names. A retry recomputes it exactly; a
    rival editing the same record writes different bytes, or edits from a different base, or is a
    different person. Two writers who genuinely make the byte-identical edit from the same base do
    pass each other's claim — and should: whichever survives the coalescing leaves the same content,
    so there is no losing author to tell.

    **EVERYTHING THAT DECIDES WHAT THE LEAF ANCHORS AS GOES IN, and the reason is that the short
    version was WRONG.** Two writers who pass each other's claim are two writers the window will
    coalesce to one, silently — so the token may only ignore a field if that field cannot differ
    between them. "Identical bytes leave identical content" holds for the bytes and fails for
    `ytype`, which for a non-`.yobj` leaf is the caller's ARGUMENT and appears nowhere in the
    cleartext. Measured: same author, same bytes, same base, `ytype` `/ytypes/list/` against the
    default — both claims pass, both are acked, coalescing keeps one, and the other author's
    declared type is discarded with `rejected: []`. The type is what the read surfaces, the index
    projection and `validate_yobj` all key off, so that is not a cosmetic loss.

    `derivative_kuris` and `derivative_bytes` are folded in for the same reason even though they are
    today a function of the cleartext (a media yObj names its blobs BY KURI). The invariant that
    made leaving them out safe — *everything in the `Action` that affects the anchored result is a
    function of (author, cleartext, base)* — was unstated and unenforced, and the next field added
    to `Action` would have broken it with no test failing. Hashing them costs nothing and retires
    the question instead of restating it.

    The cleartext is hashed, never stored: this value goes to the object store in the clear, and a
    session key is not sealed."""
    h = hashlib.blake2s(digest_size=16)
    derived = "\x00".join(sorted(derivative_kuris or []))
    for part in (author.encode("utf-8"), data, base_kuri.encode("utf-8"), ytype.encode("utf-8"),
                 derived.encode("utf-8"), str(int(derivative_bytes or 0)).encode("utf-8")):
        h.update(len(part).to_bytes(8, "big"))      # length-prefixed, so the parts cannot run together
        h.update(part)
    return h.hexdigest()


def committing_key(window: int) -> str:
    return f"{_SESSIONS}/{session_name(window)}/.committing"


def committed_key(window: int) -> str:
    return f"{_SESSIONS}/{session_name(window)}/.committed"


def stage_key(window: int, gen: int = 0) -> str:
    """Generation `gen` of a window's STAGE MARKER: `.stage`, `.stage.1`, … — the highest is the
    stage the window's committer reached last. A chain of create-only generations for the reason the
    `.committing` lease is one: no session store can replace an object, only create one."""
    base = f"{_SESSIONS}/{session_name(window)}/.stage"
    return base if int(gen) == 0 else f"{base}.{int(gen)}"


def _stage_generation(window: int, key: str) -> Optional[int]:
    base = stage_key(window)
    if key == base:
        return 0
    if key.startswith(base + "."):
        try:
            return int(key[len(base) + 1:])
        except ValueError:
            return None
    return None


def top_stage_generation(store: "SessionStore", window: int) -> int:
    """The highest stage-marker generation `window` holds, or -1 for none — one listing. A new pass on a
    re-driven window starts writing above it, rather than stepping over every marker already there."""
    w = int(window)
    gens = [g for g in (_stage_generation(w, k)
                        for k in store.list_keys(f"{_SESSIONS}/{session_name(w)}/.stage")) if g is not None]
    return max(gens) if gens else -1


def write_stage(store: "SessionStore", window: int, stage: str, detail: Any = None, *, by: str = "",
                at: Optional[float] = None, gen: int = 0) -> int:
    """Record that `window`'s committer reached `stage` — `{stage, detail, at, by}` at the first free
    generation from `gen` up. Returns the generation written, so a writer passes `gen + 1` next time and
    normally makes ONE create-only put per stage. A generation somebody else wrote first (a taker, a
    second pass) is stepped over, never replaced."""
    from datetime import datetime, timezone

    from .cloud_store import PreoccupiedName
    t = time.time() if at is None else float(at)
    body = json.dumps({"stage": str(stage), "detail": detail, "by": str(by or ""),
                       "at": datetime.fromtimestamp(t, tz=timezone.utc).isoformat()},
                      sort_keys=True, default=str).encode("utf-8")
    g = int(gen)
    for _ in range(64):
        try:
            store.put_new(stage_key(window, g), body)
            return g
        except PreoccupiedName:
            g += 1
    raise RuntimeError(f"window {window}: the stage marker chain would not settle")  # pragma: no cover


def window_status(store: "SessionStore", window: int) -> dict:
    """Where `window`'s commit has got to, CHEAPLY: ONE listing of the window, then at most two small
    reads — the top stage marker and the `.committed` sentinel. Answers `{window, recorded, stage, detail,
    at, by, done, root, commit_kuri, actions?}`; `recorded` counts the window's action records, and
    `stage` is None for a window no committer has reported on. `done` comes from the sentinel, never from
    a marker, so a pass that marked and died before reporting `marked` still reads as done."""
    w = int(window)
    keys = store.list_keys(f"{_SESSIONS}/{session_name(w)}/")
    gens = [g for g in (_stage_generation(w, k) for k in keys) if g is not None]
    out: dict = {"window": w, "recorded": sum(1 for k in keys if k.endswith(".action")), "stage": None,
                 "detail": None, "at": None, "by": None, "done": False, "root": None, "commit_kuri": None}
    if gens:
        try:
            marker = json.loads(store.get(stage_key(w, max(gens))).decode("utf-8"))
            out.update({k: marker.get(k) for k in ("stage", "detail", "at", "by")})
        except Exception:  # noqa: BLE001 — an unreadable marker is "no stage", never a failure
            pass
    if committed_key(w) in keys:
        mark = json.loads(store.get(committed_key(w)).decode("utf-8"))
        out.update({"done": True, "root": mark.get("root"), "commit_kuri": mark.get("commit_kuri"),
                    "actions": mark.get("actions", 0)})
    return out


def commit_task_name(book_uuid: str, window: int) -> str:
    """The NAMED task — naming makes creation idempotent: every request in the window may attempt
    the create; exactly one trigger per (book, window) exists."""
    return f"commit-{book_uuid}-{session_name(window)}"


def ttl_covers_retry_horizon(ttl_days: float, retry_horizon_hours: float) -> bool:
    """§10 constraint 5, checkable: the sessions/ lifecycle TTL must exceed the full task-retry
    horizon (else ACKed-but-unanchored actions could be reaped) — one number, shared with the
    orphan-GC grace."""
    return float(ttl_days) * 24.0 >= float(retry_horizon_hours)


@runtime_checkable
class SessionStore(Protocol):
    """The session scratch surface under ONE book's prefix. `put_new` is CREATE-ONLY (the
    `ifGenerationMatch=0` discipline — raises `content.cloud_store.PreoccupiedName` on a name
    occupied by different bytes, returns quietly on identical bytes); `list_keys` needs list on the
    sessions/ prefix only (§9's deliberate carve-out from the no-list rule — the prefix is ephemeral
    and litter-only)."""

    def put_new(self, key: str, data: bytes) -> None: ...
    def get(self, key: str) -> bytes: ...
    def exists(self, key: str) -> bool: ...
    def list_keys(self, prefix: str) -> list: ...


class ObjectSessionStore:
    """`SessionStore` over a `content.cloud_store.ObjectStoreClient` (+ its create-preconditioned
    `put_object`) at a book's physical prefix — the same client/prefix the book's content backend
    uses, different key shape (`sessions/…`, never content-addressed). Listing uses the client's
    `list_objects(prefix)` when present (GCS; the runtime SA holds list on `sessions/` only)."""

    def __init__(self, client: Any, *, prefix: str = ""):
        self._client = client
        self._prefix = prefix

    def _k(self, key: str) -> str:
        return f"{self._prefix}{key}"

    def put_new(self, key: str, data: bytes) -> None:
        # **STRICT, BECAUSE A SESSION KEY IS NOT CONTENT-ADDRESSED.** `put_object`'s occupied-name
        # handler was written for kuris, where the NAME guarantees the bytes — so when it cannot
        # compare (a metadata HEAD that fails for any reason, or a `crc32c` it cannot compute) it
        # treats the re-push as benign. For `.claim-…`, `.committing` and `.committed` that verdict
        # is exactly backwards: the name guarantees nothing, and "could not compare" silently turns
        # the create-only guarantee OFF — the rival's claim succeeds and the lost write is back, with nothing
        # raised anywhere. Strict makes an unverifiable collision a refusal (`UnverifiableName`,
        # a `PreoccupiedName` subclass, so every existing handler still catches it).
        #
        # **VENDORING NOTE: this file and `cloud_store.py` now move TOGETHER.** `strict=` is passed
        # unconditionally, so a consumer that vendors a new `app_session.py` beside an older
        # `cloud_store.py` — or injects its own `ObjectStoreClient` predating the keyword — gets
        # `TypeError: put_object() got an unexpected keyword argument 'strict'` on EVERY session
        # write. Loud rather than silent, so it surfaces at once; named here because the import
        # closure that must ship as a set is the thing a vendoring step gets wrong.
        self._client.put_object(self._k(key), bytes(data), strict=True)

    def get(self, key: str) -> bytes:
        return self._client.get_object(self._k(key))

    def exists(self, key: str) -> bool:
        return self._client.object_exists(self._k(key))

    def list_keys(self, prefix: str) -> list:
        lister = getattr(self._client, "list_objects", None)
        if not callable(lister):
            raise NotImplementedError("this ObjectStoreClient offers no list_objects(prefix) — "
                                      "the committer needs list on the sessions/ prefix")
        full = self._k(prefix)
        return [k[len(self._prefix):] for k in lister(full)]


class InMemorySessionStore:
    """Tests + local simulation: create-only semantics identical to the preconditioned real store."""

    def __init__(self):
        self._objs: dict[str, bytes] = {}

    def put_new(self, key: str, data: bytes) -> None:
        from .cloud_store import PreoccupiedName
        data = bytes(data)
        if key in self._objs:
            if self._objs[key] == data:
                return
            raise PreoccupiedName(f"session object {key!r} exists with different bytes")
        self._objs[key] = data

    def get(self, key: str) -> bytes:
        return self._objs[key]

    def exists(self, key: str) -> bool:
        return key in self._objs

    def list_keys(self, prefix: str) -> list:
        return sorted(k for k in self._objs if k.startswith(prefix))


class FileSessionStore:
    """`SessionStore` on the LOCAL filesystem — the session rail for a lane that has no object store and
    no task queue: a kilai worktree on an operator's own machine (`bootstrap.kilai_window`).

    Create-only is `O_CREAT|O_EXCL`, which gives the same atomic get-or-create the GCS precondition gives,
    and the same `PreoccupiedName` when the name is held with DIFFERENT bytes; identical bytes are the
    normal re-drive and pass. Durability is the whole reason this exists rather than
    `InMemorySessionStore`: an operator's un-anchored window must survive closing the app, the way
    `ops/kilai.py` persists a pending log — with the actions in memory, a crash between ack and the window
    close loses writes that were already acknowledged, which is the one thing the ACK RULE forbids."""

    def __init__(self, root: str):
        self.root = str(root)

    def _p(self, key: str) -> str:
        # keys are `sessions/s<w>/<id>.action` — a fixed vocabulary built by this module, never user text
        return os.path.join(self.root, *str(key).split("/"))

    def put_new(self, key: str, data: bytes) -> None:
        """Create `key` holding `data`, or pass on identical bytes, or raise `PreoccupiedName`.

        **THE NAME APPEARS WITH ITS BYTES, NEVER BEFORE THEM.** `O_EXCL` then `write` made the name
        visible EMPTY for a moment, and a concurrent reader took that moment as the object: a rival's
        `put_new` compared against `b""`, and a `.committing` lease read as `{}` — stale — was taken over
        by several committers at once (SL3's racing-claim test, 1 run in 5). So the bytes go to a private
        temp file first and are published by `os.link`, which is create-only and atomic, as GCS's
        `if_generation_match=0` upload is. A filesystem without hard links falls back to `O_EXCL`."""
        from .cloud_store import PreoccupiedName
        path, data = self._p(key), bytes(data)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp_dir = os.path.join(self.root, ".tmp")          # beside `sessions/`, never listed by it
        os.makedirs(tmp_dir, exist_ok=True)
        # uuid4, not pid+thread+clock: containers sharing one root are all pid 1, and two of them on one
        # clock tick would open the same temp name (O_EXCL would refuse the second, but as an error)
        tmp = os.path.join(tmp_dir, f"{uuid.uuid4().hex}.tmp")
        self._reap_temp(tmp_dir)
        try:
            with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as fh:
                fh.write(data)
            try:
                os.link(tmp, path)
                return
            except FileExistsError:
                pass
            except OSError:                                 # no hard links here: the old create
                try:
                    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    pass
                else:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(data)
                    return
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        with open(path, "rb") as fh:
            if fh.read() == data:
                return                          # the idempotent re-drive
        raise PreoccupiedName(f"session object {key!r} exists with different bytes") from None

    #: a temp file older than this was left by a writer that died between writing and publishing it
    TEMP_REAP_SECONDS = 3600.0

    def _reap_temp(self, tmp_dir: str) -> None:
        """Best effort, and never raises: remove temp files a dead writer left behind. A live writer's
        temp file lives for one write, so an hour-old one can only be litter."""
        try:
            cutoff = time.time() - self.TEMP_REAP_SECONDS
            with os.scandir(tmp_dir) as it:
                for entry in it:
                    try:
                        if entry.is_file() and entry.stat().st_mtime < cutoff:
                            os.unlink(entry.path)
                    except OSError:
                        pass
        except Exception:  # noqa: BLE001 — reaping is housekeeping; a write must never fail on it
            pass

    def get(self, key: str) -> bytes:
        with open(self._p(key), "rb") as fh:
            return fh.read()

    def exists(self, key: str) -> bool:
        return os.path.exists(self._p(key))

    def list_keys(self, prefix: str) -> list:
        # WALK ONLY THE PREFIX'S OWN DIRECTORY: `sessions/s<w>/.` names one window, and walking every
        # window this lane ever had to answer it grew with the lane's age. The directory part of a prefix
        # is an ancestor of every key it matches, so the answer is unchanged.
        base = os.path.join(self.root, _SESSIONS)
        head = str(prefix).rsplit("/", 1)[0] if "/" in str(prefix) else ""
        if head.startswith(_SESSIONS + "/"):
            base = os.path.join(self.root, *head.split("/"))
        if not os.path.isdir(base):
            return []
        out = []
        for dirpath, _dirs, files in os.walk(base):
            rel = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
            out.extend(f"{rel}/{f}" for f in files)
        return sorted(k for k in out if k.startswith(prefix))


def open_windows(store: SessionStore, *, now: float, cadence: int = WINDOW_SECONDS,
                 floor: int = 0) -> list:
    """Every window in `store` that HOLDS ACTIONS, has CLOSED, and carries no `.committed` sentinel —
    what a lane with no task queue has to re-drive when it starts (§7: the task queue's retry IS the
    re-drive; a local lane's start-up sweep is the same guarantee by other means). Sorted oldest first,
    so a re-drive lands windows in the order their authors wrote them.

    `floor` is what a caller that closes windows EARLY passes (`KilaiWindow.min_window`). Closed is
    normally "the clock has passed it", but a flushed window is closed the moment it is flushed — no
    further action can join it — and if its anchor then failed, waiting for the clock to agree would
    leave it owed by nobody and reported by nothing. Anything below the floor counts as closed."""
    current = max(window_id(now, cadence=cadence), int(floor))
    found: dict = {}
    # THE `.committed` SENTINEL IS IN THE LISTING ALREADY (`committed_key` is `sessions/s<w>/.committed`,
    # under the prefix listed here). Asking `store.exists` for it per window was one GET per window this
    # book ever committed — seconds, on every write that checks its current record (a client app's
    # read-before-write), and growing with every window. The listing is read once and answers both questions.
    committed: set = set()
    for key in store.list_keys(f"{_SESSIONS}/"):
        try:
            name = key.split("/")[1]
        except IndexError:
            continue
        if not name.startswith("s"):
            continue
        try:
            w = int(name[1:])
        except ValueError:
            continue
        if w >= current:
            continue                            # still open — its own commit is still to come
        if key == committed_key(w):
            committed.add(w)
            continue
        found.setdefault(w, False)
        if key.endswith(".action"):
            found[w] = True
    return sorted(w for w, has_actions in found.items() if has_actions and w not in committed)


@runtime_checkable
class TaskClient(Protocol):
    """The delayed-trigger seam — thin so tests fake it and the pattern stays portable
    off Cloud Tasks. `create_named` is IDEMPOTENT BY NAME: True = created, False = already existed;
    any raise means the trigger is NOT guaranteed — the caller must NOT ack."""

    def create_named(self, name: str, *, fire_at: float, url: str, payload: bytes) -> bool: ...


class TimerTaskClient:
    """`TaskClient` for an IN-PROCESS lane: one named `threading.Timer` per window, fired by `fire(payload)`.

    `create_named` keeps the named task's get-or-create contract — True armed a timer, False found one
    already armed — which is what makes "the window closing fires ONE committer" true here too: the first
    write in a window arms the timer and every later write in it finds the same name. Timers are daemons,
    so a process may exit with a window still open; that window is then re-driven by `open_windows` at the
    next start, which is why the store has to be durable. `url` is carried for the Protocol and unused —
    there is no endpoint in process."""

    def __init__(self, fire: Callable[[bytes], Any], *, clock: Callable[[], float] = None):
        self._fire = fire
        self._clock = clock or time.time
        self._timers: dict = {}
        self._guard = threading.Lock()

    def create_named(self, name: str, *, fire_at: float, url: str, payload: bytes) -> bool:
        with self._guard:
            if name in self._timers:
                return False
            timer = threading.Timer(max(0.0, float(fire_at) - self._clock()),
                                    self._run, args=(name, bytes(payload)))
            timer.daemon = True
            self._timers[name] = timer
        timer.start()
        return True

    def _run(self, name: str, payload: bytes) -> None:
        with self._guard:
            self._timers.pop(name, None)        # the name frees only as it fires: a later write opens a
        try:                                    # NEW window, never a second committer for this one
            self._fire(payload)
        except Exception:                       # noqa: BLE001 — a committer raise is the retry signal, and
            logging.getLogger("app_session").exception(  # the next sweep is the retry; never kill the timer
                "window commit task %s failed — left for the next sweep", name)

    def pending(self) -> list:
        with self._guard:
            return sorted(self._timers)

    def cancel_all(self) -> None:
        """Drop every armed timer — shutdown. The windows they would have committed stay in the store
        with no `.committed` sentinel, so `open_windows` hands them to the next run."""
        with self._guard:
            timers, self._timers = list(self._timers.values()), {}
        for t in timers:
            t.cancel()


class CloudTasksClient:
    """`TaskClient` over GOOGLE CLOUD TASKS — the durable half of the trigger, for a deployment whose
    instance can vanish between the ack and the fire.

    **THE IN-PROCESS TIMER IS NOT A TRIGGER ON A PLATFORM THAT SCALES TO ZERO.** `TimerTaskClient`'s
    own docstring names its recovery: a process may exit with a window open, and `open_windows`
    re-drives it *at the next start*. On a laptop the next start is the operator restarting the app.
    On Cloud Run there may be no next start — so the promise the write path makes (durable action
    plus ARMED TRIGGER, then ack) loses its second half, and the person who was told "staged" has a
    window nothing will ever collect. A queued HTTP task survives the instance that created it.

    **NAMED, so the get-or-create contract is the queue's rather than a lock's.** The task name is
    one per (book, window) — `commit_task_name` — and Cloud Tasks answers a duplicate create with
    `AlreadyExists`, which is this client's `False`. So the first write in a window queues the
    committer and every later write in it finds the same name, exactly as the timer does. Anything
    else RAISES: per the `TaskClient` contract a raise means the trigger is not guaranteed and the
    caller must not ack, which is the answer that keeps the promise honest.

    **THE SECRET RIDES A CUSTOM HEADER, and that is not a shortcut around OIDC.** Cloud Run consumes
    and strips an OIDC bearer whose audience is the service before the container sees it, so a
    committer endpoint on a service whose write routes must stay reachable cannot read one. A custom
    header is forwarded verbatim. The harm surface is small even if the secret leaks — the committer
    only anchors actions ALREADY staged behind the write gate, and it is idempotent — but it stops
    a stranger spending the deployment's chain writes.

    **One client per QUEUE, and a per-book queue is how commits serialise.** A queue with
    `maxConcurrentDispatches: 1` runs one committer at a time; scoping that queue to a book makes
    two people's windows on one book anchor one after the other instead of racing the channel lock,
    without serialising the RECORD path, which must stay parallel. The queue is infrastructure —
    this client does not create it, and a missing queue surfaces as a raise on the first write."""

    def __init__(self, *, project: str, region: str, queue: str, secret: str,
                 secret_header: str = "X-Commit-Secret", client: Any = None):
        from google.cloud import tasks_v2  # noqa: PLC0415 — lazy: not every image ships the SDK

        self._c = client or tasks_v2.CloudTasksClient()
        self._parent = self._c.queue_path(project, region, queue)
        self._secret, self._header = secret, secret_header

    def create_named(self, name: str, *, fire_at: float, url: str, payload: bytes) -> bool:
        from google.api_core import exceptions as gexc  # noqa: PLC0415 — ships with the SDK
        from google.cloud import tasks_v2  # noqa: PLC0415
        from google.protobuf import timestamp_pb2  # noqa: PLC0415

        ts = timestamp_pb2.Timestamp()
        ts.FromSeconds(int(fire_at))
        task = {
            "name": f"{self._parent}/tasks/{name}",
            "schedule_time": ts,
            "http_request": {
                "http_method": tasks_v2.HttpMethod.POST, "url": url, "body": bytes(payload),
                "headers": {"content-type": "application/json", self._header: self._secret},
            },
        }
        try:
            self._c.create_task(parent=self._parent, task=task)
            return True
        except gexc.AlreadyExists:
            return False


class InMemoryTaskClient:
    def __init__(self):
        self.tasks: dict[str, dict] = {}

    def create_named(self, name: str, *, fire_at: float, url: str, payload: bytes) -> bool:
        if name in self.tasks:
            return False
        self.tasks[name] = {"fire_at": fire_at, "url": url, "payload": bytes(payload)}
        return True


def build_session_action(session: Any, *, author: str, path: str, data: bytes, recorded_at: str,
                         mime_type: Optional[str] = None, delete: bool = False) -> dict:
    """VALIDATE + BUILD one action ON THE REQUEST PATH: stage the final record NOW —
    bytes sealed + the leaf yObj built via the book's `ActionSession` (every timestamp/uuid/nonce
    pinned INTO the action), so replay can never reject what was acked and never re-mints a byte.
    `session` is a `content.action_log.ActionSession` over the databook; `author` is the app-level
    account (per-user attribution lives IN the record — users hold no chain seat). Returns the
    JSON-able session record `{author, action}`. Raises on anything invalid — never ack a raise."""
    if not author:
        raise ValueError("a session action needs an author (the app-level account id)")
    if delete:
        action = session.delete(path, recorded_at=recorded_at)
    else:
        action = session.add(path, data, recorded_at=recorded_at, mime_type=mime_type)
    from .action_log import action_row
    return {"author": str(author), "action": action_row(action)}


def record_and_schedule(store: SessionStore, tasks: TaskClient, *, book_uuid: str, window: int,
                        action_id: str, record: dict, commit_url: str,
                        grace_seconds: float = 2.0) -> dict:
    """§5 steps 4–6 — THE ACK RULE: the action becomes durable (create-only PUT, its own object) AND
    the window's named commit task exists, then — only then — the caller acks. A task-create failure
    RAISES (the request errors to its user; the write is un-acked litter the janitor/TTL absorbs).
    Returns `{key, task, task_created}`."""
    key = action_key(window, action_id)
    store.put_new(key, json.dumps(record, sort_keys=True).encode("utf-8"))
    name = commit_task_name(book_uuid, window)
    created = tasks.create_named(name, fire_at=window_close_at(window) + float(grace_seconds),
                                 url=commit_url,
                                 payload=json.dumps({"book": book_uuid, "w": int(window)},
                                                    sort_keys=True).encode("utf-8"))
    return {"key": key, "task": name, "task_created": bool(created)}


def record_all_and_schedule(store: SessionStore, tasks: TaskClient, *, book_uuid: str, window: int,
                            records: "list[tuple[str, dict]]", commit_url: str,
                            grace_seconds: float = 2.0) -> list:
    """`record_and_schedule` for a BURST — every `(action_id, record)` into `window`, then the window's
    commit task ONCE. The same ACK rule: every action durable AND the task existing before the caller acks,
    and a failure of either RAISES.

    **WHY (SL7b, counted on a journal Store's real path).** A three-leaf burst called `record_and_schedule`
    three times: three create-only PUTs one after another, and three `create_named` for ONE task name —
    `commit_task_name(book, window)` is the same for every action in a window, so the second and third
    could only answer "already exists", and each was still a Cloud Tasks round trip. The committer orders a
    window by each action's pinned `(recorded_at, key)` (`collect_actions`), never by write order, so all
    but the last go CONCURRENTLY. Returns one `{key, task, task_created}` per record, in order.

    **THE LAST ACTION IS WRITTEN ONLY AFTER EVERY OTHER ONE IS DURABLE** — the ordering guarantee the serial
    loop gave, kept for one extra round trip. Nothing makes a window's actions all-or-nothing (the
    committer anchors whatever `.action` keys it lists), so a burst that fails part-way leaves what it
    wrote; serially that was a PREFIX, and callers put the leaf that announces the rest LAST (e.g. an
    app's timeline entry). All N at once, one failure left the other N-1 durable — the announcement included —
    and a retry filed a second one. So: `records[:-1]` together; if any fails, raise before
    the last PUT and before the task; then the last; then the task."""
    if not records:
        return []
    keys = [action_key(window, action_id) for action_id, _rec in records]
    blobs = [json.dumps(rec, sort_keys=True).encode("utf-8") for _aid, rec in records]
    head_keys, head_blobs = keys[:-1], blobs[:-1]
    if len(head_keys) > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(8, len(head_keys))) as pool:
            list(pool.map(store.put_new, head_keys, head_blobs))   # a failure raises here: no last, no task
    elif head_keys:
        store.put_new(head_keys[0], head_blobs[0])
    store.put_new(keys[-1], blobs[-1])
    name = commit_task_name(book_uuid, window)
    created = tasks.create_named(name, fire_at=window_close_at(window) + float(grace_seconds),
                                 url=commit_url,
                                 payload=json.dumps({"book": book_uuid, "w": int(window)},
                                                    sort_keys=True).encode("utf-8"))
    return [{"key": k, "task": name, "task_created": bool(created)} for k in keys]


def window_has_actions(store: SessionStore, window: int) -> bool:
    """Whether `window` holds ANY action record — one listing, no object read. For a caller deciding
    whether a window is worth committing at all (a book-wide committer asks it of every person), where
    `collect_actions` would read every record just to count them."""
    prefix = f"{_SESSIONS}/{session_name(window)}/"
    return any(k.endswith(".action") for k in store.list_keys(prefix))


def collect_actions(store: SessionStore, window: int) -> ActionLog:
    """§6 step 3 — enumerate the window's action records and rebuild the ActionLog in DETERMINISTIC
    order: sorted by each action's pinned `(recorded_at, key)`. Every committer (duplicate task
    fires, racing instances) derives the identical log ⇒ identical replay ⇒ identical root."""
    prefix = f"{_SESSIONS}/{session_name(window)}/"
    keys = [k for k in store.list_keys(prefix) if k.endswith(".action")]
    # READ CONCURRENTLY: each action record is its own object, and on an object store they were fetched
    # one after another — about twenty round trips for one person's three-record Store. The ORDER is not
    # the read order: it is restored by the sort below, which is what keeps every committer's log identical.
    if len(keys) > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(8, len(keys))) as pool:
            raw = list(pool.map(store.get, keys))
    else:
        raw = [store.get(k) for k in keys]
    rows = []
    for key, data in zip(keys, raw):
        rec = json.loads(data.decode("utf-8"))
        rows.append((rec["action"].get("recorded_at", ""), key, rec))
    rows.sort(key=lambda r: (r[0], r[1]))
    # `action_from_row`, not `Action(**…)`: a stored row's `derivative_kuris` is a JSON list, and a
    # frozen dataclass holding a list is unhashable and unequal to the action it came from.
    from .action_log import action_from_row
    return ActionLog(actions=[action_from_row(r[2]["action"]) for r in rows])


def overlay(anchored: dict, pending: Iterable[Action]) -> dict:
    """W5 — the session-overlay read: the anchored `path → kuri` map with the OPEN window's
    pending actions applied on top (net intent, last action per path wins), so a user reads their
    own un-anchored write. Pure; the caller passes the anchored map (repo/book) + the open log."""
    view = dict(anchored)
    from .action_log import _final_intent
    for path, action in _final_intent(pending).items():
        if action.kind == "delete":
            view.pop(path, None)
        else:
            view[path] = action.leaf_kuri
    return view
